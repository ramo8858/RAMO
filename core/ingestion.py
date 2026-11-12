"""Metadata-only APK/ZIP preflight validation.

The preflight is the scanner trust boundary. It validates a regular ``.apk``
file and its ZIP metadata without extracting or reading entry payloads. Archive
entry destinations are rejected before normalization when they contain NUL,
absolute, drive-letter, UNC, or traversal forms. Safe names are normalized by
converting backslashes to forward slashes, removing empty and ``.`` segments,
normalizing each segment to Unicode NFC and joining segments with ``/``.
Both the logical path and its casefolded destination key are checked. A narrow
resource-name collision can pass only with external extraction disabled.
"""

from __future__ import annotations

import os
import re
import stat
import struct
import unicodedata
import zipfile
from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import BinaryIO, Literal, Optional

from ramo.native.models import (
    DEFAULT_NATIVE_INVENTORY_POLICY,
    EMPTY_NATIVE_ARCHIVE_INVENTORY,
    NativeArchiveEntry,
    NativeArchiveIdentity,
    NativeArchiveInventory,
    NativeInventoryPolicy,
    abi_from_logical_path,
)


GIB = 1024 * 1024 * 1024
APK_SNAPSHOT_COPY_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ApkPreflightLimits:
    """Centralized declared-metadata limits for APK preflight validation."""

    max_apk_size_bytes: int = 1 * GIB
    max_entry_count: int = 100_000
    max_total_uncompressed_bytes: int = 4 * GIB
    max_entry_uncompressed_bytes: int = 1 * GIB
    max_compression_ratio: int = 200

    def __post_init__(self) -> None:
        values = (
            self.max_apk_size_bytes,
            self.max_entry_count,
            self.max_total_uncompressed_bytes,
            self.max_entry_uncompressed_bytes,
            self.max_compression_ratio,
        )
        if any(value <= 0 for value in values):
            raise ValueError("APK preflight limits must be positive integers.")


DEFAULT_APK_PREFLIGHT_LIMITS = ApkPreflightLimits()


@dataclass(frozen=True)
class FlutterAssetPolicy:
    """Limits for the opt-in Flutter asset metadata inventory."""

    max_retained_files: int = 256
    max_path_bytes: int = 1024
    max_path_components: int = 32
    max_directory_prefixes: int = 1024

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if type(value) is not int or not 0 < value <= getattr(type(self), name):
                raise ValueError(f"Invalid Flutter asset limit: {name}.")


@dataclass(frozen=True)
class FlutterAssetEntry:
    identity: _PhysicalZipRecord = field(repr=False)
    logical_path: str
    category: str


@dataclass(frozen=True)
class FlutterAssetInventory:
    """ZIP metadata only. Asset contents and their interpretation are unverified."""

    coverage: Literal["observed", "partial", "unavailable", "absent"]
    entries: tuple[FlutterAssetEntry, ...] = ()
    omitted_files: int = 0
    manifests_present: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApkPreflightResult:
    """Stable scanner-facing outcome for an APK preflight."""

    ok: bool
    reason_code: str
    message: str
    entry_count: int = 0
    declared_uncompressed_bytes: int = 0
    native_inventory: NativeArchiveInventory = EMPTY_NATIVE_ARCHIVE_INVENTORY
    has_case_distinct_resources: bool = False
    flutter_assets: FlutterAssetInventory | None = field(default=None, repr=False)


class ApkPreflightError(ValueError):
    """Raised by the scanner when an APK fails the trust-boundary preflight."""

    def __init__(self, result: ApkPreflightResult):
        self.result = result
        super().__init__(
            f"APK preflight rejected input [{result.reason_code}]: {result.message}"
        )


class ApkSnapshotError(ValueError):
    """A safe, stable failure raised while capturing an APK snapshot."""

    def __init__(self, reason_code: str, message: str):
        self.reason_code = reason_code
        self.message = message
        super().__init__(f"APK snapshot capture failed [{reason_code}]: {message}")


class UnsafeArchivePath(ValueError):
    """An archive entry name cannot map to a safe relative destination."""


@dataclass(frozen=True)
class _ZipEndMetadata:
    """Validated single-disk ZIP values needed by the early metadata walk."""

    declared_entry_count: int
    central_directory_offset: int
    central_directory_size: int
    end_metadata_offset: int


@dataclass(frozen=True)
class _PhysicalZipRecord:
    ordinal: int
    central_offset: int
    local_offset: int
    name: str
    flags: int
    compression: int
    crc32: int
    compressed_size: int
    uncompressed_size: int

    def matches(self, info: zipfile.ZipInfo) -> bool:
        return (
            self.name == info.orig_filename
            and self.local_offset == info.header_offset
            and self.flags == info.flag_bits
            and self.compression == info.compress_type
            and self.crc32 == info.CRC
            and self.compressed_size == info.compress_size
            and self.uncompressed_size == info.file_size
        )


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PORTABLE_RESOURCE_COMPONENT = re.compile(r"[A-Za-z0-9_-](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?\Z")
_RESERVED_DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\Z")
_EOCD = struct.Struct("<4s4H2LH")
_EOCD_SIGNATURE = b"PK\x05\x06"
_MAX_ZIP_COMMENT_BYTES = (1 << 16) - 1
_MAX_EOCD_SEARCH_BYTES = _EOCD.size + _MAX_ZIP_COMMENT_BYTES
_ZIP64_SENTINEL_16 = (1 << 16) - 1
_ZIP64_SENTINEL_32 = (1 << 32) - 1
_ZIP64_EOCD_LOCATOR = struct.Struct("<4sLQL")
_ZIP64_EOCD_LOCATOR_SIGNATURE = b"PK\x06\x07"
_ZIP64_EOCD = struct.Struct("<4sQ2H2L4Q")
_ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
_ZIP64_EOCD_MIN_REMAINDER_SIZE = _ZIP64_EOCD.size - 12
_CENTRAL_DIRECTORY_FILE_HEADER = struct.Struct("<4s6H3L5H2L")
_CENTRAL_DIRECTORY_FILE_HEADER_SIGNATURE = b"PK\x01\x02"
_ZIP64_EXTRA_FIELD_ID = 0x0001
_LOCAL_FILE_HEADER = struct.Struct("<IHHHHHIIIHH")
_LOCAL_FILE_HEADER_SIGNATURE = 0x04034B50
_ENCRYPTED_FLAG = 0x0001
_DATA_DESCRIPTOR_FLAG = 0x0008
_UTF8_FILENAME_FLAG = 0x0800


def _failure(reason_code: str, message: str) -> ApkPreflightResult:
    return ApkPreflightResult(ok=False, reason_code=reason_code, message=message)


def _snapshot_failure(reason_code: str, message: str) -> ApkSnapshotError:
    return ApkSnapshotError(reason_code, message)


def _snapshot_open_flags(*, writing: bool) -> int:
    flags = os.O_WRONLY if writing else os.O_RDONLY
    if writing:
        flags |= os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return flags


def _meaningful_identity_matches(before: os.stat_result, after: os.stat_result) -> bool:
    for field_name in ("st_dev", "st_ino"):
        before_value = getattr(before, field_name, None)
        after_value = getattr(after, field_name, None)
        if before_value is None or after_value is None:
            continue
        if field_name == "st_ino" and (before_value == 0 or after_value == 0):
            continue
        if before_value != after_value:
            return False
    return True


def _modification_metadata_matches(
    before: os.stat_result,
    after: os.stat_result,
) -> bool:
    for nanosecond_field, fallback_field in (
        ("st_mtime_ns", "st_mtime"),
        ("st_ctime_ns", "st_ctime"),
    ):
        before_value = getattr(before, nanosecond_field, None)
        after_value = getattr(after, nanosecond_field, None)
        if before_value is None or after_value is None:
            before_value = getattr(before, fallback_field, None)
            after_value = getattr(after, fallback_field, None)
        if (
            before_value is not None
            and after_value is not None
            and before_value != after_value
        ):
            return False
    return True


def _write_snapshot_chunk(destination_fd: int, chunk: bytes) -> None:
    offset = 0
    while offset < len(chunk):
        try:
            written = os.write(destination_fd, chunk[offset:])
        except OSError:
            raise _snapshot_failure(
                "snapshot-write-failed",
                "The private APK snapshot could not be written.",
            ) from None
        if written <= 0 or written > len(chunk) - offset:
            raise _snapshot_failure(
                "snapshot-write-failed",
                "The private APK snapshot could not be written.",
            )
        offset += written


def capture_apk_snapshot(
    source: Path,
    destination: Path,
    *,
    max_apk_size_bytes: int = DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes,
) -> None:
    """Capture one bounded host APK into an exclusive caller-owned destination.

    The successful destination is intended to become RAMO's authoritative byte
    subject for future full APK validation. Descriptor identity, size, and
    modification-metadata checks reduce detectable races; they do not prove
    that an externally writable source was immutable or cryptographically
    byte-identical throughout capture.

    This primitive performs no ZIP parsing and never reopens the source path.
    """

    if type(max_apk_size_bytes) is not int or max_apk_size_bytes <= 0:
        raise _snapshot_failure(
            "invalid-snapshot-limit",
            "The APK snapshot size limit must be a positive integer.",
        )

    candidate = Path(source).expanduser()
    target = Path(destination)
    if candidate.suffix.lower() != ".apk":
        raise _snapshot_failure(
            "snapshot-source-not-regular-apk",
            "Snapshot input must be an existing regular file with an .apk suffix.",
        )

    try:
        path_stat = os.lstat(candidate)
    except OSError:
        raise _snapshot_failure(
            "snapshot-source-not-regular-apk",
            "Snapshot input must be an existing regular APK file.",
        ) from None

    if stat.S_ISLNK(path_stat.st_mode):
        raise _snapshot_failure(
            "snapshot-source-symlink",
            "The APK snapshot source must not be a symbolic link.",
        )
    if not stat.S_ISREG(path_stat.st_mode):
        raise _snapshot_failure(
            "snapshot-source-not-regular-apk",
            "Snapshot input must be an existing regular APK file.",
        )
    if path_stat.st_size < 0 or path_stat.st_size > max_apk_size_bytes:
        raise _snapshot_failure(
            "snapshot-source-size-limit",
            "The APK snapshot source exceeds the configured file-size limit.",
        )

    try:
        parent_stat = os.lstat(target.parent)
    except OSError:
        raise _snapshot_failure(
            "snapshot-destination-parent-invalid",
            "The private snapshot parent must already be an existing directory.",
        ) from None
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise _snapshot_failure(
            "snapshot-destination-parent-invalid",
            "The private snapshot parent must already be a non-symlink directory.",
        )

    source_fd: Optional[int] = None
    destination_fd: Optional[int] = None
    destination_created = False
    capture_complete = False
    primary_failure: Optional[BaseException] = None
    try:
        try:
            source_fd = os.open(candidate, _snapshot_open_flags(writing=False))
        except OSError:
            raise _snapshot_failure(
                "snapshot-source-open-failed",
                "The APK snapshot source could not be opened safely.",
            ) from None

        try:
            opened_stat = os.fstat(source_fd)
        except OSError:
            raise _snapshot_failure(
                "snapshot-source-stat-failed",
                "The opened APK snapshot source could not be validated.",
            ) from None

        if not stat.S_ISREG(opened_stat.st_mode):
            raise _snapshot_failure(
                "snapshot-source-not-regular-apk",
                "The opened APK snapshot source is not a regular file.",
            )
        if opened_stat.st_size < 0 or opened_stat.st_size > max_apk_size_bytes:
            raise _snapshot_failure(
                "snapshot-source-size-limit",
                "The opened APK snapshot source exceeds the configured file-size limit.",
            )
        if not _meaningful_identity_matches(path_stat, opened_stat):
            raise _snapshot_failure(
                "snapshot-source-identity-changed",
                "The APK snapshot source identity changed before capture.",
            )
        if opened_stat.st_size != path_stat.st_size:
            raise _snapshot_failure(
                "snapshot-source-size-changed",
                "The APK snapshot source size changed before capture.",
            )

        try:
            destination_fd = os.open(
                target,
                _snapshot_open_flags(writing=True),
                0o600,
            )
            destination_created = True
        except OSError:
            raise _snapshot_failure(
                "snapshot-destination-create-failed",
                "The private APK snapshot destination could not be created exclusively.",
            ) from None

        expected_size = opened_stat.st_size
        copied = 0
        while copied < expected_size:
            requested = min(
                APK_SNAPSHOT_COPY_CHUNK_BYTES,
                expected_size - copied,
            )
            try:
                chunk = os.read(source_fd, requested)
            except OSError:
                raise _snapshot_failure(
                    "snapshot-read-failed",
                    "The APK snapshot source could not be read.",
                ) from None
            if not chunk:
                raise _snapshot_failure(
                    "snapshot-premature-eof",
                    "The APK snapshot source ended before its validated size.",
                )
            if len(chunk) > requested or copied + len(chunk) > max_apk_size_bytes:
                raise _snapshot_failure(
                    "snapshot-source-size-limit",
                    "The APK snapshot source exceeded its bounded copy limit.",
                )
            _write_snapshot_chunk(destination_fd, chunk)
            copied += len(chunk)

        try:
            overflow = os.read(source_fd, 1)
        except OSError:
            raise _snapshot_failure(
                "snapshot-read-failed",
                "The APK snapshot source could not be read.",
            ) from None
        if overflow:
            raise _snapshot_failure(
                "snapshot-source-grew",
                "The APK snapshot source grew during capture.",
            )
        if copied != expected_size:
            raise _snapshot_failure(
                "snapshot-premature-eof",
                "The APK snapshot did not match the validated source size.",
            )

        try:
            final_stat = os.fstat(source_fd)
        except OSError:
            raise _snapshot_failure(
                "snapshot-source-stat-failed",
                "The captured APK snapshot source could not be revalidated.",
            ) from None
        if (
            not stat.S_ISREG(final_stat.st_mode)
            or not _meaningful_identity_matches(opened_stat, final_stat)
            or final_stat.st_size != opened_stat.st_size
            or not _modification_metadata_matches(opened_stat, final_stat)
        ):
            raise _snapshot_failure(
                "snapshot-source-mutated",
                "The APK snapshot source changed during capture.",
            )

        try:
            os.fsync(destination_fd)
        except OSError:
            raise _snapshot_failure(
                "snapshot-sync-failed",
                "The private APK snapshot could not be synchronized.",
            ) from None

        destination_close_fd = destination_fd
        destination_fd = None
        try:
            os.close(destination_close_fd)
        except OSError:
            raise _snapshot_failure(
                "snapshot-close-failed",
                "The private APK snapshot could not be closed safely.",
            ) from None
        source_close_fd = source_fd
        source_fd = None
        try:
            os.close(source_close_fd)
        except OSError:
            raise _snapshot_failure(
                "snapshot-close-failed",
                "The APK snapshot source could not be closed safely.",
            ) from None
        capture_complete = True
    except BaseException as error:
        primary_failure = error
        raise
    finally:
        for open_fd in (destination_fd, source_fd):
            if open_fd is not None:
                try:
                    os.close(open_fd)
                except OSError:
                    pass
        if destination_created and not capture_complete:
            try:
                os.unlink(target)
            except FileNotFoundError:
                pass
            except OSError:
                cleanup_failure = _snapshot_failure(
                    "snapshot-cleanup-failed",
                    "A failed private APK snapshot could not be removed.",
                )
                if primary_failure is None or isinstance(
                    primary_failure,
                    ApkSnapshotError,
                ):
                    raise cleanup_failure from primary_failure
                if hasattr(primary_failure, "add_note"):
                    primary_failure.add_note(
                        "Private APK snapshot cleanup also failed."
                    )


def _invalid_zip_end_metadata() -> ApkPreflightResult:
    return _failure(
        "invalid-zip",
        "The APK ZIP end metadata is truncated, malformed, or unsupported.",
    )


def _validated_end_metadata(
    *,
    declared_entry_count: int,
    central_directory_offset: int,
    central_directory_size: int,
    end_metadata_offset: int,
    archive_size: int,
) -> tuple[Optional[_ZipEndMetadata], Optional[ApkPreflightResult]]:
    central_directory_end = central_directory_offset + central_directory_size
    if (
        central_directory_offset < 0
        or central_directory_size < 0
        or end_metadata_offset < 0
        or end_metadata_offset > archive_size
        or central_directory_end != end_metadata_offset
    ):
        return None, _invalid_zip_end_metadata()
    return (
        _ZipEndMetadata(
            declared_entry_count=declared_entry_count,
            central_directory_offset=central_directory_offset,
            central_directory_size=central_directory_size,
            end_metadata_offset=end_metadata_offset,
        ),
        None,
    )


def _read_zip_end_metadata(
    archive_handle: BinaryIO,
    *,
    archive_size: int,
) -> tuple[Optional[_ZipEndMetadata], Optional[ApkPreflightResult]]:
    """Read bounded single-disk ZIP metadata without loading the directory.

    At most 65,557 bytes are read to locate and parse the classic EOCD. When a
    count, directory-size, or directory-offset field uses a ZIP64 sentinel,
    exactly 20 additional locator bytes and 56 fixed ZIP64 EOCD bytes are read.
    Entry payloads and the central directory are never read by this helper.
    """

    if archive_size < _EOCD.size:
        return None, _invalid_zip_end_metadata()

    tail_size = min(archive_size, _MAX_EOCD_SEARCH_BYTES)
    archive_handle.seek(archive_size - tail_size)
    tail = archive_handle.read(tail_size)
    if len(tail) != tail_size:
        return None, _invalid_zip_end_metadata()

    search_end = len(tail)
    eocd_offset_in_tail: Optional[int] = None
    eocd_fields: Optional[tuple[bytes, int, int, int, int, int, int, int]] = None
    while search_end:
        candidate_offset = tail.rfind(_EOCD_SIGNATURE, 0, search_end)
        if candidate_offset < 0:
            break
        fixed_end = candidate_offset + _EOCD.size
        if fixed_end <= len(tail):
            fields = _EOCD.unpack(tail[candidate_offset:fixed_end])
            if fixed_end + fields[-1] == len(tail):
                eocd_offset_in_tail = candidate_offset
                eocd_fields = fields
                break
        search_end = candidate_offset

    if eocd_offset_in_tail is None or eocd_fields is None:
        return None, _invalid_zip_end_metadata()

    (
        _signature,
        disk_number,
        central_directory_disk,
        entries_on_disk,
        total_entries,
        central_directory_size,
        central_directory_offset,
        _comment_length,
    ) = eocd_fields
    if disk_number != 0 or central_directory_disk != 0:
        return None, _invalid_zip_end_metadata()

    needs_zip64 = (
        entries_on_disk == _ZIP64_SENTINEL_16
        or total_entries == _ZIP64_SENTINEL_16
        or central_directory_size == _ZIP64_SENTINEL_32
        or central_directory_offset == _ZIP64_SENTINEL_32
    )
    if not needs_zip64:
        if entries_on_disk != total_entries:
            return None, _invalid_zip_end_metadata()
        eocd_offset = archive_size - tail_size + eocd_offset_in_tail
        return _validated_end_metadata(
            declared_entry_count=total_entries,
            central_directory_offset=central_directory_offset,
            central_directory_size=central_directory_size,
            end_metadata_offset=eocd_offset,
            archive_size=archive_size,
        )

    eocd_offset = archive_size - tail_size + eocd_offset_in_tail
    locator_offset = eocd_offset - _ZIP64_EOCD_LOCATOR.size
    if locator_offset < 0:
        return None, _invalid_zip_end_metadata()

    archive_handle.seek(locator_offset)
    raw_locator = archive_handle.read(_ZIP64_EOCD_LOCATOR.size)
    if len(raw_locator) != _ZIP64_EOCD_LOCATOR.size:
        return None, _invalid_zip_end_metadata()
    (
        locator_signature,
        zip64_eocd_disk,
        zip64_eocd_offset,
        total_disks,
    ) = _ZIP64_EOCD_LOCATOR.unpack(raw_locator)
    if (
        locator_signature != _ZIP64_EOCD_LOCATOR_SIGNATURE
        or zip64_eocd_disk != 0
        or total_disks != 1
        or zip64_eocd_offset + _ZIP64_EOCD.size > locator_offset
    ):
        return None, _invalid_zip_end_metadata()

    archive_handle.seek(zip64_eocd_offset)
    raw_zip64_eocd = archive_handle.read(_ZIP64_EOCD.size)
    if len(raw_zip64_eocd) != _ZIP64_EOCD.size:
        return None, _invalid_zip_end_metadata()
    (
        zip64_signature,
        zip64_remainder_size,
        _created_version,
        _extract_version,
        zip64_disk_number,
        zip64_central_directory_disk,
        zip64_entries_on_disk,
        zip64_total_entries,
        zip64_central_directory_size,
        zip64_central_directory_offset,
    ) = _ZIP64_EOCD.unpack(raw_zip64_eocd)
    if (
        zip64_signature != _ZIP64_EOCD_SIGNATURE
        or zip64_remainder_size < _ZIP64_EOCD_MIN_REMAINDER_SIZE
        or zip64_eocd_offset + 12 + zip64_remainder_size != locator_offset
        or zip64_disk_number != 0
        or zip64_central_directory_disk != 0
        or zip64_entries_on_disk != zip64_total_entries
    ):
        return None, _invalid_zip_end_metadata()

    if (
        entries_on_disk != _ZIP64_SENTINEL_16
        and entries_on_disk != zip64_entries_on_disk
    ):
        return None, _invalid_zip_end_metadata()
    if (
        total_entries != _ZIP64_SENTINEL_16
        and total_entries != zip64_total_entries
    ):
        return None, _invalid_zip_end_metadata()
    if (
        central_directory_size != _ZIP64_SENTINEL_32
        and central_directory_size != zip64_central_directory_size
    ):
        return None, _invalid_zip_end_metadata()
    if (
        central_directory_offset != _ZIP64_SENTINEL_32
        and central_directory_offset != zip64_central_directory_offset
    ):
        return None, _invalid_zip_end_metadata()

    return _validated_end_metadata(
        declared_entry_count=zip64_total_entries,
        central_directory_offset=zip64_central_directory_offset,
        central_directory_size=zip64_central_directory_size,
        end_metadata_offset=zip64_eocd_offset,
        archive_size=archive_size,
    )


def _read_declared_zip_entry_count(
    archive_handle: BinaryIO,
    *,
    archive_size: int,
) -> tuple[Optional[int], Optional[ApkPreflightResult]]:
    """Compatibility wrapper for focused end-metadata unit tests."""

    metadata, failure = _read_zip_end_metadata(
        archive_handle,
        archive_size=archive_size,
    )
    if metadata is None:
        return None, failure
    return metadata.declared_entry_count, None


@dataclass
class _NativeInventoryAccumulator:
    policy: NativeInventoryPolicy
    total_native_count: int = 0
    total_declared_native_bytes: int = 0
    retained_declared_native_bytes: int = 0
    retained_entries: list[NativeArchiveEntry] = field(default_factory=list)

    def observe(
        self,
        *,
        identity: NativeArchiveIdentity,
    ) -> None:
        self.total_native_count += 1
        self.total_declared_native_bytes += identity.uncompressed_size
        if len(self.retained_entries) >= self.policy.max_retained_entries:
            return
        if (
            self.retained_declared_native_bytes + identity.uncompressed_size
            > self.policy.max_retained_declared_bytes
        ):
            return
        filename = identity.logical_path.rsplit("/", 1)[-1]
        self.retained_entries.append(NativeArchiveEntry(
            logical_path=identity.logical_path,
            filename=filename,
            abi=abi_from_logical_path(identity.logical_path),
            compressed_size=identity.compressed_size,
            uncompressed_size=identity.uncompressed_size,
            identity=identity,
        ))
        self.retained_declared_native_bytes += identity.uncompressed_size

    def build(self) -> NativeArchiveInventory:
        return NativeArchiveInventory(
            total_native_count=self.total_native_count,
            total_declared_native_bytes=self.total_declared_native_bytes,
            retained_entries=tuple(self.retained_entries),
            entry_limit_exceeded=(
                self.total_native_count > self.policy.max_retained_entries
            ),
            byte_limit_exceeded=(
                self.total_declared_native_bytes
                > self.policy.max_retained_declared_bytes
            ),
        )


def _safe_logical_archive_path(name: str) -> str:
    """Return a safe NFC logical path while preserving component case."""

    if not isinstance(name, str) or not name or "\x00" in name:
        raise UnsafeArchivePath("Archive entry name is empty or contains NUL.")

    portable_name = name.replace("\\", "/")
    if portable_name.startswith("/"):
        raise UnsafeArchivePath("Archive entry path is absolute or UNC.")
    if _WINDOWS_DRIVE_RE.match(portable_name):
        raise UnsafeArchivePath("Archive entry path uses a Windows drive prefix.")

    normalized_parts: list[str] = []
    for part in portable_name.split("/"):
        if part == "..":
            raise UnsafeArchivePath("Archive entry path contains traversal.")
        if part in {"", "."}:
            continue
        normalized_parts.append(unicodedata.normalize("NFC", part))
    if not normalized_parts:
        raise UnsafeArchivePath("Archive entry has no destination after normalization.")
    return "/".join(normalized_parts)


def _zip64_central_values(
    compressed_size: int,
    uncompressed_size: int,
    local_header_offset: int,
    extra: bytes,
) -> tuple[Optional[tuple[int, int, int]], Optional[ApkPreflightResult]]:
    """Resolve ZIP64 Central Directory sizes and local-header offset."""

    needs_compressed = compressed_size == _ZIP64_SENTINEL_32
    needs_uncompressed = uncompressed_size == _ZIP64_SENTINEL_32
    needs_local_offset = local_header_offset == _ZIP64_SENTINEL_32
    if not needs_compressed and not needs_uncompressed and not needs_local_offset:
        return (compressed_size, uncompressed_size, local_header_offset), None

    cursor = 0
    zip64_payload: bytes | None = None
    while cursor < len(extra):
        if len(extra) - cursor < 4:
            return None, _invalid_zip_end_metadata()
        field_id, field_size = struct.unpack_from("<HH", extra, cursor)
        cursor += 4
        field_end = cursor + field_size
        if field_end > len(extra):
            return None, _invalid_zip_end_metadata()
        if field_id == _ZIP64_EXTRA_FIELD_ID:
            zip64_payload = extra[cursor:field_end]
            break
        cursor = field_end
    if zip64_payload is None:
        return None, _invalid_zip_end_metadata()

    value_cursor = 0

    def read_value() -> int | None:
        nonlocal value_cursor
        if len(zip64_payload) - value_cursor < 8:
            return None
        value = struct.unpack_from("<Q", zip64_payload, value_cursor)[0]
        value_cursor += 8
        return value

    resolved_uncompressed = uncompressed_size
    resolved_compressed = compressed_size
    resolved_local_offset = local_header_offset
    if needs_uncompressed:
        value = read_value()
        if value is None:
            return None, _invalid_zip_end_metadata()
        resolved_uncompressed = value
    if needs_compressed:
        value = read_value()
        if value is None:
            return None, _invalid_zip_end_metadata()
        resolved_compressed = value
    if needs_local_offset:
        value = read_value()
        if value is None:
            return None, _invalid_zip_end_metadata()
        resolved_local_offset = value
    return (
        resolved_compressed,
        resolved_uncompressed,
        resolved_local_offset,
    ), None


def _count_central_directory_records(
    archive_handle: BinaryIO,
    metadata: _ZipEndMetadata,
    *,
    max_entry_count: int,
    native_policy: NativeInventoryPolicy,
    observe_physical: Callable[[_PhysicalZipRecord, str], None] | None = None,
) -> tuple[Optional[int], NativeArchiveInventory, Optional[ApkPreflightResult]]:
    """Validate physical directory headers and retain bounded Native metadata."""

    position = metadata.central_directory_offset
    central_directory_end = metadata.end_metadata_offset
    physical_count = 0
    native_inventory = _NativeInventoryAccumulator(native_policy)

    while position < central_directory_end:
        fixed_header_end = position + _CENTRAL_DIRECTORY_FILE_HEADER.size
        if fixed_header_end > central_directory_end:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()

        archive_handle.seek(position)
        raw_header = archive_handle.read(_CENTRAL_DIRECTORY_FILE_HEADER.size)
        if len(raw_header) != _CENTRAL_DIRECTORY_FILE_HEADER.size:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()
        fields = _CENTRAL_DIRECTORY_FILE_HEADER.unpack(raw_header)
        if fields[0] != _CENTRAL_DIRECTORY_FILE_HEADER_SIGNATURE:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()

        flags = fields[3]
        compression_method = fields[4]
        crc32 = fields[7]
        compressed_size = fields[8]
        uncompressed_size = fields[9]
        filename_length = fields[10]
        extra_length = fields[11]
        comment_length = fields[12]
        disk_start = fields[13]
        local_header_offset = fields[16]
        if disk_start != 0:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()

        next_position = (
            fixed_header_end + filename_length + extra_length + comment_length
        )
        if next_position > central_directory_end:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()

        physical_index = physical_count
        physical_count += 1
        if physical_count > metadata.declared_entry_count:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _failure(
                "invalid-zip",
                "The physical ZIP directory count conflicts with end metadata.",
            )
        if physical_count > max_entry_count:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _failure(
                "entry-count-limit",
                "The APK exceeds the configured ZIP entry-count limit.",
            )

        archive_handle.seek(fixed_header_end)
        filename_bytes = archive_handle.read(filename_length)
        extra = archive_handle.read(extra_length)
        if len(filename_bytes) != filename_length or len(extra) != extra_length:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()
        filename_encoding = "utf-8" if flags & _UTF8_FILENAME_FLAG else "cp437"
        try:
            physical_name = filename_bytes.decode(filename_encoding, errors="strict")
        except UnicodeDecodeError:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()
        try:
            logical_path = _safe_logical_archive_path(physical_name)
        except UnsafeArchivePath:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _failure(
                "unsafe-entry-path",
                "The APK contains an unsafe archive entry path.",
            )
        resolved_values, value_failure = _zip64_central_values(
            compressed_size,
            uncompressed_size,
            local_header_offset,
            extra,
        )
        if value_failure is not None or resolved_values is None:
            return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, value_failure
        compressed_size, uncompressed_size, local_header_offset = resolved_values

        if observe_physical is not None:
            observe_physical(_PhysicalZipRecord(
                ordinal=physical_index,
                central_offset=position,
                local_offset=local_header_offset,
                name=physical_name,
                flags=flags,
                compression=compression_method,
                crc32=crc32,
                compressed_size=compressed_size,
                uncompressed_size=uncompressed_size,
            ), logical_path)

        is_directory = physical_name.replace("\\", "/").endswith("/")
        if not is_directory and logical_path.rsplit("/", 1)[-1].endswith(".so"):
            native_inventory.observe(
                identity=NativeArchiveIdentity(
                    physical_index=physical_index,
                    central_directory_offset=position,
                    local_header_offset=local_header_offset,
                    compression_method=compression_method,
                    general_purpose_flags=flags,
                    crc32=crc32,
                    compressed_size=compressed_size,
                    uncompressed_size=uncompressed_size,
                    logical_path=logical_path,
                ),
            )

        position = next_position

    if position != central_directory_end:
        return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _invalid_zip_end_metadata()
    if physical_count != metadata.declared_entry_count:
        return None, EMPTY_NATIVE_ARCHIVE_INVENTORY, _failure(
            "invalid-zip",
            "The physical ZIP directory count conflicts with end metadata.",
        )
    return physical_count, native_inventory.build(), None


def normalize_archive_entry_path(name: str) -> str:
    """Return a deterministic, case-insensitive collision key for a ZIP name.

    Safety checks happen before removing redundant separators or ``.`` segments,
    so normalization never turns an unsafe absolute or traversal path into an
    accepted relative destination. Percent escapes and other application-level
    encodings are intentionally not decoded.
    """

    return _safe_logical_archive_path(name).casefold()


def _directory_name(info: zipfile.ZipInfo) -> bool:
    return info.orig_filename.endswith(("/", "\\"))


def _collision_kind(first_name: str, first_path: str, name: str, path: str) -> str:
    """Classify a pair that already shares a folded destination key."""
    if first_name == name:
        return "exact-duplicate"
    if first_name.endswith(("/", "\\")) != name.endswith(("/", "\\")):
        return "file-directory-alias"
    for raw in (first_name, name):
        if "\\" in raw or any(part in {"", "."} for part in raw.removesuffix("/").split("/")):
            return "separator-or-dot-alias"
    if unicodedata.normalize("NFC", first_name) != first_name or unicodedata.normalize("NFC", name) != name:
        return "unicode-normalization-alias"
    if first_path == path:
        return "logical-path-alias"
    if first_path.isascii() and path.isascii():
        return "ascii-case-only"
    return "unicode-casefold"


def _portable_resource_file(info: zipfile.ZipInfo, logical_path: str) -> bool:
    if (
        not logical_path.startswith("res/")
        or logical_path.casefold().endswith(".so")
        or _directory_name(info)
        or info.external_attr & 0x10  # DOS directory attribute
        or stat.S_IFMT(info.external_attr >> 16) not in {0, stat.S_IFREG}
    ):
        return False
    return all(
        _PORTABLE_RESOURCE_COMPONENT.fullmatch(part) is not None
        and _RESERVED_DEVICE_NAME.fullmatch(part.partition(".")[0].upper()) is None
        for part in logical_path.split("/")
    )


def _has_file_directory_conflict(
    folded_paths: dict[str, str],
    logical_entries: dict[str, zipfile.ZipInfo],
) -> bool:
    # Search for descendants without allocating every prefix of each ZIP name.
    ordered = sorted(folded_paths)
    for key in ordered:
        if _directory_name(logical_entries[folded_paths[key]]):
            continue
        prefix = key + "/"
        index = bisect_left(ordered, prefix)
        if index < len(ordered) and ordered[index].startswith(prefix):
            return True
    return False


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(unix_mode)


def _validate_entry_limits(
    info: zipfile.ZipInfo,
    limits: ApkPreflightLimits,
) -> Optional[ApkPreflightResult]:
    if info.file_size < 0 or info.compress_size < 0 or info.header_offset < 0:
        return _failure(
            "invalid-entry-metadata",
            "An archive entry contains invalid declared size or offset metadata.",
        )
    if info.file_size > limits.max_entry_uncompressed_bytes:
        return _failure(
            "entry-size-limit",
            "An archive entry exceeds the declared uncompressed-size limit.",
        )

    # An empty entry has no expansion ratio, including the common DEFLATE form
    # whose compressed representation is non-empty. A positive declared output
    # with zero compressed bytes has an infinite ratio and is always rejected.
    if info.file_size == 0:
        return None
    if info.compress_size == 0:
        return _failure(
            "compression-ratio-limit",
            "An archive entry declares positive output from zero compressed bytes.",
        )
    if info.file_size > info.compress_size * limits.max_compression_ratio:
        return _failure(
            "compression-ratio-limit",
            "An archive entry exceeds the declared compression-ratio limit.",
        )
    return None


def _validate_local_file_header(
    archive_handle: BinaryIO,
    info: zipfile.ZipInfo,
    *,
    archive_size: int,
    central_directory_offset: int,
) -> tuple[Optional[ApkPreflightResult], Optional[tuple[int, int]]]:
    header_offset = info.header_offset
    fixed_header_end = header_offset + _LOCAL_FILE_HEADER.size
    if header_offset < 0 or fixed_header_end > archive_size:
        return (
            _failure("invalid-zip", "An archive local file header is truncated."),
            None,
        )

    archive_handle.seek(header_offset)
    raw_header = archive_handle.read(_LOCAL_FILE_HEADER.size)
    if len(raw_header) != _LOCAL_FILE_HEADER.size:
        return (
            _failure("invalid-zip", "An archive local file header is truncated."),
            None,
        )

    (
        signature,
        _extract_version,
        local_flags,
        local_compression,
        _modified_time,
        _modified_date,
        local_crc,
        local_compressed_size,
        local_uncompressed_size,
        filename_length,
        extra_length,
    ) = _LOCAL_FILE_HEADER.unpack(raw_header)

    if signature != _LOCAL_FILE_HEADER_SIGNATURE:
        return (
            _failure("invalid-zip", "An archive local file header is malformed."),
            None,
        )
    if local_flags & _ENCRYPTED_FLAG:
        return (
            _failure("encrypted-entry", "Encrypted ZIP entries are unsupported."),
            None,
        )
    critical_flag_mask = _ENCRYPTED_FLAG | _DATA_DESCRIPTOR_FLAG | _UTF8_FILENAME_FLAG
    if (local_flags ^ info.flag_bits) & critical_flag_mask:
        return (
            _failure("invalid-zip", "Local and central ZIP entry metadata disagree."),
            None,
        )
    if local_compression != info.compress_type:
        return (
            _failure("invalid-zip", "Local and central ZIP compression metadata disagree."),
            None,
        )

    data_start = fixed_header_end + filename_length + extra_length
    data_end = data_start + info.compress_size
    if data_start > archive_size or data_end > archive_size:
        return (
            _failure("invalid-zip", "An archive entry extends beyond the input file."),
            None,
        )
    if data_end > central_directory_offset:
        return (
            _failure("invalid-zip", "An archive entry overlaps the central directory."),
            None,
        )

    archive_handle.seek(fixed_header_end)
    local_name_bytes = archive_handle.read(filename_length)
    if len(local_name_bytes) != filename_length:
        return (
            _failure("invalid-zip", "An archive entry name is truncated."),
            None,
        )
    filename_encoding = "utf-8" if local_flags & _UTF8_FILENAME_FLAG else "cp437"
    try:
        local_name = local_name_bytes.decode(filename_encoding, errors="strict")
    except UnicodeDecodeError:
        return (
            _failure("invalid-zip", "An archive entry name has invalid encoding."),
            None,
        )
    if local_name != info.orig_filename:
        return (
            _failure("invalid-zip", "Local and central ZIP entry names disagree."),
            None,
        )

    if not (local_flags & _DATA_DESCRIPTOR_FLAG):
        valid_size_markers = {info.compress_size, 0xFFFFFFFF}
        valid_uncompressed_markers = {info.file_size, 0xFFFFFFFF}
        if local_compressed_size not in valid_size_markers:
            return (
                _failure("invalid-zip", "Local and central ZIP sizes disagree."),
                None,
            )
        if local_uncompressed_size not in valid_uncompressed_markers:
            return (
                _failure("invalid-zip", "Local and central ZIP sizes disagree."),
                None,
            )
        if local_crc != info.CRC:
            return (
                _failure("invalid-zip", "Local and central ZIP checksums disagree."),
                None,
            )

    return None, (header_offset, data_end)


_FLUTTER_ASSET_ROOT = "assets/flutter_assets"
_FLUTTER_ASSET_MANIFESTS = frozenset((
    "AssetManifest.bin", "AssetManifest.json", "FontManifest.json", "NativeAssetsManifest.json",
))
_FLUTTER_ASSET_TYPES = {
    "image": frozenset(("avif", "gif", "ico", "jpeg", "jpg", "png", "svg", "webp")),
    "font": frozenset(("otf", "ttf", "woff", "woff2")),
    "text": frozenset(("csv", "html", "json", "txt", "xml", "yaml", "yml")),
}


def _flutter_asset_root(path: str) -> str:
    return "/".join(path.split("/", 2)[:2])


class _FlutterAssetAccumulator:
    """Join a bounded set of physical records to preflight-validated ZIP entries."""

    def __init__(self, policy: FlutterAssetPolicy) -> None:
        self.policy = policy
        self.pending: dict[int, _PhysicalZipRecord] = {}
        self.entries: list[FlutterAssetEntry] = []
        self.manifests: set[str] = set()
        self.prefixes: dict[str, str] = {}
        self.root_present = False
        self.omitted_files = 0
        self.reasons: set[str] = set()
        self.failure: str | None = None

    def _name_limit(self, physical_name: str, logical_path: str) -> str | None:
        for path in (physical_name, logical_path):
            if len(path) > self.policy.max_path_bytes or len(path.encode("utf-8")) > self.policy.max_path_bytes:
                return "flutter-asset-path-limit"
        if logical_path.count("/") >= self.policy.max_path_components:
            return "flutter-asset-depth-limit"
        return None

    def observe_physical(self, record: _PhysicalZipRecord, logical_path: str) -> None:
        if (
            len(self.pending) < self.policy.max_retained_files
            and logical_path.startswith(_FLUTTER_ASSET_ROOT + "/")
            and not record.name.endswith(("/", "\\"))
            and self._name_limit(record.name, logical_path) is None
        ):
            self.pending[record.ordinal] = record

    def _check_prefixes(self, physical_name: str, logical_path: str, is_directory: bool) -> None:
        raw_parts = [part for part in physical_name.replace("\\", "/").split("/") if part not in ("", ".")]
        logical_parts = logical_path.split("/")
        raw_prefix = logical_prefix = ""
        for raw, logical in zip(raw_parts, logical_parts if is_directory else logical_parts[:-1]):
            raw_prefix = f"{raw_prefix}/{raw}" if raw_prefix else raw
            logical_prefix = f"{logical_prefix}/{logical}" if logical_prefix else logical
            key = logical_prefix.casefold()
            previous = self.prefixes.get(key)
            if previous is not None and previous != raw_prefix:
                self.failure = "flutter-asset-directory-alias"
                return
            if previous is None:
                if len(self.prefixes) == self.policy.max_directory_prefixes:
                    self.reasons.add("flutter-asset-prefix-limit")
                    return
                self.prefixes[key] = raw_prefix

    def observe_validated(self, ordinal: int, info: zipfile.ZipInfo, _data_start: int) -> None:
        record = self.pending.pop(ordinal, None)
        if record is not None and not record.matches(info):
            self.failure = "flutter-asset-physical-mismatch"
            return
        logical_path = _safe_logical_archive_path(info.orig_filename)
        root = _flutter_asset_root(logical_path)
        if root.casefold() != _FLUTTER_ASSET_ROOT:
            return
        is_directory = _directory_name(info)
        if logical_path == root and not is_directory:
            return

        name_limit = self._name_limit(info.orig_filename, logical_path)
        if name_limit is None:
            self._check_prefixes(info.orig_filename, logical_path, is_directory)
        else:
            self.reasons.add(name_limit)
        if root != _FLUTTER_ASSET_ROOT:
            return
        self.root_present = True
        unix_type = stat.S_IFMT(info.external_attr >> 16) if info.create_system == 3 else 0
        if (unix_type and (unix_type == stat.S_IFDIR) != is_directory) or (is_directory and info.file_size):
            self.failure = "flutter-asset-entry-type-mismatch"
            return
        if is_directory:
            return

        relative = logical_path[len(_FLUTTER_ASSET_ROOT) + 1:]
        is_manifest = relative in _FLUTTER_ASSET_MANIFESTS
        if is_manifest:
            self.manifests.add(relative)
        if record is not None:
            _, dot, extension = relative.rsplit("/", 1)[-1].rpartition(".")
            suffix = extension.lower() if dot else ""
            category = "manifest" if is_manifest else next(
                (kind for kind, types in _FLUTTER_ASSET_TYPES.items() if suffix in types), "other",
            )
            self.entries.append(FlutterAssetEntry(record, logical_path, category))
        else:
            self.omitted_files += 1
            if name_limit is None:
                if len(self.entries) == self.policy.max_retained_files:
                    self.reasons.add("flutter-asset-file-limit")
                else:
                    self.failure = "flutter-asset-physical-mismatch"

    def build(self) -> FlutterAssetInventory:
        if self.pending:
            return FlutterAssetInventory("unavailable", reason_codes=("flutter-asset-physical-mismatch",))
        if self.failure is not None:
            return FlutterAssetInventory("unavailable", reason_codes=(self.failure,))
        if not self.root_present:
            return FlutterAssetInventory("absent")
        return FlutterAssetInventory(
            "partial" if self.reasons else "observed",
            tuple(self.entries),
            self.omitted_files,
            tuple(sorted(self.manifests)),
            tuple(sorted(self.reasons)),
        )


def preflight_apk(
    apk_path: Path,
    *,
    limits: ApkPreflightLimits = DEFAULT_APK_PREFLIGHT_LIMITS,
    native_policy: NativeInventoryPolicy = DEFAULT_NATIVE_INVENTORY_POLICY,
    flutter_asset_policy: FlutterAssetPolicy | None = None,
) -> ApkPreflightResult:
    """Validate APK/ZIP metadata without extracting or reading entry payloads."""

    assets = _FlutterAssetAccumulator(flutter_asset_policy) if flutter_asset_policy is not None else None
    candidate = Path(apk_path).expanduser()
    try:
        path_stat = os.lstat(candidate)
    except OSError:
        return _failure(
            "not-regular-apk",
            "Input must be an existing regular APK file.",
        )

    if stat.S_ISLNK(path_stat.st_mode):
        return _failure("input-symlink", "The APK input path must not be a symbolic link.")
    if not stat.S_ISREG(path_stat.st_mode) or candidate.suffix.lower() != ".apk":
        return _failure(
            "not-regular-apk",
            "Input must be an existing regular file with an .apk suffix.",
        )
    if path_stat.st_size > limits.max_apk_size_bytes:
        return _failure("apk-size-limit", "The APK exceeds the configured file-size limit.")

    try:
        with candidate.open("rb") as archive_handle:
            if assets is not None:
                opened_stat = os.fstat(archive_handle.fileno())
                if (
                    not stat.S_ISREG(opened_stat.st_mode)
                    or path_stat.st_size != opened_stat.st_size
                    or not _meaningful_identity_matches(path_stat, opened_stat)
                ):
                    return _failure(
                        "apk-changed-during-preflight", "The APK changed before metadata validation.",
                    )
            result = _preflight_open_apk(
                archive_handle,
                archive_size=path_stat.st_size,
                limits=limits,
                native_policy=native_policy,
                observe_physical=assets.observe_physical if assets is not None else None,
                observe_validated=assets.observe_validated if assets is not None else None,
            )
            if result.ok and assets is not None:
                final_stat = os.fstat(archive_handle.fileno())
                if (
                    not stat.S_ISREG(final_stat.st_mode)
                    or opened_stat.st_size != final_stat.st_size
                    or not _meaningful_identity_matches(opened_stat, final_stat)
                    or not _modification_metadata_matches(opened_stat, final_stat)
                ):
                    return _failure(
                        "apk-changed-during-preflight", "The APK changed during metadata validation.",
                    )
                return replace(result, flutter_assets=assets.build())
            return result
    except OSError:
        return _failure(
            "invalid-zip",
            "The APK ZIP metadata is truncated, malformed, or unreadable.",
        )


def _preflight_open_apk(
    archive_handle: BinaryIO,
    *,
    archive_size: int,
    limits: ApkPreflightLimits = DEFAULT_APK_PREFLIGHT_LIMITS,
    native_policy: NativeInventoryPolicy = DEFAULT_NATIVE_INVENTORY_POLICY,
    max_directory_bytes: int | None = None,
    observe_physical: Callable[[_PhysicalZipRecord, str], None] | None = None,
    observe_validated: Callable[[int, zipfile.ZipInfo, int], None] | None = None,
) -> ApkPreflightResult:
    """Preflight a caller-owned descriptor. Observations require overall success."""
    try:
        end_metadata, metadata_failure = _read_zip_end_metadata(
            archive_handle,
            archive_size=archive_size,
        )
        if metadata_failure is not None:
            return metadata_failure
        if end_metadata is None:
            return _invalid_zip_end_metadata()
        if (
            max_directory_bytes is not None
            and end_metadata.central_directory_size > max_directory_bytes
        ):
            return _failure("central-directory-size-limit", "The ZIP directory exceeds the metadata budget.")
        if end_metadata.declared_entry_count > limits.max_entry_count:
            return _failure(
                "entry-count-limit",
                "The APK exceeds the configured ZIP entry-count limit.",
            )
        physical_count, native_inventory, directory_failure = _count_central_directory_records(
            archive_handle,
            end_metadata,
            max_entry_count=limits.max_entry_count,
            native_policy=native_policy,
            observe_physical=observe_physical,
        )
        if directory_failure is not None:
            return directory_failure
        if physical_count is None:
            return _invalid_zip_end_metadata()

        if not zipfile.is_zipfile(archive_handle):
            return _failure("invalid-zip", "The APK is not a valid ZIP archive.")

        with zipfile.ZipFile(archive_handle, mode="r", allowZip64=True) as archive:
            entries = archive.infolist()
            if len(entries) > limits.max_entry_count:
                return _failure(
                    "entry-count-limit",
                    "The APK exceeds the configured ZIP entry-count limit.",
                )

            logical_entries: dict[str, zipfile.ZipInfo] = {}
            folded_paths: dict[str, str] = {}
            has_case_distinct_resources = False
            declared_total = 0
            local_spans: list[tuple[int, int]] = []
            central_directory_offset = archive.start_dir

            if observe_validated is not None and (
                len(entries) != physical_count
                or central_directory_offset != end_metadata.central_directory_offset
            ):
                return _invalid_zip_end_metadata()

            for ordinal, info in enumerate(entries):
                try:
                    logical_path = _safe_logical_archive_path(info.orig_filename)
                except UnsafeArchivePath:
                    return _failure(
                        "unsafe-entry-path",
                        "The APK contains an unsafe archive entry path.",
                    )
                if _is_zip_symlink(info):
                    return _failure(
                        "zip-symlink",
                        "ZIP symbolic-link entries are unsupported.",
                    )
                if info.create_system == 3 and stat.S_IFMT(info.external_attr >> 16) not in {
                    0, stat.S_IFREG, stat.S_IFDIR,
                }:
                    return _failure("unsafe-entry-type", "The APK contains a non-regular ZIP entry type.")
                if info.flag_bits & _ENCRYPTED_FLAG:
                    return _failure(
                        "encrypted-entry",
                        "Encrypted ZIP entries are unsupported.",
                    )

                destination = logical_path.casefold()
                first_path = logical_path if logical_path in logical_entries else folded_paths.get(destination)
                if first_path is not None:
                    first = logical_entries[first_path]
                    collision = _collision_kind(first.orig_filename, first_path, info.orig_filename, logical_path)
                    if not (
                        collision == "ascii-case-only"
                        and first_path.rpartition("/")[0] == logical_path.rpartition("/")[0]
                        and _portable_resource_file(first, first_path)
                        and _portable_resource_file(info, logical_path)
                    ):
                        return _failure(
                            "duplicate-entry-destination",
                            f"Multiple archive entries resolve to the same normalized destination ({collision}).",
                        )
                    has_case_distinct_resources = True
                logical_entries[logical_path] = info
                folded_paths.setdefault(destination, logical_path)

                limit_failure = _validate_entry_limits(info, limits)
                if limit_failure is not None:
                    return limit_failure
                declared_total += info.file_size
                if declared_total > limits.max_total_uncompressed_bytes:
                    return _failure(
                        "total-size-limit",
                        "The APK exceeds the configured total declared uncompressed-size limit.",
                    )

                header_failure, span = _validate_local_file_header(
                    archive_handle,
                    info,
                    archive_size=archive_size,
                    central_directory_offset=central_directory_offset,
                )
                if header_failure is not None:
                    return header_failure
                if span is not None:
                    local_spans.append(span)
                    if observe_validated is not None:
                        observe_validated(ordinal, info, span[1] - info.compress_size)

            local_spans.sort()
            for previous, current in zip(local_spans, local_spans[1:]):
                if current[0] < previous[1]:
                    return _failure(
                        "invalid-zip",
                        "Archive entry data ranges overlap.",
                    )
            if _has_file_directory_conflict(folded_paths, logical_entries):
                return _failure(
                    "file-directory-destination-conflict",
                    "An archive file conflicts with a directory needed by another entry.",
                )

            return ApkPreflightResult(
                ok=True,
                reason_code="ok",
                message="APK preflight passed.",
                entry_count=len(entries),
                declared_uncompressed_bytes=declared_total,
                native_inventory=native_inventory,
                has_case_distinct_resources=has_case_distinct_resources,
            )
    except (EOFError, OSError, struct.error, zipfile.BadZipFile, zipfile.LargeZipFile):
        return _failure(
            "invalid-zip",
            "The APK ZIP metadata is truncated, malformed, or unreadable.",
        )
