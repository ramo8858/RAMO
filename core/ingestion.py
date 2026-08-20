"""Metadata-only APK/ZIP preflight validation.

The preflight is the scanner trust boundary. It validates a regular ``.apk``
file and its ZIP metadata without extracting or reading entry payloads. Archive
entry destinations are rejected before normalization when they contain NUL,
absolute, drive-letter, UNC, or traversal forms. Safe names are normalized by
converting backslashes to forward slashes, removing empty and ``.`` segments,
normalizing each segment to Unicode NFC, applying ``casefold()``, and joining
segments with ``/``. The resulting key is used only for collision detection.
"""

from __future__ import annotations

import os
import re
import stat
import struct
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional


GIB = 1024 * 1024 * 1024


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
class ApkPreflightResult:
    """Stable scanner-facing outcome for an APK preflight."""

    ok: bool
    reason_code: str
    message: str
    entry_count: int = 0
    declared_uncompressed_bytes: int = 0


class ApkPreflightError(ValueError):
    """Raised by the scanner when an APK fails the trust-boundary preflight."""

    def __init__(self, result: ApkPreflightResult):
        self.result = result
        super().__init__(
            f"APK preflight rejected input [{result.reason_code}]: {result.message}"
        )


class UnsafeArchivePath(ValueError):
    """An archive entry name cannot map to a safe relative destination."""


@dataclass(frozen=True)
class _ZipEndMetadata:
    """Validated single-disk ZIP values needed by the early metadata walk."""

    declared_entry_count: int
    central_directory_offset: int
    central_directory_size: int
    end_metadata_offset: int


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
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
_LOCAL_FILE_HEADER = struct.Struct("<IHHHHHIIIHH")
_LOCAL_FILE_HEADER_SIGNATURE = 0x04034B50
_ENCRYPTED_FLAG = 0x0001
_DATA_DESCRIPTOR_FLAG = 0x0008
_UTF8_FILENAME_FLAG = 0x0800


def _failure(reason_code: str, message: str) -> ApkPreflightResult:
    return ApkPreflightResult(ok=False, reason_code=reason_code, message=message)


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


def _count_central_directory_records(
    archive_handle: BinaryIO,
    metadata: _ZipEndMetadata,
    *,
    max_entry_count: int,
) -> tuple[Optional[int], Optional[ApkPreflightResult]]:
    """Count physical Central Directory file headers without materializing them."""

    position = metadata.central_directory_offset
    central_directory_end = metadata.end_metadata_offset
    physical_count = 0

    while position < central_directory_end:
        fixed_header_end = position + _CENTRAL_DIRECTORY_FILE_HEADER.size
        if fixed_header_end > central_directory_end:
            return None, _invalid_zip_end_metadata()

        archive_handle.seek(position)
        raw_header = archive_handle.read(_CENTRAL_DIRECTORY_FILE_HEADER.size)
        if len(raw_header) != _CENTRAL_DIRECTORY_FILE_HEADER.size:
            return None, _invalid_zip_end_metadata()
        fields = _CENTRAL_DIRECTORY_FILE_HEADER.unpack(raw_header)
        if fields[0] != _CENTRAL_DIRECTORY_FILE_HEADER_SIGNATURE:
            return None, _invalid_zip_end_metadata()

        filename_length = fields[10]
        extra_length = fields[11]
        comment_length = fields[12]
        disk_start = fields[13]
        if disk_start != 0:
            return None, _invalid_zip_end_metadata()

        next_position = (
            fixed_header_end + filename_length + extra_length + comment_length
        )
        if next_position > central_directory_end:
            return None, _invalid_zip_end_metadata()

        physical_count += 1
        if physical_count > metadata.declared_entry_count:
            return None, _failure(
                "invalid-zip",
                "The physical ZIP directory count conflicts with end metadata.",
            )
        if physical_count > max_entry_count:
            return None, _failure(
                "entry-count-limit",
                "The APK exceeds the configured ZIP entry-count limit.",
            )
        position = next_position

    if position != central_directory_end:
        return None, _invalid_zip_end_metadata()
    if physical_count != metadata.declared_entry_count:
        return None, _failure(
            "invalid-zip",
            "The physical ZIP directory count conflicts with end metadata.",
        )
    return physical_count, None


def normalize_archive_entry_path(name: str) -> str:
    """Return a deterministic, case-insensitive collision key for a ZIP name.

    Safety checks happen before removing redundant separators or ``.`` segments,
    so normalization never turns an unsafe absolute or traversal path into an
    accepted relative destination. Percent escapes and other application-level
    encodings are intentionally not decoded.
    """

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
        normalized_parts.append(unicodedata.normalize("NFC", part).casefold())

    if not normalized_parts:
        raise UnsafeArchivePath("Archive entry has no destination after normalization.")
    return "/".join(normalized_parts)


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


def preflight_apk(
    apk_path: Path,
    *,
    limits: ApkPreflightLimits = DEFAULT_APK_PREFLIGHT_LIMITS,
) -> ApkPreflightResult:
    """Validate APK/ZIP metadata without extracting or reading entry payloads."""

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
            end_metadata, metadata_failure = _read_zip_end_metadata(
                archive_handle,
                archive_size=path_stat.st_size,
            )
            if metadata_failure is not None:
                return metadata_failure
            if end_metadata is None:
                return _invalid_zip_end_metadata()
            if end_metadata.declared_entry_count > limits.max_entry_count:
                return _failure(
                    "entry-count-limit",
                    "The APK exceeds the configured ZIP entry-count limit.",
                )
            physical_count, directory_failure = _count_central_directory_records(
                archive_handle,
                end_metadata,
                max_entry_count=limits.max_entry_count,
            )
        if directory_failure is not None:
            return directory_failure
        if physical_count is None:
            return _invalid_zip_end_metadata()

        if not zipfile.is_zipfile(candidate):
            return _failure("invalid-zip", "The APK is not a valid ZIP archive.")

        with zipfile.ZipFile(candidate, mode="r", allowZip64=True) as archive:
            entries = archive.infolist()
            if len(entries) > limits.max_entry_count:
                return _failure(
                    "entry-count-limit",
                    "The APK exceeds the configured ZIP entry-count limit.",
                )

            seen_destinations: set[str] = set()
            declared_total = 0
            local_spans: list[tuple[int, int]] = []
            central_directory_offset = archive.start_dir

            with candidate.open("rb") as archive_handle:
                for info in entries:
                    try:
                        destination = normalize_archive_entry_path(info.orig_filename)
                    except UnsafeArchivePath:
                        return _failure(
                            "unsafe-entry-path",
                            "The APK contains an unsafe archive entry path.",
                        )
                    if destination in seen_destinations:
                        return _failure(
                            "duplicate-entry-destination",
                            "Multiple archive entries resolve to the same normalized destination.",
                        )
                    seen_destinations.add(destination)

                    if _is_zip_symlink(info):
                        return _failure(
                            "zip-symlink",
                            "ZIP symbolic-link entries are unsupported.",
                        )
                    if info.flag_bits & _ENCRYPTED_FLAG:
                        return _failure(
                            "encrypted-entry",
                            "Encrypted ZIP entries are unsupported.",
                        )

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
                        archive_size=path_stat.st_size,
                        central_directory_offset=central_directory_offset,
                    )
                    if header_failure is not None:
                        return header_failure
                    if span is not None:
                        local_spans.append(span)

            local_spans.sort()
            for previous, current in zip(local_spans, local_spans[1:]):
                if current[0] < previous[1]:
                    return _failure(
                        "invalid-zip",
                        "Archive entry data ranges overlap.",
                    )

            return ApkPreflightResult(
                ok=True,
                reason_code="ok",
                message="APK preflight passed.",
                entry_count=len(entries),
                declared_uncompressed_bytes=declared_total,
            )
    except (EOFError, OSError, struct.error, zipfile.BadZipFile, zipfile.LargeZipFile):
        return _failure(
            "invalid-zip",
            "The APK ZIP metadata is truncated, malformed, or unreadable.",
        )
