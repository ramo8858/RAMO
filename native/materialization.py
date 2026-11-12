"""Physically bound, bounded Native payload materialization.

This internal primitive treats ``NativeArchiveIdentity`` as authority and uses
``zipfile`` only as a decoder after exact physical-record and metadata checks.
It does not parse ELF or connect to the production scanner.
"""

from __future__ import annotations

import os
import stat
import struct
import zipfile
import zlib
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from ramo.core.ingestion import (
    UnsafeArchivePath,
    _safe_logical_archive_path,
    _zip64_central_values,
)
from ramo.native.models import MIB, NativeArchiveEntry, NativeArchiveIdentity


NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES = 128 * MIB
NATIVE_MATERIALIZATION_READ_CHUNK_BYTES = 1 * MIB

NATIVE_MATERIALIZATION_REASON_CODES = frozenset((
    "native-materialization-invalid-limit",
    "native-materialization-oversized",
    "native-materialization-identity-mismatch",
    "native-materialization-central-record-mismatch",
    "native-materialization-unsupported-compression",
    "native-materialization-encrypted-entry",
    "native-materialization-size-mismatch",
    "native-materialization-crc-mismatch",
    "native-materialization-io-error",
    "native-materialization-destination-invalid",
    "native-materialization-cleanup-failed",
))

_CENTRAL_DIRECTORY_FILE_HEADER = struct.Struct("<4s6H3L5H2L")
_CENTRAL_DIRECTORY_FILE_HEADER_SIGNATURE = b"PK\x01\x02"
_UTF8_FILENAME_FLAG = 0x0800
_ENCRYPTED_FLAG = 0x0001
_SUPPORTED_COMPRESSION_METHODS = frozenset((
    zipfile.ZIP_STORED,
    zipfile.ZIP_DEFLATED,
))


class NativeMaterializationError(ValueError):
    """Safe symbolic failure from bounded Native payload materialization."""

    def __init__(self, reason_code: str, message: str):
        if reason_code not in NATIVE_MATERIALIZATION_REASON_CODES:
            raise ValueError("Unknown Native materialization reason code.")
        self.reason_code = reason_code
        self.message = message
        super().__init__(f"Native payload materialization failed [{reason_code}]: {message}")


@dataclass(frozen=True)
class NativeMaterializedPayload:
    """Path-free access to one private payload for the active context only."""

    logical_path: str
    abi: str
    file_size: int
    crc32: int
    file_descriptor: int

    def __post_init__(self) -> None:
        if type(self.file_descriptor) is not int or self.file_descriptor < 0:
            raise ValueError("file_descriptor must be a non-negative integer.")
        if type(self.file_size) is not int or self.file_size < 0:
            raise ValueError("file_size must be a non-negative integer.")
        if type(self.crc32) is not int or not 0 <= self.crc32 <= 0xFFFFFFFF:
            raise ValueError("crc32 must be an unsigned 32-bit integer.")
        if type(self.logical_path) is not str or type(self.abi) is not str:
            raise ValueError("Materialized payload identity must be path-free text.")


def _failure(reason_code: str, message: str) -> NativeMaterializationError:
    return NativeMaterializationError(reason_code, message)


def _snapshot_open_flags() -> int:
    flags = os.O_RDONLY
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return flags


def _destination_open_flags() -> int:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    return flags


def _validate_limits(max_uncompressed_bytes: int, read_chunk_bytes: int) -> None:
    if type(max_uncompressed_bytes) is not int or max_uncompressed_bytes <= 0:
        raise _failure(
            "native-materialization-invalid-limit",
            "The Native payload size limit must be a positive integer.",
        )
    if (
        type(read_chunk_bytes) is not int
        or read_chunk_bytes <= 0
        or read_chunk_bytes > NATIVE_MATERIALIZATION_READ_CHUNK_BYTES
    ):
        raise _failure(
            "native-materialization-invalid-limit",
            "The Native payload read chunk must be a positive bounded integer.",
        )


def _materialized_filename(identity: NativeArchiveIdentity) -> str:
    return f"native-payload-{identity.physical_index:020d}.bin"


def _validate_destination_directory(destination_directory: Path) -> Path:
    destination = Path(destination_directory)
    try:
        destination_stat = os.lstat(destination)
    except OSError:
        raise _failure(
            "native-materialization-destination-invalid",
            "The private Native payload destination must already be a directory.",
        ) from None
    if stat.S_ISLNK(destination_stat.st_mode) or not stat.S_ISDIR(
        destination_stat.st_mode
    ):
        raise _failure(
            "native-materialization-destination-invalid",
            "The private Native payload destination must be a non-symlink directory.",
        )
    return destination


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    try:
        data = handle.read(size)
    except OSError:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record is unreadable.",
        ) from None
    if not isinstance(data, bytes) or len(data) != size:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record is truncated or unreadable.",
        )
    return data


def _normalized_logical_path(name: str) -> str:
    try:
        return _safe_logical_archive_path(name)
    except UnsafeArchivePath:
        raise _failure(
            "native-materialization-identity-mismatch",
            "The selected decoder entry has invalid logical identity.",
        ) from None


def _verify_central_directory_record(
    snapshot_handle: BinaryIO,
    *,
    snapshot_size: int,
    identity: NativeArchiveIdentity,
) -> bool:
    fixed_end = identity.central_directory_offset + _CENTRAL_DIRECTORY_FILE_HEADER.size
    if fixed_end > snapshot_size:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record is outside the authoritative snapshot.",
        )
    try:
        snapshot_handle.seek(identity.central_directory_offset)
    except (OSError, ValueError):
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record could not be addressed.",
        ) from None
    raw_header = _read_exact(snapshot_handle, _CENTRAL_DIRECTORY_FILE_HEADER.size)
    try:
        values = _CENTRAL_DIRECTORY_FILE_HEADER.unpack(raw_header)
    except struct.error:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory fixed header is malformed.",
        ) from None
    if values[0] != _CENTRAL_DIRECTORY_FILE_HEADER_SIGNATURE:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained offset does not identify a Central Directory record.",
        )

    flags = values[3]
    compression_method = values[4]
    crc32 = values[7]
    compressed_size = values[8]
    uncompressed_size = values[9]
    filename_length = values[10]
    extra_length = values[11]
    comment_length = values[12]
    disk_start = values[13]
    local_header_offset = values[16]
    variable_size = filename_length + extra_length + comment_length
    record_end = fixed_end + variable_size
    if disk_start != 0 or record_end > snapshot_size:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record has invalid bounded extents.",
        )

    variable = _read_exact(snapshot_handle, variable_size)
    filename_bytes = variable[:filename_length]
    extra = variable[filename_length : filename_length + extra_length]
    encoding = "utf-8" if flags & _UTF8_FILENAME_FLAG else "cp437"
    try:
        physical_name = filename_bytes.decode(encoding, errors="strict")
        logical_path = _safe_logical_archive_path(physical_name)
    except (UnicodeDecodeError, UnsafeArchivePath):
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record has invalid logical identity.",
        ) from None

    resolved, zip64_failure = _zip64_central_values(
        compressed_size,
        uncompressed_size,
        local_header_offset,
        extra,
    )
    if zip64_failure is not None or resolved is None:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory ZIP64 metadata is malformed.",
        )
    compressed_size, uncompressed_size, local_header_offset = resolved
    actual = (
        logical_path,
        flags,
        compression_method,
        crc32,
        compressed_size,
        uncompressed_size,
        local_header_offset,
    )
    expected = (
        identity.logical_path,
        identity.general_purpose_flags,
        identity.compression_method,
        identity.crc32,
        identity.compressed_size,
        identity.uncompressed_size,
        identity.local_header_offset,
    )
    if actual != expected:
        raise _failure(
            "native-materialization-central-record-mismatch",
            "The retained Central Directory record no longer matches its identity.",
        )
    return physical_name == identity.logical_path


def _select_decoder_entry(
    archive: zipfile.ZipFile,
    entry: NativeArchiveEntry,
) -> zipfile.ZipInfo:
    infos = archive.infolist()
    physical_index = entry.identity.physical_index
    if physical_index >= len(infos):
        raise _failure(
            "native-materialization-identity-mismatch",
            "The retained physical ZIP index is outside the decoder inventory.",
        )
    candidate = infos[physical_index]
    logical_path = _normalized_logical_path(candidate.orig_filename)
    actual = (
        logical_path,
        candidate.header_offset,
        candidate.compress_type,
        candidate.flag_bits,
        candidate.CRC,
        candidate.compress_size,
        candidate.file_size,
    )
    expected = (
        entry.identity.logical_path,
        entry.identity.local_header_offset,
        entry.identity.compression_method,
        entry.identity.general_purpose_flags,
        entry.identity.crc32,
        entry.identity.compressed_size,
        entry.identity.uncompressed_size,
    )
    if actual != expected:
        raise _failure(
            "native-materialization-identity-mismatch",
            "The selected decoder entry does not match retained physical identity.",
        )
    if candidate.flag_bits & _ENCRYPTED_FLAG:
        raise _failure(
            "native-materialization-encrypted-entry",
            "Encrypted Native archive entries cannot be materialized.",
        )
    if candidate.compress_type not in _SUPPORTED_COMPRESSION_METHODS:
        raise _failure(
            "native-materialization-unsupported-compression",
            "The Native archive entry uses an unsupported compression method.",
        )
    return candidate


def _write_all(destination_fd: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        try:
            written = os.write(destination_fd, data[offset:])
        except OSError:
            raise _failure(
                "native-materialization-io-error",
                "The private Native payload could not be written.",
            ) from None
        if written <= 0 or written > len(data) - offset:
            raise _failure(
                "native-materialization-io-error",
                "The private Native payload could not be written completely.",
            )
        offset += written


def _stream_decoded_payload(
    decoded: BinaryIO,
    destination_fd: int,
    identity: NativeArchiveIdentity,
    *,
    read_chunk_bytes: int,
) -> None:
    copied = 0
    computed_crc32 = 0
    while copied < identity.uncompressed_size:
        requested = min(read_chunk_bytes, identity.uncompressed_size - copied)
        try:
            chunk = decoded.read(requested)
        except (zipfile.BadZipFile, zlib.error):
            raise _failure(
                "native-materialization-crc-mismatch",
                "The decoded Native payload failed archive integrity verification.",
            ) from None
        except OSError:
            raise _failure(
                "native-materialization-io-error",
                "The Native payload stream could not be read.",
            ) from None
        if not isinstance(chunk, bytes) or not chunk:
            raise _failure(
                "native-materialization-size-mismatch",
                "The decoded Native payload ended before its declared size.",
            )
        if len(chunk) > requested or copied + len(chunk) > identity.uncompressed_size:
            raise _failure(
                "native-materialization-size-mismatch",
                "The decoded Native payload exceeded its declared size.",
            )
        _write_all(destination_fd, chunk)
        computed_crc32 = zlib.crc32(chunk, computed_crc32) & 0xFFFFFFFF
        copied += len(chunk)

    try:
        overflow = decoded.read(1)
    except (zipfile.BadZipFile, zlib.error):
        raise _failure(
            "native-materialization-crc-mismatch",
            "The decoded Native payload failed archive integrity verification.",
        ) from None
    except OSError:
        raise _failure(
            "native-materialization-io-error",
            "The Native payload stream could not be read.",
        ) from None
    if overflow:
        raise _failure(
            "native-materialization-size-mismatch",
            "The decoded Native payload contains bytes beyond its declared size.",
        )
    if copied != identity.uncompressed_size:
        raise _failure(
            "native-materialization-size-mismatch",
            "The decoded Native payload size does not match retained identity.",
        )
    if computed_crc32 != identity.crc32:
        raise _failure(
            "native-materialization-crc-mismatch",
            "The decoded Native payload CRC32 does not match retained identity.",
        )


def _close_source_resources(
    resources: tuple[object, ...],
    snapshot_fd: int | None,
    primary_failure: BaseException | None,
) -> None:
    cleanup_failure: BaseException | None = None
    for resource in resources:
        try:
            resource.close()  # type: ignore[attr-defined]
        except BaseException as error:
            if cleanup_failure is None:
                cleanup_failure = error
    if snapshot_fd is not None:
        try:
            os.close(snapshot_fd)
        except BaseException as error:
            if cleanup_failure is None:
                cleanup_failure = error
    if cleanup_failure is None:
        return
    safe_failure = _failure(
        "native-materialization-io-error",
        "Authoritative Native archive resources could not be closed safely.",
    )
    if primary_failure is None or isinstance(
        primary_failure,
        NativeMaterializationError,
    ):
        raise safe_failure from primary_failure
    if hasattr(primary_failure, "add_note"):
        primary_failure.add_note("Authoritative Native resource cleanup also failed.")


def _decode_to_destination(
    authoritative_apk: Path,
    entry: NativeArchiveEntry,
    destination_fd: int,
    *,
    read_chunk_bytes: int,
) -> bool:
    snapshot_fd: int | None = None
    snapshot_handle: BinaryIO | None = None
    archive: zipfile.ZipFile | None = None
    decoded: BinaryIO | None = None
    primary_failure: BaseException | None = None
    try:
        try:
            snapshot_fd = os.open(Path(authoritative_apk), _snapshot_open_flags())
            snapshot_stat = os.fstat(snapshot_fd)
        except OSError:
            raise _failure(
                "native-materialization-io-error",
                "The authoritative APK snapshot could not be opened safely.",
            ) from None
        if not stat.S_ISREG(snapshot_stat.st_mode):
            raise _failure(
                "native-materialization-io-error",
                "The authoritative APK snapshot descriptor is not a regular file.",
            )
        try:
            snapshot_handle = os.fdopen(snapshot_fd, "rb", closefd=False)
        except OSError:
            raise _failure(
                "native-materialization-io-error",
                "The authoritative APK snapshot descriptor could not be wrapped safely.",
            ) from None

        exact_name = _verify_central_directory_record(
            snapshot_handle,
            snapshot_size=snapshot_stat.st_size,
            identity=entry.identity,
        )
        try:
            archive = zipfile.ZipFile(snapshot_handle, mode="r", allowZip64=True)
            candidate = _select_decoder_entry(archive, entry)
            decoded = archive.open(candidate, mode="r")
        except NativeMaterializationError:
            raise
        except NotImplementedError:
            raise _failure(
                "native-materialization-unsupported-compression",
                "The Native archive entry cannot be decoded by the standard decoder.",
            ) from None
        except (OSError, EOFError, struct.error, zipfile.BadZipFile, zipfile.LargeZipFile):
            raise _failure(
                "native-materialization-identity-mismatch",
                "The decoder could not validate the retained Native archive entry.",
            ) from None

        _stream_decoded_payload(
            decoded,
            destination_fd,
            entry.identity,
            read_chunk_bytes=read_chunk_bytes,
        )
        return exact_name and candidate.orig_filename == entry.logical_path
    except BaseException as error:
        primary_failure = error
        raise
    finally:
        resources = tuple(
            resource
            for resource in (decoded, archive, snapshot_handle)
            if resource is not None
        )
        _close_source_resources(resources, snapshot_fd, primary_failure)


def _cleanup_materialized_payload(
    destination_fd: int | None,
    target: Path | None,
    target_created: bool,
    primary_failure: BaseException | None,
) -> None:
    close_failure = False
    if destination_fd is not None:
        try:
            os.close(destination_fd)
        except OSError:
            close_failure = True

    unlink_failure = False
    if target_created and target is not None:
        try:
            os.unlink(target)
        except FileNotFoundError:
            pass
        except OSError:
            unlink_failure = True

    if not close_failure and not unlink_failure:
        return
    reason_code = (
        "native-materialization-cleanup-failed"
        if unlink_failure
        else "native-materialization-io-error"
    )
    message = (
        "A private Native payload could not be removed during cleanup."
        if unlink_failure
        else "A private Native payload descriptor could not be closed safely."
    )
    cleanup_failure = _failure(reason_code, message)
    if primary_failure is None or isinstance(
        primary_failure,
        NativeMaterializationError,
    ):
        raise cleanup_failure from primary_failure
    if hasattr(primary_failure, "add_note"):
        primary_failure.add_note("Private Native payload cleanup also failed.")


@contextmanager
def materialize_native_payload(
    authoritative_apk: Path,
    entry: NativeArchiveEntry,
    destination_directory: Path,
    *,
    max_uncompressed_bytes: int = NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    read_chunk_bytes: int = NATIVE_MATERIALIZATION_READ_CHUNK_BYTES,
    observe_exact_name: Callable[[bool], None] | None = None,
) -> Iterator[NativeMaterializedPayload]:
    """Yield one physically bound payload through its same open descriptor.

    The optional observer receives whether the verified ZIP name is exactly the
    logical name, with no path normalization needed. It runs before yielding.
    """

    _validate_limits(max_uncompressed_bytes, read_chunk_bytes)
    if entry.identity.uncompressed_size > max_uncompressed_bytes:
        raise _failure(
            "native-materialization-oversized",
            "The Native payload exceeds the configured materialization limit.",
        )

    destination = _validate_destination_directory(destination_directory)
    target = destination / _materialized_filename(entry.identity)
    destination_fd: int | None = None
    target_created = False
    primary_failure: BaseException | None = None
    try:
        try:
            destination_fd = os.open(target, _destination_open_flags(), 0o600)
            target_created = True
            created_stat = os.fstat(destination_fd)
        except OSError:
            raise _failure(
                "native-materialization-destination-invalid",
                "The private Native payload destination could not be created exclusively.",
            ) from None
        if not stat.S_ISREG(created_stat.st_mode):
            raise _failure(
                "native-materialization-destination-invalid",
                "The private Native payload destination is not a regular file.",
            )

        exact_name = _decode_to_destination(
            authoritative_apk,
            entry,
            destination_fd,
            read_chunk_bytes=read_chunk_bytes,
        )
        try:
            os.fsync(destination_fd)
            final_stat = os.fstat(destination_fd)
            if (
                not stat.S_ISREG(final_stat.st_mode)
                or final_stat.st_size != entry.identity.uncompressed_size
            ):
                raise _failure(
                    "native-materialization-size-mismatch",
                    "The private Native payload file does not match retained size.",
                )
            if os.lseek(destination_fd, 0, os.SEEK_SET) != 0:
                raise OSError("unexpected seek result")
        except NativeMaterializationError:
            raise
        except OSError:
            raise _failure(
                "native-materialization-io-error",
                "The private Native payload could not be finalized safely.",
            ) from None

        if observe_exact_name is not None:
            observe_exact_name(exact_name is True)
        yield NativeMaterializedPayload(
            logical_path=entry.logical_path,
            abi=entry.abi,
            file_size=entry.identity.uncompressed_size,
            crc32=entry.identity.crc32,
            file_descriptor=destination_fd,
        )
    except BaseException as error:
        primary_failure = error
        raise
    finally:
        fd_to_close = destination_fd
        destination_fd = None
        _cleanup_materialized_payload(
            fd_to_close,
            target,
            target_created,
            primary_failure,
        )
