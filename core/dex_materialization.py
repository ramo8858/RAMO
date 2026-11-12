"""Opt-in DEX-1 inventory and materialization from an authoritative APK snapshot."""

from __future__ import annotations

import io
import os
import re
import stat
import zipfile
import zlib
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, Literal

from ramo.core.dex_integrity import DEX_CHUNK_BYTES, DexError, validate_dex_integrity
from ramo.core.ingestion import (
    DEFAULT_APK_PREFLIGHT_LIMITS,
    _DATA_DESCRIPTOR_FLAG,
    _LOCAL_FILE_HEADER,
    _LOCAL_FILE_HEADER_SIGNATURE,
    _UTF8_FILENAME_FLAG,
    _PhysicalZipRecord,
    _meaningful_identity_matches,
    _modification_metadata_matches,
    _preflight_open_apk,
    _snapshot_open_flags,
    _zip64_central_values,
)
from ramo.core.workspace import temporary_scan_workspace


_MIB = 1024 * 1024
_MAX_RECORDS = 32
_MAX_ENTRY_BYTES = 128 * _MIB
_MAX_TOTAL_BYTES = 256 * _MIB
_MAX_DIRECTORY_BYTES = 32 * _MIB
_CANONICAL_NAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex")
_COMPRESSION_OPTIONS = 0x0006


@dataclass(frozen=True)
class DexLimits:
    max_entries: int = _MAX_RECORDS
    max_entry_bytes: int = _MAX_ENTRY_BYTES
    max_total_bytes: int = _MAX_TOTAL_BYTES

    def __post_init__(self) -> None:
        for limit, ceiling in (
            (self.max_entries, _MAX_RECORDS),
            (self.max_entry_bytes, _MAX_ENTRY_BYTES),
            (self.max_total_bytes, _MAX_TOTAL_BYTES),
        ):
            if type(limit) is not int or not 0 < limit <= ceiling:
                raise DexError("dex-invalid-limit")


@dataclass(frozen=True)
class DexOutcome:
    identity: _PhysicalZipRecord
    status: Literal["materialized", "skipped", "rejected"]
    reason_code: str
    version: str | None = None
    file_descriptor: int | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DexBatch:
    canonical_count: int
    noncanonical_count: int
    alias_count: int
    reason_codes: tuple[str, ...]
    attempted_compressed_bytes: int
    attempted_uncompressed_bytes: int
    entries: tuple[DexOutcome, ...]


@dataclass
class _Inventory:
    max_entries: int
    canonical_count: int = 0
    noncanonical_count: int = 0
    alias_count: int = 0
    records: dict[int, _PhysicalZipRecord] = field(default_factory=dict)
    data_offsets: dict[int, int] = field(default_factory=dict)

    def observe_physical(self, record: _PhysicalZipRecord, logical_path: str) -> None:
        folded = logical_path.casefold()
        if not folded.endswith(".dex"):
            return
        if not _CANONICAL_NAME.fullmatch(folded):
            self.noncanonical_count += 1
        elif record.name != folded:
            self.alias_count += 1
        else:
            self.canonical_count += 1
            if self.canonical_count <= self.max_entries:
                self.records[record.ordinal] = record

    def observe_validated(self, ordinal: int, info: zipfile.ZipInfo, data_offset: int) -> None:
        record = self.records.get(ordinal)
        if record is None:
            return
        if not record.matches(info):
            raise DexError("dex-physical-identity-mismatch")
        file_type = stat.S_IFMT(info.external_attr >> 16)
        if file_type not in (0, stat.S_IFREG) or info.external_attr & 0x10:
            self.alias_count += 1
        self.data_offsets[ordinal] = data_offset

    def ordered_records(self) -> list[_PhysicalZipRecord]:
        if self.records.keys() != self.data_offsets.keys():
            raise DexError("dex-physical-identity-mismatch")
        # All names share the prefix/suffix and have no leading zero. Length
        # then lexical order is numeric, even for indices too large for int().
        return sorted(self.records.values(), key=lambda record: (len(record.name), record.name))


class _SnapshotReader(io.BufferedReader):
    """Bound the decoder even if it interprets EOCD differently from preflight."""

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = max(0, os.fstat(self.fileno()).st_size - self.tell())
        if size > _MAX_DIRECTORY_BYTES:
            raise zipfile.BadZipFile("ZIP metadata read exceeds the DEX budget.")
        return super().read(size)


def _is_reparse_point(metadata: os.stat_result) -> bool:
    return bool(getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _open_snapshot(stack: ExitStack, path: Path) -> tuple[_SnapshotReader, os.stat_result]:
    before = path.lstat()
    if (
        path.suffix.lower() != ".apk"
        or not stat.S_ISREG(before.st_mode)
        or _is_reparse_point(before)
    ):
        raise DexError("dex-invalid-snapshot")
    if before.st_size > DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes:
        raise DexError("apk-size-limit")
    flags = _snapshot_open_flags(writing=False) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    stack.callback(os.close, fd)
    after = os.fstat(fd)
    if not stat.S_ISREG(after.st_mode) or _is_reparse_point(after):
        raise DexError("dex-invalid-snapshot")
    # Windows path stat and descriptor stat can use different change times.
    # Compare modification metadata only between observations of this descriptor.
    if before.st_size != after.st_size or not _meaningful_identity_matches(before, after):
        raise DexError("dex-snapshot-changed")
    raw = stack.enter_context(io.FileIO(fd, "r", closefd=False))
    return stack.enter_context(_SnapshotReader(raw)), after


def _check_snapshot(before: os.stat_result, after: os.stat_result) -> None:
    if (
        before.st_size != after.st_size
        or not _meaningful_identity_matches(before, after)
        or not _modification_metadata_matches(before, after)
    ):
        raise DexError("dex-snapshot-changed")


def _validate_local_metadata(source: BinaryIO, record: _PhysicalZipRecord, data_offset: int) -> None:
    source.seek(record.local_offset)
    raw = source.read(_LOCAL_FILE_HEADER.size)
    if len(raw) != _LOCAL_FILE_HEADER.size:
        raise DexError("dex-local-metadata-mismatch")
    signature, _, flags, method, _, _, crc, compressed, size, name_size, extra_size = (
        _LOCAL_FILE_HEADER.unpack(raw)
    )
    name = record.name.encode("ascii")
    if (
        signature != _LOCAL_FILE_HEADER_SIGNATURE or flags != record.flags or method != record.compression
        or name_size != len(name)
        or record.local_offset + len(raw) + name_size + extra_size != data_offset
        or source.read(name_size) != name
    ):
        raise DexError("dex-local-metadata-mismatch")
    extra = source.read(extra_size)
    resolved, failure = _zip64_central_values(compressed, size, 0, extra)
    if len(extra) != extra_size or failure is not None or resolved is None:
        raise DexError("dex-local-metadata-mismatch")
    compressed, size, _ = resolved
    # A data descriptor is outside the validated compressed span. Only use
    # the Central Directory to size and verify the actual member payload.
    for local, central in (
        (crc, record.crc32), (compressed, record.compressed_size), (size, record.uncompressed_size),
    ):
        if local != central and not (local == 0 and flags & _DATA_DESCRIPTOR_FLAG):
            raise DexError("dex-local-metadata-mismatch")


def _decoded_chunks(source: BinaryIO, record: _PhysicalZipRecord) -> Iterator[bytes]:
    remaining = record.compressed_size
    if record.compression == zipfile.ZIP_STORED:
        if remaining != record.uncompressed_size:
            raise DexError("dex-size-mismatch")
        while remaining:
            block = _read_compressed(source, remaining)
            remaining -= len(block)
            yield block
        return

    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    pending = b""
    produced = 0
    while True:
        if not pending and remaining:
            pending = _read_compressed(source, remaining)
            remaining -= len(pending)
        input_size = len(pending)
        try:
            output = decoder.decompress(
                pending, min(DEX_CHUNK_BYTES, record.uncompressed_size - produced + 1),
            )
        except zlib.error:
            raise DexError("dex-deflate-invalid") from None
        pending = decoder.unconsumed_tail
        if decoder.eof and (remaining or pending or decoder.unused_data):
            raise DexError("dex-compressed-boundary-mismatch")
        produced += len(output)
        if produced > record.uncompressed_size:
            raise DexError("dex-size-mismatch")
        if output:
            yield output
        if decoder.eof:
            return
        if pending and len(pending) == input_size and not output:
            raise DexError("dex-deflate-invalid")
        if not (pending or remaining or output):
            raise DexError("dex-compressed-truncated")


def _read_compressed(source: BinaryIO, remaining: int) -> bytes:
    length = min(DEX_CHUNK_BYTES, remaining)
    block = source.read(length)
    if len(block) != length:
        raise DexError("dex-compressed-truncated")
    return block


def _write_all(fd: int, chunk: bytes) -> None:
    pending = memoryview(chunk)
    while pending:
        written = os.write(fd, pending)
        if not 0 < written <= len(pending):
            raise DexError("dex-payload-io-error")
        pending = pending[written:]


def _copy_payload(source: BinaryIO, record: _PhysicalZipRecord, fd: int) -> None:
    copied = crc = 0
    for chunk in _decoded_chunks(source, record):
        _write_all(fd, chunk)
        copied += len(chunk)
        crc = zlib.crc32(chunk, crc)
    if copied != record.uncompressed_size:
        raise DexError("dex-size-mismatch")
    if crc != record.crc32:
        raise DexError("dex-crc-mismatch")


def _check_destination(directory: Path) -> None:
    metadata = directory.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or _is_reparse_point(metadata):
        raise DexError("dex-invalid-destination")
    if os.name == "posix" and (metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077):
        raise DexError("dex-invalid-destination")


@contextmanager
def _verified_payload(
    source: BinaryIO, record: _PhysicalZipRecord, data_offset: int, directory: Path,
) -> Iterator[DexOutcome]:
    _validate_local_metadata(source, record, data_offset)
    target = directory / f"dex-{record.ordinal:06d}.dex"
    flags = _snapshot_open_flags(writing=True)
    try:
        write_fd = os.open(target, flags, 0o600)
    except OSError:
        raise DexError("dex-output-create-failed") from None
    try:
        with ExitStack() as verification:
            try:
                _copy_payload(source, record, write_fd)
                written = os.fstat(write_fd)
                read_flags = _snapshot_open_flags(writing=False) | getattr(os, "O_NONBLOCK", 0)
                read_fd = os.open(target, read_flags)
                verification.callback(os.close, read_fd)
            finally:
                os.close(write_fd)
            metadata = os.fstat(read_fd)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or _is_reparse_point(metadata)
                or metadata.st_nlink != 1
                or not _meaningful_identity_matches(written, metadata)
                or not _modification_metadata_matches(written, metadata)
            ):
                raise DexError("dex-output-identity-mismatch")
            if metadata.st_size != record.uncompressed_size or metadata.st_size != written.st_size:
                raise DexError("dex-size-mismatch")
            with io.FileIO(read_fd, "r", closefd=False) as payload:
                version = validate_dex_integrity(payload, metadata.st_size)
            yield DexOutcome(record, "materialized", "ok", version, read_fd)
    finally:
        try:
            target.unlink()
        except OSError:
            raise DexError("dex-cleanup-failed") from None


def _skip_reason(
    record: _PhysicalZipRecord, limits: DexLimits, compressed: int, uncompressed: int,
) -> str | None:
    if record.compression not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        return "dex-unsupported-compression"
    accepted_flags = _UTF8_FILENAME_FLAG | _DATA_DESCRIPTOR_FLAG
    if record.compression == zipfile.ZIP_DEFLATED:
        accepted_flags |= _COMPRESSION_OPTIONS
    if record.flags & ~accepted_flags:
        return "dex-unsupported-zip-flags"
    if max(record.compressed_size, record.uncompressed_size) > limits.max_entry_bytes:
        return "dex-entry-budget"
    if max(compressed + record.compressed_size, uncompressed + record.uncompressed_size) > limits.max_total_bytes:
        return "dex-aggregate-budget"
    return None


def _build_batch(
    snapshot: BinaryIO, inventory: _Inventory, limits: DexLimits, outputs: ExitStack,
) -> DexBatch:
    reasons = []
    if inventory.alias_count:
        reasons.append("dex-ambiguous-name")
    if inventory.canonical_count > limits.max_entries:
        reasons.append("dex-entry-count-limit")
    rejected_batch = bool(reasons)
    if inventory.noncanonical_count:
        reasons.append("dex-noncanonical-skipped")
    records = [] if rejected_batch else inventory.ordered_records()
    if any(
        record.name != ("classes.dex" if index == 1 else f"classes{index}.dex")
        for index, record in enumerate(records, 1)
    ):
        reasons.append("dex-numbering-gap")

    entries = []
    compressed = uncompressed = 0
    if records:
        try:
            directory = outputs.enter_context(temporary_scan_workspace()).root
        except (OSError, RuntimeError):
            raise DexError("dex-workspace-unavailable") from None
        _check_destination(directory)
        for record in records:
            reason = _skip_reason(record, limits, compressed, uncompressed)
            if reason is not None:
                entries.append(DexOutcome(record, "skipped", reason))
                continue
            # Failed attempts also consume their reservation, bounding total work.
            compressed += record.compressed_size
            uncompressed += record.uncompressed_size
            try:
                outcome = outputs.enter_context(_verified_payload(
                    snapshot, record, inventory.data_offsets[record.ordinal], directory,
                ))
            except DexError as error:
                if error.reason_code == "dex-cleanup-failed":
                    raise
                status = "skipped" if error.reason_code.startswith("dex-unsupported-") else "rejected"
                outcome = DexOutcome(record, status, error.reason_code)
            except OSError:
                outcome = DexOutcome(record, "rejected", "dex-payload-io-error")
            entries.append(outcome)
    return DexBatch(
        inventory.canonical_count, inventory.noncanonical_count, inventory.alias_count,
        tuple(reasons), compressed, uncompressed, tuple(entries),
    )


@contextmanager
def materialize_apk_dex(
    authoritative_apk: Path, *, limits: DexLimits = DexLimits(),
) -> Iterator[DexBatch]:
    """Preflight and materialize a caller-owned, private, captured APK snapshot.

    Successful descriptors are borrowed for reading during the context. Keep
    the snapshot private and unmodified. The batch carries no filesystem paths.
    """
    outputs = ExitStack()
    try:
        try:
            with ExitStack() as source:
                snapshot, before = _open_snapshot(source, Path(authoritative_apk))
                inventory = _Inventory(limits.max_entries)
                preflight = _preflight_open_apk(
                    snapshot, archive_size=before.st_size, max_directory_bytes=_MAX_DIRECTORY_BYTES,
                    observe_physical=inventory.observe_physical,
                    observe_validated=inventory.observe_validated,
                )
                if not preflight.ok:
                    raise DexError(preflight.reason_code)
                _check_snapshot(before, os.fstat(snapshot.fileno()))
                batch = _build_batch(snapshot, inventory, limits, outputs)
                _check_snapshot(before, os.fstat(snapshot.fileno()))
        except (UnicodeDecodeError, NotImplementedError, zipfile.BadZipFile):
            raise DexError("invalid-zip") from None
        except OSError:
            raise DexError("dex-io-error") from None
        yield batch
    finally:
        try:
            outputs.close()
        except OSError:
            raise DexError("dex-cleanup-failed") from None
