"""Internal offline identity matching for physically verified Flutter engines."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import zlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal

from ramo.core.ingestion import _meaningful_identity_matches, _modification_metadata_matches
from ramo.native.flutter import LIBFLUTTER_BASENAME, _ANDROID_ELF_ABIS, _matches_android_shared_object
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import NativeMaterializedPayload
from ramo.native.models import (
    MIB,
    ElfBuildIdStatus,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
    NativeArchiveIdentity,
)
from ramo.native.reader import BoundedFileReader, ElfReaderError


_FORMAT_VERSION = 1
_MAX_REFERENCE_BYTES = 512 * 1024
_MAX_REFERENCE_RECORDS = 1024
_MAX_ENGINE_BYTES = 64 * MIB
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ENGINE_REVISION = re.compile(r"[0-9a-f]{40}\Z")
_BUILD_ID = re.compile(r"(?:[0-9a-f]{2}){1,128}\Z")


@dataclass(frozen=True)
class FlutterEngineReference:
    sha256: str
    size_bytes: int
    abi: str
    engine_revision: str
    build_id: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.sha256) is not str or _SHA256.fullmatch(self.sha256) is None
            or type(self.size_bytes) is not int or not 0 < self.size_bytes <= _MAX_ENGINE_BYTES
            or type(self.abi) is not str or self.abi not in _ANDROID_ELF_ABIS
            or type(self.engine_revision) is not str or _ENGINE_REVISION.fullmatch(self.engine_revision) is None
            or (self.build_id is not None and (
                type(self.build_id) is not str or _BUILD_ID.fullmatch(self.build_id) is None
            ))
        ):
            raise ValueError("Invalid Flutter engine reference record.")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate Flutter reference document field.")
        result[key] = value
    return result


@dataclass(frozen=True)
class FlutterEngineReferences:
    """Reference records from an operator-trusted local source, ordered by digest."""

    format_version: int
    records: tuple[FlutterEngineReference, ...]

    def __post_init__(self) -> None:
        if type(self.format_version) is not int or self.format_version != _FORMAT_VERSION:
            raise ValueError("Unsupported Flutter engine reference format.")
        if (
            type(self.records) is not tuple or len(self.records) > _MAX_REFERENCE_RECORDS
            or any(type(record) is not FlutterEngineReference for record in self.records)
        ):
            raise ValueError("Invalid Flutter engine reference records.")
        ordered = tuple(sorted(self.records, key=lambda record: record.sha256))
        if len({record.sha256 for record in ordered}) != len(ordered):
            raise ValueError("Duplicate or conflicting Flutter engine reference digest.")
        object.__setattr__(self, "records", ordered)

    @classmethod
    def from_json_bytes(cls, data: bytes) -> FlutterEngineReferences:
        """Parse a bounded UTF-8 document supplied by the trusted local caller."""
        if type(data) is not bytes or len(data) > _MAX_REFERENCE_BYTES:
            raise ValueError("Flutter engine reference document exceeds its byte limit.")
        try:
            document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields)
            if type(document) is not dict or document.keys() != {"format_version", "records"}:
                raise ValueError
            rows = document["records"]
            if type(rows) is not list or len(rows) > _MAX_REFERENCE_RECORDS:
                raise ValueError
            return cls(document["format_version"], tuple(FlutterEngineReference(**row) for row in rows))
        except (ValueError, TypeError, RecursionError):
            raise ValueError("Invalid Flutter engine reference document.") from None

    @classmethod
    def from_local_file(cls, path: Path) -> FlutterEngineReferences:
        """Read an explicitly trusted local file without disclosing its path."""
        extra_flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            named = path.lstat()
            if not stat.S_ISREG(named.st_mode) or not 0 < named.st_size <= _MAX_REFERENCE_BYTES:
                raise ValueError
            with open(path, "rb", opener=lambda name, flags: os.open(name, flags | extra_flags)) as handle:
                opened = os.fstat(handle.fileno())
                if (
                    not stat.S_ISREG(opened.st_mode) or named.st_size != opened.st_size
                    or not _meaningful_identity_matches(named, opened)
                ):
                    raise ValueError
                data = handle.read(_MAX_REFERENCE_BYTES + 1)
                final = os.fstat(handle.fileno())
                if (
                    len(data) != opened.st_size or final.st_size != opened.st_size
                    or not _meaningful_identity_matches(opened, final)
                    or not _modification_metadata_matches(opened, final)
                ):
                    raise ValueError
        except (OSError, ValueError):
            raise ValueError("Flutter engine catalog must be a stable bounded local regular file.") from None
        return cls.from_json_bytes(data)


@dataclass(frozen=True)
class FlutterEngineIdentityOptions:
    references: FlutterEngineReferences | None = None
    chunk_bytes: int = 256 * 1024
    max_file_bytes: int = _MAX_ENGINE_BYTES
    max_batch_bytes: int = 128 * MIB

    def __post_init__(self) -> None:
        if self.references is not None and type(self.references) is not FlutterEngineReferences:
            raise ValueError("Invalid Flutter engine reference table.")
        for name in ("chunk_bytes", "max_file_bytes", "max_batch_bytes"):
            value = getattr(self, name)
            if type(value) is not int or not 0 < value <= getattr(type(self), name):
                raise ValueError(f"Invalid Flutter engine identity limit: {name}.")


@dataclass(frozen=True)
class FlutterEngineIdentity:
    identity: NativeArchiveIdentity
    abi: str
    status: Literal["matched", "unknown"]
    reason_code: str
    bytes_read: int = 0
    reference: FlutterEngineReference | None = None


@dataclass(frozen=True)
class FlutterEngineIdentityBatch:
    binaries: tuple[FlutterEngineIdentity, ...]
    native_inventory_complete: bool
    bytes_read: int


def match_flutter_engine(
    payload: NativeMaterializedPayload,
    identity: NativeArchiveIdentity,
    abi: str,
    parsed: ElfParseResult,
    *,
    exact_zip_name: bool,
    expected_stamp: tuple[int, ...] | None,
    elf_policy: ElfParserPolicy,
    options: FlutterEngineIdentityOptions,
    byte_limit: int,
) -> FlutterEngineIdentity:
    """Match a full read of the active materialization, subject to caller cleanup."""
    unknown = FlutterEngineIdentity(identity, abi, "unknown", "flutter-engine-reference-unavailable")
    if (
        not exact_zip_name
        or identity.logical_path != f"lib/{abi}/{LIBFLUTTER_BASENAME}"
        or payload.logical_path != identity.logical_path or payload.abi != abi
    ):
        return replace(unknown, reason_code="flutter-engine-zip-identity-unverified")
    if parsed.status is not ElfParseStatus.PARSED or parsed.header is None:
        return replace(unknown, reason_code="flutter-engine-elf-unavailable")
    if not _matches_android_shared_object(abi, parsed.header):
        return replace(unknown, reason_code="flutter-engine-elf-abi-or-type-unsupported")
    build_id = parsed.build_id_metadata
    if build_id.status is ElfBuildIdStatus.UNSUPPORTED:
        return replace(unknown, reason_code="flutter-engine-build-id-unverified")
    references = options.references
    if references is None or not references.records:
        return unknown
    size = identity.uncompressed_size
    if size <= 0 or parsed.file_size != size or payload.file_size != size or payload.crc32 != identity.crc32:
        return replace(unknown, reason_code="flutter-engine-descriptor-mismatch")
    if size > min(byte_limit, options.max_file_bytes):
        return replace(unknown, reason_code="flutter-engine-read-budget")
    if all(record.size_bytes != size for record in references.records):
        return replace(unknown, reason_code="flutter-engine-reference-size-unmatched")

    reader_policy = replace(
        elf_policy,
        max_total_read_bytes=size,
        max_single_read=min(size, elf_policy.max_single_read, options.chunk_bytes),
    )
    reader = None
    digest = hashlib.sha256()
    crc = 0
    try:
        fd = payload.file_descriptor
        if expected_stamp is None or expected_stamp != descriptor_stamp(fd):
            return replace(unknown, reason_code="flutter-engine-descriptor-mismatch")
        with BoundedFileReader.from_fd(fd, policy=reader_policy) as reader:
            if reader.file_size != size:
                return replace(unknown, reason_code="flutter-engine-descriptor-mismatch")
            for offset in range(0, size, reader_policy.max_single_read):
                chunk = reader.read_exact(offset, min(reader_policy.max_single_read, size - offset))
                digest.update(chunk)
                crc = zlib.crc32(chunk, crc)
        unknown = replace(unknown, bytes_read=reader.bytes_read)
        if reader.bytes_read != size or crc != identity.crc32 or expected_stamp != descriptor_stamp(fd):
            return replace(unknown, reason_code="flutter-engine-descriptor-mismatch")
    except (ElfReaderError, OSError):
        return replace(
            unknown, reason_code="flutter-engine-descriptor-read-failed",
            bytes_read=reader.bytes_read if reader is not None else 0,
        )

    sha256 = digest.hexdigest()
    for record in references.records:
        if record.sha256 == sha256:
            if record.abi != abi or record.size_bytes != size:
                return replace(unknown, reason_code="flutter-engine-reference-metadata-mismatch")
            if record.build_id is not None and (
                build_id.status is not ElfBuildIdStatus.PARSED or build_id.value != record.build_id
            ):
                return replace(unknown, reason_code="flutter-engine-reference-build-id-mismatch")
            return FlutterEngineIdentity(identity, abi, "matched", "flutter-engine-sha256-match", size, record)
    return replace(unknown, reason_code="flutter-engine-reference-digest-unmatched")
