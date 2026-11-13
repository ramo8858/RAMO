"""Private, bounded structural probe for one source-derived Dart AOT profile."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path

from ramo.native.elf import (
    PT_LOAD,
    STB_GLOBAL,
    STV_DEFAULT,
    _ElfParseFailure,
    _map_vaddr_to_file_offset,
    parse_elf_fd,
)
from ramo.native.flutter import (
    LIBAPP_BASENAME,
    _ANDROID_ELF_ABIS,
    _matches_android_shared_object,
    _standard_flutter_location,
)
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import (
    NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    NativeMaterializationError,
    NativeMaterializedPayload,
    materialize_native_payload,
)
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    DEFAULT_NATIVE_INTEGRATION_POLICY,
    ElfDynamicSymbol,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
    ElfSymbolStatus,
    NativeArchiveIdentity,
    NativeArchiveInventory,
    NativeIntegrationPolicy,
)
from ramo.native.reader import BoundedFileReader, ElfReaderError


class DartAotStatus(str, Enum):
    VERIFIED_STRUCTURAL_PROFILE = "VERIFIED_STRUCTURAL_PROFILE"
    CANDIDATE_UNVERIFIED = "CANDIDATE_UNVERIFIED"
    UNSUPPORTED = "UNSUPPORTED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class _Profile:
    name: str
    version: bytes
    data_header: struct.Struct
    magic: int
    full_aot_kind: int
    alignment: int
    # Order is VM data, VM instructions, isolate data, isolate instructions.
    symbols: tuple[str, str, str, str]


_DART_370 = _Profile(
    "dart-3.7.0-android-product",
    b"d91c0e6f35f0eb2e44124e8f42aa44a7",
    struct.Struct("<Iqq"),
    0xDCDCF5F5,
    3,
    64,
    ("_kDartVmSnapshotData", "_kDartVmSnapshotInstructions",
     "_kDartIsolateSnapshotData", "_kDartIsolateSnapshotInstructions"),
)
_KNOWN_UNSUPPORTED_VERSIONS = (b"adb4292f3ec25074ca70abcd2d5c7251", b"7a24ff583597aa89300493dd93212a8a")
_NEW_SYMBOLS = frozenset(("_kDartSnapshotData", "_kDartSnapshotText"))
_ANDROID_FEATURES = {
    "arm64-v8a": (b"arm64", b"android", b"compressed-pointers"),
    "x86_64": (b"x64", b"android", b"compressed-pointers"),
}
_PROFILE_FLAGS = (b"code_comments", b"dwarf_stack_traces_mode", b"dedup_instructions")
_FEATURE_LIMIT = 204
_MAX_ARTIFACT_READ_BYTES = 512
_MAX_BATCH_READ_BYTES = 4096
_PF_R, _PF_W, _PF_X = 4, 2, 1
_STT_OBJECT = 1
_SHN_LORESERVE = 0xFF00
_ROLES = ("vm-data", "vm-instructions", "isolate-data", "isolate-instructions")


@dataclass(frozen=True)
class DartAotRegion:
    role: str
    virtual_address: int
    file_offset: int
    size_bytes: int
    clustered_size_bytes: int | None = None


@dataclass(frozen=True)
class DartAotProbeResult:
    identity: NativeArchiveIdentity = field(repr=False)
    abi: str
    status: DartAotStatus
    reason_code: str
    bytes_read: int = 0
    profile: str | None = None
    regions: tuple[DartAotRegion, ...] = ()

    @property
    def physical_ordinal(self) -> int:
        return self.identity.physical_index


@dataclass(frozen=True)
class DartAotProbeBatch:
    binaries: tuple[DartAotProbeResult, ...]
    native_inventory_complete: bool
    elf_bytes_read: int
    probe_bytes_read: int


class _ProbeFailure(Exception):
    def __init__(self, reason: str, status: DartAotStatus = DartAotStatus.UNKNOWN) -> None:
        self.reason = reason
        self.status = status


def _snapshot_symbols(parsed: ElfParseResult, profile: _Profile) -> tuple[ElfDynamicSymbol, ...]:
    metadata = parsed.dynamic.symbol_metadata if parsed.dynamic is not None else None
    if metadata is None or metadata.status is not ElfSymbolStatus.PARSED:
        raise _ProbeFailure("aot-dynamic-symbols-unavailable")
    symbols: dict[str, ElfDynamicSymbol] = {}
    newer_layout = False
    for symbol in metadata.symbols:
        if symbol.name in _NEW_SYMBOLS:
            newer_layout = True
        if symbol.name in profile.symbols:
            if symbol.name in symbols:
                raise _ProbeFailure("aot-snapshot-symbol-conflict")
            symbols[symbol.name] = symbol
    if newer_layout:
        if symbols:
            raise _ProbeFailure("aot-snapshot-symbol-conflict")
        raise _ProbeFailure("aot-snapshot-symbol-layout-unsupported", DartAotStatus.UNSUPPORTED)
    if len(symbols) != len(profile.symbols):
        raise _ProbeFailure("aot-snapshot-symbols-missing")
    return tuple(symbols[name] for name in profile.symbols)


def _map_region(
    reader: BoundedFileReader, parsed: ElfParseResult, symbol: ElfDynamicSymbol,
    role: str, alignment: int, address_limit: int,
) -> DartAotRegion:
    start, size = symbol.value, symbol.size
    if (
        symbol.info != ((STB_GLOBAL << 4) | _STT_OBJECT) or symbol.other != STV_DEFAULT
        or not 0 < symbol.section_index < _SHN_LORESERVE
        or (parsed.section_headers and symbol.section_index >= len(parsed.section_headers))
        or start == 0 or start % alignment or size <= 0 or start + size > address_limit
    ):
        raise _ProbeFailure("aot-snapshot-symbol-invalid")
    try:
        offset = _map_vaddr_to_file_offset(reader, parsed.program_headers, start, size)
    except _ElfParseFailure:
        raise _ProbeFailure("aot-snapshot-range-unverified") from None
    claims = [segment for segment in parsed.program_headers if segment.p_type == PT_LOAD and (
        ((segment.p_memsz or segment.p_filesz) and segment.p_vaddr < start + size
         and start < segment.p_vaddr + max(segment.p_memsz, segment.p_filesz))
        or (segment.p_filesz and segment.p_offset < offset + size and offset < segment.p_offset + segment.p_filesz)
    )]
    if len(claims) != 1:
        raise _ProbeFailure("aot-snapshot-range-unverified")
    segment = claims[0]
    required_flags = _PF_R if role.endswith("-data") else _PF_R | _PF_X
    align = segment.p_align
    if (
        segment.p_flags & (_PF_R | _PF_W | _PF_X) != required_flags
        or segment.p_filesz > segment.p_memsz or segment.p_vaddr + segment.p_memsz > address_limit
        or offset % alignment
        or (role.endswith("-instructions") and size <= alignment)
        or (align > 1 and (align & (align - 1) or (segment.p_vaddr - segment.p_offset) % align))
    ):
        raise _ProbeFailure("aot-snapshot-range-unverified")
    return DartAotRegion(role, start, offset, size)


def _read_data_header(
    reader: BoundedFileReader, region: DartAotRegion, profile: _Profile,
) -> tuple[int, int, bytes]:
    header_size = profile.data_header.size
    version_end = header_size + len(profile.version)
    if region.size_bytes < version_end:
        raise _ProbeFailure("aot-snapshot-header-truncated")
    magic, encoded_size, kind = profile.data_header.unpack(reader.read_exact(region.file_offset, header_size))
    if magic != profile.magic:
        raise _ProbeFailure("aot-snapshot-signature-unknown")
    clustered_size = encoded_size + 4  # The source stores the length excluding magic.
    if clustered_size <= version_end or clustered_size > region.size_bytes:
        raise _ProbeFailure("aot-snapshot-length-invalid")
    version = reader.read_exact(region.file_offset + header_size, len(profile.version))
    return clustered_size, kind, version


def _read_data_features(
    reader: BoundedFileReader, region: DartAotRegion, profile: _Profile, clustered_size: int,
) -> bytes:
    version_end = profile.data_header.size + len(profile.version)
    image_start = (clustered_size + profile.alignment - 1) // profile.alignment * profile.alignment
    if image_start + profile.alignment > region.size_bytes:
        raise _ProbeFailure("aot-snapshot-length-invalid")
    feature_length = min(clustered_size - version_end, _FEATURE_LIMIT)
    feature_bytes = reader.read_exact(region.file_offset + version_end, feature_length)
    features, separator, _ = feature_bytes.partition(b"\0")
    if not separator:
        raise _ProbeFailure("aot-snapshot-features-unavailable")
    if clustered_size <= version_end + len(features) + 1:
        raise _ProbeFailure("aot-snapshot-length-invalid")
    return features


def _matches_features(features: bytes, abi: str) -> bool:
    tokens = features.split(b" ")
    return (
        len(tokens) == 9 and tokens[0] == b"product"
        and all(value in (flag, b"no-" + flag) for value, flag in zip(tokens[1:4], _PROFILE_FLAGS, strict=True))
        and tokens[4:6] == [b"no-tsan", b"no-msan"]
        and tuple(tokens[6:]) == _ANDROID_FEATURES[abi]
    )


def _inspect_payload(
    payload: NativeMaterializedPayload, unknown: DartAotProbeResult, parsed: ElfParseResult,
    *, exact_zip_name: bool, stamp: tuple[int, ...], elf_policy: ElfParserPolicy, remaining: int,
) -> DartAotProbeResult:
    reader = None
    try:
        identity = unknown.identity
        header = parsed.header
        if parsed.status is not ElfParseStatus.PARSED or header is None:
            status = DartAotStatus.UNSUPPORTED if parsed.status is ElfParseStatus.UNSUPPORTED else DartAotStatus.UNKNOWN
            raise _ProbeFailure(parsed.reason_code, status)
        if not _matches_android_shared_object(unknown.abi, header) or unknown.abi not in _ANDROID_FEATURES:
            raise _ProbeFailure("aot-elf-abi-unsupported", DartAotStatus.UNSUPPORTED)
        if (
            not exact_zip_name or payload.logical_path != identity.logical_path
            or payload.abi != unknown.abi or parsed.file_size != payload.file_size
            or payload.file_size != identity.uncompressed_size or payload.crc32 != identity.crc32
            or descriptor_stamp(payload.file_descriptor) != stamp
        ):
            raise _ProbeFailure("aot-descriptor-unverified")
        profile = _DART_370
        symbols = _snapshot_symbols(parsed, profile)
        if remaining <= 0:
            raise _ProbeFailure("aot-probe-read-budget")
        policy = replace(elf_policy, max_total_read_bytes=remaining, max_single_read=min(elf_policy.max_single_read, remaining))
        with BoundedFileReader.from_fd(payload.file_descriptor, policy=policy) as reader:
            if reader.file_size != payload.file_size:
                raise _ProbeFailure("aot-descriptor-unverified")
            regions = tuple(_map_region(reader, parsed, symbol, role, profile.alignment, 1 << header.class_bits)
                            for symbol, role in zip(symbols, _ROLES, strict=True))
            ordered = sorted(regions, key=lambda item: item.file_offset)
            if any(left.file_offset + left.size_bytes > right.file_offset for left, right in zip(ordered, ordered[1:])):
                raise _ProbeFailure("aot-snapshot-range-overlap")
            vm_size, vm_kind, version = _read_data_header(reader, regions[0], profile)
            isolate_size, isolate_kind, isolate_version = _read_data_header(reader, regions[2], profile)
            if version != isolate_version:
                raise _ProbeFailure("aot-snapshot-metadata-conflict")
            if version in _KNOWN_UNSUPPORTED_VERSIONS:
                raise _ProbeFailure("aot-snapshot-version-unsupported", DartAotStatus.UNSUPPORTED)
            if version != profile.version:
                raise _ProbeFailure("aot-snapshot-version-unknown")
            if vm_kind != profile.full_aot_kind or isolate_kind != profile.full_aot_kind:
                raise _ProbeFailure("aot-snapshot-kind-unsupported", DartAotStatus.UNSUPPORTED)
            vm_features = _read_data_features(reader, regions[0], profile, vm_size)
            isolate_features = _read_data_features(reader, regions[2], profile, isolate_size)
            if vm_features != isolate_features:
                raise _ProbeFailure("aot-snapshot-metadata-conflict")
            if not _matches_features(vm_features, unknown.abi):
                raise _ProbeFailure("aot-snapshot-features-unsupported", DartAotStatus.UNSUPPORTED)
        if descriptor_stamp(payload.file_descriptor) != stamp:
            raise _ProbeFailure("aot-descriptor-unverified")
        return replace(
            unknown, status=DartAotStatus.CANDIDATE_UNVERIFIED, reason_code="aot-source-profile-matched",
            bytes_read=reader.bytes_read, profile=profile.name,
            regions=(replace(regions[0], clustered_size_bytes=vm_size), regions[1],
                     replace(regions[2], clustered_size_bytes=isolate_size), regions[3]),
        )
    except _ProbeFailure as exc:
        status, reason = exc.status, exc.reason
    except ElfReaderError as exc:
        status = DartAotStatus.UNKNOWN
        reason = "aot-probe-read-budget" if exc.status is ElfParseStatus.BUDGET_EXCEEDED else "aot-descriptor-read-failed"
    except OSError:
        status, reason = DartAotStatus.UNKNOWN, "aot-descriptor-read-failed"
    return replace(unknown, status=status, reason_code=reason, bytes_read=reader.bytes_read if reader is not None else 0)


def probe_authoritative_dart_aot(
    authoritative_apk: Path,
    inventory: NativeArchiveInventory,
    destination_directory: Path,
    *,
    policy: NativeIntegrationPolicy = DEFAULT_NATIVE_INTEGRATION_POLICY,
    elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
) -> DartAotProbeBatch:
    """Evaluate a verified private APK snapshot outside the production scanner."""
    entries = sorted(inventory.retained_entries, key=lambda entry: entry.identity.physical_index)
    if len({entry.identity.physical_index for entry in entries}) != len(entries):
        raise ValueError("Authoritative Native inventory repeats a physical ordinal.")
    results = []
    invocations = elf_bytes = probe_bytes = 0
    for entry in entries:
        location = _standard_flutter_location(entry.logical_path)
        if location is None or location[1] != LIBAPP_BASENAME:
            continue
        abi = location[0]
        known_abi = abi in _ANDROID_ELF_ABIS
        unknown = DartAotProbeResult(
            entry.identity, abi if known_abi else "unsupported", DartAotStatus.UNKNOWN, "aot-unavailable",
        )
        reason = None
        if not known_abi or abi != entry.abi:
            results.append(replace(unknown, status=DartAotStatus.UNSUPPORTED, reason_code="aot-elf-abi-unsupported"))
            continue
        if entry.uncompressed_size > min(elf_policy.max_file_size, NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES):
            reason = "aot-file-size-limit"
        elif invocations >= policy.max_full_parse_results:
            reason = "native-elf-result-limit"
        elif policy.max_total_elf_read_bytes - elf_bytes - probe_bytes < elf_policy.max_total_read_bytes:
            reason = "native-elf-read-budget"
        elif probe_bytes == _MAX_BATCH_READ_BYTES:
            reason = "aot-probe-read-budget"
        if reason is not None:
            results.append(replace(unknown, reason_code=reason))
            continue

        pending = unknown
        names: list[bool] = []
        try:
            with materialize_native_payload(
                authoritative_apk, entry, destination_directory, observe_exact_name=names.append,
            ) as payload:
                stamp = descriptor_stamp(payload.file_descriptor)
                invocations += 1
                parsed = parse_elf_fd(payload.file_descriptor, policy=elf_policy)
                elf_bytes += parsed.bytes_read
                remaining = min(
                    _MAX_ARTIFACT_READ_BYTES, _MAX_BATCH_READ_BYTES - probe_bytes,
                    elf_policy.max_total_read_bytes - parsed.bytes_read,
                )
                pending = _inspect_payload(payload, unknown, parsed, exact_zip_name=names == [True], stamp=stamp,
                                           elf_policy=elf_policy, remaining=remaining)
        except NativeMaterializationError as exc:
            pending = replace(unknown, reason_code=exc.reason_code, bytes_read=pending.bytes_read)
        except OSError:
            pending = replace(unknown, reason_code="aot-descriptor-read-failed", bytes_read=pending.bytes_read)
        probe_bytes += pending.bytes_read
        results.append(pending)
    return DartAotProbeBatch(tuple(results), inventory.complete, elf_bytes, probe_bytes)
