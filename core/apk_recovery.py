"""Recover independent members without exposing a collision-bearing APK to unpackers."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import zipfile
import zlib
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path
import xml.etree.ElementTree as ET

from ramo.constants import ANDROID_NS, BINARY_STRING_RE, TEXT_RESOURCE_EXTS
from ramo.core.dex_integrity import DexError
from ramo.core.dex_materialization import (
    DexLimits, _check_snapshot, _decoded_chunks, _open_snapshot, _validate_local_metadata,
    _write_all, materialize_apk_dex,
)
from ramo.core.ingestion import (
    ApkPreflightLimits, _DATA_DESCRIPTOR_FLAG, _PhysicalZipRecord, _PORTABLE_RESOURCE_COMPONENT,
    _RESERVED_DEVICE_NAME, _UTF8_FILENAME_FLAG, _preflight_open_apk, _snapshot_open_flags,
)
from ramo.core.resource_limits import MIB, ResourceLimits, WorkspaceUsage
from ramo.models import DecompiledLayout
from ramo.native.models import ElfParseStatus, NativeArchiveInventory
from ramo.parsers.android_resources import AndroidResourceError, decode_xml, resolve_xml_id
from ramo.search.filters import filter_developer_owned_paths


GUARD_REASON = "resource-case-extraction-unverified"
_XML_BYTES = 512 << 10
_TABLE_BYTES = 16 * MIB
_RESOURCE_BYTES = 16 * MIB
_NATIVE_BYTES = 48 * MIB
_RESOURCE_ITEMS = 128
_NATIVE_ENTRY_BYTES = 20 * MIB
_NATIVE_STRING_COUNT = 400_000
_METADATA_BYTES = 32 * MIB
_TEXT_CONFIG = re.compile(r"@xml/([A-Za-z][A-Za-z0-9_]{0,127})\Z")
_NUMERIC_CONFIG = re.compile(r"@0x([0-9a-f]{8})\Z")


@dataclass(frozen=True)
class RecoveredOrigin:
    record: _PhysicalZipRecord
    sha256: str
    rendered: bool = False


@dataclass
class RecoveredSources:
    layout: DecompiledLayout = field(default_factory=DecompiledLayout)
    origins: dict[str, RecoveredOrigin] = field(default_factory=dict)
    network_path: Path | None = None
    reason_codes: set[str] = field(default_factory=set)
    collision_groups: int = 0
    colliding_members: int = 0
    resources_omitted: int = 0
    native_omitted: int = 0
    dex_canonical: int = 0
    dex_verified: int = 0

    def summary(self) -> dict:
        return {
            "schema_version": 1,
            "reason_codes": sorted(self.reason_codes),
            "collision_groups": self.collision_groups,
            "colliding_members": self.colliding_members,
            "manifest_recovered": bool(self.layout.manifest_path),
            "network_config_recovered": self.network_path is not None,
            "resources_recovered": len(self.layout.xml_files) + len(self.layout.asset_text_files)
            - int(bool(self.layout.manifest_path)),
            "resources_omitted": self.resources_omitted,
            "native_inputs_recovered": len(self.layout.native_libs),
            "native_inputs_omitted": self.native_omitted,
            "dex_canonical": self.dex_canonical,
            "dex_verified": self.dex_verified,
            "java": "unavailable-production-isolation",
            "smali": "unavailable-verified-disassembly",
        }


def recovery_summary_lines(summary: dict) -> tuple[str, ...]:
    return (
        f"Independent recovery: {summary['collision_groups']} collision groups, "
        f"{summary['colliding_members']} colliding members, "
        f"{summary['dex_verified']}/{summary['dex_canonical']} verified DEX.",
        f"Recovered Manifest={summary['manifest_recovered']} and network config={summary['network_config_recovered']} | "
        f"Resources {summary['resources_recovered']} recovered, {summary['resources_omitted']} omitted | "
        f"Native inputs {summary['native_inputs_recovered']} recovered, {summary['native_inputs_omitted']} omitted",
        f"Java: {summary['java']} | Smali: {summary['smali']}",
        "Recovery reasons: " + ", ".join(summary["reason_codes"]),
    )


def _portable(name: str) -> bool:
    parts = name.split("/")
    return len(name) <= 240 and len(parts) <= 8 and all(
        len(part) <= 100 and _PORTABLE_RESOURCE_COMPONENT.fullmatch(part)
        and not _RESERVED_DEVICE_NAME.fullmatch(part.partition(".")[0].upper()) for part in parts
    )


class _MemberReader:
    """Bind requested members to physical ZIP identities on a single open descriptor."""

    def __init__(self, snapshot, metadata) -> None:
        self.snapshot = snapshot
        self.metadata = metadata
        self.records: dict[str, _PhysicalZipRecord] = {}
        self.offsets: dict[int, int] = {}
        self.folded: Counter[str] = Counter()
        self.by_ordinal: dict[int, _PhysicalZipRecord] = {}
        self.has_dex = False

    def observe(self, record: _PhysicalZipRecord, path: str) -> None:
        self.has_dex |= path.casefold().endswith(".dex")
        if path.startswith("res/"):
            self.folded[path.casefold()] += 1
        candidate = path in ("AndroidManifest.xml", "resources.arsc") or path.startswith(("res/", "assets/", "lib/"))
        if candidate and record.name == path and _portable(path):
            self.records[path] = self.by_ordinal[record.ordinal] = record

    def validate(self, ordinal: int, info: zipfile.ZipInfo, offset: int) -> None:
        record = self.by_ordinal.get(ordinal)
        if record is None:
            return
        if not record.matches(info):
            raise DexError("recovery-member-identity-mismatch")
        if not info.is_dir() and not info.external_attr & 0x10 and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG):
            self.offsets[ordinal] = offset

    def is_safe(self, record: _PhysicalZipRecord) -> bool:
        return (record.ordinal in self.offsets and self.folded[record.name.casefold()] <= 1
                and record.compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and not record.flags & ~(_UTF8_FILENAME_FLAG | _DATA_DESCRIPTOR_FLAG | 0x0006)
                and (record.compression != zipfile.ZIP_STORED or not record.flags & 0x0006))

    def read(self, record: _PhysicalZipRecord, limit: int) -> bytes:
        if not self.is_safe(record):
            raise DexError("recovery-member-unavailable")
        if max(record.compressed_size, record.uncompressed_size) > limit:
            raise DexError("recovery-read-budget")
        offset = self.offsets[record.ordinal]
        _validate_local_metadata(self.snapshot, record, offset)
        self.snapshot.seek(offset)
        payload = b"".join(_decoded_chunks(self.snapshot, record))
        if len(payload) != record.uncompressed_size or zlib.crc32(payload) != record.crc32:
            raise DexError("recovery-payload-integrity-failed")
        return payload

    def verify_snapshot(self) -> None:
        _check_snapshot(self.metadata, os.fstat(self.snapshot.fileno()))


class _Staging:
    def __init__(self, root: Path, limits: ResourceLimits, usage: WorkspaceUsage, result: RecoveredSources) -> None:
        self.root = root
        self.result = result
        self.room = limits.max_workspace_bytes - usage.total_file_bytes
        self.entries = limits.max_workspace_entries - usage.entries
        self.single = limits.max_single_workspace_file_bytes

    def write(self, record: _PhysicalZipRecord, raw: bytes, rendered: bytes | None = None) -> str:
        data = raw if rendered is None else rendered
        target = self.root.joinpath(*record.name.split("/"))
        missing = [parent for parent in target.parents if parent.is_relative_to(self.root) and not parent.exists()]
        if len(data) > min(self.room, self.single) or 1 + len(missing) > self.entries:
            raise DexError("recovery-workspace-budget")
        self.room -= len(data)
        self.entries -= 1 + len(missing)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, _snapshot_open_flags(writing=True), 0o600)
        try:
            _write_all(fd, data)
        finally:
            os.close(fd)
        path = str(target)
        self.result.origins[path] = RecoveredOrigin(record, hashlib.sha256(raw).hexdigest(), rendered is not None)
        return path


def _target_network_path(reader: _MemberReader, reference: str) -> str:
    numeric = _NUMERIC_CONFIG.fullmatch(reference)
    if numeric is not None:
        table = reader.records.get("resources.arsc")
        if table is None:
            raise DexError("recovery-network-resource-table-missing")
        path = resolve_xml_id(reader.read(table, _TABLE_BYTES), int(numeric[1], 16))
    else:
        named = _TEXT_CONFIG.fullmatch(reference)
        if named is None:
            raise DexError("recovery-network-reference-unsupported")
        path = f"res/xml/{named[1]}.xml"
        if any(item.startswith("res/xml-") and item.endswith(f"/{named[1]}.xml") for item in reader.records):
            raise DexError("recovery-network-variants-unverified")
    if not path.startswith("res/") or not path.endswith(".xml") or path not in reader.records:
        raise DexError("recovery-network-member-missing")
    return path


def _structured(reader: _MemberReader, stage: _Staging) -> None:
    result = stage.result
    manifest = reader.records.get("AndroidManifest.xml")
    if manifest is None:
        result.reason_codes.add("recovery-manifest-missing")
        return
    try:
        raw = reader.read(manifest, _XML_BYTES)
        root = decode_xml(raw, expected_root="manifest")
        projected = ET.tostring(root, encoding="utf-8") if raw.startswith(b"\x03\x00") else None
        result.layout.manifest_path = stage.write(manifest, raw, projected)
        result.layout.xml_files.append(result.layout.manifest_path)
    except (AndroidResourceError, DexError, OSError):
        result.reason_codes.add("recovery-manifest-unavailable")
        return
    app = root.find("application")
    reference = app.get(ANDROID_NS + "networkSecurityConfig", "").strip() if app is not None else ""
    if not reference:
        return
    try:
        record = reader.records[_target_network_path(reader, reference)]
        raw = reader.read(record, _XML_BYTES)
        decoded = decode_xml(raw, expected_root="network-security-config")
        projected = ET.tostring(decoded, encoding="utf-8") if raw.startswith(b"\x03\x00") else None
        result.network_path = Path(stage.write(record, raw, projected))
        result.layout.xml_files.append(str(result.network_path))
    except (AndroidResourceError, DexError, OSError):
        result.reason_codes.add("recovery-network-config-unavailable")


def _select_resources(reader: _MemberReader, stage: _Staging) -> None:
    result, remaining, attempted = stage.result, _RESOURCE_BYTES, 0
    for name, record in reader.records.items():
        extension = Path(name).suffix
        if not name.startswith(("res/", "assets/")) or extension.lower() not in TEXT_RESOURCE_EXTS | {".xml"}:
            continue
        if result.network_path is not None and stage.root / name == result.network_path:
            continue
        size = max(record.compressed_size, record.uncompressed_size)
        if not reader.is_safe(record) or attempted >= _RESOURCE_ITEMS or size > min(_XML_BYTES, remaining):
            result.resources_omitted += 1
            if reader.folded[name.casefold()] == 1:
                result.reason_codes.add("recovery-resource-omitted")
            continue
        attempted += 1
        remaining -= size
        try:
            raw = reader.read(record, _XML_BYTES)
            if extension.lower() == ".xml":
                parsed = decode_xml(raw)
                projected = ET.tostring(parsed, encoding="utf-8") if raw.startswith(b"\x03\x00") else None
                result.layout.xml_files.append(stage.write(record, raw, projected))
            else:
                text = raw.decode("utf-8-sig")
                if any(ord(char) < 32 and char not in "\r\n\t" for char in text):
                    raise UnicodeError
                result.layout.asset_text_files.append(stage.write(record, raw))
        except (AndroidResourceError, DexError, OSError, UnicodeError):
            result.resources_omitted += 1
            result.reason_codes.add("recovery-resource-omitted")


def _select_native(reader: _MemberReader, stage: _Staging, inventory, analyzed) -> None:
    result, remaining = stage.result, _NATIVE_BYTES
    string_room = _NATIVE_STRING_COUNT
    trusted = {
        row.entry.identity.physical_index: row.entry.identity for row in analyzed.binaries
        if row.reason_code is None and row.parse_result is not None and row.parse_result.status is ElfParseStatus.PARSED
    }
    for entry in inventory.retained_entries:
        identity = entry.identity
        record = reader.records.get(identity.logical_path)
        if (record is None or trusted.get(record.ordinal) != identity or record.crc32 != identity.crc32
                or record.central_offset != identity.central_directory_offset or record.local_offset != identity.local_header_offset
                or record.uncompressed_size != identity.uncompressed_size
                or not filter_developer_owned_paths([record.name], keep_native=True)):
            continue
        size = max(record.compressed_size, record.uncompressed_size)
        if size > min(_NATIVE_ENTRY_BYTES, remaining) or not string_room:
            continue
        remaining -= size
        try:
            raw = reader.read(record, _NATIVE_ENTRY_BYTES)
            count = sum(1 for _ in islice(BINARY_STRING_RE.finditer(raw), string_room + 1))
            if count > string_room:
                continue
            string_room -= count
            result.layout.native_libs.append(stage.write(record, raw))
        except (DexError, OSError):
            continue
    result.native_omitted = inventory.total_native_count - len(result.layout.native_libs)


def recover_independent_sources(
    apk: Path, root: Path, *, preflight_limits: ApkPreflightLimits, resource_limits: ResourceLimits,
    usage: WorkspaceUsage, inventory: NativeArchiveInventory, analyzed,
) -> RecoveredSources:
    result = RecoveredSources(reason_codes={GUARD_REASON})
    try:
        with ExitStack() as stack:
            snapshot, metadata = _open_snapshot(stack, apk)
            reader = _MemberReader(snapshot, metadata)
            validated = _preflight_open_apk(
                snapshot, archive_size=metadata.st_size, limits=preflight_limits, max_directory_bytes=_METADATA_BYTES,
                observe_physical=reader.observe, observe_validated=reader.validate,
            )
            if not validated.ok or not validated.has_case_distinct_resources:
                raise DexError("recovery-preflight-mismatch")
            reader.verify_snapshot()
            stage = _Staging(root, resource_limits, usage, result)
            groups = [count for count in reader.folded.values() if count > 1]
            result.collision_groups, result.colliding_members = len(groups), sum(groups)
            _structured(reader, stage)
            _select_resources(reader, stage)
            _select_native(reader, stage, inventory, analyzed)
            reader.verify_snapshot()
    except (DexError, OSError, UnicodeError):
        # Discard every provisional path. Outer workspace cleanup owns the staged files.
        return RecoveredSources(
            reason_codes={GUARD_REASON, "recovery-archive-unavailable"}, native_omitted=inventory.total_native_count,
        )

    if not reader.has_dex:
        return result
    dex_room = min(stage.room, stage.single, 128 * MIB)
    if dex_room > 0 and stage.entries > 0:
        try:
            with materialize_apk_dex(apk, limits=DexLimits(
                max_entries=min(stage.entries, 32), max_entry_bytes=dex_room, max_total_bytes=min(stage.room, 256 * MIB),
            )) as batch:
                canonical = batch.canonical_count
                verified = sum(item.status == "materialized" for item in batch.entries)
                degraded = bool(batch.reason_codes or any(item.status != "materialized" for item in batch.entries))
            result.dex_canonical, result.dex_verified = canonical, verified
            if degraded:
                result.reason_codes.add("recovery-dex-incomplete")
        except DexError:
            result.reason_codes.add("recovery-dex-unavailable")
    else:
        result.reason_codes.add("recovery-dex-budget")
    return result
