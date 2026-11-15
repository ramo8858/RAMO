"""Private Dart 3.6 snapshot allocation, fill and reference reader."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import DartAotProbeResult, _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, MIB, ElfParserPolicy
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0


_READ_LIMIT = 16 * MIB
_CLUSTER_LIMIT = 4096
_SLOT_LIMIT = 262_144
_EDGE_LIMIT = 524_288
_COMPRESSED_VECTOR_LENGTH_LIMIT = ((1 << 30) - 1) // 4
_STRING_LIMIT = 4 * MIB
_STRING_RECORD_LIMIT = 65_536
_READ_CHUNK = 32 * 1024

# Dart ae7ca519: ClassId expansion and Deserializer::ReadCluster.
_NAMES = {5: "Class", 7: "Function", 17: "WeakArray", 18: "Code", 61: "Integer",
          62: "Double", 90: "Array", 91: "ImmutableArray", 93: "String", 47: "TypeArguments",
          49: "Type", 50: "FunctionType", 51: "RecordType", 52: "TypeParameter"}
_COUNT_ONLY = frozenset({6, 7, 8, 9, 10, 11, 12, 13, 14, 33, 36, 37, 38, 39, 42, 43,
                         46, 57, 62, 64, 65, 66, 77, 79, 80, 87, 89, 92, 168})
_COUNT_LENGTHS = frozenset({1, 17, 23, 24, 25, 26, 28, 29, 30, 47, 67, 90, 91, 93})
_CANONICAL_TRAILER = frozenset({47, 49, 50, 51, 52})
_FFI_INSTANCE = frozenset(range(97, 110))
_TYPED_DATA = range(112, 168, 4)
_TYPED_FIXED = frozenset(range(113, 168, 4)) | frozenset(range(114, 168, 4))
_ALLOCATIONS = _COUNT_ONLY | _COUNT_LENGTHS | _CANONICAL_TRAILER | _TYPED_FIXED | _FFI_INSTANCE | {5, 18, 45, 61}
_FILL = frozenset(_NAMES)
_EARLY_CLUSTERS = tuple((cid, True) for cid in (94, 95, 93, 61, 62, 52, 49, 47)) + (
    (18, False), (7, False), (57, True),
)
_EARLY_CLUSTER_ORDER = {key: index for index, key in enumerate(_EARLY_CLUSTERS)}
_CLASS_FIELDS = ("name", "functions", "functions_hash_table", "fields", "offset_in_words_to_field",
                 "interfaces", "script", "library", "type_parameters", "super_type", "constants",
                 "declaration_type", "invocation_dispatcher_cache")
_FUNCTION_FIELDS = ("name", "owner", "signature", "data")
_CODE_FIELDS = ("owner", "exception_handlers", "pc_descriptors", "catch_entry",
                "inlined_id_to_function", "code_source_map")
_TYPE_FIELDS = {49: ("arguments",), 50: ("type_parameters", "result_type", "parameter_types", "named_parameter_names"),
                51: ("shape", "field_types"), 52: ("owner",)}


class ObjectRecoveryError(ValueError):
    """Symbolic failure from the private snapshot reader."""


@dataclass(frozen=True)
class _ReferencePolicy:
    per_stream: int
    per_artifact: int


class _Cursor:
    def __init__(self, reader: BoundedFileReader, start: int, end: int):
        self.reader, self.offset, self.end = reader, start, end
        self.cached = b""
        self.cache_start = start

    def take(self, size: int) -> bytes:
        if not 0 <= size <= self.end - self.offset:
            raise ObjectRecoveryError("sa2-stream-truncated")
        if not size:
            return b""
        available = len(self.cached) - (self.offset - self.cache_start)
        if size <= available:
            start = self.offset - self.cache_start
            self.offset += size
            return self.cached[start:start + size]
        if size > available + self.reader.policy.max_total_read_bytes - self.reader.bytes_read:
            raise ObjectRecoveryError("sa2-read-budget")
        parts = []
        while size:
            if not available:
                start = self.offset
                batch = min(_READ_CHUNK, self.reader.policy.max_single_read, self.end - start,
                            self.reader.policy.max_total_read_bytes - self.reader.bytes_read)
                self.cached = self.reader.read_exact(start, batch)
                self.cache_start = start
                available = batch
            count = min(size, available)
            offset = self.offset - self.cache_start
            parts.append(self.cached[offset:offset + count])
            self.offset += count
            size -= count
            available -= count
        return b"".join(parts)

    def number(self, *, signed: bool = False, bits: int = 32) -> int:
        bias = 192 if signed else 128
        lower = -(1 << (bits - 1)) if signed else 0
        upper = (1 << (bits - int(signed))) - 1
        value = previous = 0
        for shift in range(0, bits, 7):
            byte = self.take(1)[0]
            if byte >= 128:
                final = byte - bias
                value |= final << shift
                redundant = shift and ((final == 0 and (not signed or previous < 64))
                                       or (final == -1 and previous >= 64))
                if lower <= value <= upper and not redundant:
                    return value
                break
            value |= byte << shift
            previous = byte
        raise ObjectRecoveryError("sa2-integer-invalid")

    def reference(self, maximum: int) -> int:
        value = 0
        for index in range(4):
            byte = self.take(1)[0]
            if not index and byte == 0:
                break
            value = (value << 7) | (byte & 127)
            if byte >= 128:
                if 0 < value <= maximum:
                    return value
                break
        raise ObjectRecoveryError("sa2-reference-invalid")


@dataclass
class _Allocation:
    cid: int
    first: int
    count: int
    count_offset: int
    entries: list[tuple[int, int]] = field(default_factory=list)
    main_count: int = 0
    dynamic_count_offset: int | None = None
    instance_layout: tuple[int, int] | None = None
    unboxed_fields: int = 0


def _canonical_layout(cursor: _Cursor, count: int, *, all_included: bool) -> None:
    capacity = cursor.number() - 2  # PRODUCT UnorderedHashSet array header.
    prefix = cursor.number()
    if not (0 <= prefix <= count and capacity > count - prefix and capacity < (1 << 30)
            and not capacity & (capacity - 1) and (not all_included or prefix == 0)):
        raise ObjectRecoveryError("sa2-canonical-layout-invalid")
    occupied = 0
    for _ in range(count - prefix):
        occupied += cursor.number() + 1
        if occupied > capacity:
            raise ObjectRecoveryError("sa2-canonical-gap-invalid")


def _count(cursor: _Cursor, remaining: int) -> int:
    value = cursor.number()
    if value > remaining:
        raise ObjectRecoveryError("sa2-allocation-count-invalid")
    return value


def _slots(cursor: _Cursor, count: int, *, signed: bool = False, bits: int = 32) -> list[tuple[int, int]]:
    return [(cursor.offset, cursor.number(signed=signed, bits=bits)) for _ in range(count)]


def _allocation(cursor: _Cursor, cid: int, first: int, remaining: int,
                canonical: bool, role: str, fill_cids: frozenset[int]) -> _Allocation | None:
    if cid not in _ALLOCATIONS and cid < 175 and cid not in _TYPED_DATA:
        return None
    count_offset = cursor.offset
    count = _count(cursor, remaining)
    result = _Allocation(cid, first, count, count_offset)
    if cid == 5:
        result.entries = _slots(cursor, count, signed=True)
        if any(not 4 <= value < 175 for _, value in result.entries):
            raise ObjectRecoveryError("sa2-predefined-class-invalid")
        result.dynamic_count_offset = cursor.offset
        result.count += _count(cursor, remaining - count)
    elif cid == 18:
        result.main_count = count
        result.entries = _slots(cursor, count, signed=True)
        deferred = _count(cursor, remaining - count)
        result.entries.extend(_slots(cursor, deferred, signed=True))
        result.count += deferred
        if any(not 0 <= value < 8 for _, value in result.entries):
            raise ObjectRecoveryError("sa2-code-state-invalid")
    elif cid == 61:
        result.entries = _slots(cursor, count, signed=True, bits=64)
    elif cid in _COUNT_LENGTHS or cid in _TYPED_DATA:
        # Only retain per-object allocation coordinates for supported fills.
        if cid in fill_cids:
            result.entries = _slots(cursor, count)
        else:
            for _ in range(count):
                cursor.number()
    elif cid == 45 or cid >= 175 or cid in _FFI_INSTANCE:
        next_field, size = cursor.number(signed=True), cursor.number(signed=True)
        if not 2 <= next_field <= size <= (1 << 28):
            raise ObjectRecoveryError("sa2-instance-layout-invalid")
        result.instance_layout = next_field, size
    if canonical and (cid in _CANONICAL_TRAILER or (cid == 93 and role == "isolate-data")):
        _canonical_layout(cursor, result.count, all_included=cid in {47, 50, 51, 52, 93})
    if result.count == 0 and cid != 18:
        raise ObjectRecoveryError("sa2-allocation-empty")
    return result


def _reference_error(reason: str, cursor: _Cursor, state: _Snapshot, cid: int, requested: int | None, *,
                     offset: int | None = None) -> ObjectRecoveryError:
    file_offset = cursor.offset if offset is None else offset
    request = "unknown" if requested is None else requested
    return ObjectRecoveryError(
        f"{reason} role={state.role} cid={cid} file_offset={file_offset} "
        f"consumed_references={state.edges} requested_references={request} "
        f"reference_limit={state.reference_limit} budget_scope={state.reference_scope} "
        f"remaining_stream_bytes={cursor.end - file_offset}"
    )


def _check_references(cursor: _Cursor, state: _Snapshot, cid: int, requested: int) -> None:
    if requested > cursor.end - cursor.offset:
        raise _reference_error("sa2-reference-stream-truncated", cursor, state, cid, requested)
    if requested > state.reference_limit - state.edges:
        raise _reference_error("sa2-reference-budget", cursor, state, cid, requested)


def _references(cursor: _Cursor, fields: tuple[str | int, ...] | range, state: _Snapshot, *, cid: int) -> list[dict]:
    requested = len(fields)
    _check_references(cursor, state, cid, requested)
    result = []
    for index, name in enumerate(fields):
        offset = cursor.offset
        try:
            ref = cursor.reference(state.total)
        except ObjectRecoveryError as exc:
            if str(exc) == "sa2-stream-truncated":
                raise _reference_error("sa2-reference-stream-truncated", cursor, state, cid, requested - index,
                                       offset=offset) from None
            raise
        state.edges += 1
        role = "vm-data" if ref <= state.base else state.role
        result.append({"field": name, "file_offset": offset, "reference_id": ref, "target_role": role})
    return result


@dataclass
class _Snapshot:
    role: str
    base: int
    total: int
    code_count: int
    edges: int = 0
    string_bytes: int = 0
    strings: int = 0
    pool_entries: int = 0
    instance_fields: int = 0
    class_ids: set[int] = field(default_factory=set)
    reference_limit: int = field(default_factory=lambda: _EDGE_LIMIT, kw_only=True)
    reference_scope: str = field(default="stream", kw_only=True)


def _record(cursor: _Cursor, allocation: _Allocation, index: int, state: _Snapshot, name: str) -> tuple[dict, int | None]:
    alloc_offset, value = (allocation.entries[index] if index < len(allocation.entries)
                           else (allocation.dynamic_count_offset or allocation.count_offset, None))
    record = {"role": state.role, "cluster_cid": allocation.cid, "object_type": name,
              "reference_id": allocation.first + index, "allocation_offset": alloc_offset,
              "fill_offset": None if allocation.cid == 61 else cursor.offset, "object_size_bytes": None,
              "references": []}
    return record, value


def _fill(cursor: _Cursor, allocation: _Allocation, index: int, state: _Snapshot) -> dict:
    cid = allocation.cid
    start = cursor.offset
    record, value = _record(cursor, allocation, index, state, _NAMES[cid])
    if cid == 93:
        if value is None or cursor.number() != value:
            raise ObjectRecoveryError("sa2-string-length-mismatch")
        length, wide = divmod(value, 2)
        size = length * (wide + 1)
        if length > ((1 << 30) - 1) // 2:
            raise ObjectRecoveryError("sa2-string-length-invalid")
        if state.string_bytes + size > _STRING_LIMIT or state.strings == _STRING_RECORD_LIMIT:
            raise ObjectRecoveryError("sa2-string-budget")
        payload_offset = cursor.offset
        payload = cursor.take(size)
        state.string_bytes += size
        state.strings += 1
        record.update(object_type="TwoByteString" if wide else "OneByteString",
                      object_size_bytes=(16 + size + 15) & -16, payload_offset=payload_offset,
                      payload_size_bytes=size, payload_sha256=hashlib.sha256(payload).hexdigest(),
                      value=payload.decode("utf-16-le", "surrogatepass") if wide else payload.decode("latin-1"))
    elif cid in {17, 47, 90, 91}:
        length_offset = cursor.offset
        try:
            length = cursor.number()
        except ObjectRecoveryError as exc:
            reason = {"sa2-integer-invalid": "sa2-array-length-invalid",
                      "sa2-stream-truncated": "sa2-reference-stream-truncated"}.get(str(exc))
            if reason is None:
                raise
            raise _reference_error(reason, cursor, state, cid, None, offset=length_offset) from None
        requested = length + (cid != 17)
        if length != value:
            raise _reference_error("sa2-array-length-mismatch", cursor, state, cid, requested, offset=length_offset)
        if length > _COMPRESSED_VECTOR_LENGTH_LIMIT:
            raise _reference_error("sa2-array-length-invalid", cursor, state, cid, requested, offset=length_offset)
        if cid == 47:
            scalars_offset = cursor.offset
            try:
                record["hash"] = cursor.number(signed=True)
                record["nullability"] = cursor.number()
            except ObjectRecoveryError as exc:
                if str(exc) == "sa2-stream-truncated":
                    raise _reference_error("sa2-reference-stream-truncated", cursor, state, cid, requested,
                                           offset=scalars_offset) from None
                raise
        _check_references(cursor, state, cid, requested)
        if cid != 17:
            header = "instantiations" if cid == 47 else "type_arguments"
            record["references"] = _references(cursor, (header,), state, cid=cid)
        record["references"].extend(_references(cursor, range(length), state, cid=cid))
        if cid != 47:
            record["object_size_bytes"] = (16 + length * 4 + 15) & -16
    elif cid in _TYPE_FIELDS:
        record["references"] = _references(cursor, ("type_test_stub", "hash", *_TYPE_FIELDS[cid]), state, cid=cid)
        if cid == 49:
            record["flags"] = cursor.number()
        elif cid == 52:
            record["base"] = cursor.number(signed=True, bits=16) % (1 << 16)
            record["index"] = cursor.number(signed=True, bits=16) % (1 << 16)
            record["flags"] = cursor.take(1)[0]
        else:
            record["flags"] = cursor.take(1)[0]
            if cid == 50:
                record["packed_parameter_counts"] = cursor.number(signed=True) % (1 << 32)
                record["packed_type_parameter_counts"] = cursor.number(signed=True, bits=16) % (1 << 16)
    elif cid == 61:
        record["value"] = value
        record["object_type"] = "Smi" if -(1 << 30) <= value < (1 << 30) else "Mint"
        record["object_size_bytes"] = 0 if record["object_type"] == "Smi" else 16
    elif cid == 62:
        record["ieee754_bits"] = cursor.number(signed=True, bits=64) % (1 << 64)
        record["object_size_bytes"] = 16
    elif cid == 18:
        if index < allocation.main_count:
            record["instruction_payload_info"] = cursor.number()
            record["retained_code_index"] = index
        record["references"] = _references(cursor, _CODE_FIELDS, state, cid=cid)
        record["state_bits"] = value
        record["deferred"] = index >= allocation.main_count
    elif cid == 7:
        record["references"] = _references(cursor, _FUNCTION_FIELDS, state, cid=cid)
        record["serialized_code_index"] = cursor.number()
        record["kind_tag"] = cursor.number(signed=True) % (1 << 32)
    else:
        record["references"] = _references(cursor, _CLASS_FIELDS, state, cid=cid)
        class_id = cursor.number(signed=True)
        if ((value is not None and value != class_id) or (value is None and class_id < 175)
                or class_id in state.class_ids):
            raise ObjectRecoveryError("sa2-class-id-invalid")
        state.class_ids.add(class_id)
        record["class_id"] = class_id
        record["instance_size_words"], record["next_field_words"], record["type_arguments_offset_words"] = (
            cursor.number(signed=True) for _ in range(3))
        record["num_type_arguments"] = cursor.number(signed=True, bits=16)
        record["num_native_fields"] = cursor.number(signed=True, bits=16) % (1 << 16)
        record["state_bits"] = cursor.number(signed=True) % (1 << 32)
        if value is not None or class_id < (1 << 20):
            record["unboxed_fields_bitmap"] = cursor.number(bits=64)
    record["fill_size_bytes"] = cursor.offset - start
    return record


_Fill = Callable[[_Cursor, _Allocation, int, _Snapshot], dict]


def _stream(reader: BoundedFileReader, prefix: sa0._ClusterPrefix, end: int, vm: dict | None, *,
            extra_fills: dict[int, _Fill] | None = None, instance_fill: _Fill | None = None,
            reference_policy: _ReferencePolicy | None = None) -> dict:
    role = prefix.role
    state = _Snapshot(role, prefix.declared_base_objects, prefix.declared_objects, prefix.declared_code_table_length)
    if reference_policy is not None:
        artifact_room = reference_policy.per_artifact
        if vm is not None:
            artifact_room -= vm["resolved_reference_count"] + vm["unresolved_reference_count"]
        state.reference_limit = min(reference_policy.per_stream, artifact_room)
        if artifact_room < reference_policy.per_stream:
            state.reference_scope = "artifact"
    if state.total > _SLOT_LIMIT or prefix.declared_clusters > _CLUSTER_LIMIT:
        raise ObjectRecoveryError("sa2-allocation-budget")
    cursor = _Cursor(reader, prefix.file_offset, end)
    for expected in (state.base, state.total, prefix.declared_clusters, state.code_count, prefix.code_table_data_image_offset):
        if cursor.number() != expected:
            raise ObjectRecoveryError("sa2-prefix-mismatch")
    first = state.base + 1
    allocations = []
    extra_fills = extra_fills or {}
    fill_cids = _FILL | extra_fills.keys()
    result = {"role": role, "declared_slots": state.total, "base_slots": state.base,
              "allocation_spans": [], "fill_file_offset": None, "records": [],
              "resolved_reference_count": 0, "unresolved_reference_count": 0, "string_bytes": 0}
    previous_order = -1
    for _ in range(prefix.declared_clusters):
        offset = cursor.offset
        tag = cursor.number(signed=True) % (1 << 32)
        cid, canonical = tag >> 12, bool(tag & 2)
        if not cid or tag & 0xFBD or (cid in {5, 7, 17, 18} and canonical):
            raise ObjectRecoveryError("sa2-allocation-tag-invalid")
        if cid == 93 and not tag & 64:
            raise ObjectRecoveryError("sa2-allocation-tag-invalid")
        normal_order = len(_EARLY_CLUSTERS) + cid + (0 if canonical else 1 << 20)
        order = _EARLY_CLUSTER_ORDER.get((cid, canonical), normal_order)
        if order <= previous_order:
            raise ObjectRecoveryError("sa2-allocation-order-invalid")
        previous_order = order
        allocation = _allocation(cursor, cid, first, state.total - first + 1, canonical, role, fill_cids)
        if allocation is None:
            return {**result, "status": "allocation-partial", "blocker": {"phase": "allocation", "cid": cid, "file_offset": offset}}
        first += allocation.count
        allocations.append(allocation)
        result["allocation_spans"].append({"cid": cid, "file_offset": offset, "size_bytes": cursor.offset - offset,
                                           "first_reference_id": allocation.first, "reference_count": allocation.count,
                                           "canonical": canonical, "immutable": bool(tag & 64)})
    if first != state.total + 1:
        raise ObjectRecoveryError("sa2-allocation-total-mismatch")
    if sum(row.main_count for row in allocations if row.cid == 18) != state.code_count:
        raise ObjectRecoveryError("sa2-declared-code-count-mismatch")
    result["fill_file_offset"] = cursor.offset
    result.update(status="fills-decoded-roots-unread", blocker=None)
    records = result["records"]
    for allocation in allocations:
        fill = _fill if allocation.cid in _FILL else extra_fills.get(allocation.cid)
        if allocation.instance_layout is not None:
            fill = instance_fill
        if fill is None:
            result.update(status="fill-partial", blocker={"phase": "fill", "cid": allocation.cid, "file_offset": cursor.offset})
            break
        for index in range(allocation.count):
            records.append(fill(cursor, allocation, index, state))
    known = {record["reference_id"] for record in records}
    vm_known = known if vm is None else {record["reference_id"] for record in vm["records"]}
    for record in records:
        for ref in record["references"]:
            target = ref["reference_id"]
            pool = vm_known if ref["target_role"] == "vm-data" else known
            if target in pool:
                ref["status"] = "resolved"
                result["resolved_reference_count"] += 1
            else:
                ref["status"] = "unresolved"
                ref["reason"] = "runtime-base-slot" if target <= (state.base if vm is None else vm["base_slots"]) else "target-fill-unread"
                result["unresolved_reference_count"] += 1
    result["fill_end_file_offset"] = cursor.offset
    result["string_bytes"] = state.string_bytes
    return result


def _inspect(fd: int, structural: DartAotProbeResult, prefixes: tuple[sa0._ClusterPrefix, ...],
             elf_policy: ElfParserPolicy, used: int, **stream_options) -> dict:
    if prefixes[0].declared_objects != prefixes[1].declared_base_objects:
        raise ObjectRecoveryError("sa2-vm-base-count-mismatch")
    limit = min(_READ_LIMIT, elf_policy.max_total_read_bytes - used)
    if limit <= 0:
        raise ObjectRecoveryError("sa2-read-budget")
    policy = replace(elf_policy, max_total_read_bytes=limit, max_single_read=min(elf_policy.max_single_read, limit))
    with BoundedFileReader.from_fd(fd, policy=policy) as reader:
        streams = []
        for region, prefix in zip(structural.regions[::2], prefixes, strict=True):
            if region.clustered_size_bytes is None:
                raise ObjectRecoveryError("sa2-cluster-range-unavailable")
            streams.append(_stream(reader, prefix, region.file_offset + region.clustered_size_bytes,
                                   streams[0] if streams else None, **stream_options))
        return {"sa2": {"bytes_read": reader.bytes_read, "coverage": "private-verified-records-partial", "streams": streams}}


def evaluate(apk: Path, *, elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY) -> dict:
    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=_inspect)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", required=True, type=Path)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        report = evaluate(args.apk)
        _write_private_ledger(args.private_ledger, report)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (ObjectRecoveryError, sa0.SnapshotPrefixError) as exc:
        print(str(exc), file=sys.stderr)
    except OSError:
        print("sa2-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA2_PRIVATE_LEDGER=written")
        return 0
    return 1


def _write_private_ledger(path: Path, report: dict, *, byte_limit: int | None = None,
                          limit_reason: str = "sa3-ledger-budget") -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            if byte_limit is None:
                json.dump(report, output, ensure_ascii=True, separators=(",", ":"))
            else:
                written = 1
                for chunk in json.JSONEncoder(ensure_ascii=True, separators=(",", ":")).iterencode(report):
                    written += len(chunk)
                    if written > byte_limit:
                        raise ObjectRecoveryError(limit_reason)
                    output.write(chunk)
            output.write("\n")
    except (OSError, ValueError):
        path.unlink()
        raise


if __name__ == "__main__":
    raise SystemExit(main())
