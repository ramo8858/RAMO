"""Private evaluator for Dart 3.6 ARM64 instruction tables and first allocations."""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import replace
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot import DartAotImage, _INSTRUCTIONS_SECTION_HEADER_BYTES
from ramo.native.flutter_aot_compat import DartAotProbeResult, _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, MIB, ElfParserPolicy
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0


_READ_LIMIT = 4 * MIB
_TABLE_PAYLOAD_LIMIT = 1 * MIB
_TABLE_ROW_LIMIT = 65_536
_ALLOCATION_COUNT_LIMIT = 65_536
_ALLOCATION_READ_LIMIT = 768 * 1024
_STACK_MAP_COUNT_LIMIT = 65_537
_COMPRESSED_SMI_MAX = (1 << 30) - 1
_OBJECT_ALIGNMENT = 16
_IMAGE_HEADER_BYTES = 64
_NONCANONICAL_READ_ONLY_TAG = 0x30
_STRING_CID = 93
_ONE_BYTE_STRING_CID = 94
_INSTRUCTIONS_SECTION_CID = 21
_PRODUCT_HASH_FIRST_KEY = 2
_OBJECT_HEADER = struct.Struct("<QQ")
_TABLE_HEADER = struct.Struct("<IIII")
_TABLE_ROW = struct.Struct("<II")
_UINT32 = struct.Struct("<I")


class SnapshotMetadataError(ValueError):
    """A sanitized SA-1 validation failure."""


def _check_object_tag(tag: int, cid: int, rounded_size: int, *, string_hash: bool) -> None:
    size_units = rounded_size // _OBJECT_ALIGNMENT
    size_tag = size_units if size_units < 16 else 0
    expected = (cid << sa0._CLASS_ID_SHIFT) | (size_tag << 8) | _NONCANONICAL_READ_ONLY_TAG
    if (tag & sa0._UINT32_MAX) != expected or bool(tag >> 32) != string_hash:
        raise SnapshotMetadataError("sa1-image-object-tag-invalid")


def _text_payload(reader: BoundedFileReader, image: DartAotImage) -> tuple[int, int]:
    section = image.instructions_section_offset
    tag, size = _OBJECT_HEADER.unpack(reader.read_exact(image.file_offset + section, _OBJECT_HEADER.size))
    start = section + _INSTRUCTIONS_SECTION_HEADER_BYTES
    rounded_end = (start + size + _OBJECT_ALIGNMENT - 1) & -_OBJECT_ALIGNMENT
    if section != _IMAGE_HEADER_BYTES or size % 4 or rounded_end != image.size_bytes:
        raise SnapshotMetadataError("sa1-instructions-payload-invalid")
    _check_object_tag(tag, _INSTRUCTIONS_SECTION_CID, rounded_end - section, string_hash=False)
    return start, start + size


def _validate_stack_map_frames(payload: bytes, rows_end: int, referenced: set[int], canonical: int) -> int:
    """Verify contiguous frame headers and reference boundaries; leave maps opaque."""
    count = 0
    offset = rows_end
    while offset < len(payload):
        if count >= _STACK_MAP_COUNT_LIMIT:
            raise SnapshotMetadataError("sa1-stack-map-count-limit")
        if offset > len(payload) - _UINT32.size:
            raise SnapshotMetadataError("sa1-stack-map-frame-invalid")
        flags_size, = _UINT32.unpack_from(payload, offset)
        frame_end = offset + _UINT32.size + (flags_size >> 2)
        if frame_end > len(payload) or (canonical == offset and frame_end != len(payload)):
            raise SnapshotMetadataError("sa1-stack-map-frame-invalid")
        if offset == canonical and flags_size & 3 != 1:
            raise SnapshotMetadataError("sa1-stack-map-frame-invalid")
        if offset not in referenced:
            raise SnapshotMetadataError("sa1-stack-map-reference-invalid")
        referenced.remove(offset)
        offset = frame_end
        count += 1
    if referenced:
        raise SnapshotMetadataError("sa1-stack-map-reference-invalid")
    return count


def _instruction_table(reader: BoundedFileReader, prefix: sa0._ClusterPrefix,
                       data: DartAotImage, text: DartAotImage, *, pcs: list[int] | None = None) -> dict:
    text_start, text_end = _text_payload(reader, text)
    length, relative = prefix.declared_code_table_length, prefix.code_table_data_image_offset
    result = {"role": prefix.role, "declared_code_table_length": length, "row_count": 0,
              "text_payload_file_offset": text.file_offset + text_start,
              "text_payload_size_bytes": text_end - text_start}
    if relative == 0 and length == 0:
        return {**result, "status": "absent"}
    # The writer may emit table rows for discarded Code objects. The stream
    # length counts only the retained suffix, and may be zero.
    if relative < _IMAGE_HEADER_BYTES or relative % _OBJECT_ALIGNMENT or relative > data.size_bytes - _OBJECT_HEADER.size:
        raise SnapshotMetadataError("sa1-table-container-offset-invalid")
    file_offset = data.file_offset + relative
    tag, smi_length = _OBJECT_HEADER.unpack(reader.read_exact(file_offset, _OBJECT_HEADER.size))
    payload_size = smi_length >> 1
    if smi_length & 1 or payload_size > _COMPRESSED_SMI_MAX or payload_size < _TABLE_HEADER.size:
        raise SnapshotMetadataError("sa1-table-smi-length-invalid")
    if payload_size > _TABLE_PAYLOAD_LIMIT:
        raise SnapshotMetadataError("sa1-table-payload-limit")
    rounded = (_OBJECT_HEADER.size + payload_size + _OBJECT_ALIGNMENT - 1) & -_OBJECT_ALIGNMENT
    if rounded > data.size_bytes - relative:
        raise SnapshotMetadataError("sa1-table-container-truncated")
    _check_object_tag(tag, _ONE_BYTE_STRING_CID, rounded, string_hash=True)
    payload_offset = file_offset + _OBJECT_HEADER.size
    payload = reader.read_exact(payload_offset, payload_size)
    canonical, rows, first_retained, padding = _TABLE_HEADER.unpack_from(payload)
    if rows > _TABLE_ROW_LIMIT:
        raise SnapshotMetadataError("sa1-table-row-limit")
    rows_end = _TABLE_HEADER.size + _TABLE_ROW.size * rows
    # With no retained Code objects the writer leaves first_entry_with_code at zero.
    expected_retained = rows - first_retained if length else 0
    if (not rows or padding or first_retained >= rows or (not length and first_retained)
            or expected_retained != length or rows_end > payload_size):
        raise SnapshotMetadataError("sa1-table-header-inconsistent")
    if canonical and not rows_end <= canonical <= payload_size - _UINT32.size:
        raise SnapshotMetadataError("sa1-stack-map-reference-invalid")

    first_pc = previous_pc = None
    map_offsets: set[int] = set()
    for offset in range(_TABLE_HEADER.size, rows_end, _TABLE_ROW.size):
        pc, stack_map = _TABLE_ROW.unpack_from(payload, offset)
        if not text_start <= pc <= text_end - 4 or pc % 4 or (previous_pc is not None and pc <= previous_pc):
            raise SnapshotMetadataError("sa1-table-pc-invalid")
        if not rows_end <= stack_map <= payload_size - _UINT32.size or stack_map == canonical:
            raise SnapshotMetadataError("sa1-stack-map-reference-invalid")
        if first_pc is None:
            first_pc = pc
        previous_pc = pc
        if pcs is not None:
            pcs.append(pc)
        map_offsets.add(stack_map)

    unique_maps = len(map_offsets)
    if canonical:
        # Include the canonical offset in the boundary check, but keep it out
        # of the count of distinct maps referenced by ordinary rows.
        map_offsets.add(canonical)
    frames = _validate_stack_map_frames(payload, rows_end, map_offsets, canonical)
    return {**result, "status": "decoded", "container_file_offset": file_offset,
            "container_size_bytes": rounded, "payload_file_offset": payload_offset,
            "payload_size_bytes": payload_size, "row_count": rows,
            "first_retained_row": first_retained if length else None,
            "first_pc_image_offset": first_pc, "last_pc_image_offset": previous_pc,
            "distinct_row_stack_maps": unique_maps, "stack_map_frames": frames,
            "canonical_stack_map_payload_offset": canonical}


def _first_allocation(reader: BoundedFileReader, prefix: sa0._ClusterPrefix, clustered_end: int) -> dict:
    result = {"role": prefix.role, "cid": prefix.first_cluster_cid}
    if prefix.first_cluster_cid is None:
        return {**result, "status": "absent"}
    if (prefix.first_cluster_cid != _STRING_CID or prefix.first_cluster_canonical is not True
            or prefix.first_cluster_immutable is not True):
        return {**result, "status": "unsupported-first-cluster"}

    start = prefix.file_offset + prefix.prefix_size_bytes
    end = min(clustered_end, start + _ALLOCATION_READ_LIMIT)
    cursor = sa0._PrefixCursor(reader, start, end)
    count = cursor.read_integer()
    if count > _ALLOCATION_COUNT_LIMIT:
        raise SnapshotMetadataError("sa1-allocation-count-limit")
    if not 0 < count <= prefix.declared_objects - prefix.declared_base_objects or count > end - cursor.offset:
        raise SnapshotMetadataError("sa1-allocation-count-invalid")
    one_byte = two_byte = storage_bytes = 0
    for _ in range(count):
        encoded = cursor.read_integer()
        length, width_bit = divmod(encoded, 2)
        if length > _COMPRESSED_SMI_MAX // 2:
            raise SnapshotMetadataError("sa1-string-length-invalid")
        one_byte += 1 - width_bit
        two_byte += width_bit
        storage_bytes += length * (1 + width_bit)
    # The writer constructs the canonical set trailer for the isolate root.
    table_slots = None
    if prefix.role == "isolate-data":
        table_slots = cursor.read_integer()
        first_element = cursor.read_integer()
        capacity = table_slots - _PRODUCT_HASH_FIRST_KEY
        if (first_element != 0 or not count < capacity <= _COMPRESSED_SMI_MAX
                or capacity & (capacity - 1) or count > end - cursor.offset):
            raise SnapshotMetadataError("sa1-canonical-layout-invalid")
        occupied = 0
        for _ in range(count):
            occupied += cursor.read_integer() + 1
            if occupied > capacity:
                raise SnapshotMetadataError("sa1-canonical-gap-invalid")
    if storage_bytes + count > clustered_end - cursor.offset:
        raise SnapshotMetadataError("sa1-string-fill-extent-invalid")

    first_ref = prefix.declared_base_objects + 1
    return {**result, "status": "decoded", "allocation_file_offset": start,
            "allocation_size_bytes": cursor.offset - start, "allocated_reference_count": count,
            "first_reference_index": first_ref, "last_reference_index": first_ref + count - 1,
            "one_byte_string_allocations": one_byte, "two_byte_string_allocations": two_byte,
            "declared_string_storage_bytes": storage_bytes, "canonical_table_slots": table_slots}


def _inspect(fd: int, structural: DartAotProbeResult, prefixes: tuple[sa0._ClusterPrefix, ...],
             elf_policy: ElfParserPolicy, used: int) -> dict:
    vm, isolate = prefixes
    if vm.declared_objects != isolate.declared_base_objects:
        raise SnapshotMetadataError("sa1-base-reference-count-mismatch")
    limit = min(_READ_LIMIT, elf_policy.max_total_read_bytes - used)
    if limit <= 0:
        raise SnapshotMetadataError("sa1-read-budget")
    policy = replace(elf_policy, max_total_read_bytes=limit,
                     max_single_read=min(elf_policy.max_single_read, limit))
    tables, allocations = [], []
    with BoundedFileReader.from_fd(fd, policy=policy) as reader:
        for index, prefix in enumerate(prefixes):
            data, text = structural.images[2 * index:2 * index + 2]
            region = structural.regions[2 * index]
            clustered_size = region.clustered_size_bytes
            if clustered_size is None:
                raise SnapshotMetadataError("sa1-cluster-range-unavailable")
            tables.append(_instruction_table(reader, prefix, data, text))
            allocations.append(_first_allocation(reader, prefix, region.file_offset + clustered_size))
        return {"sa1": {"coverage": "instruction-table-and-first-allocation-only", "bytes_read": reader.bytes_read,
                        "instruction_tables": tables, "first_allocations": allocations}}


def evaluate(apk: Path, *, elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY) -> dict:
    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=_inspect)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="Authorized APK in private Kali storage")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        result = evaluate(args.apk)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (SnapshotMetadataError, sa0.SnapshotPrefixError) as exc:
        print(str(exc), file=sys.stderr)
    except OSError:
        print("sa1-io-or-cleanup-failed", file=sys.stderr)
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
