"""Independent private SA-1 comparison using FL-5B coordinates and ZIP bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryFile


_APP = "lib/arm64-v8a/libapp.so"
_MAX_ELF = 128 << 20
_MAX_APK = 1 << 30
_MAX_LEDGER = 1 << 20


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("sa1-independent-comparison-mismatch")


def _ledger(path: Path) -> dict:
    with path.open("rb") as source:
        blob = source.read(_MAX_LEDGER + 1)
    _require(len(blob) <= _MAX_LEDGER)
    return json.loads(blob)


def _numbers(blob: bytes):
    """Decode Dart stream groups arithmetically, independently of the probe cursor."""
    position = 0

    def get(bias=128):
        nonlocal position
        value, factor = 0, 1
        for _ in range(5):
            if position == len(blob):
                break
            byte = blob[position]
            position += 1
            if byte >= 128:
                return value + (byte - bias) * factor
            value += byte * factor
            factor *= 128
        raise ValueError("sa1-independent-integer-invalid")

    return get, lambda: position


def _comparison(elf, region: dict, text: dict, image: dict, prefix: dict, table: dict, allocation: dict) -> None:
    def read(offset, size):
        _require(0 <= offset <= _MAX_ELF and 0 <= size <= _MAX_LEDGER and offset + size <= _MAX_ELF)
        elf.seek(offset)
        data = elf.read(size)
        _require(len(data) == size)
        return data

    start = region["file_offset"]
    magic, length, kind = struct.unpack("<Iqq", read(start, 20))
    _require((magic, length + 4, kind) == (0xDCDCF5F5, region["clustered_size_bytes"], 3))
    _require(read(start + 20, 32) == b"f956f595844a2f845a55707faaaa51e4")
    end = start + length + 4
    features, separator, _ = read(start + 52, min(204, end - (start + 52))).partition(b"\0")
    _require(bool(separator) and features.endswith(b"arm64 android compressed-pointers"))
    prefix_start = start + 53 + len(features)
    get, position = _numbers(read(prefix_start, min(end - prefix_start, _MAX_LEDGER)))
    base, objects, clusters, retained, relative = [get() for _ in range(5)]
    tag = get(192) % (1 << 32)
    keys = ("file_offset", "prefix_size_bytes", "declared_base_objects", "declared_objects", "declared_clusters",
            "declared_code_table_length", "code_table_data_image_offset", "first_cluster_cid",
            "first_cluster_canonical", "first_cluster_immutable")
    _require((prefix_start, position(), base, objects, clusters, retained, relative, tag // 4096,
              bool(tag & 2), bool(tag & 64)) == tuple(prefix[key] for key in keys))

    # The authorized comparison case has canonical String as the first cluster.
    _require(tag == (93 << 12) + 66)
    allocation_start = prefix_start + position()
    count = get()
    _require(0 < count <= min(65_536, objects - base))
    width_counts = [0, 0]
    string_bytes = 0
    for _ in range(count):
        encoded = get()
        width = encoded % 2
        width_counts[width] += 1
        string_bytes += (encoded // 2) * (width + 1)
    slots = None
    if region["role"] == "isolate-data":
        slots = get()
        _require(get() == 0)
        occupied = 2 + sum(get() + 1 for _ in range(count))
        _require(occupied <= slots)
    allocation_keys = ("allocation_file_offset", "allocation_size_bytes", "allocated_reference_count",
                       "first_reference_index", "last_reference_index", "one_byte_string_allocations",
                       "two_byte_string_allocations", "declared_string_storage_bytes", "canonical_table_slots")
    _require((allocation_start, prefix_start + position() - allocation_start, count, base + 1, base + count,
              *width_counts, string_bytes, slots) == tuple(allocation[key] for key in allocation_keys))

    data_image = start + ((length + 4 + 63) // 64) * 64
    _require(data_image == image["file_offset"])
    image_size, image_section = struct.unpack("<QQ", read(data_image, 16))
    _require(image_size == image["size_bytes"] and image_section == 0)
    container = data_image + relative
    tags, length_smi = struct.unpack("<QQ", read(container, 16))
    size = length_smi // 2
    object_size = ((16 + size + 15) // 16) * 16
    expected_size_tag = object_size // 16 if object_size < 256 else 0
    _require(tags >> 32 != 0 and tags % (1 << 32) == 94 * 4096 + expected_size_tag * 256 + 48)
    _require(relative >= 64 and relative % 16 == 0 and length_smi % 2 == 0
             and 16 <= size <= _MAX_LEDGER and relative + object_size <= image_size)
    payload_start = container + 16
    canonical, rows, first, padding = struct.unpack("<IIII", read(payload_start, 16))
    _require(0 < rows <= 65_536 and 16 + 8 * rows <= size and (rows - first, padding) == (retained, 0))
    text_start = text["file_offset"]
    text_image_size, section = struct.unpack("<QQ", read(text_start, 16))
    text_tag, text_size = struct.unpack("<QQ", read(text_start + section, 16))
    _require(section == 64 and ((128 + text_size + 15) // 16) * 16 == text_image_size == text["size_bytes"])
    text_units = (text_image_size - section) // 16
    _require(text_tag == 21 * 4096 + (text_units if text_units < 16 else 0) * 256 + 48 and text_size % 4 == 0)
    pc_rows = struct.iter_unpack("<II", read(payload_start + 16, rows * 8))
    previous = 127
    stack_maps = set()
    first_pc = None
    for pc, stack_map in pc_rows:
        _require(previous < pc <= 124 + text_size and pc % 4 == 0 and 16 + rows * 8 <= stack_map <= size - 4)
        first_pc = pc if first_pc is None else first_pc
        previous = pc
        stack_maps.add(stack_map)
    table_keys = ("container_file_offset", "container_size_bytes", "payload_file_offset", "payload_size_bytes",
                  "row_count", "first_retained_row", "first_pc_image_offset", "last_pc_image_offset",
                  "distinct_row_stack_maps", "canonical_stack_map_payload_offset", "text_payload_file_offset",
                  "text_payload_size_bytes")
    _require((container, object_size, payload_start, size, rows, first, first_pc, previous, len(stack_maps),
              canonical, text_start + 128, text_size) == tuple(table[key] for key in table_keys))


def compare(apk: Path, evaluated: dict, previous: dict, structural: dict, *, inspect=None) -> None:
    keys = ("apk_sha256", "abi", "identity", "profile", "probe_status", "compressed_pointers", "regions", "images")
    _require(all(evaluated[key] == previous[key] == structural[key] for key in keys))
    _require(evaluated["prefixes"] == previous["prefixes"] and evaluated["prefix_bytes_read"] == previous["prefix_bytes_read"])
    _require(evaluated["probe_status"] == "CANDIDATE_UNVERIFIED" and evaluated["compressed_pointers"] is True
             and structural["format_ids"] == {role: evaluated["snapshot_format_id"] for role in ("vm-data", "isolate-data")})
    result = evaluated["sa1"]
    _require(0 < result["bytes_read"] <= 4 << 20)
    with apk.open("rb") as handle:
        _require(0 < handle.seek(0, 2) <= _MAX_APK)
        handle.seek(0)
        # Same single open APK for digest and ZIP reads. Prior trust comes from
        # the private, previously accepted ledgers, not the experimental parser.
        digest = hashlib.sha256()
        remaining = _MAX_APK
        while chunk := handle.read(min(1 << 20, remaining + 1)):
            remaining -= len(chunk)
            _require(remaining >= 0)
            digest.update(chunk)
        _require(digest.hexdigest() == previous["apk_sha256"])
        handle.seek(0)
        with zipfile.ZipFile(handle) as archive, TemporaryFile() as elf:
            identity = previous["identity"]
            entries = archive.infolist()
            _require(0 <= identity["physical_index"] < len(entries) <= 100_000)
            info = entries[identity["physical_index"]]
            _require(info.orig_filename == _APP and sum(row.orig_filename == _APP for row in entries) == 1)
            _require((info.header_offset, info.CRC, info.file_size) ==
                     (identity["local_header_offset"], identity["crc32"], identity["uncompressed_size"]))
            _require(0 < info.file_size <= _MAX_ELF)
            elf_hash = hashlib.sha256()
            with archive.open(info) as entry:
                remaining = info.file_size
                while remaining:
                    chunk = entry.read(min(1 << 20, remaining))
                    _require(bool(chunk))
                    elf.write(chunk)
                    elf_hash.update(chunk)
                    remaining -= len(chunk)
                _require(not entry.read(1))
            _require(elf_hash.hexdigest() == structural["libapp_sha256"])
            for i in range(2):
                _comparison(elf, structural["regions"][2 * i], structural["images"][2 * i + 1],
                            structural["images"][2 * i], previous["prefixes"][i], result["instruction_tables"][i],
                            result["first_allocations"][i])
            if inspect is not None:
                inspect(elf)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apk", "sa1", "sa0", "fl5b"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        compare(args.apk, _ledger(args.sa1), _ledger(args.sa0), _ledger(args.fl5b))
    except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error, zipfile.BadZipFile):
        print("SA1_INDEPENDENT_COMPARISON=failed", file=sys.stderr)
        return 1
    print("SA1_INDEPENDENT_COMPARISON=matched tables=2 allocations=2")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
