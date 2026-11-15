"""Private byte-witness comparison for SA-2, independent of its stream decoder."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zipfile
from pathlib import Path

from ramo.tests import compare_dart_snapshot_sa1 as baseline


_LEDGER_LIMIT = 256 << 20


def _encoded_unsigned(value: int) -> bytes:
    baseline._require(0 <= value < (1 << 32))
    groups = max(1, (value.bit_length() + 6) // 7)
    encoded = bytearray((value // (128 ** i)) % 128 for i in range(groups))
    encoded[-1] += 128
    return bytes(encoded)


def _encoded_reference(value: int) -> bytes:
    baseline._require(0 < value < (1 << 28))
    groups = (value.bit_length() + 6) // 7
    encoded = bytearray((value // (128 ** i)) % 128 for i in reversed(range(groups)))
    encoded[-1] += 128
    return bytes(encoded)


def _signed(value: int) -> bytes:
    groups = []
    while not -64 <= value <= 63:
        value, low = divmod(value, 128)
        groups.append(low)
    return bytes([*groups, value + 192])


def _verify_records(elf, current: dict, sa1: dict, *, key: str = "sa2") -> None:
    recovery = current[key]
    streams = recovery["streams"]
    baseline._require(0 < recovery["bytes_read"] <= 16 << 20 and len(streams) == 2)
    known = {stream["role"]: {record["reference_id"] for record in stream["records"]} for stream in streams}
    checked_strings = 0
    for index, stream in enumerate(streams):
        previous = sa1["sa1"]["first_allocations"][index]
        region = current["regions"][2 * index]
        end = region["file_offset"] + region["clustered_size_bytes"]
        spans = stream["allocation_spans"]
        base, slots = stream["base_slots"], stream["declared_slots"]
        prefix = current["prefixes"][index]
        baseline._require((base, slots) == (prefix["declared_base_objects"], prefix["declared_objects"]))
        first_tag_size = len(_signed(93 * 4096 + 66))
        next_ref, next_offset = base + 1, prefix["file_offset"] + prefix["prefix_size_bytes"] - first_tag_size
        for span in spans:
            cid = span["cid"]
            flags = int(span["canonical"]) * 2 + int(span["immutable"]) * 64
            tag = _signed(((cid * 4096 + flags + (1 << 31)) % (1 << 32)) - (1 << 31))
            baseline._require(span["file_offset"] == next_offset and span["first_reference_id"] == next_ref)
            next_offset += span["size_bytes"]
            next_ref += span["reference_count"]
            baseline._require(0 <= next_offset <= end and next_ref <= slots + 1 and span["size_bytes"] >= len(tag))
            elf.seek(span["file_offset"])
            baseline._require(elf.read(len(tag)) == tag)
        first = spans[0]
        baseline._require(first["cid"] == 93 and first["reference_count"] == previous["allocated_reference_count"])
        baseline._require(first["first_reference_id"] == previous["first_reference_index"])
        baseline._require(first["file_offset"] + first["size_bytes"] ==
                          previous["allocation_file_offset"] + previous["allocation_size_bytes"])
        fill = stream["fill_file_offset"]
        if fill is None:
            baseline._require(not stream["records"] and stream["status"] == "allocation-partial")
            baseline._require(stream["blocker"]["file_offset"] == next_offset)
            continue
        baseline._require(fill == spans[-1]["file_offset"] + spans[-1]["size_bytes"])
        baseline._require(sum(span["reference_count"] for span in spans) + stream["base_slots"] == stream["declared_slots"])
        cursor = fill
        allocation_cursor = 0
        resolved = unresolved = string_bytes = 0
        expected_ids = ((span, slot) for span in spans
                        for slot in range(span["first_reference_id"], span["first_reference_id"] + span["reference_count"]))
        for record in stream["records"]:
            ref_id = record["reference_id"]
            span, expected_id = next(expected_ids, ({}, None))
            cid = record["cluster_cid"]
            baseline._require(cid == span.get("cid") and ref_id == expected_id and record["role"] == stream["role"])
            if cid == 61:
                baseline._require(record["fill_offset"] is None and record["fill_size_bytes"] == 0)
            else:
                minimum = 0 if key == "sa3_objects" and record["object_type"] == "Instance" else 1
                baseline._require(record["fill_offset"] == cursor and record["fill_size_bytes"] >= minimum)
            edge_end = cursor
            cursor += record["fill_size_bytes"]
            baseline._require(cursor <= end)
            if cid == 93:
                if ref_id == span["first_reference_id"]:
                    flags = int(span["canonical"]) * 2 + int(span["immutable"]) * 64
                    count_offset = span["file_offset"] + len(_signed((cid << 12) + flags))
                    count = _encoded_unsigned(span["reference_count"])
                    elf.seek(count_offset)
                    baseline._require(elf.read(len(count)) == count)
                    allocation_cursor = count_offset + len(count)
                baseline._require(record["object_type"] in {"OneByteString", "TwoByteString"})
                wide = record["object_type"] == "TwoByteString"
                raw = record["value"].encode("utf-16-le", "surrogatepass") if wide else record["value"].encode("latin-1")
                string_bytes += len(raw)
                baseline._require(string_bytes <= 4 << 20 and len(raw) == record["payload_size_bytes"])
                length = _encoded_unsigned((len(raw) // (1 + wide)) * 2 + wide)
                allocation_offset, fill_offset = record["allocation_offset"], record["fill_offset"]
                baseline._require(allocation_offset == allocation_cursor and fill_offset + len(length) + len(raw) == cursor)
                allocation_cursor += len(length)
                baseline._require(allocation_cursor <= span["file_offset"] + span["size_bytes"])
                elf.seek(allocation_offset)
                baseline._require(elf.read(len(length)) == length)
                elf.seek(fill_offset)
                baseline._require(record["payload_offset"] == fill_offset + len(length))
                baseline._require(elf.read(len(length) + len(raw)) == length + raw)
                baseline._require(hashlib.sha256(raw).hexdigest() == record["payload_sha256"])
                if previous["first_reference_index"] <= ref_id <= previous["last_reference_index"]:
                    checked_strings += 1
            for edge in record["references"]:
                target_id = edge["reference_id"]
                target_role = "vm-data" if target_id <= stream["base_slots"] else stream["role"]
                raw = _encoded_reference(target_id)
                offset = edge["file_offset"]
                baseline._require(edge_end <= offset and offset + len(raw) <= cursor)
                edge_end = offset + len(raw)
                baseline._require(target_role == edge["target_role"] and 0 < target_id <= stream["declared_slots"])
                elf.seek(offset)
                baseline._require(elf.read(len(raw)) == raw)
                if target_id in known[target_role]:
                    baseline._require(edge["status"] == "resolved" and "reason" not in edge)
                    resolved += 1
                else:
                    base_slots = streams[0]["base_slots"]
                    reason = "runtime-base-slot" if target_id <= base_slots else "target-fill-unread"
                    baseline._require(edge["status"] == "unresolved" and edge["reason"] == reason)
                    unresolved += 1
        baseline._require((resolved, unresolved, string_bytes) ==
                          (stream["resolved_reference_count"], stream["unresolved_reference_count"], stream["string_bytes"]))
        baseline._require(cursor == stream["fill_end_file_offset"])
        next_id = next(expected_ids, None)
        if stream["blocker"] is None:
            baseline._require(next_id is None)
        else:
            baseline._require(next_id is not None and stream["blocker"]["cid"] == next_id[0]["cid"]
                              and stream["blocker"]["file_offset"] == cursor)
    baseline._require(checked_strings > 0)


def compare(apk: Path, evaluated: dict, sa1: dict, sa0: dict, fl5b: dict) -> None:
    keys = ("identity", "apk_sha256", "abi", "profile", "images", "regions", "prefixes", "probe_status", "compressed_pointers")
    baseline._require(all(evaluated[key] == sa1[key] for key in keys))
    baseline.compare(apk, sa1, sa0, fl5b, inspect=lambda elf: _verify_records(elf, evaluated, sa1))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apk", "sa2", "sa1", "sa0", "fl5b"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        with args.sa2.open("rb") as ledger:
            data = ledger.read(_LEDGER_LIMIT + 1)
        baseline._require(len(data) <= _LEDGER_LIMIT)
        compare(args.apk, json.loads(data), *(baseline._ledger(path) for path in (args.sa1, args.sa0, args.fl5b)))
    except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error, zipfile.BadZipFile):
        print("SA2_INDEPENDENT_COMPARISON=failed", file=sys.stderr)
        return 1
    print("SA2_INDEPENDENT_COMPARISON=matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
