"""Independent byte and coordinate checks against the original APK and SA-2 ledger."""

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from ramo.tests import compare_dart_snapshot_sa1 as sa1, compare_dart_snapshot_sa2 as sa2


_require = sa1._require
_IDENTITY = ("identity", "apk_sha256", "abi", "profile", "images", "regions", "prefixes",
             "probe_status", "compressed_pointers")
_OWNER_FIELDS = {
    5: ("name", "functions", "functions_hash_table", "fields", "offset_in_words_to_field",
        "interfaces", "script", "library", "type_parameters", "super_type", "constants",
        "declaration_type", "invocation_dispatcher_cache"),
    6: ("wrapped_class", "script"),
    13: ("name", "url", "private_key", "dictionary", "metadata", "toplevel_class",
         "used_scripts", "loading_unit", "imports", "exports"),
}


def _read(elf, offset, size):
    _require(0 <= offset and 0 <= size <= 1 << 20 and offset + size <= sa1._MAX_ELF)
    elf.seek(offset)
    data = elf.read(size)
    _require(len(data) == size)
    return data


def _old_records_match(previous, current):
    for old, new in zip(previous["streams"], current["streams"], strict=True):
        _require(old["role"] == new["role"] and old["allocation_spans"] == new["allocation_spans"])
        _require(old["fill_file_offset"] == new["fill_file_offset"] and len(old["records"]) <= len(new["records"]))
        for a, b in zip(old["records"], new["records"]):
            _require(all(b.get(key) == value for key, value in a.items() if key != "references"))
            _require(len(a["references"]) == len(b["references"]))
            for edge, replacement in zip(a["references"], b["references"], strict=True):
                keys = ("field", "file_offset", "reference_id", "target_role")
                _require(all(edge[key] == replacement[key] for key in keys))


def _references(elf, record, fields, offset):
    for edge, field in zip(record["references"], fields, strict=True):
        encoded = sa2._encoded_reference(edge["reference_id"])
        _require(edge["field"] == field and edge["file_offset"] == offset and _read(elf, offset, len(encoded)) == encoded)
        offset += len(encoded)
    return offset


def _target(record, field, records):
    if record:
        matches = [edge for edge in record["references"] if edge["field"] == field]
        _require(len(matches) <= 1)
        if matches:
            edge, = matches
            return records[edge["target_role"]].get(edge["reference_id"])
    return None


def _name(record, field, records):
    target = _target(record, field, records)
    return ({"role": target["role"], "reference_id": target["reference_id"]}
            if target and target["cluster_cid"] == 93 else None)


def _exec_segment(elf, image):
    header = _read(elf, 0, 64)
    _require(header[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", header, 18)[0] == 183)
    start, = struct.unpack_from("<Q", header, 32)
    size, count = struct.unpack_from("<HH", header, 54)
    _require(size == 56 and 0 < count <= 4096)
    claims = []
    offset, address, extent = (image[key] for key in ("file_offset", "virtual_address", "size_bytes"))
    for kind, flags, p_offset, vaddr, _, filesz, memsz, _ in struct.iter_unpack("<IIQQQQQQ", _read(elf, start, size * count)):
        if kind == 1 and ((p_offset < offset + extent and offset < p_offset + filesz)
                          or (vaddr < address + extent and address < vaddr + memsz)):
            claims.append(flags & 7 == 5 and 0 <= filesz <= memsz
                          and 0 <= offset - p_offset == address - vaddr <= filesz - extent)
    _require(claims == [True])


def _pool_witness(elf, stream, pools, records):
    expected = (r for r in stream["records"] if r["cluster_cid"] == 23)
    for raw_pool, pool in zip(expected, pools, strict=True):
        entries = pool["entries"]
        length = sa2._encoded_unsigned(len(entries))
        offset = raw_pool["fill_offset"]
        _require(pool["reference_id"] == raw_pool["reference_id"] and len(entries) == len(raw_pool["pool_entries"]))
        _require(_read(elf, offset, len(length)) == _read(elf, raw_pool["allocation_offset"], len(length)) == length)
        offset += len(length)
        edges = iter(raw_pool["references"])
        for slot, (raw, entry) in enumerate(zip(raw_pool["pool_entries"], entries, strict=True)):
            flags = _read(elf, offset, 1)[0]
            kind, behavior = flags % 16, flags // 32
            _require(kind <= 2 and behavior in (0, 2, 3, 4))
            expected_fields = {"slot": slot, "file_offset": offset, "flags": flags,
                               "kind": ("immediate", "tagged-object", "native-function")[kind],
                               "behavior": {0: "serialized", 2: "bootstrap-native", 3: "switchable-call-miss", 4: "zero"}[behavior]}
            offset += 1
            if behavior == 0 and kind == 0:
                expected_fields["value"] = raw["value"]
                encoded = sa2._signed(raw["value"])
                _require(_read(elf, offset, len(encoded)) == encoded)
                offset += len(encoded)
            if behavior == 0 and kind == 1:
                edge = next(edges, None)
                _require(edge is not None and edge["field"] == slot and edge["file_offset"] == offset)
                offset += len(sa2._encoded_reference(edge["reference_id"]))
                target = records[edge["target_role"]].get(edge["reference_id"])
                expected_fields.update(reference=edge, target_type=target["object_type"] if target else None)
            if behavior == 0 and kind == 2:
                expected_fields["behavior"] = "lazy-native-link"
            _require(entry == expected_fields and raw == {
                k: v for k, v in expected_fields.items() if k not in ("reference", "target_type")})
        _require(next(edges, None) is None and offset == raw_pool["fill_offset"] + raw_pool["fill_size_bytes"])


def _witness(elf, row, index, pcs, table, image, code, attributed, backend):
    pc = pcs[index]
    limit = (pcs[index + 1] if index + 1 < len(pcs) else
             table["text_payload_file_offset"] + table["text_payload_size_bytes"] - image["file_offset"])
    _require(row["table_row"] == index and row["upper_bound_bytes"] == limit - pc
             and row["image_offset"] == pc and row["file_offset"] == image["file_offset"] + pc
             and row["virtual_address"] == image["virtual_address"] + pc
             and row["attributed_functions"] == attributed
             and row["code_reference_id"] == (code["reference_id"] if code else None))
    offsets = {"entry": 0}
    if code:
        info = code["instruction_payload_info"]
        delta = info // 2
        offsets = ({"entry": 24, "unchecked": delta + 24, "monomorphic": 8, "monomorphic_unchecked": delta + 8}
                   if info % 2 else {"entry": 0, "unchecked": delta})
    _require(set(offsets) == set(row["entry_points"]))
    for name, relative in offsets.items():
        coord = row["entry_points"][name]
        _require(relative % 4 == 0 and 0 <= relative < limit - pc)
        _require(coord == {k: row[k] + relative for k in ("image_offset", "file_offset", "virtual_address")})
    instructions = row["instructions"]
    _require(len(instructions) * 4 <= min(512, limit - pc))
    payload = _read(elf, row["file_offset"], len(instructions) * 4)
    for position, item in enumerate(instructions):
        chunk = bytes.fromhex(item["bytes"])
        _require(len(chunk) == 4 and chunk == payload[position * 4:position * 4 + 4])
        if backend == "arm64-witness-only":
            _require(item["status"] == "witness-only" and item["detail"] is None)
        else:
            _require(item["status"] in ("decoded", "unknown") and (item["status"] == "decoded") == (item["detail"] is not None))
        bits = int.from_bytes(chunk, "little")
        if bits >> 26 in (5, 37):  # Separate check of representative B and BL targets.
            displacement = (bits & 0x3FFFFFF) * 4
            if displacement >= 1 << 27:
                displacement -= 1 << 28
            target = row["virtual_address"] + position * 4 + displacement
            _require(item["witness"] == {"kind": "direct-call" if bits >> 26 == 37 else "direct-branch", "target": target})
            if item["status"] == "decoded":
                detail = item["detail"]
                _require(detail["mnemonic"] == ("bl" if bits >> 26 == 37 else "b"))
                _require(detail["operands"] == [{"type": "immediate", "value": target}])
    return len(instructions), sum(item["status"] == "decoded" for item in instructions)


def _compare_mappings(elf, evaluated, previous_sa1):
    streams = evaluated["sa3_objects"]["streams"]
    records = {stream["role"]: {r["reference_id"]: r for r in stream["records"]} for stream in streams}
    analysis = evaluated["sa3"]
    _require(len(analysis["streams"]) == 2 and analysis["coverage"] == "partial")
    backend = analysis["backend"]
    _require(backend in ("capstone-5.0.6", "arm64-witness-only"))
    total = decoded = 0
    associations = Counter()
    for i, (stream, result) in enumerate(zip(streams, analysis["streams"], strict=True)):
        role = stream["role"]
        _require(role == result["role"])
        for record in stream["records"]:
            cid = record["cluster_cid"]
            if cid == 57:
                offset = _references(elf, record, ("instantiator_type_arguments", "function_type_arguments",
                                                  "delayed_type_arguments", "function", "context", "hash"),
                                     record["fill_offset"])
                _require(offset == record["fill_offset"] + record["fill_size_bytes"])
            elif cid in _OWNER_FIELDS:
                _references(elf, record, _OWNER_FIELDS[cid], record["fill_offset"])
        _pool_witness(elf, stream, result["pools"], records)
        table = previous_sa1["sa1"]["instruction_tables"][i]
        _require(result["table"] == table)
        rows = table["row_count"]
        retained = table["declared_code_table_length"]
        pcs = ([pair[0] for pair in struct.iter_unpack("<II", _read(elf, table["payload_file_offset"] + 16, 8 * rows))]
               if rows else [])
        expected_functions = [r for r in stream["records"] if r["cluster_cid"] == 7]
        codes = [r for r in stream["records"] if r["cluster_cid"] == 18]
        used_rows = {}
        for record, function in zip(expected_functions, result["functions"], strict=True):
            ref = record["reference_id"]
            index = record["serialized_code_index"]
            _require(function["reference_id"] == ref and function["serialized_code_index"] == index)
            last = _references(elf, record, ("name", "owner", "signature", "data"), record["fill_offset"])
            raw = sa2._encoded_unsigned(index) + sa2._signed(((record["kind_tag"] + (1 << 31)) % (1 << 32)) - (1 << 31))
            _require(_read(elf, last, len(raw)) == raw and last + len(raw) == record["fill_offset"] + record["fill_size_bytes"])
            _require(function["name"] == _name(record, "name", records) and function["owner"] == record["references"][1])
            owner = _target(record, "owner", records)
            if owner and owner["cluster_cid"] == 6:
                owner = _target(owner, "wrapped_class", records)
            cls = owner if owner and owner["cluster_cid"] == 5 else None
            lib = _target(cls, "library", records)
            if lib and lib["cluster_cid"] != 13:
                lib = None
            _require(function["owner_class_name"] == _name(cls, "name", records)
                     and function["library_name"] == _name(lib, "name", records)
                     and function["library_url"] == _name(lib, "url", records))
            kind = record["kind_tag"] % 32
            name = function["name"]
            _require(function["function_kind"] == kind and function["closure"] == (kind in (1, 2)))
            _require(function["anonymous_closure"] == bool(kind == 1 and name and
                     records[name["role"]][name["reference_id"]]["value"] == "<anonymous closure>"))
            expected_row = index - 1 if 0 < index <= rows else None
            code = None
            owner_edge = None
            if index == 0:
                association = "lazy-compile-stub"
            elif index > rows:
                offset = retained + index - rows - 1
                code = codes[offset] if rows and offset < len(codes) else None
                association = "deferred-code" if code else "invalid-code-index"
            elif index <= rows - retained:
                association = "discarded-code"
            else:
                code = codes[index - 1 - (rows - retained)]
                content = sa2._encoded_unsigned(code["instruction_payload_info"])
                start = code["fill_offset"]
                _require(not code["deferred"] and _read(elf, start, len(content)) == content)
                last = _references(elf, code, ("owner", "exception_handlers", "pc_descriptors", "catch_entry",
                                               "inlined_id_to_function", "code_source_map"), start + len(content))
                _require(last == start + code["fill_size_bytes"])
                owner_edge = code["references"][0]
                actual = _target(code, "owner", records)
                if not actual or actual["cluster_cid"] != 7:
                    association = "code-owner-unverified"
                elif actual["role"] != role or actual["serialized_code_index"] != index:
                    association = "code-owner-conflict"
                else:
                    association = "retained-owned" if actual["reference_id"] == ref else "retained-shared"
            if expected_row is not None:
                _, attributed = used_rows.setdefault(expected_row, (code, []))
                if association in ("retained-owned", "retained-shared"):
                    attributed.append(ref)
            _require(function["association"] == association and function["table_row"] == expected_row
                     and function["code_reference_id"] == (code["reference_id"] if code else None)
                     and function["code_owner"] == owner_edge)
            associations[association] += 1
        image = evaluated["images"][2 * i + 1]
        _exec_segment(elf, image)
        for row, index in zip(result["ranges"], sorted(used_rows), strict=True):
            code, attributed = used_rows[index]
            count, successful = _witness(elf, row, index, pcs, table, image, code, attributed, backend)
            total += count
            decoded += successful
    _require(0 < total <= 65_536 and total == analysis["attempted_instructions"]
             and 4 * total == analysis["executable_bytes_read"]
             and decoded == analysis["decoded_instructions"]
             and sum(associations[key] for key in ("retained-owned", "retained-shared")) > 0)


def compare(apk: Path, evaluated: dict, previous_sa2: dict, previous_sa1: dict, sa0: dict, fl5b: dict, *,
            inspect=None):
    _require(all(evaluated[key] == previous_sa2[key] == previous_sa1[key] for key in _IDENTITY))

    def verify(elf):
        sa2._verify_records(elf, previous_sa2, previous_sa1)
        sa2._verify_records(elf, evaluated, previous_sa1, key="sa3_objects")
        _old_records_match(previous_sa2["sa2"], evaluated["sa3_objects"])
        _compare_mappings(elf, evaluated, previous_sa1)
        if inspect is not None:
            inspect(elf)

    sa1.compare(apk, previous_sa1, sa0, fl5b, inspect=verify)


def _large_ledger(path):
    with path.open("rb") as source:
        data = source.read((256 << 20) + 1)
    _require(len(data) <= 256 << 20)
    return json.loads(data)


def _objdump_check(executable, analysis):
    _require(executable.is_absolute() and executable.is_file() and analysis["backend"] == "capstone-5.0.6")
    samples = {}
    for stream in analysis["streams"]:
        for row in stream["ranges"]:
            for ordinal, instruction in enumerate(row["instructions"]):
                witness = instruction["witness"]
                if (instruction["status"] == "decoded" and witness["kind"] in ("direct-branch", "direct-call")
                        and 0 <= witness["target"] < 1 << 64):
                    address = row["virtual_address"] + ordinal * 4
                    group = samples.setdefault(witness["kind"], [])
                    if len(group) < 8:
                        group.append((address, instruction))
    selected = [entry for group in samples.values() for entry in group]
    _require(bool(selected))
    with TemporaryDirectory() as work:
        sample = Path(work) / "word.bin"
        for address, instruction in selected:
            sample.write_bytes(bytes.fromhex(instruction["bytes"]))
            result = subprocess.run(
                [str(executable), "-D", "-b", "binary", "-m", "aarch64",
                 f"--adjust-vma={address:#x}", str(sample)],
                capture_output=True, check=True, timeout=5, env={"LC_ALL": "C"},
            )
            match = re.search(rb"^\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+(bl|b)\s+(?:0x)?([0-9a-f]+)\b",
                              result.stdout, re.MULTILINE)
            _require(match is not None and int(match[1], 16) == address
                     and match[2].decode() == instruction["detail"]["mnemonic"]
                     and int(match[3], 16) == instruction["witness"]["target"])
    return len(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apk", "sa3", "sa2", "sa1", "sa0", "fl5b"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--approved-objdump", type=Path, help="Absolute path to an approved AArch64 GNU objdump")
    args = parser.parse_args()
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        report = _large_ledger(args.sa3)
        compare(args.apk, report, _large_ledger(args.sa2),
                *(sa1._ledger(path) for path in (args.sa1, args.sa0, args.fl5b)))
        if args.approved_objdump:
            count = _objdump_check(args.approved_objdump, report["sa3"])
            print("SA3_OBJDUMP_COMPARISON=matched", "samples=" + str(count))
    except subprocess.SubprocessError:
        print("SA3_OBJDUMP_COMPARISON=failed", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error, zipfile.BadZipFile):
        print("SA3_INDEPENDENT_COMPARISON=failed", file=sys.stderr)
        return 1
    print("SA3_INDEPENDENT_COMPARISON=matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
