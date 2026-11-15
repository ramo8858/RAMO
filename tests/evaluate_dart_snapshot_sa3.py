"""Private Dart 3.6 function mapping and bounded ARM64 analysis."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import asdict, replace
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.tests import dart_snapshot_sa3_arm64 as arm64, dart_snapshot_sa3_fills as fills
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1, evaluate_dart_snapshot_sa2 as sa2


_FUNCTION_LIMIT = 65_536
_EXEC_LIMIT = 256 << 10
_RANGE_LIMIT = 512
_INSTRUCTION_LIMIT = 65_536
_READ_LIMIT = sa1._READ_LIMIT + _EXEC_LIMIT
_LEDGER_LIMIT = 256 << 20
_REFERENCE_POLICY = sa2._ReferencePolicy(per_stream=1_048_576, per_artifact=1_310_720)


class FunctionRecoveryError(ValueError):
    """Symbolic failure from validation of function or executable evidence."""


def _edge(record, field):
    return next((edge for edge in record["references"] if edge["field"] == field), None) if record else None


def _target(edge, objects):
    if edge and edge["status"] == "resolved":
        return objects[edge["target_role"]].get(edge["reference_id"])
    return None


def _name(record, field, objects):
    edge = _edge(record, field)
    target = _target(edge, objects)
    if target and target["cluster_cid"] == 93:
        return {"role": edge["target_role"], "reference_id": edge["reference_id"]}
    return None


def _function(record, objects):
    owner_edge = _edge(record, "owner")
    owner = _target(owner_edge, objects)
    cls = _target(_edge(owner, "wrapped_class"), objects) if owner and owner["cluster_cid"] == 6 else owner
    cls = cls if cls and cls["cluster_cid"] == 5 else None
    library = _target(_edge(cls, "library"), objects)
    library = library if library and library["cluster_cid"] == 13 else None
    name = _name(record, "name", objects)
    kind = record["kind_tag"] & 31
    anonymous = name and objects[name["role"]][name["reference_id"]]["value"] == "<anonymous closure>"
    return {"reference_id": record["reference_id"], "serialized_code_index": record["serialized_code_index"],
            "name": name, "owner": owner_edge, "owner_class_name": _name(cls, "name", objects),
            "library_name": _name(library, "name", objects), "library_url": _name(library, "url", objects),
            "function_kind": kind, "closure": kind in (1, 2), "anonymous_closure": bool(anonymous and kind == 1)}


def _range(row, pcs, table, image, code):
    pc = pcs[row]
    end = pcs[row + 1] if row + 1 < len(pcs) else (
        table["text_payload_file_offset"] + table["text_payload_size_bytes"] - image.file_offset)
    if not (0 <= pc < end <= image.size_bytes and pc % 4 == end % 4 == 0
            and 0 <= image.virtual_address + pc < image.virtual_address + end <= 1 << 64):
        raise FunctionRecoveryError("sa3-executable-range-invalid")
    entries = {"entry": pc}
    if code:
        bits = code["instruction_payload_info"]
        entries.update(unchecked=pc + (bits >> 1))
        if bits & 1:
            entries = {"entry": pc + 24, "unchecked": pc + 24 + (bits >> 1),
                       "monomorphic": pc + 8, "monomorphic_unchecked": pc + 8 + (bits >> 1)}
    if not all(pc <= value <= end - 4 and value % 4 == 0 for value in entries.values()):
        raise FunctionRecoveryError("sa3-entry-point-invalid")
    return {"table_row": row, "image_offset": pc, "file_offset": image.file_offset + pc,
            "virtual_address": image.virtual_address + pc, "upper_bound_bytes": end - pc,
            "boundary": "next-table-row" if row + 1 < len(pcs) else "instructions-payload-end",
            "entry_points": {name: {"image_offset": delta, "file_offset": image.file_offset + delta,
                                    "virtual_address": image.virtual_address + delta}
                             for name, delta in entries.items()}}


def _mappings(stream, objects, table, pcs, image, function_room):
    records = stream["records"]
    funcs = [record for record in records if record["cluster_cid"] == 7]
    if len(funcs) > function_room:
        raise FunctionRecoveryError("sa3-function-budget")
    codes = [record for record in records if record["cluster_cid"] == 18]
    retained = table["declared_code_table_length"]
    first = len(pcs) - retained
    if (len(codes) < retained and funcs
            or any(code["deferred"] or code["retained_code_index"] != i for i, code in enumerate(codes[:retained]))
            or any(not code["deferred"] for code in codes[retained:])):
        raise FunctionRecoveryError("sa3-code-table-mismatch")
    rows, functions = {}, []
    for record in funcs:
        func = _function(record, objects)
        functions.append(func)
        index = func["serialized_code_index"]
        func.update(code_reference_id=None, table_row=None, code_owner=None)
        if index == 0:
            func["association"] = "lazy-compile-stub"
            continue
        row = index - 1
        if row >= len(pcs):
            deferred = row - len(pcs) + retained
            if not pcs or deferred >= len(codes):
                func["association"] = "invalid-code-index"
                continue
            func.update(code_reference_id=codes[deferred]["reference_id"], association="deferred-code")
            continue
        code = codes[row - first] if row >= first else None
        func["table_row"] = row
        if row not in rows:
            rows[row] = _range(row, pcs, table, image, code)
            rows[row].update(code_reference_id=code["reference_id"] if code else None, attributed_functions=[])
        if code is None:
            func["association"] = "discarded-code"
            continue
        owner_edge = _edge(code, "owner")
        owner = _target(owner_edge, objects)
        func.update(code_reference_id=code["reference_id"], code_owner=owner_edge)
        if not owner or owner["cluster_cid"] != 7:
            func["association"] = "code-owner-unverified"
        elif owner["role"] != record["role"] or owner["serialized_code_index"] != index:
            func["association"] = "code-owner-conflict"
        else:
            same = owner["reference_id"] == record["reference_id"]
            func["association"] = "retained-owned" if same else "retained-shared"
            rows[row]["attributed_functions"].append(record["reference_id"])
    return functions, [rows[row] for row in sorted(rows)]


def _pools(stream, objects):
    pools = []
    for record in stream["records"]:
        if record["cluster_cid"] != 23:
            continue
        entries = {entry["slot"]: {**entry} for entry in record["pool_entries"]}
        for edge in record["references"]:
            target = _target(edge, objects)
            entries[edge["field"]].update(reference=edge, target_type=target["object_type"] if target else None)
        pools.append({"reference_id": record["reference_id"], "entries": list(entries.values())})
    return pools


def _decode(reader, row, pools, decode, room) -> tuple[int, int]:
    size = min(row["upper_bound_bytes"], _RANGE_LIMIT, room * 4,
               (reader.policy.max_total_read_bytes - reader.bytes_read) & -4)
    raw = b"".join(reader.read_exact(row["file_offset"] + i, min(size - i, reader.policy.max_single_read))
                   for i in range(0, size, reader.policy.max_single_read))
    row["instructions"] = instructions = []
    decoded = 0
    for delta in range(0, size, 4):
        chunk = raw[delta:delta + 4]
        address = row["virtual_address"] + delta
        observation = arm64.witness(int.from_bytes(chunk, "little"), address)
        detail = decode(chunk, address) if decode else None
        slot = observation.get("slot")
        if slot is not None:
            # A pool object recovered in this stream does not prove that PP holds it.
            if len(pools) == 1 and slot < len(pools[0]["entries"]):
                observation["candidate_pool_reference_id"] = pools[0]["reference_id"]
            observation["resolution"] = "pp-binding-unverified"
        decoded += detail is not None
        instructions.append({"bytes": chunk.hex(), "witness": observation,
                             "status": "decoded" if detail is not None else ("unknown" if decode else "witness-only"),
                             "detail": detail})
    row["sample_status"] = "read-to-bound" if size == row["upper_bound_bytes"] else (
        "range-cap" if size == _RANGE_LIMIT else "budget-limited")
    return len(instructions), decoded


def _inspect(fd, structural, prefixes, elf_policy, used, *, decode=None, analyze=None):
    recovered = sa2._inspect(fd, structural, prefixes, elf_policy, used,
                            extra_fills=fills.FILLS, instance_fill=fills.instance_fill,
                            reference_policy=_REFERENCE_POLICY)["sa2"]
    used += recovered["bytes_read"]
    limit = min(_READ_LIMIT, elf_policy.max_total_read_bytes - used)
    if limit <= 0:
        raise FunctionRecoveryError("sa3-read-budget")
    policy = replace(elf_policy, max_total_read_bytes=limit, max_single_read=min(elf_policy.max_single_read, limit))
    objects = {stream["role"]: {r["reference_id"]: r for r in stream["records"]} for stream in recovered["streams"]}
    result, layouts = [], []
    functions = attempted = decoded_count = 0
    with BoundedFileReader.from_fd(fd, policy=policy) as reader:
        for i, (prefix, stream) in enumerate(zip(prefixes, recovered["streams"], strict=True)):
            data, text = structural.images[2 * i:2 * i + 2]
            pcs = []
            table = sa1._instruction_table(reader, prefix, data, text, pcs=pcs)
            entries, rows = _mappings(stream, objects, table, pcs, text, _FUNCTION_LIMIT - functions)
            functions += len(entries)
            pools = _pools(stream, objects) if analyze is None else []
            result.append({"role": prefix.role, "table": table, "functions": entries, "ranges": rows, "pools": pools})
            if analyze is not None:
                layouts.append((text, pcs))
        if analyze is not None:
            return analyze(reader, result, recovered, layouts)
        metadata_bytes = reader.bytes_read
        # Read both tables before spending the independent instruction budget.
        for stream in result:
            for row in stream["ranges"]:
                room = min(_INSTRUCTION_LIMIT - attempted, _EXEC_LIMIT // 4 - attempted)
                count, decoded = _decode(reader, row, stream["pools"], decode, room)
                attempted += count
                decoded_count += decoded
    return {"sa3_objects": recovered, "sa3": {"coverage": "partial", "streams": result,
            "reference_limits": asdict(_REFERENCE_POLICY),
            "backend": "capstone-5.0.6" if decode else "arm64-witness-only", "bytes_read": reader.bytes_read,
            "table_bytes_read": metadata_bytes, "executable_bytes_read": attempted * 4,
            "decoded_instructions": decoded_count, "attempted_instructions": attempted}}


def evaluate(apk: Path, *, elf_policy=DEFAULT_ELF_PARSER_POLICY, decode=None) -> dict:
    def inspect(*args):
        return _inspect(*args, decode=decode)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    parser.add_argument("--capstone", action="store_true", help="Use the explicitly approved Capstone 5.0.6 backend")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        decode = None
        if args.capstone:
            try:
                decode = arm64.load_capstone()
            except (ImportError, OSError, ValueError) as exc:
                raise FunctionRecoveryError("sa3-capstone-unavailable-or-incompatible") from exc
        report = evaluate(args.apk, decode=decode)
        sa2._write_private_ledger(args.private_ledger, report, byte_limit=_LEDGER_LIMIT)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (sa0.SnapshotPrefixError, sa1.SnapshotMetadataError, sa2.ObjectRecoveryError,
            FunctionRecoveryError, ValueError) as exc:
        reason = str(exc)
        print(reason if reason.startswith(("sa0-", "sa1-", "sa2-", "sa3-")) else "sa3-validation-failed",
              file=sys.stderr)
    except OSError:
        print("sa3-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA3_PRIVATE_LEDGER=written", "backend=" + report["sa3"]["backend"])
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
