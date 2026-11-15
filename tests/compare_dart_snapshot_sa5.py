"""Independently verify the private SA-5 call claim against the original ELF."""

import argparse
import json
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

from ramo.tests import compare_dart_snapshot_sa3 as sa3, compare_dart_snapshot_sa4 as sa4
from ramo.tests import dart_snapshot_sa5_policy as policy


_require = sa4._require


def _catalog(previous):
    objects = {(stream["role"], record["reference_id"]): record
               for stream in previous["sa3_objects"]["streams"] for record in stream["records"]}

    def object_key(record, field, cid):
        for edge in record["references"]:
            if edge["field"] == field and edge["status"] == "resolved":
                key = edge["target_role"], edge["reference_id"]
                obj = objects.get(key)
                if obj and obj["cluster_cid"] == cid:
                    return key
        return None

    identities, methods = {}, set()
    for stream in previous["sa3"]["streams"]:
        for function in stream["functions"]:
            if function["association"] not in ("retained-owned", "retained-shared"):
                continue
            key = stream["role"], function["reference_id"]
            record = objects[key]
            cls = object_key(record, "owner", 5)
            directly_owned = cls is not None
            if cls is None:
                patch_class = object_key(record, "owner", 6)
                cls = object_key(objects[patch_class], "wrapped_class", 5) if patch_class else None
            lib = object_key(objects[cls], "library", 13) if cls else None
            if not lib or not all(function[field] for field in ("name", "owner_class_name", "library_url")):
                continue
            name, cls_name, uri = (tuple(function[field][part] for part in ("role", "reference_id"))
                                   for field in ("name", "owner_class_name", "library_url"))
            identities[key] = {"function": list(key), "name": list(name), "owner_class": list(cls),
                               "class_name": list(cls_name), "library": list(lib), "library_uri": list(uri)}
            if not directly_owned or function["function_kind"] != 0:
                continue
            if (objects[name]["value"], objects[uri]["value"]) != (policy.METHOD, policy.LIBRARY):
                continue
            base, marker, suffix = objects[cls_name]["value"].partition("@")
            private = object_key(objects[lib], "private_key", 93)
            if base == policy.CLASS and (not marker or (
                0 < len(suffix) <= 30 and all("0" <= char <= "9" for char in suffix)
                and private and objects[private]["value"] == marker + suffix
            )):
                methods.add(key)
    return identities, methods


def _ordinary(word):
    if word == 0xD503201F or word & 0x1F000000 == 0x10000000:
        return True
    if word >> 24 in (0x18, 0x58, 0x98):
        return True
    if word & 0x1F800000 == 0x12800000:
        return (word >> 29) % 4 in (0, 2, 3) and (word >> 21) % 4 < (4 if word >> 31 else 2)
    return (word & 0x7FE0FFE0 == 0x2A0003E0 or word & 0x3F800000 == 0x11000000
            or word & 0x3FE0FC00 == 0x0B000000
            or word >> 22 in {0xF9400000 >> 22, 0xF9000000 >> 22, 0xB9400000 >> 22, 0xB9000000 >> 22})


def _reachable(graph, row, executable):
    start = row["virtual_address"]
    admissible = {}
    for block in graph["blocks"]:
        lo, hi = block["start"] - start, block["end"] - start
        if any(word["decode"] != "decoded" for word in graph["words"][lo // 4:hi // 4]):
            continue
        body = list(struct.iter_unpack("<I", executable[lo:hi]))
        terminal = sa4._branch(body[-1][0], block["end"] - 4)
        if (all(_ordinary(bits) for bits, in body[:-1])
                and (_ordinary(body[-1][0]) if terminal is None
                     else terminal["kind"] in ("direct-branch", "conditional-branch", "direct-call", "return"))):
            admissible[block["start"]] = {edge["target"] for edge in block["successors"] if edge["status"] == "sampled"}
    frontier = {value["virtual_address"] for value in row["entry_points"].values()} & admissible.keys()
    proof = set()
    while frontier:
        proof.update(frontier)
        successors = set().union(*(admissible[address] for address in frontier))
        frontier = (successors & admissible.keys()) - proof
    return proof


def _verify(elf, evaluated, previous):
    sa4._verify(elf, evaluated, previous)
    graph_report, trial = evaluated["sa4"], evaluated["sa5"]
    _require(graph_report["selection"] == "explicit")
    by_row, entries, _ = sa4._catalog(elf, previous)
    identities, methods = _catalog(previous)
    sinks = {address for address, destinations in entries.items()
             if any((dest["role"], ref) in methods for dest in destinations for ref in dest["function_ids"])}
    counts = Counter(dict.fromkeys((policy.OBSERVATION, policy.REVIEW, policy.INSUFFICIENT, policy.UNSUPPORTED), 0))
    expected, partial = [], 0
    for graph in graph_report["graphs"]:
        role = graph["role"]
        row = by_row[role, graph["table_row"]]
        start = row["virtual_address"]
        executable = sa3._read(elf, row["file_offset"], 4 * len(graph["words"]))
        proven = _reachable(graph, row, executable)
        reachable = [block for block in graph["blocks"] if block["reachable"]]
        if graph["issues"] and any(
            graph["words"][index]["decode"] == "decoded" for block in reachable
            for index in range((block["start"] - start) // 4, (block["end"] - start) // 4)
        ):
            partial += len(row["attributed_functions"])
        caller_ids = row["attributed_functions"]
        caller = (role, caller_ids[0]) if len(caller_ids) == 1 else None
        for block in reachable:
            site = block["end"] - 4
            position = row["file_offset"] + site - start
            raw = executable[site - start:site - start + 4]
            instruction, = struct.unpack("<I", raw)
            branch = sa4._branch(instruction, site)
            if not branch:
                continue
            kind, target = branch["kind"], branch.get("target")
            if kind == "direct-branch" and not start <= target < start + row["upper_bound_bytes"]:
                counts[policy.UNSUPPORTED] += 1
            if kind == "indirect-call":
                if graph["words"][(site - start) // 4]["decode"] == "decoded":
                    counts[policy.INSUFFICIENT] += 1
            if kind != "direct-call":
                continue
            if target not in sinks:
                counts[policy.INSUFFICIENT] += 1
                continue
            destinations = entries[target]
            entry = destinations[0]
            if (len(destinations) != 1 or len(entry["function_ids"]) != 1 or caller not in identities
                    or block["start"] not in proven):
                counts[policy.REVIEW] += 1
                continue
            counts[policy.OBSERVATION] += 1
            if len(expected) < policy.OBSERVATION_LIMIT:
                expected.append({
                    "rule_id": policy.RULE_ID, "status": policy.OBSERVATION, "confidence": "bounded-direct-call",
                    "caller": identities[caller], "caller_code_reference_id": row["code_reference_id"],
                    "caller_table_row": row["table_row"],
                    "callee": identities[entry["role"], entry["function_ids"][0]], "entry": entry,
                    "site": {"file_offset": position, "virtual_address": site, "bytes": raw.hex(), "target": target},
                    "flow": {"reachable_block": block["start"], "scope": "witnessed-normal-flow"},
                    "value_provenance": {"target": "pc-relative-signed-immediate", "arguments": "unproven"},
                })
    coverage = graph_report["counts"]
    _require(all(type(value) is int for value in trial["calls"].values()))
    _require(trial == {"coverage": "partial-normal-flow", "selection_policy": policy.POLICY, "rule": policy.RULE,
                       "eligible_functions": coverage["eligible_functions"], "selected_functions": coverage["functions"],
                       "analyzed_functions": coverage["analyzed_functions"], "partially_analyzed_functions": partial,
                       "unexamined_functions": coverage["eligible_functions"] - coverage["analyzed_functions"],
                       "calls": dict(counts), "observations": expected,
                       "withheld_observations": counts[policy.OBSERVATION] - len(expected)})


def compare(apk, evaluated, previous_sa4, previous_sa3, previous_sa2, previous_sa1, previous_sa0, fl5b):
    _require(all(evaluated[key] == previous_sa4[key] == previous_sa3[key] for key in sa3._IDENTITY))

    def inspect(elf):
        sa4._verify(elf, previous_sa4, previous_sa3)
        _verify(elf, evaluated, previous_sa3)

    sa3.compare(apk, previous_sa3, previous_sa2, previous_sa1, previous_sa0, fl5b, inspect=inspect)


def _graph_ledger(path):
    with path.open("rb") as source:
        raw = source.read(policy.LEDGER_BYTES + 1)
    _require(len(raw) <= policy.LEDGER_BYTES)
    return json.loads(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apk", "sa5", "sa4", "sa3", "sa2", "sa1", "sa0", "fl5b"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        compare(args.apk, _graph_ledger(args.sa5), _graph_ledger(args.sa4),
                sa3._large_ledger(args.sa3), sa3._large_ledger(args.sa2),
                *(sa3.sa1._ledger(path) for path in (args.sa1, args.sa0, args.fl5b)))
    except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error, zipfile.BadZipFile):
        print("SA5_INDEPENDENT_COMPARISON=failed", file=sys.stderr)
        return 1
    print("SA5_INDEPENDENT_COMPARISON=matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
