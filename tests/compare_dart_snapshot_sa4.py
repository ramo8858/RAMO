"""Independent SA-4 byte, CFG, entry and call witnesses on the original ELF."""

import argparse
import json
import struct
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from ramo.tests import compare_dart_snapshot_sa2 as sa2, compare_dart_snapshot_sa3 as sa3


_require = sa3._require
_COORDINATES = ("table_row", "image_offset", "file_offset", "virtual_address", "upper_bound_bytes",
                "boundary", "entry_points", "code_reference_id", "attributed_functions")


def _branch(word, pc):
    """Decode the supported control encodings without the evaluator's witness."""
    top = word >> 26
    signed_field = None
    if top in (5, 37):
        signed_field = ("direct-call" if top == 37 else "direct-branch", 0, 26)
    elif word >> 24 == 0x54 and not word & 0x10 or (word >> 25) % 64 == 26:
        signed_field = ("conditional-branch", 5, 19)
    elif (word >> 25) % 64 == 27:
        signed_field = ("conditional-branch", 5, 14)
    if signed_field:
        kind, shift, width = signed_field
        value = (word >> shift) % (2 ** width)
        if value >= 2 ** (width - 1):
            value -= 2 ** width
        return {"kind": kind, "target": pc + value * 4}
    op, low = divmod(word, 1024)
    kind = {0xD61F0000 // 1024: "indirect-branch", 0xD63F0000 // 1024: "indirect-call",
            0xD65F0000 // 1024: "return"}.get(op)
    if kind and low % 32 == 0:
        return {"kind": kind, "register": low // 32}
    return None


def _catalog(elf, previous):
    candidates, catalog, extents = {}, defaultdict(list), []
    analysis = previous["sa3"]["streams"]
    snapshots = previous["sa3_objects"]["streams"]
    vm_has_null = snapshots[0]["base_slots"] >= 1
    for index, stream in enumerate(analysis):
        role, table = stream["role"], stream["table"]
        image = previous["images"][2 * index + 1]
        text_start = table["text_payload_file_offset"] - image["file_offset"] + image["virtual_address"]
        text_end = text_start + table["text_payload_size_bytes"]
        extents.append((text_start, text_end))
        for row in stream["ranges"]:
            if row["attributed_functions"]:
                candidates[(role, row["table_row"])] = row
        entry_maps = {key[1]: row for key, row in candidates.items() if key[0] == role}
        if vm_has_null and table["row_count"]:
            row_bytes = sa3._read(elf, table["payload_file_offset"] + 16, table["row_count"] * 8)
            pcs = [row[0] + image["virtual_address"] for row in struct.iter_unpack("<II", row_bytes)]
            first = table["row_count"] - table["declared_code_table_length"]
            for code in snapshots[index]["records"]:
                ordinal = code.get("retained_code_index")
                if ordinal is None or first + ordinal in entry_maps:
                    continue
                owner = code["references"][0]
                if (owner["target_role"], owner["reference_id"], owner["field"]) != ("vm-data", 1, "owner"):
                    continue
                row_id = first + ordinal
                pc = pcs[row_id]
                end = pcs[row_id + 1] if row_id + 1 < len(pcs) else text_end
                info = code["instruction_payload_info"]
                unchecked = info // 2
                points = {"entry": pc, "unchecked": pc + unchecked}
                if info % 2:
                    points = {"entry": pc + 24, "unchecked": pc + 24 + unchecked,
                              "monomorphic": pc + 8, "monomorphic_unchecked": pc + 8 + unchecked}
                if any(not pc <= entry <= end - 4 or entry % 4 for entry in points.values()):
                    continue
                payload = sa2._encoded_unsigned(info)
                _require(sa3._read(elf, code["fill_offset"], len(payload) + 1) == payload + b"\x81")
                entry_maps[row_id] = {"table_row": row_id, "code_reference_id": code["reference_id"],
                                      "attributed_functions": [], "entry_points": {
                                          name: {"virtual_address": address} for name, address in points.items()}}
        for row in entry_maps.values():
            variants = defaultdict(list)
            for name, value in sorted(row["entry_points"].items()):
                variants[value["virtual_address"]].append(name)
            for address, names in variants.items():
                catalog[address].append({"role": role, "table_row": row["table_row"],
                                         "code_reference_id": row["code_reference_id"],
                                         "function_ids": row["attributed_functions"], "variants": names})
    return candidates, catalog, extents


def _status(target, catalog, extents):
    if target is None:
        return "unresolved-indirect"
    if target not in range(0, 1 << 64, 4):
        return "invalid-target"
    destinations = catalog.get(target, ())
    if len(destinations) > 1:
        return "ambiguous-entry"
    if destinations:
        return ("runtime-stub", "resolved-entry", "shared-entry")[min(2, len(destinations[0]["function_ids"]))]
    return "unmapped-executable" if any(target in range(lo, hi) for lo, hi in extents) else "outside-snapshot-text"


def _graph(elf, graph, row, catalog, extents):
    _require(all(graph[key] == row[key] for key in _COORDINATES))
    start = row["virtual_address"]
    end = start + row["upper_bound_bytes"]
    words = graph["words"]
    sample_end = start + 4 * len(words)
    _require(sample_end <= min(end, start + 512))
    data = sa3._read(elf, row["file_offset"], sample_end - start)
    controls = {}
    for pc, (record, (bits,)) in enumerate(zip(words, struct.iter_unpack("<I", data), strict=True), start // 4):
        address = pc * 4
        _require(record["bytes"] == bits.to_bytes(4, "little").hex())
        expected = _branch(bits, address)
        if record["decode"] == "unknown":
            _require(record["flow"] == {"kind": "unknown-instruction"} and record["ir"] == {"op": "unsupported"})
            _require(expected is None or expected.get("register") == 31)
        else:
            _require(record["decode"] == "decoded")
            if expected:
                _require(record["flow"] == expected and record["ir"] == {"op": expected["kind"]})
            else:
                _require(record["flow"]["kind"] in ("next", "unsupported-control"))
        controls[address] = record["flow"]
    entries = {value["virtual_address"] for value in row["entry_points"].values()}
    _require(graph["unavailable_entries"] == sorted(entries - controls.keys()))
    starts = ({start} | (entries & controls.keys())) if words else set()
    for address, control in controls.items():
        kind = control["kind"]
        if kind in ("direct-branch", "conditional-branch") and control["target"] in controls:
            starts.add(control["target"])
        if kind != "next" and address + 4 in controls:
            starts.add(address + 4)
    blocks = graph["blocks"]
    ordered = sorted(starts)
    edges = {}
    for block, lo, hi in zip(blocks, ordered, [*ordered[1:], sample_end] if ordered else [], strict=True):
        _require((block["start"], block["end"]) == (lo, hi))
        control = controls[hi - 4]
        kind = control["kind"]
        expected = []
        if kind in ("direct-branch", "conditional-branch"):
            expected.append(("branch" if kind == "direct-branch" else "taken", control["target"]))
        if kind in ("return", "indirect-branch", "unknown-instruction", "unsupported-control"):
            expected.append((kind, None))
        elif kind != "direct-branch":
            name = {"next": "fallthrough", "conditional-branch": "not-taken"}.get(kind, "call-continuation")
            expected.append((name, hi))
        for edge, (edge_kind, target) in zip(block["successors"], expected, strict=True):
            if target is None:
                status = "terminal" if edge_kind == "return" else "unavailable"
            else:
                status = ("invalid-target" if target not in range(0, 1 << 64, 4) else
                          "sampled" if target in controls else
                          "unsampled" if sample_end <= target < end else "outside-range")
            _require(edge == {"kind": edge_kind, "target": target, "status": status})
        edges[lo] = [target for _, target in expected if target in starts]
    reached, frontier = set(), entries & starts
    while frontier:
        reached.update(frontier)
        frontier = set().union(*(edges[block] for block in frontier)) - reached
    calls = []
    for block in blocks:
        _require(block["reachable"] == (block["start"] in reached))
        if block["reachable"]:
            pc = block["end"] - 4
            control = controls[pc]
            kind, target = control["kind"], control.get("target")
            if kind in ("direct-call", "indirect-call"):
                calls.append((pc, kind, target, control.get("register")))
            elif kind == "direct-branch" and target not in range(start, end):
                calls.append((pc, "candidate-tail-call", target, None))
    for call, witness in zip(graph["calls"], calls, strict=True):
        pc, kind, target, reg = witness
        _require((call["site"], call["kind"], call["target"], call["register"]) == (pc, kind, target, reg))
        _require(call["status"] == _status(target, catalog, extents))
        facts = call["register_values"]
        if facts is not None:
            _require(kind != "candidate-tail-call" and set(facts) == {f"x{i}" for i in range(8)}
                     and graph["value_flow_status"] == "converged")
    for xref in graph["xrefs"]:
        site = xref["site"]
        _require(any(block["start"] <= site < block["end"] for block in blocks if block["reachable"]))
        _require(site % 4 == 0)
        word, = struct.unpack_from("<I", data, site - start)
        kind = xref["kind"]
        if kind == "pool-candidate":
            displacement = ((word // 1024) % 4096) * 8
            _require(word >> 22 == 0xF9400000 >> 22 and (word // 32) % 32 == 27
                     and word % 32 not in (27, 31) and displacement >= 16
                     and xref == {"site": site, "kind": "pool-candidate", "slot": (displacement - 16) // 8,
                                  "reason": "pp-binding-unverified"})
        elif kind == "pc-address":
            _require((word >> 24) % 32 == 16)
            delta = ((word >> 5) % (1 << 19)) * 4 + (word >> 29) % 4
            delta -= (1 << 21) if delta >= 1 << 20 else 0
            address = site // 4096 * 4096 + delta * 4096 if word >= 1 << 31 else site + delta
            _require(xref["address"] == address)
        elif kind == "literal-address":
            _require(word >> 24 in (0x18, 0x58, 0x98))
            delta = (word >> 5) % (1 << 19)
            _require(xref["address"] == site + (delta - ((1 << 19) if delta >= 1 << 18 else 0)) * 4)
        else:
            _require(kind == "memory-address" and 0 <= xref["address"] < 1 << 64
                     and word >> 22 in {opcode >> 22 for opcode in (0xF9400000, 0xF9000000, 0xB9400000, 0xB9000000)}
                     and xref["operation"] == ("load" if word & (1 << 22) else "store"))


def _verify(elf, evaluated, previous):
    report = evaluated["sa4"]
    _require(report["coverage"] == "partial-normal-flow" and report["backend"] == "capstone-5.0.6")
    for observed, accepted, stream in zip(report["snapshot"], previous["sa3_objects"]["streams"],
                                          previous["sa3"]["streams"], strict=True):
        _require(observed["role"] == accepted["role"] == stream["role"]
                 and observed["fill_status"] == accepted["status"] and observed["blocker"] == accepted["blocker"])
        expected_pools = []
        for pool in stream["pools"]:
            entries = Counter(f'{item["kind"]}:{item["behavior"]}' for item in pool["entries"])
            types = Counter(item["target_type"] or "unresolved" for item in pool["entries"] if "reference" in item)
            expected_pools.append({"reference_id": pool["reference_id"], "entries": dict(entries),
                                   "tagged_targets": dict(types)})
        _require(observed["pools"] == expected_pools)
    by_row, catalog, extents = _catalog(elf, previous)
    graphs = report["graphs"]
    _require(0 < len(graphs) <= 512)
    if report["selection"] == "explicit":
        identities = {tuple(entry) for entry in report["selected_functions"]}
        accepted = {(role, ref) for (role, _), row in by_row.items() for ref in row["attributed_functions"]}
        _require(0 < len(report["selected_functions"]) <= 512 and identities <= accepted)
        selected = sorted(key for key, row in by_row.items()
                          if any((key[0], ref) in identities for ref in row["attributed_functions"]))
    else:
        _require(report["selection"] == "spread-table-order" and not report["selected_functions"])
        lookup = list(by_row)
        selected = (lookup if len(lookup) <= 512 else
                    [lookup[(i * (len(lookup) - 1)) // 511] for i in range(512)])
    counts = Counter()
    for key, graph in zip(selected, graphs, strict=True):
        _require(key == (graph["role"], graph["table_row"]))
        _graph(elf, graph, by_row[key], catalog, extents)
        _require(0 <= graph["value_flow_steps"] <= 4096)
        start = graph["virtual_address"]
        reachable = [block for block in graph["blocks"] if block["reachable"]]
        analyzed = any(graph["words"][(pc - start) // 4]["decode"] == "decoded"
                       for block in reachable for pc in range(block["start"], block["end"], 4))
        if reachable:
            _require(graph["value_flow_status"] in ("converged", "budget-limited"))
        else:
            _require(graph["value_flow_status"] == "no-sampled-entry" and graph["value_flow_steps"] == 0)
        counts.update(ranges=1, functions=len(graph["attributed_functions"]), instructions=len(graph["words"]),
                      sampled_ranges=int(bool(graph["words"])), analyzed_ranges=int(analyzed),
                      analyzed_functions=len(graph["attributed_functions"]) if analyzed else 0,
                      decoded=sum(word["decode"] == "decoded" for word in graph["words"]),
                      executable_bytes=4 * len(graph["words"]), blocks=len(graph["blocks"]),
                      cfg_edges=sum(len(block["successors"]) for block in graph["blocks"]),
                      reachable_blocks=len(reachable),
                      xrefs=len(graph["xrefs"]), calls=len(graph["calls"]), value_flow_steps=graph["value_flow_steps"],
                      partial_ranges=int(bool(graph["issues"])),
                      partial_functions=len(graph["attributed_functions"]) if graph["issues"] else 0,
                      unsupported_ir=sum(word["ir"]["op"] == "unsupported" for word in graph["words"]))
        counts.update("call_" + call["status"] for call in graph["calls"])
        counts.update(call["kind"] + ":" + call["status"] for call in graph["calls"])
    counts.update(eligible_ranges=len(by_row), eligible_functions=sum(len(row["attributed_functions"]) for row in by_row.values()))
    used = {call["target"] for graph in graphs for call in graph["calls"] if call["target"] in catalog}
    _require(report["entry_targets"] == [{"address": pc, "destinations": catalog[pc]} for pc in sorted(used)])
    _require(all(type(value) is int for value in report["counts"].values())
             and 0 < counts["executable_bytes"] <= 256 << 10 and counts["value_flow_steps"] <= 262_144
             and dict(counts) == report["counts"])


def compare(apk, evaluated, previous_sa3, previous_sa2, previous_sa1, sa0, fl5b):
    _require(all(evaluated[key] == previous_sa3[key] for key in sa3._IDENTITY))
    sa3.compare(apk, previous_sa3, previous_sa2, previous_sa1, sa0, fl5b,
                inspect=lambda elf: _verify(elf, evaluated, previous_sa3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apk", "sa4", "sa3", "sa2", "sa1", "sa0", "fl5b"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        with args.sa4.open("rb") as source:
            raw = source.read((64 << 20) + 1)
        _require(len(raw) <= 64 << 20)
        compare(args.apk, json.loads(raw), sa3._large_ledger(args.sa3), sa3._large_ledger(args.sa2),
                *(sa3.sa1._ledger(path) for path in (args.sa1, args.sa0, args.fl5b)))
    except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error, zipfile.BadZipFile):
        print("SA4_INDEPENDENT_COMPARISON=failed", file=sys.stderr)
        return 1
    print("SA4_INDEPENDENT_COMPARISON=matched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
