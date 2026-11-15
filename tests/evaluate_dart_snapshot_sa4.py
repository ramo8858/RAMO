"""Private, descriptor-bound Dart AOT control, call and register-flow evaluation."""

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.tests import dart_snapshot_sa3_arm64 as arm64, dart_snapshot_sa4_flow as flow
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa2 as sa2
from ramo.tests import evaluate_dart_snapshot_sa3 as sa3


_RANGE_COUNT = 512
_RANGE_BYTES = 512
_EXEC_BYTES = 256 << 10
_WORK_PER_RANGE = 4096
_WORK_TOTAL = 262_144
_LEDGER_BYTES = 64 << 20
_ROLES = ("vm-data", "isolate-data")
_RESOLVED_ENTRIES = frozenset({"resolved-entry", "shared-entry", "runtime-stub"})


class GraphError(ValueError):
    """Symbolic failure of the private SA-4 evaluator."""


def _entry_index(streams, recovery, layouts):
    entries = defaultdict(dict)
    extents, candidates = [], []
    vm_has_null = recovery["streams"][0]["base_slots"] >= 1
    for stream, snapshot, (image, pcs) in zip(streams, recovery["streams"], layouts, strict=True):
        role, table = stream["role"], stream["table"]
        low = image.virtual_address + table["text_payload_file_offset"] - image.file_offset
        extents.append((low, low + table["text_payload_size_bytes"]))
        rows = {row["table_row"]: row for row in stream["ranges"] if row["attributed_functions"]}
        candidates.extend((role, row) for row in rows.values())
        first = len(pcs) - table["declared_code_table_length"]
        if vm_has_null:
            for code in snapshot["records"]:
                index = code.get("retained_code_index")
                owner = sa3._edge(code, "owner") if index is not None else None
                if (owner and (owner["target_role"], owner["reference_id"]) == ("vm-data", 1)
                        and first + index not in rows):
                    try:
                        row = sa3._range(first + index, pcs, table, image, code)
                    except sa3.FunctionRecoveryError:
                        continue
                    row.update(code_reference_id=code["reference_id"], attributed_functions=[])
                    rows[row["table_row"]] = row
        for row in rows.values():
            ref = (role, row["table_row"])
            for variant, coord in sorted(row["entry_points"].items()):
                target = entries[coord["virtual_address"]].setdefault(ref, {
                    "role": role, "table_row": row["table_row"], "code_reference_id": row["code_reference_id"],
                    "function_ids": row["attributed_functions"], "variants": [],
                })
                target["variants"].append(variant)
    return entries, extents, candidates


def _select(candidates, selections):
    if len(selections) > _RANGE_COUNT:
        raise GraphError("sa4-selection-budget")
    if selections:
        by_function = {(role, ref): (role, row) for role, row in candidates for ref in row["attributed_functions"]}
        selected = {}
        for identity in selections:
            if identity not in by_function:
                raise GraphError("sa4-selection-not-attributed")
            role, row = by_function[identity]
            selected[(role, row["table_row"])] = (role, row)
        return [selected[key] for key in sorted(selected)]
    count = min(_RANGE_COUNT, len(candidates))
    if count <= 1:
        return candidates[:count]
    return [candidates[i * (len(candidates) - 1) // (count - 1)] for i in range(count)]


def _destination(target, entries, extents):
    if not 0 <= target < 1 << 64 or target % 4:
        return "invalid-target"
    rows = entries.get(target, {})
    if len(rows) > 1:
        return "ambiguous-entry"
    if rows:
        ids = next(iter(rows.values()))["function_ids"]
        return "shared-entry" if len(ids) > 1 else "resolved-entry" if ids else "runtime-stub"
    return "unmapped-executable" if any(lo <= target < hi for lo, hi in extents) else "outside-snapshot-text"


def _calls(words, row, blocks, register_values, entries, extents):
    start = row["virtual_address"]
    limit = start + row["upper_bound_bytes"]
    calls = []
    for block in blocks:
        if not block["reachable"]:
            continue
        pc = block["end"] - 4
        control = words[(pc - start) // 4]["flow"]
        kind = control["kind"]
        target = control.get("target")
        if kind == "indirect-call":
            status = "unresolved-indirect"
        elif kind == "direct-call" or (kind == "direct-branch" and not start <= target < limit):
            status = _destination(target, entries, extents)
            if kind == "direct-branch":
                kind = "candidate-tail-call"
        else:
            continue
        calls.append({"site": pc, "kind": kind, "target": target, "status": status,
                      "register": control.get("register"), "register_values": register_values.get(pc)})
    return calls


def _unavailable(edge, entries, extents):
    status = edge["status"]
    if status == "outside-range" and edge["kind"] == "branch":
        return _destination(edge["target"], entries, extents) not in _RESOLVED_ENTRIES
    return status not in ("sampled", "terminal")


def _inventory(recovery):
    summaries = []
    types = {stream["role"]: {record["reference_id"]: record["object_type"] for record in stream["records"]}
             for stream in recovery["streams"]}
    for stream in recovery["streams"]:
        pools = []
        for record in stream["records"]:
            if record["cluster_cid"] == 23:
                counts = Counter(entry["kind"] + ":" + entry["behavior"] for entry in record["pool_entries"])
                targets = Counter(types[edge["target_role"]].get(edge["reference_id"], "unresolved")
                                  for edge in record["references"])
                pools.append({"reference_id": record["reference_id"], "entries": dict(counts),
                              "tagged_targets": dict(targets)})
        summaries.append({"role": stream["role"], "fill_status": stream["status"], "blocker": stream["blocker"],
                          "pools": pools})
    return summaries


def _sample(reader, row, room, decode):
    size = min(_RANGE_BYTES, room, row["upper_bound_bytes"],
               (reader.policy.max_total_read_bytes - reader.bytes_read) & -4)
    chunk_size = reader.policy.max_single_read
    offset, address = row["file_offset"], row["virtual_address"]
    raw = b"".join(reader.read_exact(offset + delta, min(chunk_size, size - delta))
                   for delta in range(0, size, chunk_size))
    words = []
    for delta in range(0, size, 4):
        word = raw[delta:delta + 4]
        words.append(flow.lift(word, address + delta, decode(word, address + delta)))
    return words


def _graphs(reader, streams, recovery, layouts, decode, selections):
    entries, extents, candidates = _entry_index(streams, recovery, layouts)
    selected = _select(candidates, selections)
    if not selected:
        raise GraphError("sa4-no-attributed-ranges")
    graphs, total_bytes, total_work, counts = [], 0, 0, Counter()
    for role, row in selected:
        words = _sample(reader, row, _EXEC_BYTES - total_bytes, decode)
        total_bytes += len(words) * 4
        start = row["virtual_address"]
        upper_end = start + row["upper_bound_bytes"]
        seeds = {coord["virtual_address"] for coord in row["entry_points"].values()}
        blocks, xrefs, facts, steps, converged = flow.analyze(
            words, start, upper_end, seeds, min(_WORK_PER_RANGE, _WORK_TOTAL - total_work))
        total_work += steps
        calls = _calls(words, row, blocks, facts, entries, extents)
        reachable = [block for block in blocks if block["reachable"]]
        reachable_words = [word for block in reachable
                           for word in words[(block["start"] - start) // 4:(block["end"] - start) // 4]]
        analyzed = any(word["decode"] == "decoded" for word in reachable_words)
        missing_entries = sorted(pc for pc in seeds if not start <= pc < start + 4 * len(words))
        unknown = sum(word["decode"] == "unknown" for word in words)
        issues = []
        if len(words) * 4 < row["upper_bound_bytes"]:
            issues.append("sample-truncated")
        if missing_entries:
            issues.append("entry-unsampled")
        if unknown:
            issues.append("unknown-instruction")
        if any(_unavailable(edge, entries, extents)
               for block in reachable for edge in block["successors"]):
            issues.append("unavailable-successor")
        if not converged:
            issues.append("value-flow-budget")
        if any(call["status"] not in _RESOLVED_ENTRIES for call in calls):
            issues.append("call-target-unresolved")
        if any(word["ir"]["op"] == "unsupported" for word in reachable_words):
            issues.append("unmodeled-register-effect")
        counts.update(ranges=1, functions=len(row["attributed_functions"]), instructions=len(words),
                      sampled_ranges=int(bool(words)), analyzed_ranges=int(analyzed),
                      analyzed_functions=len(row["attributed_functions"]) if analyzed else 0,
                      decoded=len(words) - unknown, blocks=len(blocks), calls=len(calls), xrefs=len(xrefs),
                      cfg_edges=sum(len(block["successors"]) for block in blocks),
                      reachable_blocks=len(reachable),
                      partial_ranges=int(bool(issues)), partial_functions=len(row["attributed_functions"]) if issues else 0,
                      unsupported_ir=sum(word["ir"]["op"] == "unsupported" for word in words))
        counts.update("call_" + call["status"] for call in calls)
        counts.update(call["kind"] + ":" + call["status"] for call in calls)
        graphs.append({"role": role, **row, "words": words, "blocks": blocks, "calls": calls, "xrefs": xrefs,
                       "unavailable_entries": missing_entries, "value_flow_steps": steps,
                       "value_flow_status": ("no-sampled-entry" if not reachable else
                                             "converged" if converged else "budget-limited"), "issues": issues})
    if not total_bytes:
        raise GraphError("sa4-no-executable-sample")
    counts.update(executable_bytes=total_bytes, value_flow_steps=total_work,
                  eligible_ranges=len(candidates), eligible_functions=sum(len(row["attributed_functions"]) for _, row in candidates))
    referenced = {call["target"] for graph in graphs for call in graph["calls"] if call["target"] in entries}
    targets = [{"address": pc, "destinations": list(entries[pc].values())} for pc in sorted(referenced)]
    return {"sa4": {"coverage": "partial-normal-flow", "backend": "capstone-5.0.6",
                    "selection": "explicit" if selections else "spread-table-order",
                    "selected_functions": [list(item) for item in selections],
                    "counts": dict(counts), "snapshot": _inventory(recovery), "entry_targets": targets,
                    "graphs": graphs}}


def evaluate(apk, *, decode, selections=(), elf_policy=DEFAULT_ELF_PARSER_POLICY):
    def inspect(*args):
        def analyze(reader, streams, recovered, layouts):
            return _graphs(reader, streams, recovered, layouts, decode, selections)

        return sa3._inspect(*args, analyze=analyze)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def _selector(value):
    role, separator, ref = value.partition(":")
    if role not in _ROLES or not separator or not ref.isascii() or not ref.isdigit() or len(ref) > 6:
        raise argparse.ArgumentTypeError("expected vm-data:REF or isolate-data:REF")
    if not 1 <= int(ref) <= 262_144:
        raise argparse.ArgumentTypeError("invalid Function reference ID")
    return role, int(ref)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    parser.add_argument("--select", type=_selector, action="append", default=[])
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        try:
            decode = arm64.load_capstone()
        except (ImportError, OSError, ValueError) as exc:
            raise GraphError("sa4-capstone-unavailable-or-incompatible") from exc
        result = evaluate(args.apk, decode=decode, selections=tuple(args.select))
        sa2._write_private_ledger(args.private_ledger, result, byte_limit=_LEDGER_BYTES, limit_reason="sa4-ledger-budget")
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except ValueError as exc:
        reason = str(exc)
        print(reason if reason.startswith(("sa0-", "sa1-", "sa2-", "sa3-", "sa4-")) else "sa4-validation-failed",
              file=sys.stderr)
    except OSError:
        print("sa4-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA4_PRIVATE_LEDGER=written")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
