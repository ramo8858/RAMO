"""Private, bounded static trials of Dart AOT security observations."""

import argparse
import sys
from collections import Counter
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.tests import dart_snapshot_sa3_arm64 as arm64, dart_snapshot_sa5_policy as policy
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_dart_snapshot_sa2 as sa2
from ramo.tests import evaluate_dart_snapshot_sa3 as sa3, evaluate_dart_snapshot_sa4 as sa4


_PRIORITY_RANGES = 384
_PRIORITY_NAMES = ("random", "crypto", "keygen", "nonce", "token", "session", "secure", "tls", "certificate")
_PRIORITY_LIBRARIES = frozenset({"dart:math", "dart:io"})
_PRIORITY_PACKAGES = ("package:crypto/", "package:cryptography/")
_FALLTHROUGH = frozenset({"nop", "movn", "movz", "movk", "copy", "add", "sub", "add-register", "sub-register",
                         "address", "load-literal", "load", "store"})
_BLOCK_END = _FALLTHROUGH | {"direct-call", "direct-branch", "conditional-branch", "return"}


def _string(record, field, objects):
    target = sa3._target(sa3._edge(record, field), objects)
    if target and target["cluster_cid"] == 93:
        return target["value"], [target["role"], target["reference_id"]]
    return "", None


def _identity(function, objects):
    role, ref = function["role"], function["reference_id"]
    owner = sa3._target(sa3._edge(function, "owner"), objects)
    wrapped = bool(owner and owner["cluster_cid"] == 6)
    cls = sa3._target(sa3._edge(owner, "wrapped_class"), objects) if wrapped else owner
    if not cls or cls["cluster_cid"] != 5:
        return None, False
    library = sa3._target(sa3._edge(cls, "library"), objects)
    if not library or library["cluster_cid"] != 13:
        return None, False
    name, name_ref = _string(function, "name", objects)
    class_name, class_ref = _string(cls, "name", objects)
    uri, uri_ref = _string(library, "url", objects)
    if not (name_ref and class_ref and uri_ref):
        return None, False
    private_key, _ = _string(library, "private_key", objects)
    valid_key = (2 <= len(private_key) <= 31 and private_key[0] == "@"
                 and private_key[1:].isascii() and private_key[1:].isdigit())
    method = (not wrapped and function["kind_tag"] & 31 == 0 and name == policy.METHOD
              and uri == policy.LIBRARY and (class_name == policy.CLASS
                                            or valid_key and class_name == policy.CLASS + private_key))
    return {"function": [role, ref], "name": name_ref, "owner_class": [cls["role"], cls["reference_id"]],
            "class_name": class_ref, "library": [library["role"], library["reference_id"]],
            "library_uri": uri_ref}, method


def _spread(items, count):
    if count <= 1 or len(items) <= count:
        return items[:count]
    return [items[i * (len(items) - 1) // (count - 1)] for i in range(count)]


def _has_priority_hint(function, objects):
    for field in ("name", "owner_class_name", "library_url"):
        coord = function[field]
        if not coord:
            continue
        value = objects[coord["role"]][coord["reference_id"]]["value"][:256].lower()
        if field == "library_url":
            if value in _PRIORITY_LIBRARIES or value.startswith(_PRIORITY_PACKAGES):
                return True
        elif any(token in value for token in _PRIORITY_NAMES):
            return True
    return False


def _select(streams, objects, methods):
    rows, exact, hints = [], [], []
    for stream in streams:
        role = stream["role"]
        functions = {f["reference_id"]: f for f in stream["functions"]}
        for row in stream["ranges"]:
            refs = row["attributed_functions"]
            if not refs:
                continue
            identity = role, refs[0]
            rows.append(identity)
            if any((role, ref) in methods for ref in refs):
                exact.append(identity)
            elif any(_has_priority_hint(functions[ref], objects) for ref in refs):
                hints.append(identity)
    priority_limit = min(_PRIORITY_RANGES, sa4._RANGE_COUNT)
    priority = _spread(exact, priority_limit)
    priority += _spread(hints, priority_limit - len(priority))
    chosen = set(priority)
    remaining = _spread([identity for identity in rows if identity not in chosen], sa4._RANGE_COUNT - len(priority))
    return tuple(priority + remaining)


def _source_identity(identities, role, refs):
    if len(refs) == 1:
        return identities.get((role, refs[0]))
    return None


def _proven_blocks(graph):
    """Admit only paths supported by the narrow instruction model."""
    start = graph["virtual_address"]
    proven, checked = set(), set()
    blocks = {block["start"]: block for block in graph["blocks"] if block["reachable"]}
    pending = set(point["virtual_address"] for point in graph["entry_points"].values()) & blocks.keys()
    while pending:
        address = pending.pop()
        if address in checked:
            continue
        checked.add(address)
        block = blocks[address]
        words = graph["words"][(address - start) // 4:(block["end"] - start) // 4]
        if (any(word["ir"]["op"] not in _FALLTHROUGH for word in words[:-1])
                or words[-1]["ir"]["op"] not in _BLOCK_END):
            continue
        proven.add(address)
        pending.update(edge["target"] for edge in block["successors"] if edge["status"] == "sampled")
    return proven


def _evidence(report, identities, methods):
    entries = {entry["address"]: entry["destinations"] for entry in report["entry_targets"]}
    method_addresses = {pc for pc, destinations in entries.items()
                        if any((dest["role"], ref) in methods
                               for dest in destinations for ref in dest["function_ids"])}
    status = Counter({key: 0 for key in (policy.OBSERVATION, policy.REVIEW, policy.INSUFFICIENT, policy.UNSUPPORTED)})
    observations, seen = [], set()
    for graph in report["graphs"]:
        blocks = {block["end"] - 4: block for block in graph["blocks"] if block["reachable"]}
        proven = _proven_blocks(graph)
        start, role = graph["virtual_address"], graph["role"]
        caller = _source_identity(identities, role, graph["attributed_functions"])
        for call in graph["calls"]:
            site, target = call["site"], call["target"]
            key = role, graph["table_row"], site
            if key in seen:
                continue
            seen.add(key)
            if call["kind"] == "candidate-tail-call":
                status[policy.UNSUPPORTED] += 1
                continue
            block = blocks.get(site)
            if call["kind"] != "direct-call" or block is None:
                status[policy.INSUFFICIENT] += 1
                continue
            if target not in method_addresses:
                status[policy.INSUFFICIENT] += 1
                continue
            destinations = entries[target]
            if (caller is None or call["status"] != "resolved-entry" or len(destinations) != 1
                    or block["start"] not in proven):
                status[policy.REVIEW] += 1
                continue
            dest = destinations[0]
            callee = _source_identity(identities, dest["role"], dest["function_ids"])
            delta = site - start
            word = graph["words"][delta // 4]
            bits = int.from_bytes(bytes.fromhex(word["bytes"]), "little")
            immediate = bits & 0x03FFFFFF
            if immediate & 0x02000000:
                immediate -= 0x04000000
            if (callee is None or word["decode"] != "decoded" or bits >> 26 != 37
                    or site + 4 * immediate != target):
                status[policy.REVIEW] += 1
                continue
            status[policy.OBSERVATION] += 1
            if len(observations) < policy.OBSERVATION_LIMIT:
                observations.append({
                    "rule_id": policy.RULE_ID, "status": policy.OBSERVATION, "confidence": "bounded-direct-call",
                    "caller": caller, "caller_code_reference_id": graph["code_reference_id"],
                    "caller_table_row": graph["table_row"], "callee": callee, "entry": dest,
                    "site": {"file_offset": graph["file_offset"] + delta, "virtual_address": site,
                             "bytes": word["bytes"], "target": target},
                    "flow": {"reachable_block": block["start"], "scope": "witnessed-normal-flow"},
                    "value_provenance": {"target": "pc-relative-signed-immediate", "arguments": "unproven"},
                })
    return _report(report, status, observations)


def _report(graph, status, observations):
    counts = graph["counts"]
    partial = 0
    for sample in graph["graphs"]:
        start = sample["virtual_address"]
        if sample["issues"] and any(
            sample["words"][(pc - start) // 4]["decode"] == "decoded"
            for block in sample["blocks"] if block["reachable"] for pc in range(block["start"], block["end"], 4)
        ):
            partial += len(sample["attributed_functions"])
    return {"coverage": "partial-normal-flow", "selection_policy": policy.POLICY, "rule": policy.RULE,
            "eligible_functions": counts["eligible_functions"], "selected_functions": counts["functions"],
            "analyzed_functions": counts["analyzed_functions"], "partially_analyzed_functions": partial,
            "unexamined_functions": counts["eligible_functions"] - counts["analyzed_functions"],
            "calls": dict(status), "withheld_observations": status[policy.OBSERVATION] - len(observations),
            "observations": observations}


def evaluate(apk, *, decode, elf_policy=DEFAULT_ELF_PARSER_POLICY):
    def inspect(*args):
        def analyze(reader, streams, recovery, layouts):
            objects = {stream["role"]: {r["reference_id"]: r for r in stream["records"]}
                       for stream in recovery["streams"]}
            identities, methods = {}, set()
            for stream in streams:
                role = stream["role"]
                for function in stream["functions"]:
                    if function["association"] not in ("retained-owned", "retained-shared"):
                        continue
                    key = role, function["reference_id"]
                    identity, method = _identity(objects[role][key[1]], objects)
                    if identity is not None:
                        identities[key] = identity
                    if method:
                        methods.add(key)
            result = sa4._graphs(reader, streams, recovery, layouts, decode, _select(streams, objects, methods))
            result["sa5"] = _evidence(result["sa4"], identities, methods)
            return result

        return sa3._inspect(*args, analyze=analyze)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        try:
            decode = arm64.load_capstone()
        except (ImportError, OSError, ValueError) as exc:
            raise sa4.GraphError("sa5-capstone-unavailable-or-incompatible") from exc
        result = evaluate(args.apk, decode=decode)
        sa2._write_private_ledger(args.private_ledger, result, byte_limit=policy.LEDGER_BYTES,
                                 limit_reason="sa5-ledger-budget")
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (sa0.SnapshotPrefixError, sa1.SnapshotMetadataError, sa2.ObjectRecoveryError,
            sa3.FunctionRecoveryError, sa4.GraphError) as exc:
        print(str(exc), file=sys.stderr)
    except ValueError:
        print("sa5-validation-failed", file=sys.stderr)
    except OSError:
        print("sa5-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA5_PRIVATE_LEDGER=written")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
