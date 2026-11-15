"""Synthetic normal-flow graphs with explicit ARM64 words and expected edges."""

import io
import json
import os
import struct
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest import skipUnless
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.dart_semantic import graphs
from ramo.tests import compare_dart_snapshot_sa4 as oracle
from ramo.native.dart_semantic import flow as flow
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_dart_snapshot_sa2 as sa2, evaluate_dart_snapshot_sa3 as sa3
from ramo.tests import evaluate_dart_snapshot_sa4 as sa4, evaluate_flutter_aot_fl5 as fl5
from ramo.tests.test_dart_snapshot_sa3 import _elf
from ramo.tests.test_flutter_aot_compat_fl4 import OFFSETS
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


def _decoder(raw, address):
    value = int.from_bytes(raw, "little")
    if value == 0xFFFFFFFF:
        return None
    return {"mnemonic": {0xEB01001F: "cmp", 0xD4200000: "brk"}.get(value, "synthetic")}


def _lift(*words, start=0x1000):
    return [flow.lift(word.to_bytes(4, "little"), start + 4 * i,
                      _decoder(word.to_bytes(4, "little"), start + 4 * i)) for i, word in enumerate(words)]


def _control(words, *, entries=(0x1000,), end=None, room=100):
    return flow.analyze(words, 0x1000, 0x1000 + len(words) * 4 if end is None else end, entries, room)


def _bl(source, target):
    return 0x94000000 | (((target - source) // 4) & 0x3FFFFFF)


def _graph_elf():
    blob = bytearray(_elf(unsupported=True))
    text = OFFSETS[3]
    words = [0xD503201F] * 16
    words[3] = _bl(text + 140, OFFSETS[1] + 172)
    words[4] = 0xD63F0200  # BLR x16
    words[5] = 0x10000002  # ADR x2, current PC
    words[6] = 0xD65F03C0  # RET
    words[7] = _bl(text + 156, text + 140)
    words[8] = 0x14000003  # B to the next row
    words[9] = 0xFFFFFFFF  # unknown, unreachable in this graph
    struct.pack_into("<16I", blob, text + 128, *words)
    return bytes(blob)


class DartSnapshotSa4Tests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def evaluate(self, apk, **kwargs):
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            return sa4.evaluate(apk, decode=_decoder, **kwargs)

    def test_conditional_cfg_merges_conflicting_register_values_and_clobbers_on_call(self):
        words = _lift(0x54000060, 0xD2800020, 0x14000002, 0xD2800040, 0x94000001, 0xD63F0200, 0xD65F03C0)
        blocks, _, facts, steps, converged = _control(words)
        self.assertEqual([b["start"] for b in blocks], [0x1000, 0x1004, 0x100C, 0x1010, 0x1014, 0x1018])
        self.assertTrue(all(b["reachable"] for b in blocks))
        self.assertEqual(blocks[0]["successors"], [
            {"kind": "taken", "target": 0x100C, "status": "sampled"},
            {"kind": "not-taken", "target": 0x1004, "status": "sampled"}])
        self.assertEqual(facts[0x1010]["x0"], {"kind": "conflicting", "value": None})
        self.assertEqual(facts[0x1014]["x0"], {"kind": "unknown", "value": None})
        self.assertTrue(converged)
        self.assertGreaterEqual(steps, len(words))

    def test_multiple_entries_cycle_unknown_controls_and_partial_sample(self):
        words = _lift(0x14000000, 0xFFFFFFFF, 0xD61F0200, 0x54000060)
        blocks, _, _, steps, converged = _control(words, entries=(0x1000, 0x1008, 0x100C), end=0x1020)
        self.assertTrue(converged)
        self.assertEqual(steps, 3)
        self.assertEqual([b["reachable"] for b in blocks], [True, False, True, True])
        self.assertEqual(blocks[0]["successors"], [{"kind": "branch", "target": 0x1000, "status": "sampled"}])
        self.assertEqual(blocks[2]["successors"], [{"kind": "indirect-branch", "target": None, "status": "unavailable"}])
        self.assertEqual([edge["status"] for edge in blocks[3]["successors"]], ["unsampled", "unsampled"])
        invalid, *_ = flow.analyze(_lift(0x17FFFFFF, start=0), 0, 4, (0,), 2)
        self.assertEqual(invalid[0]["successors"], [{"kind": "branch", "target": -4, "status": "invalid-target"}])

    def test_pc_relative_copy_arithmetic_and_pool_candidate_provenance(self):
        words = _lift(0x90000003, 0x91002063, 0xAA0303E0, 0xF9000060, 0xF9400B61,
                      0xD280041B, 0xF9400B62, 0x94000001, 0xD65F03C0)
        _, refs, facts, _, converged = _control(words)
        self.assertTrue(converged)
        self.assertEqual(refs, [
            {"site": 0x1000, "kind": "pc-address", "address": 0x1000},
            {"site": 0x100C, "kind": "memory-address", "operation": "store", "address": 0x1008},
            {"site": 0x1010, "kind": "pool-candidate", "slot": 0, "reason": "pp-binding-unverified"},
            {"site": 0x1018, "kind": "memory-address", "operation": "load", "address": 48},
        ])
        self.assertEqual(facts[0x101C]["x0"], {"kind": "address", "value": 0x1008})
        self.assertEqual(facts[0x101C]["x1"], {"kind": "pool-candidate", "value": 0})
        self.assertEqual(facts[0x101C]["x2"], {"kind": "unknown", "value": None})

    def test_unknown_data_invalidation_and_graph_work_limit(self):
        words = _lift(0xD2800020, 0xEB01001F, 0x94000001, 0xD4200000, 0xD65F03C0)
        blocks, _, facts, _, passed = _control(words)
        self.assertTrue(passed)
        self.assertEqual(facts[0x1008]["x0"], {"kind": "unknown", "value": None})
        self.assertEqual(blocks[1]["successors"][0]["kind"], "unsupported-control")
        self.assertFalse(blocks[2]["reachable"])
        _, xrefs, facts, steps, passed = _control(words, room=2)
        self.assertEqual((xrefs, facts, steps, passed), ([], {}, 0, False))

    def test_verified_calls_distinguish_shared_stubs_indirect_and_tail_candidates(self):
        apk = self.apk((APP, _graph_elf()))
        before = apk.read_bytes()
        result = self.evaluate(apk)["sa4"]
        graph, = result["graphs"]
        self.assertEqual(graph["attributed_functions"], [12, 13])
        self.assertEqual([(x["kind"], x["status"]) for x in graph["calls"]], [
            ("direct-call", "runtime-stub"), ("indirect-call", "unresolved-indirect"),
            ("direct-call", "shared-entry"), ("candidate-tail-call", "runtime-stub")])
        targets = {item["address"]: item["destinations"] for item in result["entry_targets"]}
        self.assertEqual(targets[graph["calls"][2]["target"]][0]["function_ids"], [12, 13])
        self.assertEqual(result["snapshot"][1]["blocker"]["cid"], 28)
        self.assertEqual(result["snapshot"][1]["pools"][0]["tagged_targets"], {"OneByteString": 1, "Code": 1})
        self.assertEqual(apk.read_bytes(), before)
        self.assertFalse(list(self.workspace_parent.iterdir()))

    def test_selection_spreads_and_collapses_aliases(self):
        rows = [("isolate-data", {"table_row": ref, "attributed_functions": [ref]}) for ref in range(1, 11)]
        with patch.object(graphs, "_RANGE_COUNT", 3):
            self.assertEqual([r["table_row"] for _, r in sa4._select(rows, ())], [1, 5, 10])
            with self.assertRaisesRegex(sa4.GraphError, "sa4-selection-budget"):
                sa4._select(rows, [("isolate-data", 1)] * 4)
        apk = self.apk((APP, _graph_elf()))
        selected = self.evaluate(apk, selections=(("isolate-data", 13), ("isolate-data", 12)))
        self.assertEqual(len(selected["sa4"]["graphs"]), 1)
        with self.assertRaisesRegex(sa4.GraphError, "sa4-selection-not-attributed"):
            self.evaluate(apk, selections=(("isolate-data", 16),))
        with patch.object(graphs, "_RANGE_BYTES", 8):
            analysis = self.evaluate(apk)["sa4"]
            sampled = analysis["graphs"][0]
            self.assertIn("sample-truncated", sampled["issues"])
            self.assertIn("entry-unsampled", sampled["issues"])
            self.assertEqual(sampled["value_flow_status"], "no-sampled-entry")
            self.assertEqual(analysis["counts"]["analyzed_functions"], 0)

    def test_target_classification_rejects_interior_ambiguous_and_invalid_entries(self):
        unique = {("isolate-data", 1): {"function_ids": [100]}}
        ambiguous = {**unique, ("vm-data", 1): {"function_ids": [21]}}
        entries = {0x1000: unique, 0x1008: ambiguous}
        extents = ((0x1000, 0x1010),)
        for target, status in ((0x1000, "resolved-entry"), (0x1008, "ambiguous-entry"),
                               (0x1004, "unmapped-executable"), (0x1010, "outside-snapshot-text"),
                               (0x1001, "invalid-target"), (-4, "invalid-target")):
            self.assertEqual(sa4._destination(target, entries, extents), status)

    def test_independent_original_bytes_and_graph_witnesses(self):
        apk = self.apk((APP, _graph_elf()))
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(fl5, "temporary_scan_workspace", side_effect=self.workspace)):
            prefix, table, objects, prior = (stage.evaluate(apk) for stage in (sa0, sa1, sa2, sa3))
            structural = fl5.evaluate_fixture(apk, "arm64-v8a")
        current = self.evaluate(apk)
        oracle.compare(apk, current, prior, objects, table, prefix, structural)
        graph = current["sa4"]["graphs"][0]
        self.assertEqual(graph["xrefs"][0]["kind"], "pc-address")
        for record, field, forged in (
            (graph["calls"][0], "target", 4), (graph["words"][0], "bytes", "00000000"),
            (graph["blocks"][0], "reachable", True), (graph["xrefs"][0], "address", 0),
        ):
            old = record[field]
            record[field] = forged
            with self.assertRaises(ValueError):
                oracle.compare(apk, current, prior, objects, table, prefix, structural)
            record[field] = old

    def test_code_mutation_cleanup_and_unapproved_decoder_withhold_ledger(self):
        apk = self.apk((APP, _graph_elf()))
        ledger = self.root / "private.json"
        inspect = sa3._inspect

        def mutate(fd, *args, **kwargs):
            result = inspect(fd, *args, **kwargs)
            os.ftruncate(fd, os.fstat(fd).st_size - 1)
            return result

        @contextmanager
        def fail_cleanup():
            with self.workspace() as workspace:
                yield workspace
            raise OSError(str(self.root))

        for workspace, hook, reason in ((self.workspace, mutate, "sa0-payload-changed"),
                                        (fail_cleanup, inspect, "sa4-io-or-cleanup-failed")):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.object(sa0, "temporary_scan_workspace", side_effect=workspace),
                  patch.object(sa3, "_inspect", side_effect=hook), patch.object(sa4.arm64, "load_capstone", return_value=_decoder),
                  patch.object(sa4.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
                self.assertEqual(sa4.main([str(apk), "--private-ledger", str(ledger)]), 1)
            self.assertFalse(ledger.exists())
            self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", reason))
        stderr = io.StringIO()
        with (patch.object(sa4.arm64, "load_capstone", side_effect=ImportError(str(self.root))),
              patch.object(sa4.sys, "platform", "linux"), redirect_stderr(stderr)):
            self.assertEqual(sa4.main([str(apk), "--private-ledger", str(ledger)]), 1)
        self.assertEqual(stderr.getvalue().strip(), "sa4-capstone-unavailable-or-incompatible")
        self.assertFalse(ledger.exists())

    def test_cli_publishes_only_after_cleanup_and_enforces_ledger_size(self):
        apk = self.apk((APP, _graph_elf()))
        ledger = self.root / "private.json"
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(sa4.arm64, "load_capstone", return_value=_decoder),
              patch.object(sa4.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
            with patch.object(sa4, "_LEDGER_BYTES", 64):
                self.assertEqual(sa4.main([str(apk), "--private-ledger", str(ledger)]), 1)
            self.assertFalse(ledger.exists())
            self.assertFalse(list(self.workspace_parent.iterdir()))
            self.assertEqual(sa4.main([str(apk), "--private-ledger", str(ledger)]), 0)
        report = json.loads(ledger.read_bytes())
        self.assertEqual(report["sa4"]["counts"]["instructions"], 10)
        self.assertTrue(all(type(value) is int for value in report["sa4"]["counts"].values()))
        self.assertNotIn("sa3_objects", report)
        self.assertFalse(list(self.workspace_parent.iterdir()))
        self.assertEqual((stdout.getvalue().strip(), stderr.getvalue().strip()),
                         ("SA4_PRIVATE_LEDGER=written", "sa4-ledger-budget"))

    @skipUnless(os.environ.get("RAMO_SA3_APPROVED_CAPSTONE") == "1", "requires explicitly approved Capstone 5.0.6")
    def test_approved_capstone_graph(self):
        apk = self.apk((APP, _graph_elf()))
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            analysis = sa4.evaluate(apk, decode=sa4.arm64.load_capstone())["sa4"]
        self.assertEqual(analysis["counts"]["call_shared-entry"], 1)
        self.assertEqual(analysis["counts"]["call_runtime-stub"], 2)
        self.assertEqual(analysis["counts"]["call_unresolved-indirect"], 1)
