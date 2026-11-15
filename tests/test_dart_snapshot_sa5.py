"""Synthetic typed SDK call evidence and negative controls for the private trial."""

import io
import json
import os
import struct
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from copy import deepcopy
from unittest import skipUnless
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.dart_semantic import graphs
from ramo.tests import compare_dart_snapshot_sa5 as independent
from ramo.native.dart_semantic import contract as policy
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_dart_snapshot_sa2 as sa2, evaluate_dart_snapshot_sa3 as sa3
from ramo.tests import evaluate_dart_snapshot_sa4 as sa4, evaluate_dart_snapshot_sa5 as sa5
from ramo.tests import evaluate_flutter_aot_fl5 as fl5
from ramo.tests.test_dart_snapshot_sa0 import _snapshot_data
from ramo.tests.test_dart_snapshot_sa1 import _stream, _table
from ramo.tests.test_dart_snapshot_sa2 import _signed, _tag
from ramo.tests.test_dart_snapshot_sa3 import _ref
from ramo.tests.test_dart_snapshot_sa4 import _bl, _decoder
from ramo.tests.test_flutter_aot_compat_fl4 import _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


def _elf(*, mode="call", uri=b"dart:math", cls=b"_Random@123", shared=False, caller_shared=False,
         function_kind=0, key=b"@123", method=b"nextInt"):
    def snapshot(base, total, clusters, retained, wire):
        table = _table(pcs=(128, 132, 172), retained=3 - retained)
        payload = _stream(base, total, clusters, retained, 64) + wire
        header = _snapshot_data(payload, features=_features(), version=FORMAT_ID)[:-128]
        return header + struct.pack("<QQ", 64 + len(table), 0) + bytes(48) + table

    vm = snapshot(2, 4, 2, 1, _tag(93, 66) + _stream(1, 2) + _tag(18) + _stream(1) + _signed(4)
                  + _stream(0, 2) + b"V" + _stream(0) + _ref(*([1] * 6)))
    names = (b"syntheticToken", b"SyntheticClass", b"synthetic:fixture", method, cls, uri, key, b"unused")
    lengths = [2 * len(name) for name in names]
    caller_class, callee_class = 17 + shared + caller_shared, 18 + shared + caller_shared
    caller_lib, callee_lib = callee_class + 1, callee_class + 2
    allocations = (_tag(93, 66) + _stream(len(names), *lengths, 66, 0, *([0] * len(names)))
                   + _tag(18) + _stream(2) + _signed(4) * 2 + _stream(0)
                   + _tag(7) + _stream(2 + shared + caller_shared)
                   + _tag(5) + _stream(0, 2) + _tag(13) + _stream(2))
    fill = b"".join(_stream(length) + name for length, name in zip(lengths, names, strict=True))
    fill += b"".join(_stream(0) + _ref(owner, 1, 1, 1, 1, 1) for owner in (15, 16))
    fill += _ref(5, caller_class, 1, 1) + _stream(2) + _signed(0)
    fill += _ref(8, callee_class, 1, 1) + _stream(3) + _signed(function_kind)
    if shared:
        fill += _ref(12, callee_class, 1, 1) + _stream(3) + _signed(0)
    if caller_shared:
        fill += _ref(12, caller_class, 1, 1) + _stream(2) + _signed(0)
    for cid, name, library in ((175, 6, caller_lib), (176, 9, callee_lib)):
        fill += _ref(name, *([1] * 6), library, *([1] * 5)) + _signed(cid) + _signed(0) * 6 + _stream(0)
    for url, private in ((7, 1), (10, 11)):
        fill += _ref(url, url, private, *([1] * 7)) + _signed(0) * 2 + bytes([3, 0])
    isolate = snapshot(4, callee_lib, 5, 2, allocations + fill)
    ret = 0xD65F03C0
    words = {
        "call": (_bl(132, 172), ret),
        "unreachable": (ret, _bl(136, 172), ret),
        "unknown-flow": (0xFFFFFFFF, _bl(136, 172), ret),
        "unmodeled-effect": (0xEB01001F, _bl(136, 172), ret),
        "none": (ret,),
        "indirect": (0xD63F0200, ret),
        "tail": (0x1400000A, ret),
        "interior": (_bl(132, 176), ret),
        "two": (_bl(132, 172), _bl(136, 172), ret),
        "conflict": (0x54000060, 0xD2800020, 0x14000002, 0xD2800040, _bl(148, 172), ret),
    }[mode]
    code = struct.pack("<16I", ret, *words, *([ret] * (15 - len(words))))
    text = (struct.pack("<QQ", 192, 64) + bytes(48) +
            struct.pack("<QQ", (21 << 12) | (8 << 8) | 48, 64) + bytes(48) + code)
    return _fixture(vm=vm, isolate=isolate, instructions=(text, text))


class DartSnapshotSa5Tests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def evaluate(self, **options):
        apk = self.apk((APP, _elf(**options)))
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            result = sa5.evaluate(apk, decode=_decoder)
        self.assertFalse(list(self.workspace_parent.iterdir()))
        return result

    def priors(self, apk):
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(fl5, "temporary_scan_workspace", side_effect=self.workspace)):
            prior = [stage.evaluate(apk) for stage in (sa0, sa1, sa2, sa3)]
            return (sa4.evaluate(apk, decode=_decoder), *reversed(prior), fl5.evaluate_fixture(apk, "arm64-v8a"))

    def test_reachable_call_joins_typed_identities_and_real_instruction(self):
        report = self.evaluate()
        trial = report["sa5"]
        finding, = trial["observations"]
        self.assertEqual((finding["caller"]["function"], finding["callee"]["function"]),
                         (["isolate-data", 15], ["isolate-data", 16]))
        self.assertEqual(finding["callee"]["owner_class"], ["isolate-data", 18])
        self.assertEqual(finding["callee"]["library"], ["isolate-data", 20])
        self.assertEqual(trial["calls"][policy.OBSERVATION], 1)
        self.assertEqual(finding["site"]["bytes"], "0a000094")
        self.assertEqual(finding["site"]["target"] - finding["site"]["virtual_address"], 40)
        self.assertEqual(finding["value_provenance"], {"target": "pc-relative-signed-immediate", "arguments": "unproven"})
        self.assertEqual(finding["confidence"], "bounded-direct-call")
        self.assertEqual(trial["coverage"], "partial-normal-flow")
        self.assertEqual(report["sa4"]["selected_functions"][0], ["isolate-data", 16])
        self.assertEqual(report["sa4"]["graphs"][0]["calls"][0]["register_values"]["x0"]["kind"], "unknown")

    def test_names_without_behavior_and_nonidentical_typed_associations(self):
        for options in ({"mode": "none"}, {"cls": b"_SecureRandom"}, {"uri": b"synthetic:dart:math"},
                        {"cls": b"_Random@999"}, {"key": b"@wrong"}, {"function_kind": 1},
                        {"method": b"nextDouble"}, {"mode": "interior"}):
            with self.subTest(options=options):
                self.assertEqual(self.evaluate(**options)["sa5"]["observations"], [])
        self.assertEqual(len(self.evaluate(cls=b"_Random")["sa5"]["observations"]), 1)

    def test_unreachable_unknown_indirect_tail_and_conflicting_values(self):
        for mode in ("unreachable", "unknown-flow", "indirect", "tail"):
            with self.subTest(mode=mode):
                trial = self.evaluate(mode=mode)["sa5"]
                self.assertEqual(trial["observations"], [])
                self.assertEqual(trial["calls"][policy.INSUFFICIENT], int(mode == "indirect"))
                self.assertEqual(trial["calls"][policy.UNSUPPORTED], int(mode == "tail"))
        report = self.evaluate(mode="conflict")
        call, = report["sa4"]["graphs"][0]["calls"]
        self.assertEqual(call["register_values"]["x0"]["kind"], "conflicting")
        finding, = report["sa5"]["observations"]
        self.assertEqual(finding["value_provenance"]["arguments"], "unproven")
        with patch.object(graphs, "_RANGE_BYTES", 8):
            incomplete = self.evaluate(mode="conflict")["sa5"]
        self.assertEqual(incomplete["observations"], [])
        self.assertGreater(incomplete["partially_analyzed_functions"], 0)
        with patch.object(graphs, "_RANGE_BYTES", 4):
            self.assertEqual(len(self.evaluate()["sa5"]["observations"]), 1)
        tentative = self.evaluate(mode="unmodeled-effect")["sa5"]
        self.assertEqual(tentative["observations"], [])
        self.assertEqual(tentative["calls"][policy.REVIEW], 1)

    def test_shared_caller_or_callee_and_ambiguous_target_require_review(self):
        for options in ({"shared": True}, {"caller_shared": True}):
            with self.subTest(options=options):
                trial = self.evaluate(**options)["sa5"]
                self.assertEqual(trial["observations"], [])
                self.assertEqual(trial["calls"][policy.REVIEW], 1)
        graph = self.evaluate()["sa4"]
        entry = graph["entry_targets"][0]["destinations"]
        entry.append({**entry[0], "role": "vm-data", "function_ids": []})
        graph["graphs"][0]["calls"][0]["status"] = "ambiguous-entry"
        trial = sa5._evidence(graph, {}, {("isolate-data", 16)})
        self.assertEqual(trial["observations"], [])
        self.assertEqual(trial["calls"][policy.REVIEW], 1)

    def test_deduplication_coverage_and_evidence_cap(self):
        report = self.evaluate(mode="two")
        observations = report["sa5"]["observations"]
        self.assertEqual(len(observations), 2)
        graph = report["sa4"]
        identities = {tuple(observations[0][key]["function"]): observations[0][key] for key in ("caller", "callee")}
        graph["graphs"][0]["calls"].extend(graph["graphs"][0]["calls"])
        with patch.object(policy, "OBSERVATION_LIMIT", 1):
            capped = sa5._evidence(graph, identities, {("isolate-data", 16)})
        self.assertEqual(capped["observations"], observations[:1])
        self.assertEqual(capped["withheld_observations"], 1)
        self.assertEqual(capped["calls"][policy.OBSERVATION], 2)
        with patch.object(graphs, "_RANGE_COUNT", 1):
            trial = self.evaluate()["sa5"]
        self.assertEqual((trial["eligible_functions"], trial["selected_functions"], trial["unexamined_functions"]), (2, 1, 1))
        self.assertEqual(trial["observations"], [])

    def test_targeted_selection_is_bounded_and_keeps_a_spread(self):
        role = "vm-data"
        ranges = [{"attributed_functions": [i]} for i in range(1, 1001)]
        functions = [{"reference_id": i, "name": {"role": role, "reference_id": i},
                      "owner_class_name": None, "library_url": None} for i in range(1, 1001)]
        objects = {role: {i: {"value": "random" if i % 2 else "other"} for i in range(1, 1001)}}
        selected = sa5._select([{"role": role, "functions": functions, "ranges": ranges}], objects, {(role, 700)})
        self.assertEqual(len(set(selected)), 512)
        self.assertEqual(selected[0], (role, 700))
        self.assertEqual(sum(ref % 2 == 0 for _, ref in selected[:384]), 1)
        self.assertEqual(selected[-1], (role, 1000))

    def test_independent_semantic_comparison_withholds_mutated_claims(self):
        apk = self.apk((APP, _elf()))
        prior = self.priors(apk)
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            current = sa5.evaluate(apk, decode=_decoder)
        independent.compare(apk, current, *prior)
        for section, field, value in (
            ("site", "bytes", "00000000"), ("site", "target", 4), ("site", "file_offset", 0),
            ("callee", "library", ["isolate-data", 19]), ("flow", "reachable_block", 0),
            ("value_provenance", "arguments", "verified"),
        ):
            with self.subTest(field=field):
                forged = deepcopy(current)
                forged["sa5"]["observations"][0][section][field] = value
                with self.assertRaises(ValueError):
                    independent.compare(apk, forged, *prior)
        forged = deepcopy(current)
        forged["sa5"]["observations"].clear()
        with self.assertRaises(ValueError):
            independent.compare(apk, forged, *prior)
        forged_graph = deepcopy(prior[0])
        forged_graph["sa4"]["graphs"][0]["words"][0]["bytes"] = "00000000"
        with self.assertRaises(ValueError):
            independent.compare(apk, current, forged_graph, *prior[1:])
        with patch.object(policy, "OBSERVATION_LIMIT", 0):
            with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                limited = sa5.evaluate(apk, decode=_decoder)
            independent.compare(apk, limited, *prior)
            self.assertEqual(limited["sa5"]["withheld_observations"], 1)

    def test_independent_comparator_rejects_forged_modeled_fallthrough(self):
        apk = self.apk((APP, _elf(mode="unmodeled-effect")))
        prior = self.priors(apk)
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            current = sa5.evaluate(apk, decode=_decoder)
        independent.compare(apk, current, *prior)
        graph = current["sa4"]
        graph["graphs"][0]["words"][0]["ir"] = {"op": "nop"}
        graph["counts"]["unsupported_ir"] -= 1
        identities, methods = independent._catalog(prior[1])
        current["sa5"] = sa5._evidence(graph, identities, methods)
        self.assertEqual(len(current["sa5"]["observations"]), 1)
        with self.assertRaises(ValueError):
            independent.compare(apk, current, *prior)

    def test_independent_comparator_agrees_on_non_positive_dispositions(self):
        cases = (({"shared": True}, policy.REVIEW),
                 ({"mode": "indirect"}, policy.INSUFFICIENT), ({"mode": "tail"}, policy.UNSUPPORTED))
        for options, status in cases:
            with self.subTest(status=status):
                apk = self.apk((APP, _elf(**options)))
                with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                    current = sa5.evaluate(apk, decode=_decoder)
                self.assertEqual(current["sa5"]["calls"][status], 1)
                independent.compare(apk, current, *self.priors(apk))

    def test_private_cli_withholds_ledger_on_budget_integrity_and_cleanup_failures(self):
        apk = self.apk((APP, _elf()))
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

        cases = ((self.workspace, mutate, policy.LEDGER_BYTES, "sa0-payload-changed"),
                 (fail_cleanup, inspect, policy.LEDGER_BYTES, "sa5-io-or-cleanup-failed"),
                 (self.workspace, inspect, 64, "sa5-ledger-budget"))
        for workspace, hook, limit, reason in cases:
            with self.subTest(reason=reason):
                stdout, stderr = io.StringIO(), io.StringIO()
                with (patch.object(sa0, "temporary_scan_workspace", side_effect=workspace),
                      patch.object(sa3, "_inspect", side_effect=hook),
                      patch.object(policy, "LEDGER_BYTES", limit),
                      patch.object(sa5.arm64, "load_capstone", return_value=_decoder),
                      patch.object(sa5.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
                    self.assertEqual(sa5.main([str(apk), "--private-ledger", str(ledger)]), 1)
                self.assertFalse(ledger.exists())
                self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", reason))
                self.assertFalse(list(self.workspace_parent.iterdir()))
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(sa5.arm64, "load_capstone", return_value=_decoder),
              patch.object(sa5.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
            self.assertEqual(sa5.main([str(apk), "--private-ledger", str(ledger)]), 0)
            self.assertEqual(sa5.main([str(apk), "--private-ledger", str(ledger)]), 1)
        self.assertEqual(stdout.getvalue().strip(), "SA5_PRIVATE_LEDGER=written")
        self.assertEqual(stderr.getvalue().strip(), "sa5-io-or-cleanup-failed")
        if os.name == "posix":
            self.assertEqual(ledger.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(json.loads(ledger.read_bytes())["sa5"]["observations"]), 1)

    @skipUnless(os.environ.get("RAMO_SA3_APPROVED_CAPSTONE") == "1", "requires explicitly approved Capstone 5.0.6")
    def test_approved_capstone_semantic_trial(self):
        apk = self.apk((APP, _elf()))
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            current = sa5.evaluate(apk, decode=sa5.arm64.load_capstone())
        self.assertEqual(len(current["sa5"]["observations"]), 1)
        independent.compare(apk, current, *self.priors(apk))
