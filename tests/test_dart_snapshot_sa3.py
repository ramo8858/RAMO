"""Source-derived SA-3 cases with synthetic, non-executable APK fixtures."""

import io
import os
import struct
import subprocess
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest import skipUnless
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.dart_semantic import objects, functions
from ramo.tests import compare_dart_snapshot_sa3 as oracle
from ramo.native.dart_semantic import arm64 as arm64
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_dart_snapshot_sa2 as sa2, evaluate_dart_snapshot_sa3 as sa3
from ramo.tests import evaluate_flutter_aot_fl5 as fl5
from ramo.tests.test_dart_snapshot_sa0 import _snapshot_data
from ramo.tests.test_dart_snapshot_sa1 import _stream, _table
from ramo.tests.test_dart_snapshot_sa2 import _signed, _tag
from ramo.tests.test_flutter_aot_compat_fl4 import _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


def _ref(*ids):
    return bytes(i + 128 for i in ids)


def _elf(*, pool_flags=1, payload_info=9, pc=172, pool_length=5, code_owner=12, truncated=False,
         unsupported=False):
    def data(base, total, clusters, retained, wire, table):
        payload = _stream(base, total, clusters, retained, 64) + wire
        snapshot = _snapshot_data(payload, features=_features(), version=FORMAT_ID)[:-128]
        return snapshot + struct.pack("<QQ", 64 + len(table), 0) + bytes(48) + table

    vm = data(2, 4, 2, 1, _tag(93, 66) + _stream(1, 2) + _tag(18) + _stream(1) + _signed(4) + _stream(0)
              + _stream(2) + b"V" + _stream(0) + _ref(*([1] * 6)), _table(pcs=(128, 132, 172), retained=2))
    names = (b"syntheticFunction", b"SyntheticClass", b"synthetic:library", b"<anonymous closure>")
    lengths = [2 * len(name) for name in names]
    allocations = (_tag(93, 66) + _stream(4, *lengths, 66, 0, 0, 0, 0, 0)
                   + _tag(18) + _stream(2) + _signed(4) * 2 + _stream(1) + _signed(4)
                   + _tag(7) + _stream(6) + _tag(57, 2) + _stream(1)
                   + _tag(5) + _stream(0, 1) + _tag(13) + _stream(1) + _tag(23) + _stream(1, 5))
    fill = b"".join(_stream(length) + name for length, name in zip(lengths, names, strict=True))
    fill += _stream(payload_info) + _ref(code_owner, 1, 1, 1, 1, 1) + _stream(0) + _ref(1, 1, 1, 1, 1, 1)
    fill += _ref(1, 1, 1, 1, 1, 1)
    fill += b"".join(_ref(name, 19, 1, 1) + _stream(index) + _signed(kind)
                     for name, index, kind in ((5, 2, 0), (8, 2, 1), (1, 7, 0), (5, 1, 0), (5, 0, 0), (5, 4, 0)))
    fill += _ref(1, 1, 1, 13, 1, 1)
    fill += _ref(6, *([1] * 6), 20, *([1] * 5)) + _signed(175) + _signed(0) * 6 + _stream(0)
    fill += _ref(7, 7, *([1] * 8)) + _signed(0) * 2 + bytes([3, 0])
    fill += _stream(pool_length) + bytes([pool_flags]) + _ref(5) + b"\x01" + _ref(9) + b"\x00" + _signed(-8)
    fill += b"\x61" if truncated else b"\x61\x02"
    if unsupported:
        allocations += _tag(28) + _stream(1, 0)
    isolate = data(4, 21 + unsupported, 7 + unsupported, 2, allocations + fill,
                   _table(pcs=(128, 132, pc), retained=1))
    words = (0xD503201F, 0x94000002, 0x54000040, 0xD63F0000, 0xF9400B60,
             0x10000000, 0xD65F03C0, 0xFFFFFFFF, 0x14000001, 0xD65F03C0)
    code = struct.pack("<16I", *words, *([0xD503201F] * 6))
    text = struct.pack("<QQ", 192, 64) + bytes(48) + struct.pack("<QQ", (21 << 12) | (8 << 8) | 48, 64) + bytes(48) + code
    return _fixture(vm=vm, isolate=isolate, instructions=(text, text))


class DartSnapshotSa3Tests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def report(self, **options):
        apk = self.apk((APP, _elf(**options)))
        before = apk.read_bytes()
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            report = sa3.evaluate(apk)
        self.assertEqual(apk.read_bytes(), before)
        self.assertFalse(list(self.workspace_parent.iterdir()))
        return report

    def test_closure_class_library_pool_and_function_index_mapping(self):
        report = self.report()
        stream = report["sa3"]["streams"][1]
        recovered = {r["reference_id"]: r for r in report["sa3_objects"]["streams"][1]["records"]}
        primary, shared, invalid, discarded, lazy, deferred = stream["functions"]
        self.assertEqual([f["association"] for f in stream["functions"]],
                         ["retained-owned", "retained-shared", "invalid-code-index", "discarded-code", "lazy-compile-stub", "deferred-code"])
        self.assertEqual([primary[k]["reference_id"] for k in ("name", "owner_class_name", "library_name")], [5, 6, 7])
        self.assertEqual(recovered[5]["value"], "syntheticFunction")
        self.assertTrue(shared["anonymous_closure"])
        self.assertIsNone(invalid["name"])
        self.assertIsNone(discarded["code_reference_id"])
        self.assertIsNone(lazy["table_row"])
        self.assertEqual(deferred["code_reference_id"], 11)
        self.assertEqual(recovered[18]["object_type"], "Closure")
        self.assertEqual(recovered[18]["references"][3]["reference_id"], 13)
        self.assertEqual(recovered[19]["object_type"], "Class")
        entries = stream["pools"][0]["entries"]
        self.assertEqual([entries[0]["target_type"], entries[1]["target_type"], entries[2]["value"]],
                         ["OneByteString", "Code", -8])
        self.assertEqual([e["behavior"] for e in entries[3:]], ["switchable-call-miss", "lazy-native-link"])
        row = stream["ranges"][1]
        self.assertEqual(row["attributed_functions"], [12, 13])
        self.assertEqual(row["entry_points"]["entry"]["image_offset"], 156)
        self.assertEqual(row["entry_points"]["unchecked"]["image_offset"], 160)
        self.assertEqual(row["upper_bound_bytes"], 40)
        self.assertEqual(row["instructions"][0]["witness"]["kind"], "direct-call")
        self.assertEqual(row["instructions"][3]["witness"]["candidate_pool_reference_id"], 21)
        self.assertEqual(row["instructions"][3]["witness"]["resolution"], "pp-binding-unverified")

    def test_code_owner_conflict_or_wrong_type_does_not_attribute(self):
        for owner, reason in ((15, "code-owner-conflict"), (19, "code-owner-unverified")):
            with self.subTest(owner=owner):
                stream = self.report(code_owner=owner)["sa3"]["streams"][1]
                self.assertEqual(stream["functions"][0]["association"], reason)
                self.assertEqual(stream["ranges"][1]["attributed_functions"], [])

    def test_known_function_and_pool_survive_later_unsupported_fill(self):
        report = self.report(unsupported=True)
        recovered = report["sa3_objects"]["streams"][1]
        self.assertEqual(recovered["blocker"], {"phase": "fill", "cid": 28,
                                               "file_offset": recovered["fill_end_file_offset"]})
        self.assertEqual(report["sa3"]["streams"][1]["functions"][0]["association"], "retained-owned")
        self.assertEqual(len(report["sa3"]["streams"][1]["pools"]), 1)

    def test_bounded_instance_bitmap_and_unboxed_word_pairs(self):
        def inspect(data, *, limit=524_288):
            with sa2.BoundedFileReader(io.BytesIO(data), file_size=len(data), policy=DEFAULT_ELF_PARSER_POLICY) as reader:
                cursor = sa2._Cursor(reader, 0, len(data))
                layout = sa2._Allocation(175, 5, 2, 0, instance_layout=(4, 4))
                state = sa2._Snapshot("isolate-data", 4, 6, 0)
                with patch.object(sa3.fills, "_INSTANCE_FIELD_LIMIT", limit):
                    records = [sa3.fills.instance_fill(cursor, layout, i, state) for i in range(2)]
                return records

        raw = _stream(4) + (_signed(7) + _signed(0) + _ref(3)) * 2
        first, second = inspect(raw)
        self.assertEqual([first["fill_size_bytes"], second["fill_size_bytes"]], [4, 3])
        self.assertEqual(first["references"][0]["field"], 3)
        self.assertEqual(second["references"][0]["file_offset"], 6)
        with self.assertRaisesRegex(ValueError, "sa3-instance-unboxed-high-word"):
            inspect(_stream(4) + (_signed(7) + _signed(1) + _ref(3)) * 2)
        with self.assertRaisesRegex(ValueError, "sa3-instance-field-budget"):
            inspect(raw, limit=3)

    def test_record_fill_checks_shape_against_allocation(self):
        state = sa2._Snapshot("isolate-data", 4, 6, 0)
        allocation = sa2._Allocation(67, 5, 1, 0, entries=[(3, 2)])
        for shape in (0x10002, 0x10003):
            data = _stream(shape) + _ref(3, 4)
            with sa2.BoundedFileReader(io.BytesIO(data), file_size=len(data), policy=DEFAULT_ELF_PARSER_POLICY) as reader:
                cursor = sa2._Cursor(reader, 0, len(data))
                if shape == 0x10002:
                    record = sa3.fills._record_fields(cursor, allocation, 0, state)
                    self.assertEqual([r["reference_id"] for r in record["references"]], [3, 4])
                else:
                    with self.assertRaisesRegex(ValueError, "sa3-record-shape-mismatch"):
                        sa3.fills._record_fields(cursor, allocation, 0, state)

    def test_malformed_pool_and_out_of_range_or_truncated_instructions(self):
        for options, reason in (({"pool_flags": 0x21}, "sa3-pool-entry-invalid"),
                                ({"pool_length": 6}, "sa3-pool-length-mismatch"),
                                ({"truncated": True}, "sa2-stream-truncated"),
                                ({"payload_info": 127}, "sa3-entry-point-invalid"),
                                ({"pc": 192}, "sa1-table-pc-invalid"),
                                ({"pc": 170}, "sa1-table-pc-invalid")):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, reason):
                self.report(**options)

    def test_resource_limits_bound_instructions_functions_pool_and_ledger(self):
        with patch.object(functions, "_INSTRUCTION_LIMIT", 1):
            report = self.report()["sa3"]
        self.assertEqual((report["attempted_instructions"], report["executable_bytes_read"]), (1, 4))
        self.assertEqual(report["streams"][1]["ranges"][1]["sample_status"], "budget-limited")
        with patch.object(functions, "_FUNCTION_LIMIT", 1), self.assertRaisesRegex(ValueError, "sa3-function-budget"):
            self.report()
        with patch.object(sa3.fills, "_POOL_LIMIT", 1), self.assertRaisesRegex(ValueError, "sa3-pool-entry-budget"):
            self.report()
        ledger = self.root / "bounded.json"
        with self.assertRaisesRegex(ValueError, "sa3-ledger-budget"):
            sa2._write_private_ledger(ledger, {"sample": "too large"}, byte_limit=5)
        self.assertFalse(ledger.exists())

    def test_reference_policy_isolated_from_sa2_and_honors_both_ceilings(self):
        baseline = self.report()
        self.assertEqual(baseline["sa3"]["reference_limits"], {"per_stream": 1_048_576, "per_artifact": 1_310_720})
        limit = functions._REFERENCE_POLICY.per_stream
        with sa2.BoundedFileReader(io.BytesIO(b"\x81\x81"), file_size=2, policy=DEFAULT_ELF_PARSER_POLICY) as reader:
            state = sa2._Snapshot("isolate-data", 1, 3, 0, edges=limit - 1, reference_limit=limit)
            cursor = sa2._Cursor(reader, 0, 2)
            self.assertEqual(sa2._references(cursor, range(1), state, cid=67)[0]["reference_id"], 1)
            self.assertEqual(state.edges, 1_048_576)
            with self.assertRaisesRegex(sa2.ObjectRecoveryError, "sa2-reference-budget .*reference_limit=1048576"):
                sa2._references(cursor, range(1), state, cid=67)
            self.assertEqual(cursor.offset, 1)
        apk = self.apk((APP, _elf()))
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(objects, "_EDGE_LIMIT", 5)):
            with self.assertRaisesRegex(sa2.ObjectRecoveryError, "sa2-reference-budget role=vm-data cid=18"):
                sa2.evaluate(apk)
            self.assertEqual(sa3.evaluate(apk)["sa3_objects"], baseline["sa3_objects"])
        with patch.object(functions, "_REFERENCE_POLICY", sa2._ReferencePolicy(73, 79)):
            self.assertEqual(self.report()["sa3_objects"], baseline["sa3_objects"])
        for policy, scope in ((sa2._ReferencePolicy(72, 79), "stream"), (sa2._ReferencePolicy(73, 78), "artifact")):
            with (self.subTest(scope=scope), patch.object(functions, "_REFERENCE_POLICY", policy),
                  self.assertRaisesRegex(sa2.ObjectRecoveryError,
                                         "sa2-reference-budget role=isolate-data cid=23 .*"
                                         "consumed_references=72 requested_references=1 reference_limit=72 "
                                         f"budget_scope={scope}")):
                self.report()
            self.assertFalse(list(self.workspace_parent.iterdir()))

    def test_reference_budget_diagnostic_is_symbolic_and_withholds_ledger(self):
        apk = self.apk((APP, _elf()))
        ledger = self.root / "private.json"
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(functions, "_REFERENCE_POLICY", sa2._ReferencePolicy(5, 80)),
              patch.object(sa3.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
            self.assertEqual(sa3.main([str(apk), "--private-ledger", str(ledger)]), 1)
        self.assertFalse(ledger.exists())
        self.assertFalse(list(self.workspace_parent.iterdir()))
        self.assertEqual(stdout.getvalue(), "")
        self.assertRegex(stderr.getvalue().strip(), r"\Asa2-reference-budget role=vm-data cid=18 file_offset=\d+ "
                         r"consumed_references=0 requested_references=6 reference_limit=5 budget_scope=stream "
                         r"remaining_stream_bytes=6\Z")

    def test_independent_compare_matches_and_detects_changed_indices_and_bytes(self):
        apk = self.apk((APP, _elf()))
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(fl5, "temporary_scan_workspace", side_effect=self.workspace)):
            first, tables, objects, actual = (stage.evaluate(apk) for stage in (sa0, sa1, sa2, sa3))
            structural = fl5.evaluate_fixture(apk, "arm64-v8a")
        self.assertEqual(objects["sa2"]["streams"][1]["blocker"]["cid"], 57)
        oracle.compare(apk, actual, objects, tables, first, structural)
        stream = actual["sa3"]["streams"][1]
        stream["functions"][0]["code_reference_id"] = 10
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, objects, tables, first, structural)
        stream["functions"][0]["code_reference_id"] = 9
        stream["pools"][0]["entries"][2]["value"] = 8
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, objects, tables, first, structural)
        stream["pools"][0]["entries"][2]["value"] = -8
        stream["ranges"][1]["instructions"][0]["bytes"] = "1f2003d5"
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, objects, tables, first, structural)

    def test_descriptor_mutation_and_cleanup_fail_closed(self):
        evaluate = sa3._inspect

        def mutate(fd, *args, **kwargs):
            pending = evaluate(fd, *args, **kwargs)
            os.ftruncate(fd, os.fstat(fd).st_size - 1)
            return pending

        @contextmanager
        def fail_cleanup():
            with self.workspace() as workspace:
                yield workspace
            raise OSError(str(self.root))

        apk = self.apk((APP, _elf()))
        ledger = self.root / "private.json"
        for workspace, inspect, reason in ((self.workspace, mutate, "sa0-payload-changed"),
                                           (fail_cleanup, evaluate, "sa3-io-or-cleanup-failed")):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.object(sa0, "temporary_scan_workspace", side_effect=workspace),
                  patch.object(sa3, "_inspect", side_effect=inspect), patch.object(sa3.sys, "platform", "linux"),
                  redirect_stdout(stdout), redirect_stderr(stderr)):
                self.assertEqual(sa3.main([str(apk), "--private-ledger", str(ledger)]), 1)
            self.assertFalse(ledger.exists())
            self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", reason))

    def test_arm64_witnesses_and_unknown_words(self):
        vectors = {0x97FFFFFF: ("direct-call", 0x1000), 0x14000000: ("direct-branch", 0x1004),
                   0x54000020: ("conditional-branch", 0x1008), 0x35000020: ("conditional-branch", 0x1008),
                   0x36000020: ("conditional-branch", 0x1008), 0x10000000: ("pc-relative-address", 0x1004),
                   0xB0000000: ("pc-relative-page", 0x2000), 0x58000020: ("pc-relative-literal", 0x1008)}
        for word, (kind, target) in vectors.items():
            self.assertEqual(arm64.witness(word, 0x1004), {"kind": kind, "target": target})
        self.assertEqual(arm64.witness(0xD63F0040, 0), {"kind": "indirect-call", "register": 2})
        self.assertEqual(arm64.witness(0xD65F03C0, 0), {"kind": "return", "register": 30})
        self.assertEqual(arm64.witness(0xFFFFFFFF, 0), {"kind": "unclassified"})

    def test_optional_capstone_is_explicit_and_decoder_reports_unknown(self):
        apk = self.apk((APP, _elf()))
        ledger = self.root / "private.json"
        stderr = io.StringIO()
        with (patch.object(sa3.sys, "platform", "linux"), redirect_stderr(stderr),
              patch.object(arm64, "load_capstone", side_effect=ImportError(str(self.root)))):
            self.assertEqual(sa3.main([str(apk), "--private-ledger", str(ledger), "--capstone"]), 1)
        self.assertEqual(stderr.getvalue().strip(), "sa3-capstone-unavailable-or-incompatible")
        self.assertFalse(ledger.exists())
        with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
            result = sa3.evaluate(apk, decode=lambda raw, _: None if raw == b"\xff" * 4 else {"mnemonic": "synthetic"})
        self.assertEqual(result["sa3"]["attempted_instructions"] - result["sa3"]["decoded_instructions"], 1)

    def test_approved_objdump_comparison_is_bounded_and_checks_the_target(self):
        executable = self.root / "synthetic-objdump"
        executable.touch()
        item = {"status": "decoded", "bytes": "02000094", "detail": {"mnemonic": "bl"},
                "witness": {"kind": "direct-call", "target": 0x1008}}
        analysis = {"backend": "capstone-5.0.6", "streams": [
            {"ranges": [{"virtual_address": 0x1000, "instructions": [item]}]}]}
        output = subprocess.CompletedProcess([], 0, b"  1000:\t94000002 \tbl\t0x1008\n", b"")
        with (patch.object(oracle.subprocess, "run", return_value=output) as run,
              patch.object(oracle, "TemporaryDirectory", side_effect=self.workspace_parent_temp)):
            self.assertEqual(oracle._objdump_check(executable, analysis), 1)
            self.assertEqual(run.call_args.kwargs["timeout"], 5)
            item["witness"]["target"] += 4
            with self.assertRaises(ValueError):
                oracle._objdump_check(executable, analysis)
        self.assertFalse(list(self.workspace_parent.iterdir()))

    def workspace_parent_temp(self):
        from tempfile import TemporaryDirectory

        return TemporaryDirectory(dir=self.workspace_parent)

    @skipUnless(os.environ.get("RAMO_SA3_APPROVED_CAPSTONE") == "1", "requires explicitly approved Capstone 5.0.6")
    def test_approved_capstone_general_instruction_details(self):
        decode = arm64.load_capstone()
        add = decode(bytes.fromhex("20040091"), 0x1000)
        self.assertEqual((add["mnemonic"], add["operands"]),
                         ("add", [{"type": "register", "register": "x0"},
                                  {"type": "register", "register": "x1"}, {"type": "immediate", "value": 1}]))
        branch = decode(bytes.fromhex("02000094"), 0x1000)
        self.assertEqual((branch["mnemonic"], branch["operands"][0]["value"]), ("bl", 0x1008))
        self.assertIsNone(decode(b"\xff" * 4, 0x1000))
