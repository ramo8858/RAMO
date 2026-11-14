"""Source-derived fixtures and negative controls for private Dart SA-2."""

import io
import os
import struct
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.tests import compare_dart_snapshot_sa2 as oracle
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1, evaluate_dart_snapshot_sa2 as sa2
from ramo.tests import evaluate_flutter_aot_fl5 as fl5
from ramo.tests.test_dart_snapshot_sa0 import _snapshot_data
from ramo.tests.test_dart_snapshot_sa1 import _stream, _table
from ramo.tests.test_flutter_aot_compat_fl4 import _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID, candidate
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


def _signed(number):
    groups = []
    while not -64 <= number <= 63:
        groups.append(number % 128)
        number //= 128
    return bytes([*groups, number + 192])


def _tag(cid, flags=0):
    return _signed(cid * 4096 + flags)


def _test_elf(*, array_ref=3, array_type=1, malformed=None, unsupported=None):
    def data(base, objects, clusters, payload):
        wire = _stream(base, objects, clusters, 2, 64) + payload
        snapshot = _snapshot_data(wire, features=_features(), version=FORMAT_ID)[:-128]
        table = _table()
        return snapshot + struct.pack("<QQ", len(table) + 64, 0) + bytes(48) + table

    vm_alloc = _tag(93, 66) + _stream(2, 4, 5) + _tag(18) + _stream(2) + b"\xc4\xc4\x80"
    vm_strings = _stream(4) + b"A\xff" + _stream(5) + "🙂".encode("utf-16-le")
    vm = data(2, 6, 2, vm_alloc + vm_strings + (b"\x80" + bytes([0x83, 0x81, 0x81, 0x81, 0x81, 0x81])) * 2)
    strings = _tag(93, 66) + _stream(1, 2, 66, 0, 0)
    code = _tag(18) + _stream(2) + b"\xc4\xc4\x80"
    func = _tag(7) + _stream(1)
    cls = _tag(5) + _stream(0, 1)
    array = _tag(90) + _stream(1, 3)
    fill = (
        _stream(2) + b"Z"
        + (b"\x80" + bytes([0x8A, 0x81, 0x81, 0x81, 0x81, 0x81])) * 2
        + bytes([0x87, 0x8B, 0x81, 0x81]) + _stream(2) + b"\xc0"
        + bytes([0x87] + [0x81] * 12) + _signed(175) + b"\xc0" * 6 + b"\x80"
        + _stream(3) + bytes([0x80 + array_type, 0x80 + array_ref, 0x87, 0x8C])
    )
    if malformed == "mismatch":
        fill = _stream(3) + fill[1:]
    if malformed == "truncated":
        fill = _stream(2)
    if malformed == "allocation":
        array = _tag(90) + _stream(100, 3)
    clusters, total = 5, 12
    if unsupported == "allocation":
        array = _tag(111)
    elif unsupported == "fill":
        array = _tag(23) + _stream(1, 3)
    isolate = data(6, total, clusters, strings + code + func + cls + array + fill)
    text = struct.pack("<QQ", 160, 64) + bytes(144)
    text = text[:64] + struct.pack("<QQ", (21 << 12) + (6 << 8) + 48, 32) + text[80:]
    return _fixture(vm=vm, isolate=isolate, instructions=(text, text))


class DartSnapshotSa2Tests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def evaluate(self, data, **kwargs):
        return self._evaluate_apk(self.apk((APP, data)), **kwargs)

    def _evaluate_apk(self, apk, **kwargs):
        before = apk.read_bytes()
        try:
            with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                return sa2.evaluate(apk, **kwargs)
        finally:
            self.assertEqual(apk.read_bytes(), before)
            self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_recovers_contents_coordinates_and_reference_namespaces(self):
        apk = self.apk((APP, _test_elf()))
        first = self._evaluate_apk(apk)
        self.assertEqual(first, self._evaluate_apk(apk))
        vm, isolate = first["sa2"]["streams"]
        self.assertEqual(vm["status"], "fills-decoded-roots-unread")
        self.assertEqual(isolate["status"], "fills-decoded-roots-unread")
        self.assertEqual([row["value"] for row in vm["records"][:2]], ["Aÿ", "🙂"])
        self.assertEqual([row["reference_id"] for row in vm["records"]], [3, 4, 5, 6])
        string, code, _, function, cls, array = isolate["records"]
        self.assertEqual((string["value"], code["retained_code_index"], function["serialized_code_index"], cls["class_id"]), ("Z", 0, 2, 175))
        self.assertEqual([(edge["target_role"], edge["reference_id"], edge["status"]) for edge in array["references"]],
                         [("vm-data", 1, "unresolved"), ("vm-data", 3, "resolved"),
                          ("isolate-data", 7, "resolved"), ("isolate-data", 12, "resolved")])
        self.assertEqual(array["references"][0]["reason"], "runtime-base-slot")
        self.assertNotIn(str(self.root), repr(first))

    def test_stops_at_exact_unsupported_allocation_or_fill(self):
        for phase in ("allocation", "fill"):
            with self.subTest(phase=phase):
                _, iso = self.evaluate(_test_elf(unsupported=phase))["sa2"]["streams"]
                self.assertEqual((iso["status"], iso["blocker"]["phase"]), (phase + "-partial", phase))
                self.assertEqual(iso["blocker"]["cid"], 111 if phase == "allocation" else 23)
                if phase == "allocation":
                    self.assertEqual(iso["blocker"]["file_offset"], iso["allocation_spans"][-1]["file_offset"] + iso["allocation_spans"][-1]["size_bytes"])
                    self.assertIsNone(iso["fill_file_offset"])
                    self.assertFalse(iso["records"])
                else:
                    self.assertEqual(iso["blocker"]["file_offset"], iso["fill_end_file_offset"])
                    self.assertEqual([row["reference_id"] for row in iso["records"]], list(range(7, 12)))

    def test_malformed_counts_fill_lengths_references_and_truncation(self):
        for data, reason in (
            (_test_elf(malformed="allocation"), "sa2-allocation-count-invalid"),
            (_test_elf(malformed="mismatch"), "sa2-string-length-mismatch"),
            (_test_elf(malformed="truncated"), "sa2-stream-truncated"),
            (_test_elf(array_ref=0), "sa2-reference-invalid"),
            (_test_elf(array_ref=13), "sa2-reference-invalid"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(sa2.ObjectRecoveryError, reason):
                self.evaluate(data)

    def test_resource_limits_and_exact_profile(self):
        data = _test_elf()
        report = self.evaluate(data)
        overhead = sum(report[k] for k in ("elf_bytes_read", "prefix_bytes_read", "structural_bytes_read"))
        limit = overhead + 2
        with self.assertRaisesRegex(sa2.ObjectRecoveryError, "sa2-read-budget"):
            self.evaluate(data, elf_policy=replace(DEFAULT_ELF_PARSER_POLICY, max_total_read_bytes=limit, max_single_read=limit))
        with patch.object(sa2, "_STRING_LIMIT", 1), self.assertRaisesRegex(sa2.ObjectRecoveryError, "sa2-string-budget"):
            self.evaluate(data)
        with patch.object(sa2, "_EDGE_LIMIT", 1), self.assertRaisesRegex(sa2.ObjectRecoveryError, "sa2-reference-budget"):
            self.evaluate(data)
        with self.assertRaisesRegex(sa0.SnapshotPrefixError, "sa0-profile-unsupported"):
            self.evaluate(candidate(features=_features(b"arm64 no-compressed")))

    def test_reference_codec_uses_high_groups_first_across_read_blocks(self):
        values = (1, 127, 128, 16384, (1 << 28) - 1)
        raw = bytes.fromhex("81 ff 01 80 01 00 80 7f 7f 7f ff")
        policy = replace(DEFAULT_ELF_PARSER_POLICY, max_single_read=2, max_total_read_bytes=len(raw))
        with sa2.BoundedFileReader(io.BytesIO(raw), file_size=len(raw), policy=policy) as reader:
            cursor = sa2._Cursor(reader, 0, len(raw))
            self.assertEqual(tuple(cursor.reference((1 << 28) - 1) for _ in values), values)
            self.assertEqual(reader.bytes_read, len(raw))
        self.assertEqual(b"".join(oracle._encoded_reference(value) for value in values), raw)

    def test_independent_byte_witnesses_detect_content_and_reference_changes(self):
        apk = self.apk((APP, _test_elf()))
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(fl5, "temporary_scan_workspace", side_effect=self.workspace)):
            prior, tables, structural, actual = sa0.evaluate(apk), sa1.evaluate(apk), fl5.evaluate_fixture(apk, "arm64-v8a"), sa2.evaluate(apk)
        oracle.compare(apk, actual, tables, prior, structural)
        vm, isolate = actual["sa2"]["streams"]
        vm["records"][0]["value"] = "Bÿ"
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, tables, prior, structural)
        vm["records"][0]["value"] = "Aÿ"
        edges = isolate["records"][-1]["references"]
        edges[-1]["reference_id"] = 7
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, tables, prior, structural)
        edges[-1]["reference_id"] = 12
        edges[0]["reason"] = "target-fill-unread"
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, tables, prior, structural)
        edges[0]["reason"] = "runtime-base-slot"
        edges.insert(1, edges[0])
        with self.assertRaises(ValueError):
            oracle.compare(apk, actual, tables, prior, structural)

    def test_descriptor_mutation_and_failed_cleanup_withhold_private_ledger(self):
        inspect = sa2._inspect

        def mutate(fd, *args):
            pending = inspect(fd, *args)
            os.ftruncate(fd, os.fstat(fd).st_size - 1)
            return pending

        @contextmanager
        def fail_cleanup():
            with self.workspace() as work:
                yield work
            raise OSError(str(self.root))

        apk = self.apk((APP, _test_elf()))
        ledger = self.root / "private.json"
        for workspace, callback, reason in (
            (self.workspace, mutate, "sa0-payload-changed"),
            (fail_cleanup, inspect, "sa2-io-or-cleanup-failed"),
        ):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (patch.object(sa0, "temporary_scan_workspace", side_effect=workspace),
                  patch.object(sa2, "_inspect", side_effect=callback), patch.object(sa2.sys, "platform", "linux"),
                  redirect_stdout(stdout), redirect_stderr(stderr)):
                self.assertEqual(sa2.main([str(apk), "--private-ledger", str(ledger)]), 1)
            self.assertFalse(ledger.exists())
            self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", reason))
            self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_cli_uses_exclusive_ledger_and_symbolic_console(self):
        apk = self.apk((APP, _test_elf()))
        ledger = self.root / "private.json"
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(sa2.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
            self.assertEqual(sa2.main([str(apk), "--private-ledger", str(ledger)]), 0)
            original = ledger.read_bytes()
            self.assertEqual(sa2.main([str(apk), "--private-ledger", str(ledger)]), 1)
        self.assertEqual(original, ledger.read_bytes())
        self.assertIn(b"A\\u00ff", original)
        self.assertEqual(stdout.getvalue().strip(), "SA2_PRIVATE_LEDGER=written")
        self.assertEqual(stderr.getvalue().strip(), "sa2-io-or-cleanup-failed")
