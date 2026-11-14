"""Scanner and resource contracts for the opt-in production AOT projection."""

from __future__ import annotations

import json
import os
import struct
from contextlib import contextmanager
from dataclasses import replace
from html import escape
from unittest.mock import patch

from ramo import scanner
from ramo.core.context import score_finding
from ramo.native import analysis
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, NativeIntegrationPolicy, NativeInventoryPolicy
from ramo.reporting.flutter_report import flutter_report_lines
from ramo.tests.test_flutter_aot_compat_fl4 import APP_X64, OFFSETS, SECRET, _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID, candidate
from ramo.tests.test_flutter_evidence_fl1 import APP, ENGINE, app_elf
from ramo.tests.test_flutter_fl2 import HTTP, engine_options, reference_for
from ramo.tests import test_native_authoritative_6b6b as fixtures


class DartAotProductionTests(fixtures.NativeProductionFixture):
    def reports_for(self, apk, **options):
        ok, txt, html, ledger = self.scan(apk, log=True, **options)
        self.assertTrue(ok)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), json.loads(ledger.read_text(encoding="utf-8"))

    def test_scanner_reuses_native_parse_and_projects_identical_metadata_in_three_formats(self):
        apk = self.apk((APP, candidate()), (ENGINE, app_elf()))
        with (
            patch.object(analysis, "materialize_native_payload", wraps=materialize_native_payload) as materialize,
            patch.object(analysis, "parse_elf_fd", wraps=analysis.parse_elf_fd) as parse,
        ):
            txt, html, report = self.reports_for(apk, flutter=True)
        self.assertEqual((materialize.call_count, parse.call_count), (2, 2))
        view = report["native_analysis"]["flutter_analysis"]
        aot = view["dart_aot"]
        row, = aot["binaries"]
        self.assertEqual((aot["schema_version"], aot["coverage"], aot["image_header_count"]), (1, "observed", 4))
        self.assertEqual((row["status"], row["profile"], row["elf_architecture"], row["compressed_pointers"]),
                         ("CANDIDATE_UNVERIFIED", "dart-3.6-arm64-android-product", "AArch64", True))
        self.assertEqual(row["snapshot_format_id"], FORMAT_ID.decode())
        self.assertEqual((row["logical_path"], row["abi"], row["physical_ordinal"]), (APP, "arm64-v8a", 1))
        self.assertEqual([image["file_offset"] for image in row["images"]], [0x1100, 0x2000, 0x1300, 0x2200])
        self.assertEqual(row["bytes_read"], 422)
        for line in flutter_report_lines(view):
            self.assertIn(line, txt)
            self.assertIn(f"<li>{escape(line)}</li>", html)
        for value in (str(self.root), SECRET.decode(), "private-workspaces"):
            self.assertNotIn(value, txt + html + str(aot))
        self.assertEqual(aot, self.reports_for(apk, flutter=True)[2]["native_analysis"]["flutter_analysis"]["dart_aot"])

    def test_disabled_preserves_rule_output_and_actual_finding_scores(self):
        apk = self.apk((APP, candidate()))
        manifest = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synthetic"><application android:allowBackup="true" /></manifest>'
        with patch.object(fixtures, "MANIFEST", manifest):
            with patch.object(analysis, "inspect_materialized_dart_aot", wraps=analysis.inspect_materialized_dart_aot) as probe:
                _, _, legacy = self.reports_for(apk)
                probe.assert_not_called()
            before_scores = [score_finding(item) for item in self.context.report.findings]
            _, _, enabled = self.reports_for(apk, flutter=True)
        self.assertTrue(before_scores)
        self.assertEqual(before_scores, [score_finding(item) for item in self.context.report.findings])
        for key in ("findings", "rule_notes", "check_results", "source_results"):
            self.assertEqual(legacy[key], enabled[key])
        self.assertNotIn("flutter_analysis", legacy["native_analysis"])
        enabled["native_analysis"].pop("flutter_analysis")
        self.assertEqual(legacy["native_analysis"], enabled["native_analysis"])

    def test_partial_coverage_distinguishes_37_and_unknown_and_keeps_review(self):
        data = candidate().replace(FORMAT_ID, b"z" * 32)
        # Include independent FL-1 evidence in a selected read-only span.
        source = bytearray(data)
        source[0xF00:0xF00 + len(HTTP)] = HTTP
        apk = self.apk((APP, bytes(source)), (APP_X64, _fixture(machine=62, features=_features(b"x64 compressed"))))
        view = self.reports_for(apk, flutter=True)[2]["native_analysis"]["flutter_analysis"]
        self.assertEqual(view["libapp"]["outcome"], "REVIEW")
        aot = view["dart_aot"]
        self.assertEqual((aot["coverage"], aot["candidate_count"], aot["image_header_count"]), ("partial", 1, 0))
        unknown, newer = aot["binaries"]
        self.assertEqual((unknown["status"], unknown["reason_code"], unknown["snapshot_format_id"], unknown["regions"]),
                         ("UNKNOWN", "aot-snapshot-version-unknown", None, []))
        self.assertEqual((newer["status"], newer["profile"], newer["coverage"], newer["images"]),
                         ("CANDIDATE_UNVERIFIED", "dart-3.7.0-android-product", "snapshot-regions", []))

    def test_budget_priority_preserves_indicators_and_later_engine_hash(self):
        data, engine = candidate(), app_elf()
        apk = self.apk((APP, data), (ENGINE, engine))
        inventory = self.inventory(apk)
        evidence = FlutterEvidencePolicy(max_file_bytes=32, max_batch_bytes=32)
        engine_match = engine_options(reference_for(engine), max_file_bytes=len(engine), max_batch_bytes=len(engine))
        elf = replace(DEFAULT_ELF_PARSER_POLICY, max_total_read_bytes=4096, max_single_read=4096)
        parsed = analysis.analyze_authoritative_native(apk, inventory, self.workspace_parent, elf_policy=elf)
        app_parse = parsed.binaries[0].parse_result.bytes_read
        # Exactly enough for the existing workloads and one later Native reservation.
        policy = NativeIntegrationPolicy(max_total_elf_read_bytes=app_parse + 4096 + 32 + len(engine))
        options = dict(elf_policy=elf, policy=policy, flutter_evidence_policy=evidence, flutter_engine_options=engine_match)
        before = analysis.analyze_authoritative_native(apk, inventory, self.workspace_parent, **options)
        after = analysis.analyze_authoritative_native(apk, inventory, self.workspace_parent, flutter_aot=True, **options)
        self.assertEqual(before.binaries, after.binaries)
        self.assertEqual(before.flutter_evidence, after.flutter_evidence)
        self.assertEqual(before.flutter_engine_identity, after.flutter_engine_identity)
        self.assertEqual(after.flutter_engine_identity.binaries[0].status, "matched")
        row, = after.flutter_aot.binaries
        self.assertEqual((row.reason_code, row.bytes_read, row.images), ("aot-probe-read-budget", 0, ()))

    def test_hidden_inventory_and_malformed_or_oversized_payloads_surface_reasons(self):
        malformed = bytearray(candidate())
        struct.pack_into("<Q", malformed, OFFSETS[3], (1 << 64) - 1)
        view = self.reports_for(self.apk((APP, malformed)), flutter=True)[2]["native_analysis"]["flutter_analysis"]
        row, = view["dart_aot"]["binaries"]
        self.assertEqual((row["status"], row["reason_code"], row["images"]), ("UNKNOWN", "aot-image-size-invalid", []))
        apk = self.apk((ENGINE, app_elf()), (APP, candidate()))
        view = self.reports_for(apk, flutter=True, native_inventory_policy=NativeInventoryPolicy(1))[2]["native_analysis"]["flutter_analysis"]
        self.assertEqual(view["dart_aot"]["reason_codes"], ["aot-native-inventory-incomplete"])
        with patch.object(analysis, "NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES", 512):
            view = self.reports_for(apk, flutter=True)[2]["native_analysis"]["flutter_analysis"]
        self.assertIn("native-materialization-oversized", view["dart_aot"]["reason_codes"])
        self.assertEqual(view["dart_aot"]["image_header_count"], 0)

    def test_payload_cleanup_and_descriptor_mutation_suppress_all_structural_metadata(self):
        apk = self.apk((APP, candidate()))
        parse = analysis.parse_elf_fd

        def mutate(fd, **options):
            result = parse(fd, **options)
            os.ftruncate(fd, result.file_size - 1)
            return result

        @contextmanager
        def fail_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        for target, effect, reason in (
            ("parse_elf_fd", mutate, "aot-descriptor-unverified"),
            ("materialize_native_payload", fail_cleanup, "native-materialization-cleanup-failed"),
            ("materialize_native_payload", NativeMaterializationError("native-materialization-crc-mismatch", str(self.root)),
             "native-materialization-crc-mismatch"),
        ):
            with self.subTest(reason=reason), patch.object(analysis, target, side_effect=effect):
                txt, html, report = self.reports_for(apk, flutter=True)
                row, = report["native_analysis"]["flutter_analysis"]["dart_aot"]["binaries"]
                self.assertEqual((row["status"], row["reason_code"], row["images"], row["regions"]), ("UNKNOWN", reason, [], []))
                self.assertIsNone(row["snapshot_format_id"])
                self.assertNotIn(str(self.root), txt + html + str(row))

    def test_scan_workspace_cleanup_failure_blocks_publication(self):
        original = scanner.temporary_scan_workspace

        @contextmanager
        def fail_after_cleanup(**options):
            with original(**options) as workspace:
                yield workspace
            raise OSError("synthetic workspace cleanup failure")

        with patch.object(scanner, "temporary_scan_workspace", side_effect=fail_after_cleanup):
            with self.assertRaisesRegex(OSError, "synthetic workspace cleanup failure"):
                self.reports_for(self.apk((APP, candidate())), flutter=True)
        self.assertNotIn("Dart AOT structural analysis", self.console.getvalue())
        self.assertFalse(list(self.reports.glob("*.json")))
        self.assertFalse(list(self.reports.glob("*.html")))
        txt, = self.reports.glob("*.txt")
        self.assertNotIn("Dart AOT structural analysis", txt.read_text(encoding="utf-8"))
