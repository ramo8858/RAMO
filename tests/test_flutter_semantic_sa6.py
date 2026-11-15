"""Production CLI, analysis, resource and reporting acceptance for the SA-6 option."""

import io
import json
import os
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from html import escape
from unittest import skipUnless
from unittest.mock import patch

from ramo import cli
from ramo.core.context import score_finding
from ramo.native import analysis
from ramo.native.dart_semantic import analysis as semantic, arm64, contract, detector
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, NativeIntegrationPolicy, NativeInventoryPolicy
from ramo.reporting.flutter_semantic_report import semantic_report_lines
from ramo.rules.registry import RULE_REGISTRY
from ramo.tests import test_case_sensitive_resources as resources, test_native_authoritative_6b6b as fixtures
from ramo.tests.test_dart_snapshot_sa4 import _decoder
from ramo.tests.test_dart_snapshot_sa5 import _elf
from ramo.tests.test_dex_1 import _dex
from ramo.tests.test_flutter_aot_compat_fl4 import OFFSETS, _features
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID
from ramo.tests.test_flutter_evidence_fl1 import APP, ENGINE, app_elf
from ramo.tests.test_flutter_fl2 import engine_options, reference_for


class FlutterSemanticProductionTests(fixtures.NativeProductionFixture):
    def documents(self, apk, **options):
        ok, txt, html, report = self.scan(apk, log=True, **options)
        self.assertTrue(ok)
        self.assertFalse(list(self.workspace_parent.iterdir()))
        return (txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"),
                json.loads(report.read_text(encoding="utf-8")))

    def view(self, payload):
        return payload["native_analysis"]["flutter_analysis"]["semantic_analysis"]

    def test_cli_opt_in_implies_flutter_for_single_and_batch(self):
        apk = self.apk((APP, _elf()))
        catalog = self.root / "trusted.json"
        with (patch.object(cli, "is_linux", return_value=True), patch.object(cli, "tool_exists", return_value=True),
              patch.object(cli, "iter_apks_in_dir", return_value=[apk]),
              patch.object(cli, "scan_apk", return_value=(True, None, None, None)) as scan,
              patch.object(cli.FlutterEngineReferences, "from_local_file", return_value=None) as load,
              redirect_stdout(io.StringIO())):
            for mode in ("--path", "--multi"):
                self.assertEqual(cli.main([mode, str(apk), "--flutter-semantic", "--out", str(self.reports),
                                           "--flutter-engine-catalog", str(catalog)]), 0)
                self.assertIs(scan.call_args.kwargs["flutter_semantic"], True)
            load.assert_called_with(catalog)

    def test_default_structural_and_semantic_rule_and_risk_parity(self):
        apk = self.apk((APP, _elf()))
        manifest = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.fixture"><application android:allowBackup="true" /></manifest>'
        with (patch.object(fixtures, "MANIFEST", manifest), patch.object(arm64, "load_capstone") as load):
            _, _, default = self.documents(apk)
            before_scores = [score_finding(item) for item in self.context.report.findings]
            _, _, structural = self.documents(apk, flutter=True)
            self.assertNotIn("flutter_analysis", default["native_analysis"])
            self.assertEqual(self.view(structural)["status"], "disabled")
            self.assertIsNone(self.view(structural)["detector"]["observation_count"])
            load.assert_not_called()
            load.return_value = _decoder
            _, _, enabled = self.documents(apk, flutter_semantic=True)
            load.assert_called_once_with()
            self.assertTrue(before_scores)
            self.assertEqual(before_scores, [score_finding(item) for item in self.context.report.findings])
        for key in ("findings", "rule_notes", "check_results", "source_results"):
            self.assertEqual(default[key], structural[key])
            self.assertEqual(default[key], enabled[key])
        self.assertEqual(len(RULE_REGISTRY), 43)
        for report in (structural, enabled):
            report["native_analysis"]["flutter_analysis"].pop("semantic_analysis")
        self.assertEqual(structural["native_analysis"], enabled["native_analysis"])

    def test_positive_projected_in_three_formats_with_one_materialization(self):
        apk = self.apk((APP, _elf()), (ENGINE, app_elf()))
        with (patch.object(arm64, "load_capstone", return_value=_decoder),
              patch.object(analysis, "materialize_native_payload", wraps=materialize_native_payload) as materialize,
              patch.object(analysis, "parse_elf_fd", wraps=analysis.parse_elf_fd) as parse):
            txt, html, report = self.documents(apk, flutter_semantic=True)
        self.assertEqual((materialize.call_count, parse.call_count), (2, 2))
        actual = self.view(report)
        self.assertEqual((actual["schema_version"], actual["status"], actual["coverage"]),
                         (1, "completed-with-partial-coverage", "partial-normal-flow"))
        self.assertEqual(actual["function_recovery"]["named_functions"], 2)
        self.assertEqual(actual["function_coverage"]["analyzed_functions"], 2)
        self.assertEqual(actual["arm64_cfg"]["decoded"], 15)
        self.assertEqual(actual["call_targets"]["resolved-entry"], 1)
        self.assertEqual(actual["detector"]["observation_count"], 1)
        event, = actual["detector"]["observations"]
        self.assertEqual(event["severity"], "informational")
        self.assertEqual(event["rule_id"], contract.RULE_ID)
        self.assertEqual(event["target_virtual_address"] - event["virtual_address"], 40)
        for line in semantic_report_lines(actual):
            self.assertIn(line, txt)
            self.assertIn(f"<li>{escape(line)}</li>", html)
        external = txt + html + json.dumps(actual) + self.console.getvalue()
        for private in ("syntheticToken", "synthetic:fixture", "_Random@123", "0a000094",
                        str(self.root), "native-payload-", "register_values", "attributed_functions"):
            self.assertNotIn(private, external)

    def test_non_flutter_dex_and_unsupported_profile_do_not_load_backend(self):
        apk = self.apk(("classes.dex", _dex()))
        with patch.object(arm64, "load_capstone") as load:
            _, _, normal = self.documents(apk)
            _, _, enabled = self.documents(apk, flutter_semantic=True)
            self.assertEqual(normal["findings"], enabled["findings"])
            self.assertEqual(normal["check_results"], enabled["check_results"])
            self.assertEqual(self.view(enabled)["reason_code"], "semantic-no-arm64-libapp")
            profile = self.apk((APP, _elf().replace(FORMAT_ID, b"?" * len(FORMAT_ID))))
            self.assertEqual(self.view(self.documents(profile, flutter_semantic=True)[2])["status"], "unsupported")
            invalid = self.apk((APP, b"invalid ELF"))
            view = self.view(self.documents(invalid, flutter_semantic=True)[2])
            self.assertEqual((view["status"], view["reason_code"]), ("failed", "semantic-structural-verification-failed"))
            load.assert_not_called()

    def test_optional_backend_statuses_and_failed_snapshot_keep_other_report_sections(self):
        apk = self.apk((APP, _elf()))
        for exc, status, reason in (
            (ImportError(str(self.root)), "incomplete", "semantic-capstone-missing"),
            (ValueError(str(self.root)), "unsupported", "semantic-capstone-incompatible"),
        ):
            with self.subTest(reason=reason), patch.object(arm64, "load_capstone", side_effect=exc):
                txt, html, report = self.documents(apk, flutter_semantic=True)
                flutter = report["native_analysis"]["flutter_analysis"]
                self.assertEqual((flutter["semantic_analysis"]["status"], flutter["semantic_analysis"]["reason_code"]),
                                 (status, reason))
                self.assertIsNone(flutter["semantic_analysis"]["detector"]["observation_count"])
                self.assertEqual(flutter["semantic_analysis"]["budget"]["known_bytes_read"], 0)
                self.assertEqual(flutter["dart_aot"]["candidate_count"], 1)
                self.assertNotIn(str(self.root), txt + html + json.dumps(flutter))
        data = bytearray(_elf())
        offset = OFFSETS[0] + 20 + len(FORMAT_ID) + len(_features()) + 1
        data[offset] = 0xFF  # VM base slots exceed its declared object count.
        with patch.object(arm64, "load_capstone", return_value=_decoder):
            view = self.view(self.documents(self.apk((APP, bytes(data))), flutter_semantic=True)[2])
        self.assertEqual((view["status"], view["reason_code"]), ("failed", "semantic-snapshot-invalid"))

    def test_negative_and_shared_calls_have_partial_coverage_without_observations(self):
        with patch.object(arm64, "load_capstone", return_value=_decoder):
            for options in ({"mode": "none"}, {"mode": "indirect"}, {"shared": True}):
                with self.subTest(options=options):
                    apk = self.apk((APP, _elf(**options)))
                    view = self.view(self.documents(apk, flutter_semantic=True)[2])
                    self.assertEqual((view["status"], view["detector"]["observation_count"]),
                                     ("completed-with-partial-coverage", 0))
                    self.assertEqual(view["detector"]["call_dispositions"][contract.REVIEW], int("shared" in options))

    def test_sample_with_no_decoded_evidence_is_incomplete(self):
        apk = self.apk((APP, _elf()))
        with patch.object(arm64, "load_capstone", return_value=lambda raw, address: None):
            view = self.view(self.documents(apk, flutter_semantic=True)[2])
        self.assertEqual((view["status"], view["reason_code"]), ("incomplete", "semantic-no-decoded-evidence"))
        self.assertEqual(view["function_coverage"]["analyzed_functions"], 0)
        self.assertIsNone(view["detector"]["observation_count"])

    def test_limits_preserve_later_native_and_other_flutter_work(self):
        engine = app_elf()
        apk = self.apk((APP, _elf()), (ENGINE, engine))
        inventory = self.inventory(apk)
        options = dict(
            elf_policy=replace(DEFAULT_ELF_PARSER_POLICY, max_total_read_bytes=8192, max_single_read=8192),
            policy=NativeIntegrationPolicy(max_total_elf_read_bytes=24 << 10),
            flutter_evidence_policy=FlutterEvidencePolicy(max_file_bytes=32, max_batch_bytes=32),
            flutter_engine_options=engine_options(reference_for(engine), max_file_bytes=len(engine),
                                                 max_batch_bytes=len(engine)),
            flutter_aot=True,
        )
        before = analysis.analyze_authoritative_native(apk, inventory, self.workspace_parent, **options)
        with patch.object(semantic, "MAX_READ_BYTES", 1), patch.object(arm64, "load_capstone", return_value=_decoder):
            after = analysis.analyze_authoritative_native(apk, inventory, self.workspace_parent, flutter_semantic=True, **options)
        self.assertEqual(before.binaries, after.binaries)
        self.assertEqual(before.flutter_evidence, after.flutter_evidence)
        self.assertEqual(before.flutter_engine_identity, after.flutter_engine_identity)
        self.assertEqual(before.flutter_aot, after.flutter_aot)
        self.assertEqual(after.flutter_semantic.status, semantic.SemanticStatus.INCOMPLETE)
        self.assertEqual(after.flutter_semantic.budget_status, "limited")
        exact = before.binaries[0].parse_result.bytes_read + 8192 + 32 + len(engine) + 4096
        options["policy"] = NativeIntegrationPolicy(max_total_elf_read_bytes=exact)
        with patch.object(arm64, "load_capstone") as load:
            no_room = analysis.analyze_authoritative_native(
                apk, inventory, self.workspace_parent, flutter_semantic=True, **options,
            )
            self.assertEqual(no_room.flutter_aot, before.flutter_aot)
            self.assertEqual(no_room.flutter_engine_identity, before.flutter_engine_identity)
            self.assertEqual(no_room.flutter_semantic.reason_code, "semantic-read-budget")
            load.assert_not_called()
        with patch.object(arm64, "load_capstone") as load:
            report = self.documents(apk, flutter_semantic=True,
                                    native_inventory_policy=NativeInventoryPolicy(max_retained_entries=1))[2]
            self.assertEqual(self.view(report)["reason_code"], "semantic-native-inventory-incomplete")
            load.assert_not_called()

    def test_descriptor_mutation_and_materialization_cleanup_discard_provisional_observations(self):
        apk = self.apk((APP, _elf()))
        analyze = detector.analyze

        def mutate(reader, *args):
            result = analyze(reader, *args)
            os.ftruncate(reader._handle.fileno(), reader.file_size - 1)
            return result

        @contextmanager
        def fail_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        for module, target, failure, reason in (
            (detector, "analyze", mutate, "semantic-descriptor-changed"),
            (analysis, "materialize_native_payload", fail_cleanup, "semantic-materialization-cleanup-failed"),
        ):
            with (self.subTest(reason=reason), patch.object(arm64, "load_capstone", return_value=_decoder),
                  patch.object(module, target, side_effect=failure)):
                txt, html, report = self.documents(apk, flutter_semantic=True)
                view = self.view(report)
                self.assertEqual((view["status"], view["reason_code"]), ("failed", reason))
                self.assertEqual(view["detector"]["observations"], [])
                self.assertNotIn(str(self.root), txt + html + json.dumps(view))

    def test_serialization_failure_is_confined_to_optional_projection(self):
        apk = self.apk((APP, _elf()))
        inspect = semantic.inspect_semantics

        def invalid_result(*args, **kwargs):
            return replace(inspect(*args, **kwargs), duration_seconds=float("nan"))

        with (patch.object(arm64, "load_capstone", return_value=_decoder),
              patch.object(semantic, "inspect_semantics", side_effect=invalid_result)):
            txt, html, report = self.documents(apk, flutter_semantic=True)
        view = self.view(report)
        self.assertEqual((view["status"], view["reason_code"]), ("failed", "semantic-report-projection-failed"))
        self.assertEqual(view["detector"]["observations"], [])
        self.assertIn(view["reason_code"], txt)
        self.assertIn(view["reason_code"], html)
        self.assertEqual(report["native_analysis"]["flutter_analysis"]["dart_aot"]["candidate_count"], 1)

    def test_resource_case_guard_remains_active_with_semantic_opt_in(self):
        apk = self.apk(*resources.RESOURCE_TRIPLE, (APP, _elf()))
        with patch.object(arm64, "load_capstone", return_value=_decoder):
            (ok, _, _, report_path), _ = resources.CaseResourceScannerTests.scan_with_blocked_tools(
                self, apk, tool_behavior=AssertionError("unexpected extractor"), flutter_semantic=True,
            )
        self.assertTrue(ok)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertTrue(report["partial_scan"])
        self.assertEqual([run["status"] for run in report["tool_runs"]], ["skipped", "skipped"])
        self.assertIn(resources.EXTRACTION_UNVERIFIED, json.dumps(report["source_results"]))
        self.assertEqual(self.view(report)["detector"]["observation_count"], 1)

    @skipUnless(os.environ.get("RAMO_SA3_APPROVED_CAPSTONE") == "1", "requires explicitly approved Capstone 5.0.6")
    def test_approved_capstone_on_production_positive_fixture(self):
        apk = self.apk((APP, _elf()))
        view = self.view(self.documents(apk, flutter_semantic=True)[2])
        self.assertEqual(view["detector"]["observation_count"], 1)
