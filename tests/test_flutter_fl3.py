"""Production CLI/scanner/report tests using only synthetic APK and tool output."""

from __future__ import annotations

import io
import json
import struct
import unittest
import warnings
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict
from html import escape
from pathlib import Path
from unittest.mock import patch

from ramo import cli, scanner
from ramo.core.ingestion import ApkPreflightError
from ramo.models import ToolRun
from ramo.native import analysis, flutter_identity
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import NativeInventoryPolicy
from ramo.reporting.flutter_report import MAX_LOCATIONS_PER_CATEGORY, flutter_report_lines
from ramo.rules.registry import RULE_REGISTRY
from ramo.tests import test_native_authoritative_6b6b as fixture
from ramo.tests.runtime_fakes import TestRuntimeContainment
from ramo.tests.test_flutter_evidence_fl1 import APP, DATA_OFFSET, ENGINE, ROOT, SECRET, TEXT, URL, app_elf
from ramo.tests.test_flutter_fl2 import HTTP, X86_APP, reference_for
from ramo.tests.test_native_reporting_6b7 import elf_with_dynamic_metadata


class FlutterProductionTests(fixture.NativeProductionFixture):
    def documents(self, apk, **options):
        ok, txt, html, json_file = self.scan(apk, log=True, **options)
        self.assertTrue(ok)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), json.loads(json_file.read_text(encoding="utf-8"))

    def assert_parity(self, txt, html, payload):
        view = payload["native_analysis"]["flutter_analysis"]
        self.assertIn("==>> Flutter static analysis", txt)
        self.assertIn("id='flutter-analysis'", html)
        for line in flutter_report_lines(view):
            self.assertIn(line, txt)
            self.assertIn(f"<li>{escape(line)}</li>", html)
        return view

    def test_production_parity_provenance_multiple_abis_and_privacy(self):
        asset_secret = "sk_live_abcdefghijklmnopqrstuv"
        asset_url = "https://private.example/internal"
        apk = self.apk(
            (APP, app_elf(TEXT + HTTP)), (X86_APP, app_elf(HTTP, machine=62)),
            (ENGINE, app_elf()), (f"{ROOT}/AssetManifest.bin", b"unparsed"),
            (f"{ROOT}/AssetManifest.json", b"unparsed"),
            (f"{ROOT}/{asset_secret}<script>.txt", b"payload"),
            (f"{ROOT}/{asset_url}.txt", b"payload"),
        )
        txt, html, payload = self.documents(apk, flutter=True)
        view = self.assert_parity(txt, html, payload)
        self.assertEqual((view["schema_version"], view["packaging_state"]), (1, "detected"))
        self.assertEqual(view["assets"]["retained_files"], 4)
        self.assertEqual(view["assets"]["manifests_present"], ["AssetManifest.bin", "AssetManifest.json"])
        self.assertEqual(view["libapp"]["outcome"], "REVIEW")
        self.assertEqual(view["engine_identity"]["status"], "unknown")
        self.assertEqual(view["engine_identity"]["bytes_read"], 0)
        self.assertIn("flutter-engine-reference-unavailable", view["engine_identity"]["reason_codes"])
        observations = {row["category"]: row for row in view["observations"]}
        self.assertIsNone(observations["https-url"]["outcome"])
        self.assertEqual(observations["https-url"]["severity"], "Info")
        self.assertEqual(observations["credential-marker"]["outcome"], "REVIEW")
        self.assertEqual(observations["credential-marker"]["confidence"], "Low")
        locations = observations["http-url"]["locations"]
        self.assertEqual([(row["logical_path"], row["abi"], row["physical_ordinal"], row["byte_offset"], row["byte_length"]) for row in locations], [
            (APP, "arm64-v8a", 1, DATA_OFFSET + len(TEXT), len(HTTP)),
            (X86_APP, "x86_64", 2, DATA_OFFSET, len(HTTP)),
        ])
        inventory = self.inventory(apk)
        self.assertEqual(locations[0]["central_directory_offset"], inventory.retained_entries[0].identity.central_directory_offset)
        self.assertEqual(locations[0]["local_header_offset"], inventory.retained_entries[0].identity.local_header_offset)
        for report in (txt, html, json.dumps(payload, ensure_ascii=False), self.console.getvalue()):
            for private in (str(self.root), "private-workspaces", SECRET.decode(), URL.decode(), HTTP.decode(), asset_secret, asset_url):
                self.assertNotIn(private, report)
        self.assertEqual(len(RULE_REGISTRY), 43)
        self.assertFalse(any("flutter" in row["rule_id"].lower() for row in payload["findings"] + payload["check_results"]))

    def test_https_only_and_no_indicators_remain_unknown(self):
        for data, categories in ((URL, ["https-url"]), (b"plain", [])):
            with self.subTest(categories=categories):
                txt, html, payload = self.documents(self.apk((APP, app_elf(data))), flutter=True)
                view = self.assert_parity(txt, html, payload)
                self.assertEqual((view["libapp"]["coverage"], view["libapp"]["outcome"]), ("observed", "UNKNOWN"))
                self.assertEqual([row["category"] for row in view["observations"]], categories)
                self.assertEqual(view["assets"]["coverage"], "absent")
                self.assertIn("flutter-engine-candidate-absent", view["engine_identity"]["reason_codes"])

    def test_engine_digest_match_and_wrong_digest(self):
        data = app_elf()
        reference = reference_for(data)
        references = flutter_identity.FlutterEngineReferences(1, (reference,))
        for content, status in ((data, "matched"), (data[:-1] + b"!", "unknown")):
            with self.subTest(status=status):
                docs = self.documents(self.apk((ENGINE, content)), flutter=True, flutter_engine_references=references)
                view = self.assert_parity(*docs)
                row, = view["engine_identity"]["binaries"]
                self.assertEqual((row["status"], row["bytes_read"], row["physical_ordinal"]), (status, len(data), 1))
                self.assertEqual(row["engine_revision"], reference.engine_revision if status == "matched" else None)
                self.assertEqual(row["matched_sha256"], reference.sha256 if status == "matched" else None)
                self.assertEqual(view["libapp"]["outcome"], "UNKNOWN")

    def test_preflight_rejections_and_asset_ambiguity(self):
        for names, reason in (((APP, APP), "duplicate-entry-destination"),
                              ((APP, f"{ROOT}/../escape"), "unsafe-entry-path"),
                              ((f"{ROOT}/A", f"{ROOT}/a"), "duplicate-entry-destination")):
            with self.subTest(reason=reason), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with self.assertRaises(ApkPreflightError) as caught:
                    self.documents(self.apk(*((name, b"fixture") for name in names)), flutter=True)
                self.assertEqual(caught.exception.result.reason_code, reason)
                self.assertEqual(self.commands, [])
        docs = self.documents(self.apk((f"{ROOT}/Dir/a", b"a"), (f"{ROOT}/dir/b", b"b")), flutter=True)
        view = self.assert_parity(*docs)
        self.assertEqual((view["packaging_state"], view["assets"]["coverage"]), ("absent", "unavailable"))
        self.assertIn("flutter-asset-directory-alias", view["assets"]["reason_codes"])
        self.assertEqual(view["libapp"]["coverage"], "absent")

    def test_asset_limits_and_coverage_when_libraries_are_missing(self):
        entries = [(f"{ROOT}/item-{index}.txt", b"a") for index in range(257)]
        entries.append((f"{ROOT}/AssetManifest.bin", b"unparsed"))
        view = self.assert_parity(*self.documents(self.apk(*entries), flutter=True))
        self.assertEqual((view["packaging_state"], view["libapp"]["coverage"]), ("absent", "absent"))
        self.assertEqual((view["assets"]["coverage"], view["assets"]["omitted_files"]), ("partial", 2))
        self.assertEqual(view["assets"]["manifests_present"], ["AssetManifest.bin"])
        self.assertIn("flutter-asset-file-limit", view["budget_reasons"])

    def test_budget_exhaustion_and_truncated_span_never_produce_pass(self):
        entries = [(f"lib/arm64-v8a/lib{i}.so", app_elf()) for i in range(8)]
        apk = self.apk(*entries, (APP, app_elf(HTTP)))
        view = self.assert_parity(*self.documents(apk, flutter=True))
        self.assertEqual(view["libapp"]["outcome"], "UNKNOWN")
        self.assertIn("native-elf-result-limit", view["budget_reasons"])
        self.assertEqual(view["observations"], [])
        apk = self.apk((APP, app_elf(HTTP + b"\0" + URL)))
        policy = FlutterEvidencePolicy(max_range_bytes=len(HTTP) + 3)
        with patch.object(scanner, "FlutterEvidencePolicy", return_value=policy):
            view = self.assert_parity(*self.documents(apk, flutter=True))
        self.assertEqual((view["libapp"]["coverage"], view["libapp"]["outcome"]), ("partial", "REVIEW"))
        self.assertEqual([row["category"] for row in view["observations"]], ["http-url"])
        self.assertIn("flutter-evidence-byte-budget", view["budget_reasons"])

    def test_materialization_and_cleanup_failures_withhold_affected_evidence(self):
        apk = self.apk((APP, app_elf(HTTP)), (ENGINE, app_elf()))
        refs = flutter_identity.FlutterEngineReferences(1, (reference_for(app_elf()),))

        @contextmanager
        def fail_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        for failure, reason in ((fail_cleanup, "native-materialization-cleanup-failed"),
                                (NativeMaterializationError("native-materialization-crc-mismatch", str(self.root)),
                                 "native-materialization-crc-mismatch")):
            with self.subTest(reason=reason), patch.object(analysis, "materialize_native_payload", side_effect=failure):
                docs = self.documents(apk, flutter=True, flutter_engine_references=refs)
                view = self.assert_parity(*docs)
                self.assertEqual(view["observations"], [])
                self.assertEqual(view["engine_identity"]["matched_count"], 0)
                self.assertIn(reason, view["libapp"]["reason_codes"])
                self.assertIn(reason, view["engine_identity"]["reason_codes"])
                self.assertNotIn(str(self.root), str(docs))

    def test_actual_snapshot_crc_failure_withholds_evidence(self):
        apk = self.apk((APP, app_elf(HTTP)))
        original = apk.read_bytes()
        preflight = scanner.preflight_apk

        def change_verified_payload(snapshot, **kwargs):
            accepted = preflight(snapshot, **kwargs)
            entry, = accepted.native_inventory.retained_entries
            with snapshot.open("r+b") as handle:
                handle.seek(entry.identity.local_header_offset + 26)
                filename_length, extra_length = struct.unpack("<HH", handle.read(4))
                handle.seek(filename_length + extra_length + DATA_OFFSET, 1)
                handle.write(b"!")
            return accepted

        with patch.object(scanner, "preflight_apk", side_effect=change_verified_payload):
            view = self.assert_parity(*self.documents(apk, flutter=True))
        self.assertEqual(view["observations"], [])
        self.assertIn("native-materialization-crc-mismatch", view["libapp"]["reason_codes"])
        self.assertEqual(apk.read_bytes(), original)

    def test_scan_workspace_cleanup_precedes_flutter_publication(self):
        apk = self.apk((APP, app_elf(HTTP)))
        original = scanner.temporary_scan_workspace

        @contextmanager
        def fail_after_cleanup(**options):
            with original(**options) as workspace:
                yield workspace
            raise OSError("synthetic cleanup failure")

        with patch.object(scanner, "temporary_scan_workspace", side_effect=fail_after_cleanup):
            with self.assertRaisesRegex(OSError, "cleanup failure"):
                self.documents(apk, flutter=True)
        self.assertNotIn("Flutter static analysis", self.console.getvalue())
        self.assertFalse(list(self.reports.glob("*.json")))
        self.assertFalse(list(self.reports.glob("*.html")))
        txt, = self.reports.glob("*.txt")
        self.assertNotIn("Flutter static analysis", txt.read_text(encoding="utf-8"))

    def test_display_caps_and_inventory_truncation_are_separate_and_deterministic(self):
        data = (HTTP + b"\0") * (MAX_LOCATIONS_PER_CATEGORY + 9)
        apk = self.apk((APP, app_elf(data)), (ENGINE, app_elf()))
        options = dict(flutter=True, native_inventory_policy=NativeInventoryPolicy(max_retained_entries=1))
        first = self.assert_parity(*self.documents(apk, **options))
        second = self.assert_parity(*self.documents(apk, **options))
        self.assertEqual(first, second)
        row, = first["observations"]
        self.assertEqual((len(row["locations"]), row["locations_omitted"], row["location_count"]),
                         (MAX_LOCATIONS_PER_CATEGORY, 9, MAX_LOCATIONS_PER_CATEGORY + 9))
        self.assertEqual(first["libapp"]["coverage"], "partial")
        self.assertIn("native-inventory-entry-limit", first["budget_reasons"])

    def test_untrusted_flutter_abi_and_elf_symbol_text_are_sanitized(self):
        arbitrary_abi = "confidential-abi-value"
        private_url = "https://private.example/service"
        fixture_secret = "synthetic-elf-secret-value"
        apk = self.apk(
            (APP, elf_with_dynamic_metadata(imported=private_url, exported=f"api_key={fixture_secret}")),
            (f"lib/{arbitrary_abi}/libflutter.so", app_elf()),
        )
        txt, html, payload = self.documents(apk, flutter=True)
        view = self.assert_parity(txt, html, payload)
        engine, = view["engine_identity"]["binaries"]
        self.assertIsNone(engine["logical_path"])
        self.assertIsNone(engine["abi"])
        for report in (txt, html, json.dumps(payload, ensure_ascii=False)):
            for text in (arbitrary_abi, private_url, fixture_secret):
                self.assertNotIn(text, report)

    def test_disabled_and_definite_nonflutter_reports_keep_legacy_contract(self):
        apk = self.apk((APP, app_elf(HTTP)))
        disabled = self.documents(apk)
        enabled = self.documents(apk, flutter=True)
        self.assertNotIn("Flutter static analysis", disabled[0])
        self.assertNotIn("flutter_analysis", disabled[2]["native_analysis"])
        enabled_native = dict(enabled[2]["native_analysis"])
        del enabled_native["flutter_analysis"]
        self.assertEqual(disabled[2]["native_analysis"], enabled_native)
        for key in ("findings", "check_results", "source_results", "partial_scan"):
            self.assertEqual(disabled[2][key], enabled[2][key])
        nonflutter = self.documents(self.apk(), flutter=True)
        self.assertNotIn("flutter_analysis", nonflutter[2]["native_analysis"])

    def test_case_compatible_branch_keeps_verified_flutter_and_skips_tools(self):
        apk = self.apk((APP, app_elf(HTTP)), ("res/a/A.xml", b"a"), ("res/a/a.xml", b"b"))
        view = self.assert_parity(*self.documents(apk, flutter=True))
        self.assertEqual(view["libapp"]["outcome"], "REVIEW")
        self.assertEqual(self.commands, [])

    def test_flutter_report_survives_empty_tool_output_with_partial_scan(self):
        apk = self.apk((APP, app_elf(HTTP)))

        def no_output(out, *, cmd, what, **options):
            return ToolRun(what, list(cmd), "failed", 1)

        with (
            patch.object(scanner, "run_command", side_effect=no_output),
            redirect_stdout(io.StringIO()),
        ):
            options = dict(enable_log=True, out_base=self.reports, no_color=True, timeout_seconds=30,
                           max_evidence=10, skip_apktool=True, workspace_parent=self.workspace_parent,
                           runtime_containment=TestRuntimeContainment())
            with self.assertRaisesRegex(RuntimeError, "No decompiled content"):
                scanner.scan_apk(apk, **options)
            ok, txt, html, json_file = scanner.scan_apk(apk, flutter=True, **options)
        self.assertTrue(ok)
        payload = json.loads(json_file.read_text(encoding="utf-8"))
        view = self.assert_parity(txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), payload)
        self.assertTrue(payload["partial_scan"])
        self.assertEqual(view["libapp"]["outcome"], "REVIEW")
        self.assertFalse(any(result["outcome"] == "PASS" for result in payload["check_results"]))

    def test_cli_synthetic_scan_uses_real_scanner_and_operator_catalog(self):
        engine = app_elf()
        apk = self.apk((APP, app_elf(TEXT + HTTP)), (ENGINE, engine), (f"{ROOT}/AssetManifest.bin", b"asset"))
        catalog = self.root / "private operator catalog.json"
        catalog.write_text(json.dumps({"format_version": 1, "records": [asdict(reference_for(engine))]}), encoding="utf-8")
        commands = []

        def run_tool(out, *, cmd, what, cwd, **options):
            commands.append(cmd[0])
            self.assertEqual(sorted(path.name for path in (cwd / "input").iterdir()), ["source.apk"])
            destination = Path(cmd[-1]) / "resources"
            destination.mkdir()
            (destination / "AndroidManifest.xml").write_bytes(fixture.MANIFEST)
            return ToolRun(what, list(cmd), "success", 0)

        output = io.StringIO()
        with (
            patch.object(cli, "is_linux", return_value=True),
            patch.object(cli, "tool_exists", return_value=True),
            patch.object(scanner, "create_runtime_containment", return_value=TestRuntimeContainment()),
            patch.object(scanner, "run_command", side_effect=run_tool),
            redirect_stdout(output),
        ):
            status = cli.main(["--path", str(apk), "--out", str(self.reports), "--no-color", "--skip-apktool",
                               "--log", "--flutter", "--flutter-engine-catalog", str(catalog)])
        self.assertEqual(status, 0, output.getvalue())
        self.assertEqual(commands, ["jadx"])
        txt, html, payload = (next(self.reports.glob(f"*.{ext}")).read_text(encoding="utf-8") for ext in ("txt", "html", "json"))
        view = self.assert_parity(txt, html, json.loads(payload))
        self.assertEqual(view["engine_identity"]["status"], "matched")
        self.assertNotIn(catalog.name, txt + html + payload + output.getvalue())


class FlutterCatalogCliTests(unittest.TestCase):
    def test_catalog_requires_opt_in_and_invalid_catalog_errors_hide_path(self):
        with redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as raised:
            cli.main(["--path", "synthetic.apk", "--flutter-engine-catalog", "secret-private.json"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("requires --flutter", error.getvalue())
        with (patch.object(cli, "is_linux", return_value=True), patch.object(cli, "tool_exists", return_value=True),
              patch.object(cli, "scan_apk") as scan, redirect_stdout(io.StringIO()) as output):
            result = cli.main(["--path", "synthetic.apk", "--flutter", "--flutter-engine-catalog", "secret-private.json"])
        self.assertEqual(result, 2)
        scan.assert_not_called()
        self.assertIn("catalog rejected", output.getvalue())
        self.assertNotIn("secret-private.json", output.getvalue() + error.getvalue())

    def test_local_catalog_rejects_directory_oversized_and_malformed_inputs(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as parent:
            root = Path(parent)
            path = root / "private reference.json"
            with self.assertRaisesRegex(ValueError, "bounded local regular file"):
                flutter_identity.FlutterEngineReferences.from_local_file(root)
            path.write_bytes(b" " * (512 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "bounded local regular file"):
                flutter_identity.FlutterEngineReferences.from_local_file(path)
            path.write_bytes(b'{"format_version":2,"records":[]}')
            with self.assertRaisesRegex(ValueError, "Invalid Flutter engine reference document"):
                flutter_identity.FlutterEngineReferences.from_local_file(path)
