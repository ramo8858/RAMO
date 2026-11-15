from __future__ import annotations

import io
import json
import stat
import unittest
import warnings
import zipfile
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from html import escape
from pathlib import Path
from unittest.mock import patch

import ramo.scanner as scanner
import ramo.tests.test_ingestion as ingestion_fixtures
from ramo import cli
from ramo.core.ingestion import DEFAULT_APK_PREFLIGHT_LIMITS, ApkPreflightError, preflight_apk
from ramo.core.resource_limits import DEFAULT_RESOURCE_LIMITS, WORKSPACE_BYTE_LIMIT, ResourceLimitError
from ramo.models import ToolRun
from ramo.native.models import NativeInventoryPolicy
from ramo.reporting.flutter_report import flutter_report_lines
from ramo.tests.runtime_fakes import TestRuntimeContainment
from ramo.tests.test_flutter_aot_fl5b import candidate
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import ELF, LIB, NativeProductionFixture


RESOURCE_PAIR = (("res/ZN.xml", b"upper"), ("res/zn.xml", b"lower"))
RESOURCE_TRIPLE = (*RESOURCE_PAIR, ("res/Zn.xml", b"mixed"))
EXTRACTION_UNVERIFIED = "resource-case-extraction-unverified"


class CaseResourcePreflightTests(NativeProductionFixture):
    def assert_rejected(self, entries, reason, collision=None):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:")
            apk = self.apk(*entries)
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, reason)
        self.assertFalse(result.has_case_distinct_resources)
        self.assertEqual(result.native_inventory.retained_entries, ())
        if collision is not None:
            self.assertIn(collision, result.message)
        self.assertNotIn(str(apk), result.message)

    def test_two_and_three_resource_names_preserve_physical_payloads(self):
        for group in (RESOURCE_PAIR, RESOURCE_TRIPLE):
            with self.subTest(entries=len(group)):
                apk = self.apk(*group, (LIB, ELF))
                result = preflight_apk(apk)
                self.assertTrue(result.ok)
                self.assertEqual(result.reason_code, "ok")
                self.assertTrue(result.has_case_distinct_resources)
                self.assertEqual(result.entry_count, len(group) + 2)
                native, = result.native_inventory.retained_entries
                self.assertEqual(native.identity.physical_index, len(group) + 1)
                with zipfile.ZipFile(apk, "r") as archive:
                    infos = archive.infolist()
                    for index, (name, expected) in enumerate(group, 1):
                        self.assertEqual(infos[index].orig_filename, name)
                        with archive.open(infos[index]) as stream:
                            self.assertEqual(stream.read(len(expected) + 1), expected)

    def test_portable_resource_basenames_can_differ_in_case(self):
        result = preflight_apk(self.apk(
            ("res/drawable/X3.9.png", b"a"), ("res/drawable/x3.9.png", b"b"),
        ))
        self.assertTrue(result.ok)
        self.assertTrue(result.has_case_distinct_resources)

    def test_exact_duplicate_of_nonrepresentative_member_is_rejected(self):
        self.assert_rejected(
            (*RESOURCE_PAIR, ("res/zn.xml", b"duplicate")),
            "duplicate-entry-destination", "exact-duplicate",
        )

    def test_unicode_aliases_do_not_enter_compatibility_mode(self):
        for first, second, collision in (
            ("res/café.xml", "res/cafe\u0301.xml", "unicode-normalization-alias"),
            ("res/\u212a.xml", "res/k.xml", "unicode-normalization-alias"),
            ("res/straße.xml", "res/STRASSE.xml", "unicode-casefold"),
            ("res/éA.xml", "res/éa.xml", "unicode-casefold"),
        ):
            with self.subTest(collision=collision, first=first):
                self.assert_rejected(((first, b"a"), (second, b"b")), "duplicate-entry-destination", collision)

    def test_separator_dot_alias_and_traversal_remain_rejected(self):
        for first in (r"res\ZN.xml", "res/./ZN.xml", "res//ZN.xml"):
            with self.subTest(first=first):
                # The Windows ZipInfo writer would otherwise rewrite backslashes.
                entry = zipfile.ZipInfo(first)
                entry.filename = first
                for second in ("res/ZN.xml", "res/zn.xml"):
                    self.assert_rejected(
                        ((entry, b"a"), (second, b"b")), "duplicate-entry-destination", "separator-or-dot-alias",
                    )
        self.assert_rejected((*RESOURCE_PAIR, ("res/../outside.xml", b"bad")), "unsafe-entry-path")

    def test_namespace_parent_portability_and_native_suffix_gate(self):
        for first, second in (
            ("assets/X.xml", "assets/x.xml"),
            ("Res/X.xml", "res/x.xml"),
            ("res/Drawable/X.xml", "res/drawable/x.xml"),
            ("res/CON.xml", "res/con.xml"),
            ("res/With Space.xml", "res/with space.xml"),
            ("res/End.", "res/end."),
            ("res/Lib.so", "res/lib.SO"),
        ):
            with self.subTest(first=first):
                self.assert_rejected(((first, b"a"), (second, b"b")), "duplicate-entry-destination", "ascii-case-only")

    def test_file_directory_conflicts_are_order_independent(self):
        for path in ("res/a/nested.xml", "res/A/nested.xml"):
            for names in (("res/a", "res/a-side", path), (path, "res/a-side", "res/a")):
                with self.subTest(names=names):
                    self.assert_rejected(tuple((name, b"x") for name in names), "file-directory-destination-conflict")
        self.assert_rejected((RESOURCE_PAIR[0], ("res/ZN.xml/", b"")), "duplicate-entry-destination", "file-directory-alias")
        accepted = preflight_apk(self.apk(("res/a/", b""), ("res/a/entry.xml", b"x")))
        self.assertTrue(accepted.ok)
        self.assertFalse(accepted.has_case_distinct_resources)

    def test_directories_symlinks_and_special_types_are_ineligible(self):
        self.assert_rejected((("res/A/", b""), ("res/a/", b"")), "duplicate-entry-destination", "ascii-case-only")
        directory = zipfile.ZipInfo("res/ZN.xml")
        directory.external_attr = 0x10
        self.assert_rejected(((directory, b""), RESOURCE_PAIR[1]), "duplicate-entry-destination")
        for mode, reason in ((stat.S_IFLNK, "zip-symlink"), (stat.S_IFIFO, "unsafe-entry-type")):
            with self.subTest(mode=mode):
                entry = zipfile.ZipInfo("res/ZN.xml")
                entry.create_system = 3
                entry.external_attr = (mode | 0o600) << 16
                self.assert_rejected(((entry, b"target"), RESOURCE_PAIR[1]), reason)

    def test_accepted_pair_does_not_bypass_later_header_consistency_checks(self):
        apk = self.apk(*RESOURCE_PAIR, (LIB, ELF))
        with zipfile.ZipFile(apk) as archive:
            offset = archive.infolist()[-1].header_offset + 14  # local header CRC32
        with apk.open("r+b") as handle:
            handle.seek(offset)
            original = handle.read(1)
            handle.seek(offset)
            handle.write(bytes((original[0] ^ 1,)))
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")
        self.assertFalse(result.has_case_distinct_resources)

    def test_zip64_and_inventory_limits_still_apply(self):
        apk = self.apk(*RESOURCE_TRIPLE, (LIB, ELF), ("lib/arm64-v8a/libsecond.so", ELF))
        ingestion_fixtures.ApkPreflightTests.promote_to_zip64(apk)
        result = preflight_apk(apk, native_policy=NativeInventoryPolicy(1))
        self.assertTrue(result.ok)
        self.assertTrue(result.has_case_distinct_resources)
        self.assertEqual(result.entry_count, 6)
        self.assertTrue(result.native_inventory.entry_limit_exceeded)
        entry, = result.native_inventory.retained_entries
        self.assertEqual(entry.identity.physical_index, 4)
        limited = preflight_apk(apk, limits=replace(DEFAULT_APK_PREFLIGHT_LIMITS, max_entry_count=5))
        self.assertEqual(limited.reason_code, "entry-count-limit")
        self.assertFalse(limited.has_case_distinct_resources)

    def test_ambiguous_native_keys_are_rejected_even_with_zero_retention(self):
        apk = self.apk(*RESOURCE_PAIR, ("lib/a/Native.so", ELF), ("lib/a/native.so", ELF))
        result = preflight_apk(apk, native_policy=NativeInventoryPolicy(0, 0))
        self.assertEqual(result.reason_code, "duplicate-entry-destination")
        self.assertFalse(result.has_case_distinct_resources)
        self.assertEqual(result.native_inventory.retained_entries, ())


class CaseResourceScannerTests(NativeProductionFixture):
    def scan_with_blocked_tools(self, apk, *, tool_behavior, log=True, skip_apktool=False, **options):
        terminal = io.StringIO()
        with (
            patch.object(scanner, "run_command", side_effect=tool_behavior) as run,
            patch.object(scanner, "collect_layout") as collect,
            patch.object(scanner, "analyze_layout") as analyze,
            redirect_stdout(terminal),
        ):
            result = scanner.scan_apk(
                apk, enable_log=log, out_base=self.reports, no_color=True,
                timeout_seconds=30, max_evidence=10, skip_apktool=skip_apktool,
                workspace_parent=self.workspace_parent, runtime_containment=TestRuntimeContainment(),
                **options,
            )
        run.assert_not_called()
        collect.assert_not_called()
        analyze.assert_not_called()
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return result, terminal.getvalue()

    def test_partial_reports_keep_authoritative_native_and_mark_extraction_missing(self):
        apk = self.apk(*RESOURCE_TRIPLE, (LIB, ELF))
        (ok, txt, html, json_file), terminal = self.scan_with_blocked_tools(
            apk, tool_behavior=AssertionError("Tool could overwrite case-distinct resources"),
        )
        self.assertTrue(ok)
        report = json.loads(json_file.read_text(encoding="utf-8"))
        self.assertTrue(report["partial_scan"])
        self.assertEqual(report["findings"], [])
        self.assertEqual(len(report["check_results"]), 43)
        self.assertEqual([run["status"] for run in report["tool_runs"]], ["skipped", "skipped"])
        self.assertTrue(all(run["command"] == [] for run in report["tool_runs"]))
        sources = {item["source_id"]: item for item in report["source_results"]}
        for name in ("jadx_source", "apktool_tree", "resource_text"):
            self.assertEqual(sources[name]["state"], "MISSING")
            self.assertIn(EXTRACTION_UNVERIFIED, sources[name]["reason_codes"])
        self.assertEqual(sources["manifest"]["state"], "COMPLETE")
        self.assertEqual(sources["native_strings"]["state"], "COMPLETE")
        self.assertNotIn("network_security_config", sources)
        self.assertEqual(sources["native_binary"]["state"], "COMPLETE")
        view = report["native_analysis"]
        self.assertEqual(view["coverage"]["parsed"], 1)
        self.assertEqual(view["libraries"][0]["logical_path"], LIB)
        self.assertEqual(view["libraries"][0]["elf"]["architecture"], "AArch64")
        for text in (txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), json.dumps(report), terminal):
            self.assertIn(EXTRACTION_UNVERIFIED, text)
            self.assertNotIn(str(self.workspace_parent), text)
            self.assertNotIn("native-payload-", text)
            self.assertNotIn("res/ZN.xml", text)

    def test_case_sensitive_destinations_do_not_certify_external_tool_behavior(self):
        # Verify the actual test destination's filename behavior with dummy data.
        lower = self.root / "case-probe"
        upper = self.root / "CASE-PROBE"
        lower.write_bytes(b"lower")
        try:
            with upper.open("xb") as handle:
                handle.write(b"upper")
        except FileExistsError:
            self.assertEqual(upper.read_bytes(), b"lower")
        else:
            self.assertEqual((lower.read_bytes(), upper.read_bytes()), (b"lower", b"upper"))

        # Model a folded filesystem, tool-level remapping, and omitted output.
        apk = self.apk(*RESOURCE_PAIR)
        for compatibility, expected in (
            ("case-insensitive-filesystem", ("zn.xml", b"lower")),
            ("tool-output-remapping", ("decoded.xml", b"lower")),
            ("tool-omits-resource", ("ZN.xml", b"upper")),
        ):
            with self.subTest(compatibility=compatibility):
                def merging_tool(out, *, cmd, **options):
                    destination = Path(cmd[-1])
                    for name, content in RESOURCE_PAIR:
                        if compatibility == "case-insensitive-filesystem":
                            output_name = name.casefold()
                        elif compatibility == "tool-output-remapping":
                            output_name = "res/decoded.xml"
                        elif name == RESOURCE_PAIR[0][0]:
                            output_name = name
                        else:
                            continue
                        target = destination / output_name
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(content)
                    return ToolRun(cmd[0], cmd, "success", 0)

                demonstration = self.root / compatibility
                self.assertEqual(merging_tool(None, cmd=["synthetic-tool", str(demonstration)]).exit_code, 0)
                output, = (demonstration / "res").iterdir()
                self.assertEqual((output.name, output.read_bytes()), expected)
                (ok, txt, html, json_file), terminal = self.scan_with_blocked_tools(
                    apk, tool_behavior=merging_tool, log=False, skip_apktool=True,
                )
                self.assertEqual((ok, txt, html, json_file), (True, None, None, None))
                self.assertIn("No Native libraries in the authoritative inventory", terminal)
                self.assertIn(EXTRACTION_UNVERIFIED, terminal)
                self.assertIn("Partial scan: True", terminal)

    def test_flutter_aot_report_matches_ordinary_scan_while_extraction_is_blocked(self):
        app = (APP, candidate())
        # Keep the Native ZIP coordinates identical by changing only the case of one later entry.
        apk = self.apk(app, RESOURCE_PAIR[0], ("res/xy.xml", RESOURCE_PAIR[1][1]))
        ok, _, _, ledger = self.scan(apk, log=True, flutter=True)
        self.assertTrue(ok)
        baseline = json.loads(ledger.read_text(encoding="utf-8"))["native_analysis"]["flutter_analysis"]

        apk = self.apk(app, *RESOURCE_PAIR)
        (ok, txt, html, ledger), _ = self.scan_with_blocked_tools(
            apk, tool_behavior=AssertionError("Tool output provenance is unverified"), flutter=True,
        )
        self.assertTrue(ok)
        report = json.loads(ledger.read_text(encoding="utf-8"))
        view = report["native_analysis"]["flutter_analysis"]
        self.assertEqual(view["dart_aot"], baseline["dart_aot"])
        self.assertEqual(view["dart_aot"]["image_header_count"], 4)
        self.assertTrue(report["partial_scan"])
        self.assertEqual(len(report["check_results"]), 43)
        txt_report, html_report = (path.read_text(encoding="utf-8") for path in (txt, html))
        for line in flutter_report_lines(view):
            self.assertIn(line, txt_report)
            self.assertIn(f"<li>{escape(line)}</li>", html_report)

    def test_workspace_audit_rejection_does_not_publish_coverage_or_flutter_aot(self):
        apk = self.apk(*RESOURCE_PAIR, (APP, candidate()))
        limits = replace(DEFAULT_RESOURCE_LIMITS, max_workspace_bytes=apk.stat().st_size - 1)
        with self.assertRaises(ResourceLimitError) as raised:
            self.scan_with_blocked_tools(
                apk, tool_behavior=AssertionError("Workspace exceeds the limit"),
                flutter=True, resource_limits=limits,
            )
        self.assertEqual(raised.exception.result.reason_code, WORKSPACE_BYTE_LIMIT)
        self.assert_no_published_flutter_reports()

    def test_workspace_cleanup_failure_does_not_publish_flutter_aot(self):
        temporary = scanner.temporary_scan_workspace

        @contextmanager
        def fail_cleanup(**options):
            with temporary(**options) as workspace:
                yield workspace
            raise OSError("synthetic cleanup failure")

        apk = self.apk(*RESOURCE_PAIR, (APP, candidate()))
        with patch.object(scanner, "temporary_scan_workspace", side_effect=fail_cleanup):
            with self.assertRaisesRegex(OSError, "synthetic cleanup failure"):
                self.scan_with_blocked_tools(
                    apk, tool_behavior=AssertionError("Resource extraction is blocked"), flutter=True,
                )
        self.assert_no_published_flutter_reports()

    def assert_no_published_flutter_reports(self):
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        txt, = self.reports.iterdir()
        self.assertEqual(txt.suffix, ".txt")
        text = txt.read_text(encoding="utf-8")
        self.assertNotIn("Dart AOT structural analysis", text)
        self.assertNotIn("Partial scan: True", text)

    def test_cli_output_base_label_preserves_requested_report_destination(self):
        apk = self.apk(*RESOURCE_PAIR)
        destination = self.root / "operator selected output"
        terminal = io.StringIO()

        def scan(apk_path, **options):
            return scanner.scan_apk(
                apk_path, workspace_parent=self.workspace_parent,
                runtime_containment=TestRuntimeContainment(), **options,
            )

        with (
            patch.object(cli, "is_linux", return_value=True),
            patch.object(cli, "tool_exists", return_value=True),
            patch.object(cli, "scan_apk", side_effect=scan),
            patch.object(scanner, "run_command") as run,
            redirect_stdout(terminal),
        ):
            self.assertEqual(cli.main(["--path", str(apk), "--log", "--out", str(destination)]), 0)
        run.assert_not_called()
        self.assertEqual({path.suffix for path in destination.iterdir()}, {".txt", ".html", ".json"})
        self.assertIn("Output base: reports", terminal.getvalue())
        self.assertNotIn(str(destination), terminal.getvalue())

    def test_normal_apk_still_runs_existing_tool_and_rule_path(self):
        apk = self.apk(("res/ZN.xml", b"resource"), (LIB, ELF))
        self.assertFalse(preflight_apk(apk).has_case_distinct_resources)
        ok, *_ = self.scan(apk)
        self.assertTrue(ok)
        self.assertEqual([command[0] for command in self.commands], ["jadx", "apktool"])
        self.assertGreater(len(self.context.report.check_results), 0)
        self.assertEqual(self.binary_health().state.value, "COMPLETE")
        self.assertNotIn(EXTRACTION_UNVERIFIED, self.console.getvalue())

    def test_ambiguous_native_identity_blocks_scanner_before_any_analysis(self):
        apk = self.apk(*RESOURCE_PAIR, ("lib/a/Native.so", ELF), ("lib/a/native.so", ELF))
        with patch.object(scanner, "analyze_authoritative_native") as analyze:
            with self.assertRaises(ApkPreflightError) as raised:
                self.scan_with_blocked_tools(apk, tool_behavior=AssertionError("unvalidated archive"))
        analyze.assert_not_called()
        self.assertEqual(raised.exception.result.reason_code, "duplicate-entry-destination")
        self.assertFalse(self.reports.exists())


if __name__ == "__main__":
    unittest.main()
