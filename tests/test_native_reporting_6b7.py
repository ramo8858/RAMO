from __future__ import annotations

import io
import json
import unittest
import zipfile
from contextlib import redirect_stdout
from dataclasses import replace
from html import escape
from pathlib import Path
from unittest.mock import patch

import ramo.scanner as scanner
from ramo.core.context import score_finding
from ramo.core.ingestion import preflight_apk
from ramo.core.path_privacy import PathPrivacy
from ramo.models import SourceState, ToolRun
from ramo.native.analysis import analyze_authoritative_native
from ramo.native.elf import DT_NEEDED, DT_SONAME, PN_XNUM
from ramo.native.models import NativeInventoryPolicy
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.reporting.native_report import (
    MAX_FLUTTER_ABIS,
    MAX_LIBRARIES,
    MAX_NAMES,
    MAX_NAME_CHARS,
    build_native_report,
    emit_native_report,
    render_native_report_html,
)
from ramo.tests.runtime_fakes import TestRuntimeContainment
from ramo.tests.test_elf_build_id_6b3c import note_fixture, note_record
from ramo.tests.test_elf_parser_6b2 import build_elf
from ramo.tests.test_elf_symbols_6b3b import pack_symbol, symbol_fixture
from ramo.tests.test_native_authoritative_6b6b import ELF, LIB, MANIFEST, NativeProductionFixture
from ramo.tests.test_source_reporting import make_report, source_result


def elf_with_dynamic_metadata(
    *,
    imported: str = "synthetic_import",
    exported: str = "synthetic_export",
    needed: str = "libneeded.so",
    soname: str = "libsynthetic.so",
) -> bytes:
    table = bytearray(b"\0")
    offsets = []
    for name in (imported, exported, needed, soname):
        offsets.append(len(table))
        table.extend(name.encode("utf-8") + b"\0")
    return symbol_fixture(
        (
            pack_symbol(name_offset=offsets[0], info=0x12),
            pack_symbol(name_offset=offsets[1], info=0x12, section_index=1),
        ),
        string_table=bytes(table),
        extras=((DT_NEEDED, offsets[2]), (DT_SONAME, offsets[3])),
    )


def make_stress_apk(root: Path) -> Path:
    apk = root / "synthetic-stress.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST)
        for index in range(128):
            name = f"lib/test-{index:03}/libflutter.so"
            archive.writestr(name, elf_with_dynamic_metadata() if index < 8 else ELF)
    return apk


def expand_stress_metadata(analysis):
    """Exercise publication limits with accepted-size symbol/dependency collections."""
    name = "<" * MAX_NAME_CHARS
    binaries = []
    for binary in analysis.binaries:
        result = binary.parse_result
        if result is None or result.dynamic is None:
            binaries.append(binary)
            continue
        symbols = replace(result.dynamic.symbol_metadata, imports=(name,) * 16384, exports=(name,) * 16384)
        dynamic = replace(result.dynamic, needed_libraries=(name,) * 512, symbol_metadata=symbols)
        binaries.append(replace(binary, parse_result=replace(result, dynamic=dynamic)))
    return replace(analysis, binaries=tuple(binaries))


def stress_source_health():
    return replace(
        source_result("native_binary", SourceState.PARTIAL),
        reason_codes=("native-elf-result-limit",), observed_items=8, failed_items=0, skipped_items=120,
    )


class NativeReportingProductionTests(NativeProductionFixture):
    def documents(self, apk, **options):
        ok, txt, html, json_file = self.scan(apk, log=True, **options)
        self.assertTrue(ok)
        return (
            txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"),
            json.loads(json_file.read_text(encoding="utf-8")),
        )

    def test_all_formats_show_authoritative_elf_dynamic_metadata_build_id_and_hardening(self):
        apk = self.apk(
            (LIB, ELF),
            ("lib/arm64-v8a/libdynamic.so", elf_with_dynamic_metadata()),
            ("lib/arm64-v8a/libnote.so", note_fixture((note_record(descriptor=b"\x12\x34"),))),
        )
        txt, html, payload = self.documents(apk)
        view = payload["native_analysis"]
        self.assertEqual(view["schema_version"], 1)
        coverage = view["coverage"]
        self.assertEqual((coverage["state"], coverage["identified"], coverage["parsed"], coverage["hardening_evaluated"]),
                         ("COMPLETE", 3, 3, 3))
        self.assertFalse(coverage["budget_limited"])
        plain, dynamic, note = view["libraries"]
        self.assertEqual(plain["elf"], {"machine": 183, "architecture": "AArch64", "class_bits": 64, "endianness": "little"})
        self.assertEqual(plain["hardening"]["nx"]["state"], "present")
        self.assertEqual(plain["hardening"]["pie"]["state"], "unknown")
        self.assertEqual(dynamic["dynamic"]["soname"], "libsynthetic.so")
        self.assertEqual(dynamic["dynamic"]["needed"]["names"], ["libneeded.so"])
        self.assertEqual(dynamic["dynamic"]["symbols"]["imports"]["names"], ["synthetic_import"])
        self.assertEqual(dynamic["dynamic"]["symbols"]["exports"]["names"], ["synthetic_export"])
        self.assertEqual(note["build_id"]["value"], "1234")
        for content in (txt, html):
            for text in (LIB, "AArch64", "libneeded.so", "synthetic_import", "synthetic_export", "GNU Build ID: 1234", "PIE: unknown"):
                self.assertIn(text, content)
        self.assertIn('href="#native-analysis"', html)

    def test_empty_inventory_is_explicit_and_compact(self):
        txt, html, payload = self.documents(self.apk())
        view = payload["native_analysis"]
        self.assertEqual(view["coverage"]["identified"], 0)
        self.assertEqual(view["coverage"]["state"], "COMPLETE")
        self.assertEqual(view["flutter_packaging"]["state"], "absent")
        self.assertEqual(view["libraries"], [])
        for content in (txt, html):
            self.assertIn("No Native libraries in the authoritative inventory", content)
            self.assertNotIn("Parser invocations:", content)

    def test_flutter_packaging_states_and_abi_signals(self):
        app = ("lib/arm64-v8a/libapp.so", ELF)
        engine = ("lib/arm64-v8a/libflutter.so", ELF)
        cases = (
            ((app, engine), NativeInventoryPolicy(), "detected"),
            ((engine,), NativeInventoryPolicy(), "partial"),
            (((LIB, ELF), engine), NativeInventoryPolicy(1), "unknown"),
        )
        for entries, policy, state in cases:
            with self.subTest(state=state):
                txt, html, payload = self.documents(self.apk(*entries), native_inventory_policy=policy)
                flutter = payload["native_analysis"]["flutter_packaging"]
                self.assertEqual(flutter["state"], state)
                for content in (txt, html):
                    self.assertIn(f"Flutter packaging: {state}", content)
                    self.assertIn("Packaging indicators only", content)
                if state == "detected":
                    self.assertEqual(flutter["abis"], [{"abi": "arm64-v8a", "has_libflutter": True, "has_libapp": True}])

    def test_parse_failure_budget_skip_and_inventory_truncation_are_separate(self):
        apk = self.apk(
            ("lib/a/malformed.so", b"invalid"),
            ("lib/a/unsupported.so", build_elf(header_overrides={"e_phnum": PN_XNUM})),
            *((f"lib/a/{index}.so", ELF) for index in range(9)),
        )
        txt, html, payload = self.documents(apk, native_inventory_policy=NativeInventoryPolicy(9))
        view = payload["native_analysis"]
        coverage = view["coverage"]
        source = next(s for s in payload["source_results"] if s["source_id"] == "native_binary")
        self.assertEqual((coverage["state"], coverage["reason_codes"]), (source["state"], source["reason_codes"]))
        self.assertEqual((coverage["identified"], coverage["retained"], coverage["parser_invocations"], coverage["parsed"]),
                         (11, 9, 8, 6))
        self.assertTrue(coverage["budget_limited"])
        self.assertFalse(coverage["inventory_complete"])
        self.assertEqual(coverage["skipped_before_parse"], 1)
        self.assertEqual(coverage["budget_reasons"], ["native-elf-result-limit", "native-inventory-entry-limit"])
        self.assertEqual([row["status"] for row in view["libraries"][:2]], ["malformed", "unsupported"])
        self.assertIsNone(view["libraries"][0]["hardening"])
        self.assertEqual(view["libraries"][-1]["status"], "skipped")
        for content in (txt, html):
            self.assertIn("authoritative inventory was truncated", content)
            self.assertIn("Skipped before parsing: 1", content)

    def test_integrity_failure_is_visible_without_making_a_finding(self):
        apk = self.apk((LIB, ELF))
        entry, = self.inventory(apk).retained_entries
        with apk.open("r+b") as handle:
            handle.seek(entry.identity.local_header_offset + 30 + len(LIB.encode("utf-8")))
            handle.write(b"X")
        txt, html, payload = self.documents(apk)
        view = payload["native_analysis"]
        failed, = view["libraries"]
        self.assertEqual(failed["status"], "materialization-failed")
        self.assertEqual(failed["integration_reason"], "native-materialization-crc-mismatch")
        self.assertEqual(view["coverage"]["state"], "PARTIAL")
        self.assertEqual(view["coverage"]["materialization_failures"], 1)
        self.assertEqual(view["coverage"]["parser_invocations"], 0)
        for content in (txt, html):
            self.assertIn(failed["integration_reason"], content)
        self.assertFalse(any("native-materialization" in str(f) for f in payload["findings"]))

    def test_html_escaping_and_txt_control_safety_for_archive_and_elf_strings(self):
        logical_path = "lib/é abi/lib<svg onload=alert(1)>\n\x1b\u202e.so"
        soname = "<img src=x onerror=alert(2)>"
        secret = "SyntheticSecretForNativeTestOnly"
        payload = elf_with_dynamic_metadata(
            imported="/tmp/ramo-private/input/native-payload-synthetic.bin",
            exported=f"api_key={secret}",
            soname=soname,
        )
        txt, html, report = self.documents(self.apk((logical_path, payload)))
        view = report["native_analysis"]
        row, = view["libraries"]
        self.assertEqual(row["logical_path"], "lib/é abi/lib<svg onload=alert(1)>���.so")
        self.assertIn(escape(row["logical_path"]), html)
        self.assertIn(escape(soname), html)
        self.assertNotIn("<svg onload=", html)
        self.assertNotIn(soname, html)
        self.assertIn(row["logical_path"], txt)
        self.assertEqual(row["dynamic"]["symbols"]["imports"]["names"], ["private-path"])
        serialized = json.dumps(view, ensure_ascii=False)
        for content in (txt, html, serialized):
            for forbidden in (secret, "native-payload-synthetic", "file_descriptor", str(self.workspace_parent), "\x1b", "\u202e"):
                self.assertNotIn(forbidden, content)
        self.assertNotIn("physical_index", serialized)
        self.assertNotIn("central_directory_offset", serialized)

    def scan_with_code_tools(self, apk, *, failures=(), legacy=False):
        def fake_tool(out, *, cmd, what, **options):
            name = cmd[0]
            if name in failures:
                return ToolRun(what, cmd, "failed", 1)
            target = Path(cmd[-1])
            if name == "jadx":
                manifest = target / "resources" / "AndroidManifest.xml"
                source = target / "sources/com/example/synthetic/Example.java"
                data = 'class Example { void use() { javax.crypto.Cipher.getInstance("AES/ECB/PKCS5Padding"); } }'
            else:
                manifest = target / "AndroidManifest.xml"
                source = target / "smali/com/example/synthetic/Example.smali"
                data = 'const-string v0, "AES/ECB/PKCS5Padding"\ninvoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_bytes(MANIFEST)
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(data, encoding="utf-8")
            return ToolRun(what, cmd, "success", 0)

        def serialize(report, privacy, redactor, *, native_report):
            self.finding_scores = [(finding.rule_id, score_finding(finding)) for finding in report.findings]
            return report_to_dict(report, privacy, redactor, native_report=None if legacy else native_report)

        with (
            patch.object(scanner, "run_command", side_effect=fake_tool),
            patch.object(scanner, "tool_exists", return_value=True),
            patch.object(scanner, "report_to_dict", side_effect=serialize),
            redirect_stdout(io.StringIO()),
        ):
            ok, _, _, json_file = scanner.scan_apk(
                apk, enable_log=True, out_base=self.reports, no_color=True,
                timeout_seconds=30, max_evidence=10, skip_apktool=False,
                workspace_parent=self.workspace_parent, runtime_containment=TestRuntimeContainment(),
            )
        self.assertTrue(ok)
        return json.loads(json_file.read_text(encoding="utf-8"))

    def test_legacy_json_contract_and_java_smali_findings_are_preserved(self):
        apk = self.apk((LIB, ELF))
        legacy = self.scan_with_code_tools(apk, legacy=True)
        legacy_scores = self.finding_scores
        current = self.scan_with_code_tools(apk)
        self.assertEqual(set(current), set(legacy) | {"native_analysis"})
        self.assertEqual(self.finding_scores, legacy_scores)
        for field in ("findings", "check_results", "coverage", "source_results"):
            self.assertEqual(legacy[field], current[field])
        self.assertEqual((current["coverage"]["java_files"], current["coverage"]["smali_files"]), (1, 1))
        self.assertIn("V3-WEAK-CIPHER", {item["rule_id"] for item in current["findings"]})

    def test_native_report_survives_failure_of_either_tool_with_other_content_available(self):
        apk = self.apk((LIB, ELF))
        for failure in ("jadx", "apktool"):
            with self.subTest(failure=failure):
                data = self.scan_with_code_tools(apk, failures=(failure,))
                self.assertTrue(data["partial_scan"])
                self.assertEqual(data["native_analysis"]["coverage"]["state"], "COMPLETE")
        with self.assertRaisesRegex(RuntimeError, "No decompiled content"):
            self.scan_with_code_tools(apk, failures=("jadx", "apktool"))


class NativeReportProjectionTests(NativeProductionFixture):
    def test_missing_trusted_state_and_legacy_renderer_calls(self):
        report = make_report()
        self.assertNotIn("native_analysis", report_to_dict(report))
        self.assertNotIn("native-analysis", build_html_report(report, []))
        missing = build_native_report(None, None, None)
        self.assertEqual(missing["coverage"]["state"], "MISSING")
        self.assertIsNone(missing["coverage"]["identified"])
        self.assertIsNone(missing["coverage"]["parsed"])
        self.assertNotIn("No Native libraries", render_native_report_html(missing))

    def test_budget_and_presentation_bounds_with_deterministic_order(self):
        apk = make_stress_apk(self.root)
        inventory = preflight_apk(apk).native_inventory
        analysis = expand_stress_metadata(analyze_authoritative_native(apk, inventory, self.root))
        health = stress_source_health()
        view = build_native_report(inventory, analysis, health)
        shuffled = replace(analysis, binaries=tuple(reversed(analysis.binaries)))
        self.assertEqual(json.dumps(view), json.dumps(build_native_report(inventory, shuffled, health)))
        self.assertEqual(len(view["libraries"]), MAX_LIBRARIES)
        self.assertEqual(view["presentation"]["libraries_omitted"], 128 - MAX_LIBRARIES)
        self.assertEqual(view["coverage"]["parsed"], 8)
        self.assertEqual(len(view["flutter_packaging"]["abis"]), MAX_FLUTTER_ABIS)
        self.assertEqual(view["flutter_packaging"]["abis_omitted"], 128 - MAX_FLUTTER_ABIS)
        dynamic = view["libraries"][0]["dynamic"]
        self.assertEqual(dynamic["needed"]["omitted"], 512 - MAX_NAMES)
        self.assertEqual(dynamic["symbols"]["imports"]["omitted"], 16384 - MAX_NAMES)
        self.assertEqual(len(dynamic["symbols"]["exports"]["names"]), MAX_NAMES)
        console = io.StringIO()
        with redirect_stdout(console):
            emit_native_report(Output(enable_color=False), view)
        self.assertLess(len(console.getvalue().encode("utf-8")), 400_000)
        self.assertLess(len(json.dumps(view).encode("utf-8")), 400_000)
        html = render_native_report_html(view)
        self.assertLess(len(html.encode("utf-8")), 400_000)
        self.assertIn(f"+{16384 - MAX_NAMES} omitted", html)

    def test_overlong_values_and_workspace_descendants_are_not_published(self):
        privacy = PathPrivacy()
        privacy.bind_workspace(workspace_root="/tmp/ramo-test root", jadx_root="/tmp/ramo-test root/jadx", apktool_root="/tmp/ramo-test root/apktool")
        library = elf_with_dynamic_metadata(
            imported="/tmp/ramo-test root/input/native-payload-secret.bin",
            exported="x" * (MAX_NAME_CHARS + 1),
        )
        apk = self.apk((LIB, library))
        inventory = self.inventory(apk)
        analysis = analyze_authoritative_native(apk, inventory, self.root)
        view = build_native_report(inventory, analysis, source_result("native_binary", SourceState.COMPLETE), path_privacy=privacy)
        symbols = view["libraries"][0]["dynamic"]["symbols"]
        self.assertEqual(symbols["imports"]["names"], ["workspace-artifact"])
        self.assertEqual(symbols["exports"]["names"], ["[omitted: report length limit]"])
        self.assertEqual(view["presentation"]["text_values_omitted"], 1)


if __name__ == "__main__":
    unittest.main()
