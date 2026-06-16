"""HTML rendering tests for MASVS 2.1 standard metadata."""

import importlib
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.models import DecompiledLayout, Evidence, Finding, ReportModel
from ramo.reporting.html_helpers import render_timeline_finding
from ramo.reporting.html_reporter import build_html_report


class CapturingOutput:
    def __init__(self):
        self.raw_lines = []
        self.colors = []

    def c(self, text):
        self.colors.append(text)

    def line(self, text=""):
        self.raw_lines.append(text)

    def hr(self, ch="-", n=82):
        self.line(ch * n)


class HtmlStandardMetadataTests(unittest.TestCase):
    def _report(self, name="html-metadata-test"):
        report = ReportModel(
            tool_name="RAMO",
            tool_tagline="Test",
            tool_version="test",
            apk_path=f"{name}.apk",
            apk_name=f"{name}.apk",
            output_base="out",
            started_at="2026-06-16T00:00:00Z",
        )
        report.manifest.package = "com.acme"
        return report

    def _context(self, report=None):
        layout = DecompiledLayout(
            manifest_path="AndroidManifest.xml",
            sources_root="sources",
            java_files=["src/main/java/com/acme/App.java"],
        )
        out = CapturingOutput()
        return AnalysisContext(
            report or self._report(),
            layout,
            out,
        )

    def _finding(self, **overrides):
        values = {
            "rule_id": "V3-HTML-METADATA",
            "title": "HTML metadata finding",
            "category": "V3",
            "severity": "Medium",
            "confidence": "High",
            "description": "Finding description",
            "recommendation": "Finding recommendation",
            "status": "Risky",
            "source_type": "xml",
            "evidences": [
                Evidence(
                    path="AndroidManifest.xml",
                    line_no=7,
                    snippet='android:allowBackup="true"',
                    source_type="xml",
                    group="manifest:allowBackup",
                )
            ],
            "references": ["legacy-reference"],
            "evidence_count_total": 1,
        }
        values.update(overrides)
        return Finding(**values)

    def _add_context_finding(self, context, *, rule_id, category):
        return context.add_finding(
            rule_id=rule_id,
            title="Context finding",
            category=category,
            severity="High",
            confidence="High",
            status="Risky",
            description="Context description",
            recommendation="Context recommendation",
            references=["legacy-ref"],
            evidences=[
                Evidence(
                    path="src/main/java/com/acme/App.java",
                    line_no=1,
                    snippet="signal",
                    source_type="java",
                    group="sample_group",
                )
            ],
            tags=["tag-a"],
        )

    def test_render_timeline_finding_displays_populated_standard_metadata(self):
        finding = self._finding(
            masvs_groups=["MASVS-CODE"],
            masvs_controls=["MASVS-CODE-4"],
            maswe_refs=["MASWE-0086"],
            mastg_tests=["MASTG-TEST-0339"],
            cwe_refs=["CWE-89"],
            mapping_strength="partial",
            automation_scope="static-indicator-only",
        )

        html = render_timeline_finding(finding, 1)

        for expected in (
            "MASVS 2.1 metadata",
            "MASVS groups",
            "MASVS-CODE",
            "MASVS controls",
            "MASVS-CODE-4",
            "MASWE refs",
            "MASWE-0086",
            "MASTG tests",
            "MASTG-TEST-0339",
            "CWE refs",
            "CWE-89",
            "Mapping strength",
            "partial",
            "Automation scope",
            "static-indicator-only",
        ):
            self.assertIn(expected, html)

    def test_build_html_report_displays_enriched_v3_crypto_key_metadata(self):
        report = self._report("v3-report")
        context = self._context(report)
        self._add_context_finding(context, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")

        html = build_html_report(report, [])

        for expected in (
            "MASVS-CRYPTO",
            "MASVS-CRYPTO-2",
            "MASWE-0014",
            "MASTG-TEST-0212",
            "CWE-321",
            "direct",
            "static-confirmable",
        ):
            self.assertIn(expected, html)

    def test_build_html_report_displays_contextual_v5_sensitive_artifact_metadata(self):
        report = self._report("v5-report")
        context = self._context(report)
        self._add_context_finding(context, rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP", category="V5")

        html = build_html_report(report, [])

        self.assertIn("MASVS-STORAGE-1", html)
        self.assertIn("contextual", html)
        self.assertNotIn("MASVS-CODE-4", html)

    def test_known_unmapped_finding_displays_unmapped_metadata_and_placeholders(self):
        report = self._report("v7-unmapped-report")
        context = self._context(report)
        self._add_context_finding(context, rule_id="V7-TEST-ONLY", category="V7")

        html = build_html_report(report, [])

        self.assertIn("MASVS 2.1 metadata", html)
        self.assertIn("unmapped", html)
        self.assertIn("static-confirmable", html)
        self.assertGreaterEqual(html.count("None recorded"), 5)
        self.assertNotIn("MASVS-RESILIENCE-4", html)

    def test_unknown_custom_rule_displays_neutral_metadata_message(self):
        finding = self._finding(
            rule_id="CUSTOM-RULE",
            masvs_groups=[],
            masvs_controls=[],
            maswe_refs=[],
            mastg_tests=[],
            cwe_refs=[],
            mapping_strength="",
            automation_scope="",
        )

        html = render_timeline_finding(finding, 1)

        self.assertIn("No MASVS metadata recorded", html)
        self.assertNotIn("unmapped", html)

    def test_legacy_references_still_render_separately_from_standard_metadata(self):
        finding = self._finding(
            references=["legacy-reference"],
            masvs_groups=["MASVS-CRYPTO"],
            masvs_controls=["MASVS-CRYPTO-2"],
            maswe_refs=["MASWE-0014"],
            mastg_tests=["MASTG-TEST-0212"],
            cwe_refs=["CWE-321"],
            mapping_strength="direct",
            automation_scope="static-confirmable",
        )

        html = render_timeline_finding(finding, 1)

        self.assertIn("<summary>References</summary>", html)
        self.assertIn("legacy-reference", html)
        self.assertIn("MASVS-CRYPTO-2", html)
        self.assertLess(
            html.index("MASVS-CRYPTO-2"),
            html.index("<summary>References</summary>"),
        )
        self.assertNotIn("<li>MASVS-CRYPTO-2</li>", html)

    def test_evidence_rendering_remains_unchanged_when_metadata_is_present(self):
        finding = self._finding(
            masvs_groups=["MASVS-STORAGE"],
            masvs_controls=["MASVS-STORAGE-1"],
            mapping_strength="contextual",
            automation_scope="context-required",
        )

        html = render_timeline_finding(finding, 1)

        self.assertIn("Evidence record", html)
        self.assertIn("AndroidManifest.xml", html)
        self.assertIn("L7", html)
        self.assertIn('android:allowBackup="true"', html)
        self.assertIn("manifest:allowBackup", html)

    def test_standard_metadata_values_are_html_escaped(self):
        finding = self._finding(
            masvs_groups=["MASVS-<script>"],
            masvs_controls=["<b>bold</b>"],
            maswe_refs=["MASWE-A&B"],
            mastg_tests=["MASTG-TEST-<script>"],
            cwe_refs=["CWE-A&B"],
            mapping_strength="<script>alert(1)</script>",
            automation_scope="static & manual",
        )

        html = render_timeline_finding(finding, 1)

        self.assertNotIn("<script>", html)
        self.assertNotIn("<b>bold</b>", html)
        self.assertIn("MASVS-&lt;script&gt;", html)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", html)
        self.assertIn("MASWE-A&amp;B", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("static &amp; manual", html)

    def test_html_report_labels_legacy_rule_category_map_and_preserves_cards(self):
        report = self._report("methodology-report")
        context = self._context(report)
        self._add_context_finding(context, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")

        html = build_html_report(report, [])

        self.assertNotIn("MASVS methodology map", html)
        self.assertNotIn("MASVS map", html)
        self.assertNotIn("MASVS mapping", html)
        self.assertIn("Legacy RAMO rule-category map", html)
        self.assertIn("legacy RAMO V2-V8 rule categories", html)
        self.assertIn("Legacy V2-V8 categories", html)

        for category in ("V2", "V3", "V4", "V5", "V6", "V7", "V8"):
            self.assertIn(f"<b>{category}</b>", html)
        self.assertIn("MASVS 2.1 metadata", html)
        self.assertIn("MASVS-CRYPTO-2", html)

    def test_html_report_modules_import_and_reload_without_external_work(self):
        modules = ("ramo.reporting.html_helpers", "ramo.reporting.html_reporter")

        with (
            mock.patch("builtins.print") as print_mock,
            mock.patch("subprocess.run") as run_mock,
            mock.patch("subprocess.Popen") as popen_mock,
            mock.patch("pathlib.Path.write_text") as write_text_mock,
            mock.patch("pathlib.Path.write_bytes") as write_bytes_mock,
            mock.patch("pathlib.Path.mkdir") as mkdir_mock,
            mock.patch("pathlib.Path.touch") as touch_mock,
            mock.patch("os.mkdir") as os_mkdir_mock,
            mock.patch("os.makedirs") as makedirs_mock,
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            mocks = (
                print_mock,
                run_mock,
                popen_mock,
                write_text_mock,
                write_bytes_mock,
                mkdir_mock,
                touch_mock,
                os_mkdir_mock,
                makedirs_mock,
            )

            def reset_mocks():
                for patched in mocks:
                    patched.reset_mock()

            def assert_no_external_work(module_name, action):
                self.assertFalse(
                    print_mock.called,
                    f"{module_name} {action} unexpectedly printed output",
                )
                for patched in mocks[1:]:
                    self.assertFalse(
                        patched.called,
                        f"{module_name} {action} unexpectedly called {patched._extract_mock_name()}",
                    )

            for module_name in modules:
                with self.subTest(module=module_name, action="import"):
                    reset_mocks()
                    module = importlib.import_module(module_name)
                    assert_no_external_work(module_name, "import")

                with self.subTest(module=module_name, action="reload"):
                    reset_mocks()
                    importlib.reload(module)
                    assert_no_external_work(module_name, "reload")


if __name__ == "__main__":
    unittest.main()
