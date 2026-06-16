import importlib
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.masvs_mapping import get_finding_standard_mapping
from ramo.models import DecompiledLayout, Evidence, ReportModel
from ramo.reporting.json_reporter import report_to_dict


METADATA_FIELD_NAMES = {
    "masvs_groups",
    "masvs_controls",
    "maswe_refs",
    "mastg_tests",
    "cwe_refs",
    "mapping_strength",
    "automation_scope",
}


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


def ev(path="src/main/java/com/acme/App.java", line=1, snippet="evidence", source_type="java", group=""):
    return Evidence(path=path, line_no=line, snippet=snippet, source_type=source_type, group=group)


def make_report():
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Test",
        tool_version="test",
        apk_path="app.apk",
        apk_name="app.apk",
        output_base="out",
        started_at="2026-06-16T00:00:00Z",
    )
    report.manifest.package = "com.acme"
    return report


def make_context(max_evidence=200):
    report = make_report()
    out = CapturingOutput()
    layout = DecompiledLayout(
        manifest_path="AndroidManifest.xml",
        sources_root="sources",
        java_files=["src/main/java/com/acme/App.java"],
        kotlin_files=["src/main/java/com/acme/Feature.kt"],
    )
    return report, out, AnalysisContext(report, layout, out, max_evidence=max_evidence)


def add_context_finding(ctx, *, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3", evidences=None, **overrides):
    values = {
        "rule_id": rule_id,
        "category": category,
        "title": "Synthetic finding",
        "description": "Synthetic description",
        "severity": "High",
        "confidence": "High",
        "status": "Risky",
        "recommendation": "Fix the issue.",
        "references": ["legacy-ref"],
        "evidences": evidences or [ev()],
        "tags": ["tag-a"],
    }
    values.update(overrides)
    return ctx.add_finding(**values)


class TestStandardMetadataEnrichment(unittest.TestCase):
    def test_01_direct_mapping_enrichment_populates_exact_metadata(self):
        _, _, ctx = make_context()

        finding = add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")
        webview_debugging = add_context_finding(ctx, rule_id="V6-WEBVIEW-DEBUGGING", category="V6")
        debuggable = add_context_finding(ctx, rule_id="V7-DEBUGGABLE", category="V7")
        webview_debugging_mapping = get_finding_standard_mapping("V6-WEBVIEW-DEBUGGING")
        debuggable_mapping = get_finding_standard_mapping("V7-DEBUGGABLE")

        self.assertEqual(finding.masvs_groups, ["MASVS-CRYPTO"])
        self.assertEqual(finding.masvs_controls, ["MASVS-CRYPTO-2"])
        self.assertEqual(finding.maswe_refs, ["MASWE-0014"])
        self.assertEqual(finding.mastg_tests, ["MASTG-TEST-0212"])
        self.assertEqual(finding.cwe_refs, ["CWE-321"])
        self.assertEqual(finding.mapping_strength, "direct")
        self.assertEqual(finding.automation_scope, "static-confirmable")
        self.assertEqual(webview_debugging.masvs_controls, ["MASVS-PLATFORM-2"])
        self.assertEqual(webview_debugging.mapping_strength, webview_debugging_mapping.mapping_strength)
        self.assertEqual(webview_debugging.automation_scope, webview_debugging_mapping.automation_scope)
        self.assertEqual(debuggable.masvs_controls, ["MASVS-RESILIENCE-4"])
        self.assertEqual(debuggable.mapping_strength, debuggable_mapping.mapping_strength)
        self.assertEqual(debuggable.automation_scope, debuggable_mapping.automation_scope)

    def test_02_contextual_mapping_enrichment_preserves_approved_storage_mapping(self):
        _, _, ctx = make_context()

        finding = add_context_finding(ctx, rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP", category="V5")

        self.assertEqual(finding.masvs_groups, ["MASVS-STORAGE"])
        self.assertEqual(finding.masvs_controls, ["MASVS-STORAGE-1"])
        self.assertEqual(finding.mapping_strength, "contextual")
        self.assertNotIn("MASVS-CODE-4", finding.masvs_controls)

    def test_03_unmapped_known_rule_is_enriched_as_unmapped_not_unknown(self):
        report, _, ctx = make_context()

        finding = add_context_finding(ctx, rule_id="V6-DEPRECATED-PERMISSIONS", category="V6")
        test_only = add_context_finding(ctx, rule_id="V7-TEST-ONLY", category="V7")
        test_only_mapping = get_finding_standard_mapping("V7-TEST-ONLY")

        self.assertIs(finding, report.findings[0])
        self.assertEqual(finding.mapping_strength, "unmapped")
        self.assertEqual(finding.automation_scope, "requires-manual-validation")
        self.assertEqual(finding.masvs_groups, [])
        self.assertEqual(finding.masvs_controls, [])
        self.assertEqual(finding.maswe_refs, [])
        self.assertEqual(finding.mastg_tests, [])
        self.assertEqual(finding.cwe_refs, [])
        self.assertIs(test_only, report.findings[1])
        self.assertEqual(test_only.mapping_strength, "unmapped")
        self.assertEqual(test_only.automation_scope, test_only_mapping.automation_scope)
        self.assertEqual(test_only.masvs_groups, [])
        self.assertEqual(test_only.masvs_controls, [])
        self.assertEqual(test_only.maswe_refs, [])
        self.assertEqual(test_only.mastg_tests, [])
        self.assertEqual(test_only.cwe_refs, [])

    def test_04_unknown_rule_keeps_neutral_metadata_defaults(self):
        report, _, ctx = make_context()

        finding = add_context_finding(ctx, rule_id="CUSTOM-UNKNOWN-RULE", category="CUSTOM")

        self.assertIs(finding, report.findings[0])
        self.assertEqual(finding.masvs_groups, [])
        self.assertEqual(finding.masvs_controls, [])
        self.assertEqual(finding.maswe_refs, [])
        self.assertEqual(finding.mastg_tests, [])
        self.assertEqual(finding.cwe_refs, [])
        self.assertEqual(finding.mapping_strength, "")
        self.assertEqual(finding.automation_scope, "")

    def test_05_enrichment_does_not_alter_risk_or_legacy_fields(self):
        _, _, ctx = make_context(max_evidence=1)
        first = ev(line=10, snippet="first signal")
        second = ev(line=11, snippet="second signal")

        finding = add_context_finding(
            ctx,
            rule_id="V3-HARDCODED-CRYPTO-KEY",
            category="V3",
            title="Original title",
            description="Original description",
            severity="Critical",
            confidence="High",
            status="Confirmed",
            recommendation="Original recommendation",
            references=["legacy-ref-one", "legacy-ref-two"],
            evidences=[first, second],
            tags=["legacy-tag"],
        )

        self.assertEqual(finding.severity, "Critical")
        self.assertEqual(finding.confidence, "High")
        self.assertEqual(finding.status, "Confirmed")
        self.assertEqual(finding.title, "Original title")
        self.assertEqual(finding.description, "Original description")
        self.assertEqual(finding.recommendation, "Original recommendation")
        self.assertEqual(finding.references, ["legacy-ref-one", "legacy-ref-two"])
        self.assertEqual(finding.tags, ["legacy-tag"])
        self.assertEqual(finding.decision_reason, "")
        self.assertEqual(finding.source_type, "java")
        self.assertEqual(finding.evidence_count_total, 2)
        self.assertEqual(finding.truncated_evidence_count, 1)
        self.assertEqual(finding.suppressed_count, 1)
        self.assertEqual(finding.evidence_groups, {})

    def test_06_enrichment_lists_are_independent_and_registry_is_not_mutated(self):
        _, _, ctx = make_context()
        registry_record = get_finding_standard_mapping("V3-HARDCODED-CRYPTO-KEY")
        original_controls = registry_record.masvs_controls
        original_maswe_refs = registry_record.maswe_refs

        first = add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3", evidences=[ev(line=1)])
        second = add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3", evidences=[ev(line=2)])

        self.assertIsNot(first.masvs_controls, second.masvs_controls)
        self.assertIsNot(first.maswe_refs, second.maswe_refs)
        first.masvs_controls.append("MUTATED-CONTROL")
        first.maswe_refs.append("MUTATED-MASWE")

        self.assertEqual(second.masvs_controls, ["MASVS-CRYPTO-2"])
        self.assertEqual(second.maswe_refs, ["MASWE-0014"])
        self.assertEqual(registry_record.masvs_controls, original_controls)
        self.assertEqual(registry_record.maswe_refs, original_maswe_refs)
        self.assertIsInstance(registry_record.masvs_controls, tuple)
        self.assertIsInstance(registry_record.maswe_refs, tuple)

    def test_07_suppressed_findings_remain_suppressed_without_metadata_notes(self):
        report, out, ctx = make_context()
        sql = ev(line=20, snippet='db.rawQuery("select " + input, null)')
        safe = ev(line=21, snippet="selectionArgs")

        finding = add_context_finding(
            ctx,
            rule_id="V6-RAW-SQL-CONCAT",
            category="V6",
            evidences=[sql],
            evidences_by_group={
                "sql_sink": [sql],
                "concat_or_format": [sql],
                "tainted_input": [sql],
                "safe_marker": [safe],
            },
        )

        note = "[V6-RAW-SQL-CONCAT] SUPPRESSED: suppressed by negative evidence group 'safe_marker'"
        self.assertIsNone(finding)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [note])
        self.assertIn(f"[*] {note}", out.raw_lines)
        self.assertNotIn("MASVS", note)
        self.assertNotIn("MASWE", note)
        self.assertNotIn("MASTG", note)

    def test_08_json_output_exposes_metadata_after_enrichment(self):
        report, _, ctx = make_context()
        finding = add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")

        self.assertEqual(finding.masvs_controls, ["MASVS-CRYPTO-2"])
        self.assertEqual(finding.mapping_strength, "direct")

        finding_dict = report_to_dict(report)["findings"][0]

        self.assertTrue(METADATA_FIELD_NAMES <= set(finding_dict))
        self.assertEqual(finding_dict["masvs_groups"], ["MASVS-CRYPTO"])
        self.assertEqual(finding_dict["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dict["maswe_refs"], ["MASWE-0014"])
        self.assertEqual(finding_dict["mastg_tests"], ["MASTG-TEST-0212"])
        self.assertEqual(finding_dict["cwe_refs"], ["CWE-321"])
        self.assertEqual(finding_dict["mapping_strength"], "direct")
        self.assertEqual(finding_dict["automation_scope"], "static-confirmable")

    def test_09_finding_and_evidence_order_are_unchanged(self):
        report, _, ctx = make_context()
        first_evidences = [
            ev(line=30, snippet="first evidence"),
            ev(line=31, snippet="second evidence"),
        ]
        second_evidences = [
            ev(path="src/main/java/com/acme/Other.java", line=40, snippet="other first"),
            ev(path="src/main/java/com/acme/Other.java", line=41, snippet="other second"),
        ]
        third_evidences = [ev(line=50, snippet="unknown evidence")]

        first = add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3", evidences=first_evidences)
        second = add_context_finding(ctx, rule_id="CUSTOM-UNKNOWN-RULE", category="CUSTOM", evidences=second_evidences)
        third = add_context_finding(ctx, rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP", category="V5", evidences=third_evidences)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            ["V3-HARDCODED-CRYPTO-KEY", "CUSTOM-UNKNOWN-RULE", "V5-SENSITIVE-ARTIFACTS-IN-APP"],
        )
        self.assertEqual(first.evidences, first_evidences)
        self.assertEqual(second.evidences, second_evidences)
        self.assertEqual(third.evidences, third_evidences)

    def test_10_importing_and_reloading_context_has_no_side_effects(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch("builtins.print") as print_mock,
            mock.patch("subprocess.run") as subprocess_run,
            mock.patch("subprocess.Popen") as subprocess_popen,
            mock.patch("pathlib.Path.write_text") as write_text,
            mock.patch("pathlib.Path.write_bytes") as write_bytes,
            mock.patch("pathlib.Path.mkdir") as mkdir,
            mock.patch("pathlib.Path.touch") as touch,
            mock.patch("os.mkdir") as os_mkdir,
            mock.patch("os.makedirs") as os_makedirs,
            mock.patch("socket.create_connection") as create_connection,
            mock.patch("urllib.request.urlopen") as urlopen,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            context = importlib.import_module("ramo.core.context")
            importlib.reload(context)

            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            print_mock.assert_not_called()
            subprocess_run.assert_not_called()
            subprocess_popen.assert_not_called()
            write_text.assert_not_called()
            write_bytes.assert_not_called()
            mkdir.assert_not_called()
            touch.assert_not_called()
            os_mkdir.assert_not_called()
            os_makedirs.assert_not_called()
            create_connection.assert_not_called()
            urlopen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
