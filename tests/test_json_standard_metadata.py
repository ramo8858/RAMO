import importlib
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.models import DecompiledLayout, Evidence, Finding, ReportModel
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

TOP_LEVEL_REPORT_KEYS = {
    "tool_name",
    "tool_tagline",
    "tool_version",
    "apk_path",
    "apk_name",
    "output_base",
    "started_at",
    "finished_at",
    "duration_seconds",
    "apk_size_mb",
    "md5",
    "sha256",
    "partial_scan",
    "warnings",
    "notes",
    "tool_runs",
    "coverage",
    "manifest",
    "network_security",
    "findings",
}

LEGACY_FINDING_KEYS = {
    "rule_id",
    "category",
    "title",
    "description",
    "severity",
    "confidence",
    "status",
    "source_type",
    "recommendation",
    "references",
    "evidences",
    "tags",
    "evidence_count_total",
    "truncated_evidence_count",
    "decision_reason",
    "suppressed_count",
    "evidence_groups",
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


def ev(path="src/main/java/com/acme/App.java", line=1, snippet="signal", source_type="java", group=""):
    return Evidence(path=path, line_no=line, snippet=snippet, source_type=source_type, group=group)


def make_report(*findings):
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
    report.findings.extend(findings)
    return report


def make_context():
    report = make_report()
    out = CapturingOutput()
    layout = DecompiledLayout(
        manifest_path="AndroidManifest.xml",
        sources_root="sources",
        java_files=["src/main/java/com/acme/App.java"],
    )
    return report, out, AnalysisContext(report, layout, out)


def make_finding(**overrides):
    values = {
        "rule_id": "CUSTOM-RULE",
        "category": "CUSTOM",
        "title": "Synthetic finding",
        "description": "Synthetic description",
        "severity": "High",
        "confidence": "High",
        "status": "Risky",
        "source_type": "java",
        "recommendation": "Fix the issue.",
        "references": ["legacy-ref"],
        "evidences": [ev(group="sample_group")],
        "tags": ["tag-a"],
        "evidence_count_total": 1,
        "truncated_evidence_count": 0,
        "decision_reason": "legacy reason",
        "suppressed_count": 0,
        "evidence_groups": {"sample_group": 1},
    }
    values.update(overrides)
    return Finding(**values)


def add_context_finding(ctx, *, rule_id, category, evidences=None):
    return ctx.add_finding(
        rule_id=rule_id,
        category=category,
        title="Context finding",
        description="Context description",
        severity="High",
        confidence="High",
        status="Risky",
        recommendation="Fix it.",
        references=["legacy-ref"],
        evidences=evidences or [ev()],
        tags=["tag-a"],
    )


class TestJsonStandardMetadata(unittest.TestCase):
    def test_manually_populated_metadata_serializes_through_report_to_dict(self):
        finding = make_finding(
            masvs_groups=["MASVS-CRYPTO"],
            masvs_controls=["MASVS-CRYPTO-2"],
            maswe_refs=["MASWE-0014"],
            mastg_tests=["MASTG-TEST-0212"],
            cwe_refs=["CWE-321"],
            mapping_strength="direct",
            automation_scope="static-confirmable",
        )

        finding_dict = report_to_dict(make_report(finding))["findings"][0]

        self.assertEqual(finding_dict["masvs_groups"], ["MASVS-CRYPTO"])
        self.assertEqual(finding_dict["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dict["maswe_refs"], ["MASWE-0014"])
        self.assertEqual(finding_dict["mastg_tests"], ["MASTG-TEST-0212"])
        self.assertEqual(finding_dict["cwe_refs"], ["CWE-321"])
        self.assertEqual(finding_dict["mapping_strength"], "direct")
        self.assertEqual(finding_dict["automation_scope"], "static-confirmable")

    def test_empty_metadata_serializes_as_empty_lists_and_strings(self):
        finding_dict = report_to_dict(make_report(make_finding()))["findings"][0]

        self.assertEqual(finding_dict["masvs_groups"], [])
        self.assertEqual(finding_dict["masvs_controls"], [])
        self.assertEqual(finding_dict["maswe_refs"], [])
        self.assertEqual(finding_dict["mastg_tests"], [])
        self.assertEqual(finding_dict["cwe_refs"], [])
        self.assertEqual(finding_dict["mapping_strength"], "")
        self.assertEqual(finding_dict["automation_scope"], "")

    def test_stage_4d_direct_mapping_metadata_serializes(self):
        report, _, ctx = make_context()

        add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")
        finding_dict = report_to_dict(report)["findings"][0]

        self.assertEqual(finding_dict["masvs_groups"], ["MASVS-CRYPTO"])
        self.assertEqual(finding_dict["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dict["maswe_refs"], ["MASWE-0014"])
        self.assertEqual(finding_dict["mastg_tests"], ["MASTG-TEST-0212"])
        self.assertEqual(finding_dict["cwe_refs"], ["CWE-321"])
        self.assertEqual(finding_dict["mapping_strength"], "direct")

    def test_contextual_mapping_metadata_serializes_without_removed_code_control(self):
        report, _, ctx = make_context()

        add_context_finding(ctx, rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP", category="V5")
        finding_dict = report_to_dict(report)["findings"][0]

        self.assertEqual(finding_dict["masvs_groups"], ["MASVS-STORAGE"])
        self.assertEqual(finding_dict["masvs_controls"], ["MASVS-STORAGE-1"])
        self.assertEqual(finding_dict["mapping_strength"], "contextual")
        self.assertNotIn("MASVS-CODE-4", finding_dict["masvs_controls"])

    def test_unmapped_known_rule_serializes_unmapped_metadata(self):
        report, _, ctx = make_context()

        add_context_finding(ctx, rule_id="V7-TEST-ONLY", category="V7")
        finding_dict = report_to_dict(report)["findings"][0]

        self.assertEqual(finding_dict["mapping_strength"], "unmapped")
        self.assertEqual(finding_dict["automation_scope"], "static-confirmable")
        self.assertEqual(finding_dict["masvs_groups"], [])
        self.assertEqual(finding_dict["masvs_controls"], [])
        self.assertEqual(finding_dict["maswe_refs"], [])
        self.assertEqual(finding_dict["mastg_tests"], [])
        self.assertEqual(finding_dict["cwe_refs"], [])

    def test_unknown_rule_serializes_neutral_metadata_defaults(self):
        report, _, ctx = make_context()

        add_context_finding(ctx, rule_id="CUSTOM-UNKNOWN-RULE", category="CUSTOM")
        finding_dict = report_to_dict(report)["findings"][0]

        self.assertEqual(finding_dict["masvs_groups"], [])
        self.assertEqual(finding_dict["masvs_controls"], [])
        self.assertEqual(finding_dict["maswe_refs"], [])
        self.assertEqual(finding_dict["mastg_tests"], [])
        self.assertEqual(finding_dict["cwe_refs"], [])
        self.assertEqual(finding_dict["mapping_strength"], "")
        self.assertEqual(finding_dict["automation_scope"], "")

    def test_multiple_findings_preserve_order_and_independent_metadata(self):
        report, _, ctx = make_context()

        add_context_finding(ctx, rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3")
        add_context_finding(ctx, rule_id="CUSTOM-UNKNOWN-RULE", category="CUSTOM")
        add_context_finding(ctx, rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP", category="V5")
        finding_dicts = report_to_dict(report)["findings"]

        self.assertEqual(
            [finding["rule_id"] for finding in finding_dicts],
            ["V3-HARDCODED-CRYPTO-KEY", "CUSTOM-UNKNOWN-RULE", "V5-SENSITIVE-ARTIFACTS-IN-APP"],
        )
        self.assertEqual(finding_dicts[0]["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dicts[1]["masvs_controls"], [])
        self.assertEqual(finding_dicts[2]["masvs_controls"], ["MASVS-STORAGE-1"])
        finding_dicts[0]["masvs_controls"].append("MUTATED")
        self.assertEqual(finding_dicts[2]["masvs_controls"], ["MASVS-STORAGE-1"])

    def test_evidence_serialization_remains_unchanged(self):
        evidence = ev(path="src/App.java", line=7, snippet="sink()", source_type="java", group="sink")

        finding_dict = report_to_dict(make_report(make_finding(evidences=[evidence])))["findings"][0]

        self.assertEqual(
            finding_dict["evidences"],
            [{"path": "src/App.java", "line_no": 7, "snippet": "sink()", "source_type": "java", "group": "sink"}],
        )

    def test_top_level_report_keys_remain_unchanged_while_finding_keys_expand(self):
        finding_dict = report_to_dict(make_report(make_finding()))["findings"][0]
        report_dict = report_to_dict(make_report(make_finding()))

        self.assertEqual(set(report_dict), TOP_LEVEL_REPORT_KEYS)
        self.assertEqual(set(finding_dict), LEGACY_FINDING_KEYS | METADATA_FIELD_NAMES)

    def test_json_reporter_import_and_reload_has_no_side_effects(self):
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
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            reporter = importlib.import_module("ramo.reporting.json_reporter")
            importlib.reload(reporter)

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


if __name__ == "__main__":
    unittest.main()
