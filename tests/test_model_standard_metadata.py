import importlib
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from ramo.models import Evidence, Finding, ReportModel
from ramo.reporting import json_reporter
from ramo.reporting.json_reporter import report_to_dict


EXPECTED_METADATA_FIELD_NAMES = {
    "masvs_groups",
    "masvs_controls",
    "maswe_refs",
    "mastg_tests",
    "cwe_refs",
    "mapping_strength",
    "automation_scope",
}

EXPECTED_FINDING_KEYS = {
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
    "masvs_groups",
    "masvs_controls",
    "maswe_refs",
    "mastg_tests",
    "cwe_refs",
    "mapping_strength",
    "automation_scope",
}


def make_evidence(path="src/App.java", line_no=7, snippet="sink()", source_type="java", group="sink"):
    return Evidence(path=path, line_no=line_no, snippet=snippet, source_type=source_type, group=group)


def make_finding(**overrides):
    values = {
        "rule_id": "V3-HARDCODED-CRYPTO-KEY",
        "category": "V3",
        "title": "Hardcoded cryptographic key",
        "description": "A hardcoded key was observed.",
        "severity": "High",
        "confidence": "High",
        "status": "Confirmed",
        "source_type": "java",
        "recommendation": "Move key material into managed storage.",
        "references": ["https://example.test/ref"],
        "evidences": [make_evidence()],
        "tags": ["crypto", "key"],
        "evidence_count_total": 1,
        "truncated_evidence_count": 0,
        "decision_reason": "strong evidence",
        "suppressed_count": 0,
        "evidence_groups": {"key": 1},
    }
    values.update(overrides)
    return Finding(**values)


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
    report.findings.extend(findings)
    return report


class TestFindingStandardMetadata(unittest.TestCase):
    def test_new_finding_standard_metadata_fields_default_to_neutral_values(self):
        finding = make_finding()

        self.assertEqual(finding.masvs_groups, [])
        self.assertEqual(finding.masvs_controls, [])
        self.assertEqual(finding.maswe_refs, [])
        self.assertEqual(finding.mastg_tests, [])
        self.assertEqual(finding.cwe_refs, [])
        self.assertEqual(finding.mapping_strength, "")
        self.assertEqual(finding.automation_scope, "")

    def test_metadata_list_defaults_are_independent_between_findings(self):
        first = make_finding()
        second = make_finding(rule_id="V5-WEAK-TLS", category="V5")

        first.masvs_groups.append("MASVS-CRYPTO")
        first.masvs_controls.append("MASVS-CRYPTO-2")
        first.maswe_refs.append("MASWE-0014")
        first.mastg_tests.append("MASTG-TEST-0212")
        first.cwe_refs.append("CWE-321")

        self.assertEqual(second.masvs_groups, [])
        self.assertEqual(second.masvs_controls, [])
        self.assertEqual(second.maswe_refs, [])
        self.assertEqual(second.mastg_tests, [])
        self.assertEqual(second.cwe_refs, [])

    def test_existing_constructor_arguments_remain_compatible(self):
        evidence = make_evidence()
        finding = Finding(
            rule_id="V2-SENSITIVE-LOGGING",
            category="V2",
            title="Sensitive logging",
            description="Sensitive value was logged.",
            severity="Medium",
            confidence="High",
            status="Risky",
            source_type="java",
            recommendation="Remove sensitive logging.",
            references=["https://example.test/logging"],
            evidences=[evidence],
            tags=["storage", "logging"],
            evidence_count_total=1,
            truncated_evidence_count=0,
            decision_reason="legacy reason",
            suppressed_count=2,
            evidence_groups={"logging": 1},
        )

        self.assertEqual(finding.rule_id, "V2-SENSITIVE-LOGGING")
        self.assertEqual(finding.category, "V2")
        self.assertEqual(finding.title, "Sensitive logging")
        self.assertEqual(finding.references, ["https://example.test/logging"])
        self.assertEqual(finding.evidences, [evidence])
        self.assertIs(finding.evidences[0], evidence)
        self.assertEqual(finding.tags, ["storage", "logging"])
        self.assertEqual(finding.decision_reason, "legacy reason")
        self.assertEqual(finding.suppressed_count, 2)
        self.assertEqual(finding.evidence_groups, {"logging": 1})

    def test_populated_metadata_does_not_alter_existing_finding_fields(self):
        evidence = make_evidence()
        finding = make_finding(
            evidences=[evidence],
            masvs_groups=["MASVS-CRYPTO"],
            masvs_controls=["MASVS-CRYPTO-2"],
            maswe_refs=["MASWE-0014"],
            mastg_tests=["MASTG-TEST-0212"],
            cwe_refs=["CWE-321"],
            mapping_strength="direct",
            automation_scope="static-confirmable",
        )

        self.assertEqual(finding.masvs_groups, ["MASVS-CRYPTO"])
        self.assertEqual(finding.masvs_controls, ["MASVS-CRYPTO-2"])
        self.assertEqual(finding.maswe_refs, ["MASWE-0014"])
        self.assertEqual(finding.mastg_tests, ["MASTG-TEST-0212"])
        self.assertEqual(finding.cwe_refs, ["CWE-321"])
        self.assertEqual(finding.mapping_strength, "direct")
        self.assertEqual(finding.automation_scope, "static-confirmable")
        self.assertEqual(finding.rule_id, "V3-HARDCODED-CRYPTO-KEY")
        self.assertEqual(finding.category, "V3")
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.confidence, "High")
        self.assertEqual(finding.status, "Confirmed")
        self.assertEqual(finding.references, ["https://example.test/ref"])
        self.assertEqual(finding.evidences, [evidence])
        self.assertEqual(finding.tags, ["crypto", "key"])
        self.assertEqual(finding.decision_reason, "strong evidence")
        self.assertEqual(finding.suppressed_count, 0)
        self.assertEqual(finding.evidence_groups, {"key": 1})

    def test_file_count_still_depends_only_on_evidence_paths(self):
        finding = make_finding(
            evidences=[
                make_evidence(path="src/A.java"),
                make_evidence(path="src/A.java", line_no=8),
                make_evidence(path="src/B.java", line_no=9),
                make_evidence(path="", line_no=10),
            ],
            masvs_groups=["MASVS-CODE"],
            masvs_controls=["MASVS-CODE-4"],
        )

        self.assertEqual(finding.file_count, 2)

    def test_report_to_dict_exposes_empty_metadata_and_preserves_finding_keys(self):
        finding = make_finding()

        finding_dict = report_to_dict(make_report(finding))["findings"][0]

        self.assertEqual(set(finding_dict), EXPECTED_FINDING_KEYS)
        self.assertTrue(EXPECTED_METADATA_FIELD_NAMES <= set(finding_dict))
        self.assertEqual(finding_dict["masvs_groups"], [])
        self.assertEqual(finding_dict["masvs_controls"], [])
        self.assertEqual(finding_dict["maswe_refs"], [])
        self.assertEqual(finding_dict["mastg_tests"], [])
        self.assertEqual(finding_dict["cwe_refs"], [])
        self.assertEqual(finding_dict["mapping_strength"], "")
        self.assertEqual(finding_dict["automation_scope"], "")
        self.assertEqual(finding_dict["rule_id"], "V3-HARDCODED-CRYPTO-KEY")
        self.assertEqual(finding_dict["evidences"][0]["path"], "src/App.java")

    def test_report_to_dict_exposes_populated_metadata_without_mutating_finding(self):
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

        self.assertTrue(EXPECTED_METADATA_FIELD_NAMES <= set(finding_dict))
        self.assertEqual(set(finding_dict), EXPECTED_FINDING_KEYS)
        self.assertEqual(finding_dict["masvs_groups"], ["MASVS-CRYPTO"])
        self.assertEqual(finding_dict["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dict["maswe_refs"], ["MASWE-0014"])
        self.assertEqual(finding_dict["mastg_tests"], ["MASTG-TEST-0212"])
        self.assertEqual(finding_dict["cwe_refs"], ["CWE-321"])
        self.assertEqual(finding_dict["mapping_strength"], "direct")
        self.assertEqual(finding_dict["automation_scope"], "static-confirmable")
        self.assertEqual(finding.masvs_groups, ["MASVS-CRYPTO"])
        self.assertEqual(finding.masvs_controls, ["MASVS-CRYPTO-2"])
        self.assertEqual(finding.maswe_refs, ["MASWE-0014"])
        self.assertEqual(finding.mastg_tests, ["MASTG-TEST-0212"])
        self.assertEqual(finding.cwe_refs, ["CWE-321"])
        self.assertEqual(finding.mapping_strength, "direct")
        self.assertEqual(finding.automation_scope, "static-confirmable")

    def test_multiple_findings_serialize_independently_and_in_original_order(self):
        first = make_finding(rule_id="V3-HARDCODED-CRYPTO-KEY", category="V3", masvs_controls=["MASVS-CRYPTO-2"])
        second = make_finding(rule_id="V6-WEBVIEW-DEBUGGING", category="V6", masvs_controls=["MASVS-PLATFORM-2"])

        finding_dicts = report_to_dict(make_report(first, second))["findings"]

        self.assertEqual([item["rule_id"] for item in finding_dicts], ["V3-HARDCODED-CRYPTO-KEY", "V6-WEBVIEW-DEBUGGING"])
        self.assertIsNot(finding_dicts[0], finding_dicts[1])
        self.assertEqual(finding_dicts[0]["masvs_controls"], ["MASVS-CRYPTO-2"])
        self.assertEqual(finding_dicts[1]["masvs_controls"], ["MASVS-PLATFORM-2"])
        finding_dicts[0]["masvs_controls"].append("MUTATED")
        self.assertEqual(finding_dicts[1]["masvs_controls"], ["MASVS-PLATFORM-2"])

    def test_importing_and_reloading_models_and_json_reporter_has_no_side_effects(self):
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
            models = importlib.import_module("ramo.models")
            reporter = importlib.import_module("ramo.reporting.json_reporter")
            importlib.reload(models)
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
