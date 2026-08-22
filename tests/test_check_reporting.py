from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.context import AnalysisContext
from ramo.core.path_privacy import PathPrivacy
from ramo.models import (
    CheckOutcome,
    CheckResult,
    DecompiledLayout,
    Evidence,
    Finding,
    ReportModel,
)
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict


def make_report(*, check_results: list[CheckResult] | None = None) -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path=r"C:\Users\Alice\Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base=r"C:\Users\Alice\reports",
        started_at="2026-08-21T00:00:00Z",
        check_results=list(check_results or []),
    )


def unknown_result(rule_id: str, *, note: str = "Source coverage was incomplete.") -> CheckResult:
    return CheckResult(
        rule_id=rule_id,
        outcome=CheckOutcome.UNKNOWN,
        confidence="Low",
        reason_code="coverage-incomplete",
        required_sources=("jadx_source",),
        available_sources=(),
        coverage_notes=(note,),
        finding_count=0,
    )


def emit_console(report: ReportModel, *, txt_path: Path | None = None) -> tuple[str, str]:
    privacy = PathPrivacy(apk_path=report.apk_path, output_root=report.output_base)
    out = Output(
        enable_color=False,
        txt_path=txt_path,
        text_sanitizer=privacy.sanitize_text,
        external_text_sanitizer=lambda text: privacy.sanitize_text(text, external=True),
        path_formatter=privacy.public_path,
    )
    stream = io.StringIO()
    try:
        with redirect_stdout(stream):
            AnalysisContext(report, DecompiledLayout(), out).emit_check_results()
    finally:
        out.close()
    txt = txt_path.read_text(encoding="utf-8") if txt_path is not None else ""
    return stream.getvalue(), txt


class CheckReportingTests(unittest.TestCase):
    def test_check_result_json_serialization_is_additive(self) -> None:
        report = make_report(check_results=[unknown_result("V2-WORLD-READABLE-WRITABLE")])
        data = report_to_dict(report)
        encoded = json.dumps(data)
        self.assertEqual(data["check_results"][0]["outcome"], "UNKNOWN")
        self.assertEqual(data["check_results"][0]["required_sources"], ("jadx_source",))
        self.assertEqual(data["check_results"][0]["note_count"], 0)
        self.assertIn('"check_results"', encoded)

    def test_legacy_finding_json_shape_is_unchanged(self) -> None:
        report = make_report()
        report.findings.append(Finding(
            rule_id="V2-WORLD-READABLE-WRITABLE",
            category="V2",
            title="Synthetic finding",
            description="Synthetic description",
            severity="Low",
            confidence="Low",
            status="Observed",
            source_type="java",
            recommendation="Review.",
            references=[],
            evidences=[Evidence("relative/Foo.java", 1, "synthetic", "java")],
        ))
        finding_data = report_to_dict(report)["findings"][0]
        self.assertEqual(set(finding_data), {
            "rule_id", "category", "title", "description", "severity",
            "confidence", "status", "source_type", "recommendation",
            "references", "standard_category", "standards", "evidences",
            "tags", "evidence_count_total", "truncated_evidence_count",
            "decision_reason", "suppressed_count", "evidence_groups",
        })

    def test_html_section_is_present_only_with_check_results(self) -> None:
        legacy_html = build_html_report(make_report(), [])
        checks_html = build_html_report(
            make_report(check_results=[unknown_result("V2-WORLD-READABLE-WRITABLE")]),
            [],
        )
        self.assertNotIn("id='checks'", legacy_html)
        self.assertIn("id='checks'", checks_html)
        self.assertIn("Check / Coverage Results", checks_html)
        self.assertIn("V2-WORLD-READABLE-WRITABLE", checks_html)

    def test_console_and_txt_section_is_present_only_with_check_results(self) -> None:
        legacy_console, _ = emit_console(make_report())
        self.assertEqual(legacy_console, "")
        with tempfile.TemporaryDirectory() as temp_dir:
            txt_path = Path(temp_dir) / "report.txt"
            console, txt = emit_console(
                make_report(check_results=[unknown_result("V2-WORLD-READABLE-WRITABLE")]),
                txt_path=txt_path,
            )
        for rendered in (console, txt):
            self.assertIn("Check / Coverage Results", rendered)
            self.assertIn("V2-WORLD-READABLE-WRITABLE: UNKNOWN", rendered)

    def test_unknown_and_error_do_not_produce_a_safe_claim(self) -> None:
        results = [
            unknown_result("V2-WORLD-READABLE-WRITABLE"),
            CheckResult(
                rule_id="V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
                outcome=CheckOutcome.ERROR,
                confidence="Low",
                reason_code="parser-error",
                required_sources=("jadx_source",),
                coverage_notes=("Parser did not complete.",),
            ),
        ]
        report = make_report(check_results=results)
        rendered = "\n".join((
            json.dumps(report_to_dict(report)),
            build_html_report(report, []),
            emit_console(report)[0],
        )).lower()
        self.assertIn("checks remain unresolved", rendered)
        self.assertNotIn("application is safe", rendered)
        self.assertNotIn("application is secure", rendered)
        self.assertNotIn("all checks passed", rendered)

    def test_public_outputs_redact_paths_and_secret_without_mutating_internal_model(self) -> None:
        raw_note = (
            r"Read C:\Users\Alice\secret.txt and /media/sf_RAMO-Work/private/raw.txt "
            "with token=SyntheticSecretForTestOnly"
        )
        result = unknown_result("V2-WORLD-READABLE-WRITABLE", note=raw_note)
        report = make_report(check_results=[result])
        before = report.check_results[0].coverage_notes
        privacy = PathPrivacy(apk_path=report.apk_path, output_root=report.output_base)
        with tempfile.TemporaryDirectory() as temp_dir:
            console, txt = emit_console(report, txt_path=Path(temp_dir) / "report.txt")
        outputs = (
            json.dumps(report_to_dict(report, privacy)),
            build_html_report(report, [], privacy),
            console,
            txt,
        )
        for rendered in outputs:
            self.assertNotIn(r"C:\Users\Alice\secret.txt", rendered)
            self.assertNotIn("/media/sf_RAMO-Work/private/raw.txt", rendered)
            self.assertNotIn("SyntheticSecretForTestOnly", rendered)
            self.assertIn("redacted:token", rendered)
        self.assertEqual(report.check_results[0].coverage_notes, before)
        self.assertIn(r"C:\Users\Alice\secret.txt", before[0])
        self.assertIn("SyntheticSecretForTestOnly", before[0])

    def test_json_html_and_console_share_registry_order(self) -> None:
        first = "V2-WORLD-READABLE-WRITABLE"
        second = "V8-SAFETYNET-LEGACY"
        report = make_report(check_results=[unknown_result(second), unknown_result(first)])
        json_ids = [entry["rule_id"] for entry in report_to_dict(report)["check_results"]]
        html = build_html_report(report, [])
        console, _ = emit_console(report)
        self.assertEqual(json_ids, [first, second])
        self.assertLess(html.index(first), html.index(second))
        self.assertLess(console.index(first), console.index(second))
        self.assertEqual([result.rule_id for result in report.check_results], [second, first])


if __name__ == "__main__":
    unittest.main()
