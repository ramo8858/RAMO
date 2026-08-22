from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.context import AnalysisContext
from ramo.core.path_privacy import PathPrivacy
from ramo.models import DecompiledLayout, ReportModel, SourceResult, SourceState
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict


def make_report(*, source_results: list[SourceResult] | None = None) -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path=r"C:\Users\Alice\Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base=r"C:\Users\Alice\reports",
        started_at="2026-08-21T00:00:00Z",
        source_results=list(source_results or []),
    )


def source_result(source_id: str, state: SourceState, *, note: str = "") -> SourceResult:
    notes = (note,) if note else ()
    if state is SourceState.COMPLETE:
        return SourceResult(source_id, state, observed_items=1, coverage_notes=notes)
    if state is SourceState.PARTIAL:
        return SourceResult(
            source_id, state, reason_codes=("source-read-error",),
            observed_items=1, failed_items=1, coverage_notes=notes,
        )
    if state is SourceState.UNSUPPORTED:
        return SourceResult(
            source_id, state, reason_codes=("source-unsupported",),
            skipped_items=1, coverage_notes=notes,
        )
    return SourceResult(
        source_id, state, reason_codes=("source-read-error",),
        failed_items=1, coverage_notes=notes,
    )


def render_console(report: ReportModel, *, txt_path: Path | None = None) -> tuple[str, str]:
    privacy = PathPrivacy(apk_path=report.apk_path, output_root=report.output_base)
    out = Output(
        enable_color=False,
        txt_path=txt_path,
        text_sanitizer=privacy.sanitize_text,
        external_text_sanitizer=lambda value: privacy.sanitize_text(value, external=True),
        path_formatter=privacy.public_path,
    )
    stream = io.StringIO()
    try:
        with redirect_stdout(stream):
            AnalysisContext(report, DecompiledLayout(), out).emit_source_results()
    finally:
        out.close()
    txt = txt_path.read_text(encoding="utf-8") if txt_path is not None else ""
    return stream.getvalue(), txt


def all_public_outputs(report: ReportModel) -> tuple[str, str, str, str]:
    privacy = PathPrivacy(apk_path=report.apk_path, output_root=report.output_base)
    with tempfile.TemporaryDirectory() as temp_dir:
        console, txt = render_console(report, txt_path=Path(temp_dir) / "report.txt")
    return (
        json.dumps(report_to_dict(report, privacy)),
        build_html_report(report, [], privacy),
        console,
        txt,
    )


class SourceReportingTests(unittest.TestCase):
    def test_28_source_result_json_serialization_is_additive(self) -> None:
        report = make_report(source_results=[source_result("manifest", SourceState.COMPLETE)])
        data = report_to_dict(report)
        self.assertEqual(data["source_results"][0]["source_id"], "manifest")
        self.assertEqual(data["source_results"][0]["state"], "COMPLETE")
        self.assertIn('"source_results"', json.dumps(data))

    def test_29_html_section_renders_only_when_results_exist(self) -> None:
        legacy_html = build_html_report(make_report(), [])
        populated_html = build_html_report(
            make_report(source_results=[source_result("manifest", SourceState.COMPLETE)]), []
        )
        self.assertNotIn("id='sources'", legacy_html)
        self.assertIn("id='sources'", populated_html)
        self.assertIn("Source Coverage / Source Health", populated_html)
        self.assertIn("manifest", populated_html)

    def test_30_console_and_txt_render_only_when_results_exist(self) -> None:
        legacy_console, _ = render_console(make_report())
        self.assertEqual(legacy_console, "")
        report = make_report(source_results=[source_result("manifest", SourceState.COMPLETE)])
        with tempfile.TemporaryDirectory() as temp_dir:
            console, txt = render_console(report, txt_path=Path(temp_dir) / "report.txt")
        for rendered in (console, txt):
            self.assertIn("Source Coverage / Source Health", rendered)
            self.assertIn("manifest: COMPLETE", rendered)

    def test_31_degraded_wording_never_claims_full_safety(self) -> None:
        report = make_report(source_results=[
            source_result("jadx_source", SourceState.PARTIAL),
            source_result("apktool_tree", SourceState.MISSING),
            source_result("resource_text", SourceState.ERROR),
            source_result("native_binary", SourceState.UNSUPPORTED),
        ])
        rendered = "\n".join(all_public_outputs(report)).lower()
        self.assertIn("source coverage is incomplete", rendered)
        for forbidden in ("application is safe", "application is secure", "fully passed", "all checks passed"):
            self.assertNotIn(forbidden, rendered)

    def test_32_public_outputs_apply_path_privacy(self) -> None:
        raw_note = (
            r"Read C:\Users\Alice\secret.txt, /media/sf_RAMO-Work/ramo/private.txt, "
            "/tmp/ramo-scan-private/item.txt."
        )
        report = make_report(source_results=[source_result("resource_text", SourceState.ERROR, note=raw_note)])
        for rendered in all_public_outputs(report):
            self.assertNotIn(r"C:\Users\Alice\secret.txt", rendered)
            self.assertNotIn("/media/sf_RAMO-Work/ramo/private.txt", rendered)
            self.assertNotIn("/tmp/ramo-scan-private/item.txt", rendered)
            self.assertIn("private-path", rendered)

    def test_33_public_outputs_apply_secret_redaction(self) -> None:
        raw_note = "Read failed with token=SyntheticSecretForTestOnly"
        report = make_report(source_results=[source_result("resource_text", SourceState.ERROR, note=raw_note)])
        for rendered in all_public_outputs(report):
            self.assertNotIn("SyntheticSecretForTestOnly", rendered)
            self.assertIn("redacted:token", rendered)

    def test_34_public_sanitization_does_not_mutate_internal_model(self) -> None:
        raw_note = r"Read C:\Users\Alice\secret.txt with token=SyntheticSecretForTestOnly"
        report = make_report(source_results=[source_result("resource_text", SourceState.ERROR, note=raw_note)])
        before = report.source_results[0]
        all_public_outputs(report)
        self.assertIs(report.source_results[0], before)
        self.assertEqual(report.source_results[0].coverage_notes, (raw_note,))

    def test_35_json_html_and_console_share_source_order(self) -> None:
        report = make_report(source_results=[
            source_result("native_strings", SourceState.COMPLETE),
            source_result("manifest", SourceState.COMPLETE),
            source_result("resource_text", SourceState.COMPLETE),
        ])
        json_ids = [entry["source_id"] for entry in report_to_dict(report)["source_results"]]
        html = build_html_report(report, [])
        console, _ = render_console(report)
        expected = ["manifest", "resource_text", "native_strings"]
        self.assertEqual(json_ids, expected)
        for rendered in (html, console):
            self.assertLess(rendered.index(expected[0]), rendered.index(expected[1]))
            self.assertLess(rendered.index(expected[1]), rendered.index(expected[2]))
        self.assertEqual(
            [result.source_id for result in report.source_results],
            ["native_strings", "manifest", "resource_text"],
        )

    def test_36_legacy_report_model_defaults_to_empty_source_results(self) -> None:
        report = ReportModel(
            tool_name="RAMO", tool_tagline="Static review", tool_version="test",
            apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
            started_at="2026-08-21T00:00:00Z",
        )
        self.assertEqual(report.source_results, [])
        self.assertEqual(report_to_dict(report)["source_results"], [])


if __name__ == "__main__":
    unittest.main()
