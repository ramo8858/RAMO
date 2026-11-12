from __future__ import annotations

import io
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ramo.core.context import AnalysisContext
from ramo.core.source_health import SourceHealthTracker
from ramo.models import (
    DecompiledLayout,
    ManifestModel,
    ReportModel,
    SourceState,
    ToolRun,
)
from ramo.orchestration import (
    record_file_source_health,
    record_structured_source_health,
    record_tool_source_health,
)
from ramo.output import Output
from ramo.parsers.manifest import parse_manifest
from ramo.parsers.network_security import parse_network_security
from ramo.search.binary import inspect_binary_sources, search_binary_strings
from ramo.search.text import _iter_text_matches, inspect_text_sources, search_text_files


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO", tool_tagline="Static review", tool_version="test",
        apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
        started_at="2026-08-21T00:00:00Z",
    )


def make_context(report: ReportModel, layout: DecompiledLayout) -> AnalysisContext:
    return AnalysisContext(report, layout, Output(enable_color=False))


class SourceErrorPropagationTests(unittest.TestCase):
    def test_text_search_skips_empty_and_none_reader_results_before_matching(self) -> None:
        lines = ("// needle", "needle")
        regexes = [re.compile("needle")]
        with (
            patch("ramo.search.text.read_text_lines_cached", side_effect=[(), None, lines]),
            patch("ramo.search.text._iter_text_matches", wraps=_iter_text_matches) as matcher,
        ):
            hits = search_text_files(["empty.java", "missing.java", "readable.java"], regexes=regexes)

        matcher.assert_called_once_with(lines, regexes=regexes, skip_line_regexes=())
        self.assertEqual([(hit.path, hit.line_no, hit.snippet) for hit in hits], [("readable.java", 2, "needle")])

    def test_11_text_readable_zero_hits_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "Foo.java"
            path.write_text("class Foo {}", encoding="utf-8")
            report = make_report()
            tracker = SourceHealthTracker(report)
            hits = search_text_files([str(path)], regexes=[re.compile("never")], source_health=tracker)
        self.assertEqual(hits, [])
        self.assertEqual(tracker.source_state("jadx_source"), SourceState.COMPLETE)
        self.assertFalse(report.partial_scan)

    def test_12_text_read_failure_is_not_successful_no_hit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            report = make_report()
            tracker = SourceHealthTracker(report)
            missing = str(Path(temp_dir) / "Missing.java")
            hits = search_text_files([missing], regexes=[re.compile("never")], source_health=tracker)
        self.assertEqual(hits, [])
        self.assertEqual(tracker.source_state("jadx_source"), SourceState.ERROR)
        self.assertTrue(report.partial_scan)

    def test_13_mixed_readable_unreadable_text_is_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            readable = Path(temp_dir) / "Readable.java"
            readable.write_text("class Readable {}", encoding="utf-8")
            missing = Path(temp_dir) / "Missing.java"
            report = make_report()
            tracker = SourceHealthTracker(report)
            inspect_text_sources([str(missing), str(readable)], tracker)
        result = tracker.result("jadx_source")
        self.assertIsNotNone(result)
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertEqual((result.observed_items, result.failed_items), (1, 1))

    def test_text_decode_failure_preserves_legacy_lines_and_marks_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "Partial.java"
            path.write_bytes(b"class Partial {}\xff")
            report = make_report()
            tracker = SourceHealthTracker(report)
            hits = search_text_files(
                [str(path)], regexes=[re.compile(r"class Partial")], source_health=tracker,
            )
        self.assertEqual(len(hits), 1)
        self.assertEqual(tracker.source_state("jadx_source"), SourceState.PARTIAL)
        self.assertIn("source-decode-error", tracker.result("jadx_source").reason_codes)

    def test_14_binary_readable_zero_strings_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "libempty.so"
            path.write_bytes(b"\x00\x01\x02")
            report = make_report()
            tracker = SourceHealthTracker(report)
            hits = search_binary_strings([str(path)], regexes=[re.compile("never")], source_health=tracker)
        self.assertEqual(hits, [])
        self.assertEqual(tracker.source_state("native_strings"), SourceState.COMPLETE)
        self.assertFalse(report.partial_scan)

    def test_15_binary_read_failure_is_not_successful_no_hit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            report = make_report()
            tracker = SourceHealthTracker(report)
            missing = str(Path(temp_dir) / "missing.so")
            inspect_binary_sources([missing], tracker)
        self.assertEqual(tracker.source_state("native_strings"), SourceState.ERROR)
        self.assertTrue(report.partial_scan)

    def test_16_binary_size_limit_skip_is_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "liblarge.so"
            with path.open("wb") as handle:
                handle.seek(20 * 1024 * 1024)
                handle.write(b"x")
            report = make_report()
            tracker = SourceHealthTracker(report)
            inspect_binary_sources([str(path)], tracker)
        result = tracker.result("native_strings")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertIn("source-item-size-skipped", result.reason_codes)
        self.assertEqual(result.skipped_items, 1)

    def test_17_manifest_parse_success_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text('<manifest package="example.app" />', encoding="utf-8")
            report = make_report()
            report.manifest = parse_manifest(manifest_path)
            ctx = make_context(report, DecompiledLayout(manifest_path=str(manifest_path)))
            record_structured_source_health(ctx)
        self.assertEqual(ctx.source_state("manifest"), SourceState.COMPLETE)
        self.assertFalse(report.partial_scan)

    def test_18_manifest_parse_failure_is_error_and_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text("<manifest", encoding="utf-8")
            report = make_report()
            report.manifest = parse_manifest(manifest_path)
            private_detail = report.manifest.parse_error
            ctx = make_context(report, DecompiledLayout(manifest_path=str(manifest_path)))
            with redirect_stdout(io.StringIO()):
                record_structured_source_health(ctx)
        self.assertEqual(ctx.source_state("manifest"), SourceState.ERROR)
        self.assertTrue(report.partial_scan)
        self.assertTrue(private_detail)
        self.assertNotIn(private_detail, " ".join(report.warnings))

    def test_19_referenced_network_config_missing_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text("<manifest />", encoding="utf-8")
            report = make_report()
            report.manifest = ManifestModel(
                path=str(manifest_path), package="example.app",
                network_security_config="network_security_config",
            )
            layout = DecompiledLayout(manifest_path=str(manifest_path), resources_root=temp_dir)
            report.network_security = parse_network_security(layout, report.manifest)
            ctx = make_context(report, layout)
            with redirect_stdout(io.StringIO()):
                record_structured_source_health(ctx)
        self.assertEqual(ctx.source_state("network_security_config"), SourceState.MISSING)
        self.assertTrue(report.partial_scan)

    def test_20_referenced_network_config_parse_failure_is_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text("<manifest />", encoding="utf-8")
            report = make_report()
            report.manifest = ManifestModel(
                path=str(manifest_path), package="example.app", network_security_config="nsc",
            )
            nsc_path = Path(temp_dir) / "res" / "xml" / "nsc.xml"
            nsc_path.parent.mkdir(parents=True)
            nsc_path.write_text("<network-security-config", encoding="utf-8")
            layout = DecompiledLayout(manifest_path=str(manifest_path), resources_root=temp_dir)
            report.network_security = parse_network_security(layout, report.manifest)
            private_detail = report.network_security.parse_error
            ctx = make_context(report, layout)
            with redirect_stdout(io.StringIO()):
                record_structured_source_health(ctx)
        self.assertEqual(ctx.source_state("network_security_config"), SourceState.ERROR)
        self.assertTrue(private_detail)
        self.assertNotIn(private_detail, " ".join(report.warnings))

    def test_referenced_network_config_parse_success_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text("<manifest />", encoding="utf-8")
            report = make_report()
            report.manifest = ManifestModel(
                path=str(manifest_path), package="example.app", network_security_config="nsc",
            )
            nsc_path = Path(temp_dir) / "res" / "xml" / "nsc.xml"
            nsc_path.parent.mkdir(parents=True)
            nsc_path.write_text("<network-security-config />", encoding="utf-8")
            layout = DecompiledLayout(manifest_path=str(manifest_path), resources_root=temp_dir)
            report.network_security = parse_network_security(layout, report.manifest)
            ctx = make_context(report, layout)
            record_structured_source_health(ctx)
        self.assertEqual(ctx.source_state("network_security_config"), SourceState.COMPLETE)

    def test_21_no_network_config_reference_creates_no_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text("<manifest />", encoding="utf-8")
            report = make_report()
            report.manifest = ManifestModel(path=str(manifest_path), package="example.app")
            ctx = make_context(report, DecompiledLayout(manifest_path=str(manifest_path)))
            record_structured_source_health(ctx)
        self.assertIsNone(ctx.source_state("network_security_config"))

    def test_22_successful_jadx_tool_state_is_complete(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("jadx", ["jadx"], "success")]
        ctx = make_context(report, DecompiledLayout())
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("jadx_source"), SourceState.COMPLETE)

    def test_23_failed_jadx_with_usable_output_is_partial(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("jadx", ["jadx"], "failed")]
        ctx = make_context(report, DecompiledLayout(java_files=["sources/example/app/Foo.java"]))
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("jadx_source"), SourceState.PARTIAL)

    def test_failed_jadx_without_output_is_error(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("jadx", ["jadx"], "failed")]
        ctx = make_context(report, DecompiledLayout())
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("jadx_source"), SourceState.ERROR)

    def test_24_successful_apktool_state_is_complete(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("apktool", ["apktool"], "success")]
        ctx = make_context(report, DecompiledLayout())
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("apktool_tree"), SourceState.COMPLETE)

    def test_25_failed_apktool_with_usable_output_is_partial(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("apktool", ["apktool"], "failed")]
        ctx = make_context(report, DecompiledLayout(apktool_dir="apktool", smali_files=["smali/Foo.smali"]))
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("apktool_tree"), SourceState.PARTIAL)

    def test_blocked_or_skipped_apktool_without_output_is_missing(self) -> None:
        report = make_report()
        report.tool_runs = [ToolRun("apktool", ["apktool"], "skipped")]
        ctx = make_context(report, DecompiledLayout())
        record_tool_source_health(ctx)
        self.assertEqual(ctx.source_state("apktool_tree"), SourceState.MISSING)

    def test_resource_text_zero_hit_records_complete_processing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "strings.xml"
            path.write_text("<resources />", encoding="utf-8")
            report = make_report()
            tracker = SourceHealthTracker(report)
            inspect_text_sources([str(path)], tracker)
        self.assertEqual(tracker.source_state("resource_text"), SourceState.COMPLETE)

    def test_native_exclusions_and_missing_authoritative_analysis_are_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "libapp.so"
            path.write_bytes(b"synthetic strings only")
            report = make_report()
            ctx = make_context(report, DecompiledLayout(native_libs=[str(path)]))
            record_file_source_health(ctx)
        self.assertEqual(ctx.source_state("native_binary"), SourceState.MISSING)
        self.assertEqual(
            ctx.source_health.result("native_binary").reason_codes,
            ("native-authoritative-analysis-missing",),
        )
        self.assertEqual(ctx.source_state("native_strings"), SourceState.PARTIAL)
        self.assertTrue(report.partial_scan)


if __name__ == "__main__":
    unittest.main()
