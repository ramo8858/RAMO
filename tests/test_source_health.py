from __future__ import annotations

from dataclasses import FrozenInstanceError
import unittest

from ramo.core.context import AnalysisContext
from ramo.core.source_health import SourceHealthTracker, validate_source_result
from ramo.models import DecompiledLayout, ReportModel, SourceResult, SourceState
from ramo.output import Output


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-21T00:00:00Z",
    )


class SourceHealthTests(unittest.TestCase):
    def test_01_all_canonical_source_state_values(self) -> None:
        self.assertEqual(
            [state.value for state in SourceState],
            ["COMPLETE", "PARTIAL", "MISSING", "ERROR", "UNSUPPORTED"],
        )

    def test_02_complete_source_result(self) -> None:
        result = SourceResult("manifest", SourceState.COMPLETE, observed_items=1)
        self.assertIs(validate_source_result(result), result)

    def test_03_partial_source_result(self) -> None:
        result = SourceResult(
            "jadx_source",
            SourceState.PARTIAL,
            reason_codes=("source-read-error",),
            observed_items=1,
            failed_items=1,
        )
        self.assertIs(validate_source_result(result), result)

    def test_04_missing_source_result(self) -> None:
        result = SourceResult(
            "manifest",
            SourceState.MISSING,
            reason_codes=("source-missing",),
            failed_items=1,
        )
        self.assertIs(validate_source_result(result), result)

    def test_05_error_source_result(self) -> None:
        result = SourceResult(
            "manifest",
            SourceState.ERROR,
            reason_codes=("manifest-parse-error",),
            failed_items=1,
        )
        self.assertIs(validate_source_result(result), result)

    def test_06_unsupported_source_result(self) -> None:
        result = SourceResult(
            "native_binary",
            SourceState.UNSUPPORTED,
            reason_codes=("native-structured-analysis-unsupported",),
            skipped_items=1,
        )
        self.assertIs(validate_source_result(result), result)

    def test_07_physical_path_source_id_is_rejected(self) -> None:
        tracker = SourceHealthTracker(make_report())
        with self.assertRaises(ValueError):
            tracker.record_item(r"C:\Users\Alice\secret.txt", SourceState.COMPLETE, item_key="x")

    def test_08_aggregation_is_deterministic(self) -> None:
        first = make_report()
        second = make_report()
        first_tracker = SourceHealthTracker(first)
        second_tracker = SourceHealthTracker(second)
        events = (
            (SourceState.COMPLETE, "b", (), (), True, False),
            (SourceState.ERROR, "a", ("source-read-error",), ("Read coverage was incomplete.",), False, True),
        )
        for state, key, reasons, notes, observed, failed in events:
            first_tracker.record_item(
                "resource_text", state, item_key=key, reason_codes=reasons,
                coverage_notes=notes, observed=observed, failed=failed,
            )
        for state, key, reasons, notes, observed, failed in reversed(events):
            second_tracker.record_item(
                "resource_text", state, item_key=key, reason_codes=reasons,
                coverage_notes=notes, observed=observed, failed=failed,
            )
        self.assertEqual(first.source_results, second.source_results)

    def test_09_complete_does_not_overwrite_partial(self) -> None:
        tracker = SourceHealthTracker(make_report())
        tracker.record_item(
            "resource_text", SourceState.PARTIAL, item_key="failed",
            reason_codes=("source-read-error",), observed=False, failed=True,
        )
        result = tracker.record_item("resource_text", SourceState.COMPLETE, item_key="success")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertEqual((result.observed_items, result.failed_items), (1, 1))

    def test_10_complete_does_not_overwrite_error(self) -> None:
        tracker = SourceHealthTracker(make_report())
        tracker.record_item(
            "jadx_source", SourceState.ERROR, item_key="failed",
            reason_codes=("source-read-error",), observed=False, failed=True,
        )
        result = tracker.record_item("jadx_source", SourceState.COMPLETE, item_key="success")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertIn("source-read-error", result.reason_codes)

    def test_26_query_distinguishes_complete_from_every_degraded_state(self) -> None:
        ctx = AnalysisContext(make_report(), DecompiledLayout(), Output(enable_color=False))
        ctx.source_health.record_item("manifest", SourceState.COMPLETE, item_key="manifest")
        degraded = {
            "jadx_source": SourceState.PARTIAL,
            "apktool_tree": SourceState.MISSING,
            "resource_text": SourceState.ERROR,
            "native_binary": SourceState.UNSUPPORTED,
        }
        for source_id, state in degraded.items():
            ctx.source_health.record_item(
                source_id,
                state,
                item_key=source_id,
                reason_codes=("source-read-error",),
                observed=False,
                failed=state in {SourceState.PARTIAL, SourceState.MISSING, SourceState.ERROR},
                skipped=state is SourceState.UNSUPPORTED,
            )
        self.assertTrue(ctx.required_sources_complete("manifest"))
        for source_id, state in degraded.items():
            self.assertEqual(ctx.source_state(source_id), state)
            self.assertFalse(ctx.required_sources_complete("manifest", source_id))

    def test_27_degraded_source_does_not_create_check_result_pass(self) -> None:
        report = make_report()
        tracker = SourceHealthTracker(report)
        tracker.record_item(
            "manifest", SourceState.ERROR, item_key="manifest",
            reason_codes=("manifest-parse-error",), observed=False, failed=True,
        )
        self.assertEqual(report.check_results, [])

    def test_source_result_is_frozen_and_public_notes_are_bounded(self) -> None:
        result = SourceResult("manifest", SourceState.COMPLETE, observed_items=1)
        with self.assertRaises(FrozenInstanceError):
            result.state = SourceState.ERROR  # type: ignore[misc]
        with self.assertRaises(ValueError):
            validate_source_result(SourceResult(
                "manifest", SourceState.ERROR,
                reason_codes=("source-read-error",), failed_items=1,
                coverage_notes=("x" * 401,),
            ))


if __name__ == "__main__":
    unittest.main()
