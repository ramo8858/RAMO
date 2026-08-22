from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from dataclasses import FrozenInstanceError, fields

from ramo.core.check_results import validate_check_result
from ramo.core.context import AnalysisContext
from ramo.core.path_privacy import PathPrivacy
from ramo.models import (
    CheckOutcome,
    CheckResult,
    DecompiledLayout,
    Finding,
    ReportModel,
    RuleNote,
)
from ramo.output import Output
from ramo.reporting.json_reporter import report_to_dict
from ramo.reporting.html_reporter import build_html_report


NOTE_RULE_ID = "V8-ROOT-DETECTION"
OTHER_NOTE_RULE_ID = "V8-ANTI-DEBUG"
FINDING_RULE_ID = "V2-WORLD-READABLE-WRITABLE"


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-22T00:00:00Z",
    )


def make_context(report: ReportModel | None = None) -> AnalysisContext:
    return AnalysisContext(
        report or make_report(),
        DecompiledLayout(),
        Output(enable_color=False),
    )


def note_result(rule_id: str = NOTE_RULE_ID, **overrides: object) -> CheckResult:
    values: dict[str, object] = {
        "rule_id": rule_id,
        "outcome": CheckOutcome.REVIEW,
        "confidence": "Medium",
        "reason_code": "note-present",
        "required_sources": ("jadx_source",),
        "available_sources": ("jadx_source",),
        "finding_count": 0,
        "note_count": 1,
    }
    values.update(overrides)
    return CheckResult(**values)  # type: ignore[arg-type]


def finding(rule_id: str = FINDING_RULE_ID) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finding",
        description="Synthetic linkage fixture.",
        severity="Low",
        confidence="Low",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the fixture.",
        references=[],
    )


class RuleNoteModelTests(unittest.TestCase):
    def test_rule_note_has_exact_frozen_structured_fields(self) -> None:
        note = RuleNote(NOTE_RULE_ID, "Root-detection capability observed.")
        self.assertEqual(tuple(item.name for item in fields(note)), ("rule_id", "message"))
        with self.assertRaises(FrozenInstanceError):
            note.message = "changed"  # type: ignore[misc]

    def test_registry_note_id_is_accepted_and_unknown_or_finding_ids_fail_closed(self) -> None:
        self.assertEqual(RuleNote(NOTE_RULE_ID, "Observed.").rule_id, NOTE_RULE_ID)
        with self.assertRaisesRegex(ValueError, "registered"):
            RuleNote("V8-NOT-REGISTERED", "Observed.")
        with self.assertRaisesRegex(ValueError, "registry-kind NOTE"):
            RuleNote(FINDING_RULE_ID, "Observed.")

    def test_message_must_be_a_bounded_normalized_non_empty_line(self) -> None:
        invalid_messages: tuple[object, ...] = (
            "",
            "   ",
            " leading",
            "trailing ",
            "two\nlines",
            "nul\x00byte",
            "x" * 2001,
            None,
        )
        for message in invalid_messages:
            with self.subTest(message=repr(message)[:40]):
                with self.assertRaisesRegex(ValueError, "bounded normalized"):
                    RuleNote(NOTE_RULE_ID, message)  # type: ignore[arg-type]

    def test_report_defaults_and_helper_preserve_one_legacy_note_without_finding(self) -> None:
        report = make_report()
        self.assertEqual(report.rule_notes, [])
        self.assertEqual(report.notes, [])
        ctx = make_context(report)
        message = "[V8-ROOT-DETECTION] Root-detection logic observed."
        with redirect_stdout(io.StringIO()):
            first = ctx.add_rule_note(NOTE_RULE_ID, message)
            second = ctx.add_rule_note(NOTE_RULE_ID, message)
        self.assertIs(first, second)
        self.assertEqual(report.rule_notes, [first])
        self.assertEqual(report.notes, [message])
        self.assertEqual(report.findings, [])

    def test_rule_note_report_storage_is_bounded_and_deterministically_deduped(self) -> None:
        report = make_report()
        ctx = make_context(report)
        with redirect_stdout(io.StringIO()):
            for index in range(200):
                ctx.add_rule_note(NOTE_RULE_ID, f"Observation {index:03d}.")
            with self.assertRaisesRegex(ValueError, "bounded report count"):
                ctx.add_rule_note(NOTE_RULE_ID, "Observation 200.")
        self.assertEqual(len(report.rule_notes), 200)
        self.assertEqual(len(report.notes), 200)

    def test_public_json_is_additive_path_and_secret_safe_without_internal_mutation(self) -> None:
        raw = (
            r"Observed at C:\RAMO-Work\ramo\private\RootCheck.java "
            "with token=SyntheticSecretForRuleNoteTest"
        )
        report = make_report()
        report.rule_notes.append(RuleNote(NOTE_RULE_ID, raw))
        before = report.rule_notes[0]
        public = report_to_dict(
            report,
            PathPrivacy(repository_root=r"C:\RAMO-Work\ramo"),
        )
        structured = public["rule_notes"][0]
        rendered = structured["message"]
        self.assertEqual(set(structured), {"rule_id", "message"})
        self.assertEqual(structured["rule_id"], NOTE_RULE_ID)
        self.assertNotIn(r"C:\RAMO-Work\ramo", rendered)
        self.assertNotIn("SyntheticSecretForRuleNoteTest", rendered)
        self.assertIn("<redacted:token>", rendered)
        self.assertIs(report.rule_notes[0], before)
        self.assertEqual(report.rule_notes[0].message, raw)

    def test_human_html_uses_legacy_notes_once_without_a_second_rule_note_list(self) -> None:
        message = "[V8-ROOT-DETECTION] Root-detection logic observed."
        report = make_report()
        report.notes.append(message)
        report.rule_notes.append(RuleNote(NOTE_RULE_ID, message))
        rendered = build_html_report(report, [])
        self.assertEqual(rendered.count(message), 1)
        self.assertNotIn("Structured RuleNotes", rendered)


class RuleNoteCheckResultLinkageTests(unittest.TestCase):
    def test_finding_check_result_defaults_note_count_to_zero(self) -> None:
        result = CheckResult(
            rule_id=FINDING_RULE_ID,
            outcome=CheckOutcome.UNKNOWN,
            confidence="Low",
            reason_code="coverage-incomplete",
        )
        self.assertEqual(result.note_count, 0)

    def test_note_review_with_exact_same_rule_count_is_accepted(self) -> None:
        report = make_report()
        report.rule_notes.append(RuleNote(NOTE_RULE_ID, "Observed."))
        ctx = make_context(report)
        result = note_result()
        self.assertIs(ctx.record_check_result(result), result)
        self.assertEqual(report.check_results, [result])

    def test_note_review_rejects_missing_wrong_or_other_rule_linkage(self) -> None:
        cases = (
            ([], note_result(), "declared=1, actual=0"),
            ([RuleNote(NOTE_RULE_ID, "First."), RuleNote(NOTE_RULE_ID, "Second.")], note_result(), "declared=1, actual=2"),
            ([RuleNote(OTHER_NOTE_RULE_ID, "Observed.")], note_result(), "declared=1, actual=0"),
        )
        for rule_notes, result, error in cases:
            with self.subTest(error=error):
                report = make_report()
                report.rule_notes.extend(rule_notes)
                ctx = make_context(report)
                with self.assertRaisesRegex(ValueError, error):
                    ctx.record_check_result(result)
                self.assertEqual(report.check_results, [])

    def test_finding_and_rule_note_cannot_satisfy_the_other_registry_kind(self) -> None:
        note_report = make_report()
        note_report.findings.append(finding(NOTE_RULE_ID))
        with self.assertRaisesRegex(ValueError, "NOTE registry rule.*cannot link Findings"):
            make_context(note_report).record_check_result(note_result(finding_count=1, note_count=0))

        finding_report = make_report()
        finding_report.rule_notes.append(RuleNote(NOTE_RULE_ID, "Observed."))
        result = CheckResult(
            rule_id=FINDING_RULE_ID,
            outcome=CheckOutcome.REVIEW,
            confidence="Medium",
            reason_code="note-present",
            note_count=1,
        )
        with self.assertRaisesRegex(ValueError, "FINDING registry rule.*cannot link RuleNotes"):
            make_context(finding_report).record_check_result(result)

    def test_non_observation_outcomes_reject_linked_rule_notes(self) -> None:
        for outcome, reason in (
            (CheckOutcome.PASS, "safe-condition-established"),
            (CheckOutcome.NOT_APPLICABLE, "not-applicable"),
            (CheckOutcome.UNKNOWN, "coverage-incomplete"),
            (CheckOutcome.ERROR, "parser-error"),
        ):
            with self.subTest(outcome=outcome):
                with self.assertRaisesRegex(ValueError, "cannot be linked"):
                    validate_check_result(note_result(
                        outcome=outcome,
                        reason_code=reason,
                        note_count=1,
                    ))

        report = make_report()
        report.rule_notes.append(RuleNote(NOTE_RULE_ID, "Observed."))
        with self.assertRaisesRegex(ValueError, "note_count mismatch"):
            make_context(report).record_check_result(CheckResult(
                rule_id=NOTE_RULE_ID,
                outcome=CheckOutcome.UNKNOWN,
                confidence="Medium",
                reason_code="coverage-incomplete",
                note_count=0,
            ))

    def test_registry_kind_rejects_opposite_declared_count(self) -> None:
        with self.assertRaisesRegex(ValueError, "NOTE registry rule.*cannot link Findings"):
            make_context().record_check_result(note_result(finding_count=1, note_count=0))
        with self.assertRaisesRegex(ValueError, "FINDING registry rule.*cannot link RuleNotes"):
            make_context().record_check_result(CheckResult(
                rule_id=FINDING_RULE_ID,
                outcome=CheckOutcome.REVIEW,
                confidence="Medium",
                reason_code="note-present",
                note_count=1,
            ))

    def test_linkage_and_duplicate_failures_leave_results_unchanged(self) -> None:
        report = make_report()
        ctx = make_context(report)
        existing = CheckResult(
            rule_id="V8-SAFETYNET-LEGACY",
            outcome=CheckOutcome.UNKNOWN,
            confidence="Medium",
            reason_code="coverage-incomplete",
        )
        ctx.record_check_result(existing)
        before = list(report.check_results)
        list_identity = id(report.check_results)
        with self.assertRaisesRegex(ValueError, "note_count mismatch"):
            ctx.record_check_result(note_result())
        with self.assertRaisesRegex(ValueError, "duplicate CheckResult"):
            ctx.record_check_result(existing)
        self.assertEqual(report.check_results, before)
        self.assertEqual(id(report.check_results), list_identity)


if __name__ == "__main__":
    unittest.main()
