from __future__ import annotations

import unittest

from ramo.core.check_results import validate_check_result
from ramo.core.context import AnalysisContext
from ramo.models import CheckOutcome, CheckResult, DecompiledLayout, Finding, ReportModel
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


def make_result(**overrides: object) -> CheckResult:
    values: dict[str, object] = {
        "rule_id": "V2-WORLD-READABLE-WRITABLE",
        "outcome": CheckOutcome.UNKNOWN,
        "confidence": "Low",
        "reason_code": "coverage-incomplete",
        "required_sources": ("jadx_source",),
        "available_sources": (),
        "coverage_notes": (),
        "finding_count": 0,
    }
    values.update(overrides)
    return CheckResult(**values)  # type: ignore[arg-type]


def make_finding(rule_id: str = "V2-WORLD-READABLE-WRITABLE") -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finding",
        description="Synthetic decision-linkage fixture.",
        severity="Low",
        confidence="Low",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the synthetic fixture.",
        references=[],
    )


class CheckResultValidationTests(unittest.TestCase):
    def test_all_six_outcomes_are_canonical(self) -> None:
        self.assertEqual(
            [outcome.value for outcome in CheckOutcome],
            ["FAIL", "REVIEW", "PASS", "NOT_APPLICABLE", "UNKNOWN", "ERROR"],
        )

    def test_valid_fail(self) -> None:
        result = make_result(outcome=CheckOutcome.FAIL, confidence="High", finding_count=1)
        self.assertIs(validate_check_result(result), result)

    def test_valid_review(self) -> None:
        result = make_result(outcome=CheckOutcome.REVIEW, confidence="Medium", finding_count=2)
        self.assertIs(validate_check_result(result), result)

    def test_valid_pass_with_complete_required_sources(self) -> None:
        result = make_result(
            outcome=CheckOutcome.PASS,
            confidence="High",
            reason_code="safe-condition-established",
            required_sources=("manifest", "network_security_config"),
            available_sources=("manifest", "network_security_config"),
        )
        self.assertIs(validate_check_result(result), result)

    def test_pass_rejected_when_required_source_is_unavailable(self) -> None:
        with self.assertRaisesRegex(ValueError, "every required source"):
            validate_check_result(make_result(
                outcome=CheckOutcome.PASS,
                required_sources=("manifest", "network_security_config"),
                available_sources=("manifest",),
            ))

    def test_pass_rejected_when_required_sources_are_empty(self) -> None:
        with self.assertRaisesRegex(ValueError, "explicit required_sources"):
            validate_check_result(make_result(
                outcome=CheckOutcome.PASS,
                required_sources=(),
                available_sources=(),
            ))

    def test_pass_rejected_with_finding_count(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot be linked"):
            validate_check_result(make_result(
                outcome=CheckOutcome.PASS,
                required_sources=("jadx_source",),
                available_sources=("jadx_source",),
                finding_count=1,
            ))

    def test_fail_rejected_without_finding_linkage(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires finding linkage"):
            validate_check_result(make_result(outcome=CheckOutcome.FAIL))

    def test_review_rejected_without_finding_linkage(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires finding linkage"):
            validate_check_result(make_result(outcome=CheckOutcome.REVIEW))

    def test_not_applicable_cannot_claim_findings(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot be linked"):
            validate_check_result(make_result(
                outcome=CheckOutcome.NOT_APPLICABLE,
                reason_code="check-not-applicable",
                finding_count=1,
            ))

    def test_unknown_and_error_remain_distinct_from_pass(self) -> None:
        unknown = validate_check_result(make_result(outcome=CheckOutcome.UNKNOWN))
        error = validate_check_result(make_result(
            rule_id="V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
            outcome=CheckOutcome.ERROR,
            reason_code="parser-error",
        ))
        self.assertIsNot(unknown.outcome, CheckOutcome.PASS)
        self.assertIsNot(error.outcome, CheckOutcome.PASS)
        self.assertNotEqual(unknown.outcome, error.outcome)

    def test_invalid_confidence_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "High/Medium/Low"):
            validate_check_result(make_result(confidence="HIGH"))

    def test_invalid_or_unnormalized_rule_id_is_rejected(self) -> None:
        for rule_id in ("", " V2-WORLD-READABLE-WRITABLE", "V2-NOT-REGISTERED"):
            with self.subTest(rule_id=rule_id):
                with self.assertRaisesRegex(ValueError, "normalized registered"):
                    validate_check_result(make_result(rule_id=rule_id))

    def test_physical_path_is_rejected_as_source_identifier(self) -> None:
        with self.assertRaisesRegex(ValueError, "symbolic source"):
            validate_check_result(make_result(required_sources=(r"C:\Users\Alice\source",)))

    def test_report_model_defaults_to_empty_check_results(self) -> None:
        self.assertEqual(make_report().check_results, [])

    def test_context_rejects_duplicate_rule_result(self) -> None:
        context = AnalysisContext(make_report(), DecompiledLayout(), Output(enable_color=False))
        context.record_check_result(make_result())
        with self.assertRaisesRegex(ValueError, "duplicate CheckResult"):
            context.record_check_result(make_result(outcome=CheckOutcome.ERROR, reason_code="parser-error"))

    def test_context_records_in_registry_order(self) -> None:
        report = make_report()
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        context.record_check_result(make_result(
            rule_id="V8-SAFETYNET-LEGACY",
            required_sources=("jadx_source",),
        ))
        context.record_check_result(make_result())
        self.assertEqual(
            [result.rule_id for result in report.check_results],
            ["V2-WORLD-READABLE-WRITABLE", "V8-SAFETYNET-LEGACY"],
        )


class ReportAwareCheckResultTests(unittest.TestCase):
    def test_fail_declaring_one_finding_is_rejected_when_report_has_none(self) -> None:
        context = AnalysisContext(make_report(), DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.FAIL,
                finding_count=1,
            ))

    def test_review_declaring_one_finding_is_rejected_when_report_has_none(self) -> None:
        context = AnalysisContext(make_report(), DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.REVIEW,
                finding_count=1,
            ))

    def test_fail_with_one_actual_same_rule_finding_is_accepted(self) -> None:
        report = make_report()
        report.findings.append(make_finding())
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        result = make_result(outcome=CheckOutcome.FAIL, finding_count=1)
        self.assertIs(context.record_check_result(result), result)
        self.assertEqual(report.check_results, [result])

    def test_review_with_one_actual_same_rule_finding_is_accepted(self) -> None:
        report = make_report()
        report.findings.append(make_finding())
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        result = make_result(outcome=CheckOutcome.REVIEW, finding_count=1)
        self.assertIs(context.record_check_result(result), result)
        self.assertEqual(report.check_results, [result])

    def test_finding_from_another_rule_does_not_satisfy_linkage(self) -> None:
        report = make_report()
        report.findings.append(make_finding("V2-ALLOW-BACKUP"))
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "declared=1, actual=0"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.FAIL,
                finding_count=1,
            ))

    def test_declared_two_is_rejected_when_one_same_rule_finding_exists(self) -> None:
        report = make_report()
        report.findings.append(make_finding())
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "declared=2, actual=1"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.FAIL,
                finding_count=2,
            ))

    def test_declared_one_is_rejected_when_two_same_rule_findings_exist(self) -> None:
        report = make_report()
        report.findings.extend((make_finding(), make_finding()))
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "declared=1, actual=2"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.REVIEW,
                finding_count=1,
            ))

    def test_pass_with_complete_sources_and_zero_actual_findings_is_accepted(self) -> None:
        report = make_report()
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        result = make_result(
            outcome=CheckOutcome.PASS,
            confidence="High",
            reason_code="safe-condition-established",
            required_sources=("manifest",),
            available_sources=("manifest",),
        )
        self.assertIs(context.record_check_result(result), result)

    def test_pass_is_rejected_when_same_rule_finding_exists(self) -> None:
        report = make_report()
        report.findings.append(make_finding())
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        with self.assertRaisesRegex(ValueError, "declared=0, actual=1"):
            context.record_check_result(make_result(
                outcome=CheckOutcome.PASS,
                confidence="High",
                reason_code="safe-condition-established",
                required_sources=("manifest",),
                available_sources=("manifest",),
            ))

    def test_nonfinding_outcomes_are_rejected_when_same_rule_finding_exists(self) -> None:
        for outcome, reason_code in (
            (CheckOutcome.NOT_APPLICABLE, "check-not-applicable"),
            (CheckOutcome.UNKNOWN, "coverage-incomplete"),
            (CheckOutcome.ERROR, "parser-error"),
        ):
            with self.subTest(outcome=outcome):
                report = make_report()
                report.findings.append(make_finding())
                context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
                with self.assertRaisesRegex(ValueError, "declared=0, actual=1"):
                    context.record_check_result(make_result(
                        outcome=outcome,
                        reason_code=reason_code,
                    ))

    def test_linkage_failure_leaves_check_results_unchanged(self) -> None:
        report = make_report()
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        existing = make_result(
            rule_id="V8-SAFETYNET-LEGACY",
            required_sources=("jadx_source",),
        )
        context.record_check_result(existing)
        list_identity = id(report.check_results)
        before = list(report.check_results)
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            context.record_check_result(make_result(
                rule_id="V3-WEAK-HASH",
                outcome=CheckOutcome.FAIL,
                finding_count=1,
            ))
        self.assertEqual(report.check_results, before)
        self.assertEqual(id(report.check_results), list_identity)

    def test_duplicate_failure_does_not_mutate_or_reorder_existing_results(self) -> None:
        report = make_report()
        context = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        context.record_check_result(make_result(
            rule_id="V8-SAFETYNET-LEGACY",
            required_sources=("jadx_source",),
        ))
        context.record_check_result(make_result())
        list_identity = id(report.check_results)
        before = list(report.check_results)
        with self.assertRaisesRegex(ValueError, "duplicate CheckResult"):
            context.record_check_result(make_result(
                rule_id="V8-SAFETYNET-LEGACY",
                outcome=CheckOutcome.ERROR,
                reason_code="parser-error",
                required_sources=("jadx_source",),
            ))
        self.assertEqual(report.check_results, before)
        self.assertEqual(id(report.check_results), list_identity)


if __name__ == "__main__":
    unittest.main()
