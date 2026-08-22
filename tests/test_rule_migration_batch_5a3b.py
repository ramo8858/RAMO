from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.rule_finalization import (
    CONTRACTS_BY_RULE_ID,
    MIGRATED_RULE_IDS,
    finalize_migrated_rule_results,
    validate_migrated_rule_results,
)
from ramo.models import (
    CheckOutcome,
    CheckResult,
    DecompiledLayout,
    Finding,
    ManifestModel,
    NetworkSecurityModel,
    ReportModel,
    SourceState,
)
from ramo.core.context import AnalysisContext
from ramo.orchestration import analyze_layout
from ramo.output import Output
from ramo.rules.registry import RULE_REGISTRY
from ramo.rules.v5_network import run_v5_network_rules
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO", tool_tagline="Static review", tool_version="test",
        apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
        started_at="2026-08-22T00:00:00Z",
    )


def make_context(report: ReportModel | None = None) -> AnalysisContext:
    return AnalysisContext(report or make_report(), DecompiledLayout(), Output(enable_color=False))


def record_source(ctx: AnalysisContext, source_id: str, state: SourceState) -> None:
    if state is SourceState.COMPLETE:
        ctx.source_health.record_item(source_id, state, item_key=f"{source_id}-complete")
        return
    ctx.source_health.record_item(
        source_id,
        state,
        item_key=f"{source_id}-{state.value.lower()}",
        reason_codes=("test-source-state",),
    )


def run_migrated_rule_groups(ctx: AnalysisContext) -> None:
    with redirect_stdout(io.StringIO()):
        run_v5_network_rules(ctx)
        run_v6_platform_rules(ctx)
        run_v7_code_quality_rules(ctx)


def results_by_id(ctx: AnalysisContext) -> dict[str, CheckResult]:
    return {result.rule_id: result for result in ctx.report.check_results}


def make_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finding",
        description="Synthetic finalization consistency fixture.",
        severity="Medium",
        confidence="Medium",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the synthetic fixture.",
        references=[],
    )


class FinalizerFoundationTests(unittest.TestCase):
    def _complete_no_reference_context(self) -> AnalysisContext:
        report = make_report()
        report.manifest = ManifestModel(path="AndroidManifest.xml", package="example.app")
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        run_migrated_rule_groups(ctx)
        return ctx

    def test_current_migrated_contracts_exist_in_registry_order(self) -> None:
        self.assertEqual(set(CONTRACTS_BY_RULE_ID), set(MIGRATED_RULE_IDS))
        self.assertEqual(
            MIGRATED_RULE_IDS,
            (
                "V2-WORLD-READABLE-WRITABLE",
                "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
                "V2-EXTERNAL-STORAGE-SENSITIVE",
                "V2-SENSITIVE-LOGGING",
                "V2-CLIPBOARD-SENSITIVE",
                "V2-ALLOW-BACKUP",
                "V2-HARDCODED-SECRETS",
                "V3-WEAK-HASH",
                "V3-WEAK-CIPHER",
                "V3-STATIC-IV-NONCE",
                "V3-HARDCODED-CRYPTO-KEY",
                "V3-WEAK-PRNG",
                "V3-NONCRYPTO-RANDOM-SENSITIVE",
                "V4-THIRD-PARTY-COOKIES",
                "V4-SENSITIVE-COOKIE-MANAGEMENT",
                "V4-WEBVIEW-SAVE-PASSWORD",
                "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
                "V5-CLEARTEXT-TRAFFIC",
                "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
                "V5-HTTP-URL-LITERALS",
                "V5-WEAK-TLS",
                "V5-TRUSTMANAGER-ACCEPT-ALL",
                "V5-HOSTNAME-VERIFIER-BYPASS",
                "V5-WEBVIEW-SSL-BYPASS",
                "V5-USER-ADDED-TRUST-ANCHORS",
                "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
                "V5-SENSITIVE-ARTIFACTS-IN-APP",
                "V6-DEPRECATED-PERMISSIONS",
                "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
                "V6-CUSTOM-URL-SCHEMES",
                "V6-RAW-SQL-CONCAT",
                "V6-OS-COMMAND-EXEC",
                "V6-WEBVIEW-JS-INTERFACE",
                "V6-WEBVIEW-FILE-ACCESS",
                "V6-WEBVIEW-DEBUGGING",
                "V7-DEBUGGABLE",
                "V7-TEST-ONLY",
                "V7-WEAK-OBFUSCATION-HEURISTIC",
                "V8-ROOT-DETECTION",
                "V8-ANTI-DEBUG",
                "V8-INTEGRITY-CHECKS",
                "V8-EMULATOR-DETECTION",
                "V8-SAFETYNET-LEGACY",
            ),
        )

    def test_finalization_creates_current_registry_ordered_results(self) -> None:
        ctx = self._complete_no_reference_context()
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), MIGRATED_RULE_IDS)
        self.assertEqual(len(results), 43)
        self.assertEqual(set(result.rule_id for result in results), set(MIGRATED_RULE_IDS))
        other_rule_ids = {entry.rule_id for entry in RULE_REGISTRY} - set(MIGRATED_RULE_IDS)
        self.assertFalse(set(result.rule_id for result in results) & other_rule_ids)

    def test_orchestration_finalizes_after_legacy_rule_groups(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest_path = Path(temp_dir) / "AndroidManifest.xml"
            manifest_path.write_text(
                '<manifest package="example.app" xmlns:android="http://schemas.android.com/apk/res/android">'
                '<application android:debuggable="false" android:testOnly="false" />'
                '</manifest>',
                encoding="utf-8",
            )
            report = make_report()
            layout = DecompiledLayout(manifest_path=str(manifest_path), xml_files=[str(manifest_path)])
            with redirect_stdout(io.StringIO()):
                analyze_layout(report, layout, Output(enable_color=False), max_evidence=20)
        self.assertEqual(tuple(result.rule_id for result in report.check_results), MIGRATED_RULE_IDS)

    def test_second_finalization_fails(self) -> None:
        ctx = self._complete_no_reference_context()
        finalize_migrated_rule_results(ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)

    def test_existing_result_cannot_be_silently_overwritten(self) -> None:
        ctx = self._complete_no_reference_context()
        existing = CheckResult(
            rule_id="V2-WORLD-READABLE-WRITABLE",
            outcome=CheckOutcome.UNKNOWN,
            confidence="High",
            reason_code="required-source-unavailable",
            required_sources=("jadx_source",),
        )
        ctx.record_check_result(existing)
        with self.assertRaisesRegex(ValueError, "empty CheckResult"):
            finalize_migrated_rule_results(ctx)
        self.assertEqual(ctx.report.check_results, [existing])

    def test_inconsistent_finalization_does_not_partially_mutate_results(self) -> None:
        ctx = self._complete_no_reference_context()
        ctx.report.findings.append(make_finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS"))
        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(ctx)
        self.assertEqual(ctx.report.check_results, [])
        self.assertFalse(ctx.rule_result_finalization_complete)

    def test_complete_manifest_without_nsc_rejects_same_rule_finding(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(path="AndroidManifest.xml", package="example.app")
        self.assertFalse(report.manifest.network_security_config)
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        self.assertEqual(ctx.source_health.source_state("manifest"), SourceState.COMPLETE)
        ctx.report.findings.append(make_finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS"))

        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(ctx)

        self.assertEqual(ctx.report.check_results, [])
        self.assertFalse(ctx.rule_result_finalization_complete)

    def test_final_consistency_detects_later_finding_mutation(self) -> None:
        ctx = self._complete_no_reference_context()
        finalize_migrated_rule_results(ctx)
        ctx.report.findings.append(make_finding("V6-DEPRECATED-PERMISSIONS"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(ctx)


class MigratedRuleContractTests(unittest.TestCase):
    def test_deprecated_permission_actual_rule_positive_is_review(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(
            path="AndroidManifest.xml", package="example.app",
            permissions=["android.permission.GET_TASKS"],
        )
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        with redirect_stdout(io.StringIO()):
            run_v6_platform_rules(ctx)
        finding = next(item for item in report.findings if item.rule_id == "V6-DEPRECATED-PERMISSIONS")
        self.assertEqual((finding.severity, finding.confidence, finding.status), ("Medium", "High", "Risky"))
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-DEPRECATED-PERMISSIONS"]
        self.assertEqual((result.outcome, result.finding_count), (CheckOutcome.REVIEW, 1))
        self.assertEqual(result.confidence, "High")

    def test_deprecated_permission_complete_negative_is_pass(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(path="AndroidManifest.xml", package="example.app")
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        run_migrated_rule_groups(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-DEPRECATED-PERMISSIONS"]
        self.assertEqual((result.outcome, result.confidence), (CheckOutcome.PASS, "High"))
        self.assertEqual(result.reason_code, "complete-source-safe-condition")

    def test_deprecated_permission_absent_manifest_source_is_unknown(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(
            path="AndroidManifest.xml", package="example.app", permissions=[],
        )
        ctx = make_context(report)
        self.assertIsNone(ctx.source_health.source_state("manifest"))
        with redirect_stdout(io.StringIO()):
            run_v6_platform_rules(ctx)

        self.assertFalse(
            any(item.rule_id == "V6-DEPRECATED-PERMISSIONS" for item in report.findings)
        )
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-DEPRECATED-PERMISSIONS"]
        self.assertEqual(result.outcome, CheckOutcome.UNKNOWN)
        self.assertEqual(result.confidence, "High")
        self.assertEqual(result.reason_code, "required-source-unavailable")
        self.assertEqual(result.required_sources, ("manifest",))
        self.assertNotIn("manifest", result.available_sources)

    def test_deprecated_permission_error_and_unavailable_states(self) -> None:
        for state, expected in (
            (SourceState.ERROR, CheckOutcome.ERROR),
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN),
            (SourceState.MISSING, CheckOutcome.UNKNOWN),
        ):
            with self.subTest(state=state):
                report = make_report()
                report.manifest = ManifestModel(path="AndroidManifest.xml", package="example.app")
                ctx = make_context(report)
                record_source(ctx, "manifest", state)
                run_migrated_rule_groups(ctx)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V6-DEPRECATED-PERMISSIONS"]
                self.assertEqual((result.outcome, result.confidence), (expected, "High"))
                self.assertNotIn("manifest", result.available_sources)

    def test_debuggable_true_false_none_and_degraded_states(self) -> None:
        cases = (
            (True, SourceState.COMPLETE, CheckOutcome.FAIL, "finding-present"),
            (False, SourceState.COMPLETE, CheckOutcome.PASS, "complete-source-safe-condition"),
            (None, SourceState.COMPLETE, CheckOutcome.UNKNOWN, "manifest-value-unspecified"),
            (None, SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (None, SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
        )
        for value, state, expected, reason in cases:
            with self.subTest(value=value, state=state):
                report = make_report()
                report.manifest = ManifestModel(
                    path="AndroidManifest.xml", package="example.app", debuggable=value,
                )
                ctx = make_context(report)
                record_source(ctx, "manifest", state)
                with redirect_stdout(io.StringIO()):
                    run_v7_code_quality_rules(ctx)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V7-DEBUGGABLE"]
                self.assertEqual((result.outcome, result.reason_code), (expected, reason))
                self.assertEqual(result.confidence, "High")
                if value is True:
                    finding = next(item for item in report.findings if item.rule_id == "V7-DEBUGGABLE")
                    self.assertEqual((finding.severity, finding.confidence, finding.status), ("High", "High", "Enabled"))

    def test_test_only_true_false_none_and_degraded_states(self) -> None:
        cases = (
            (True, SourceState.COMPLETE, CheckOutcome.FAIL, "finding-present"),
            (False, SourceState.COMPLETE, CheckOutcome.PASS, "complete-source-safe-condition"),
            (None, SourceState.COMPLETE, CheckOutcome.UNKNOWN, "manifest-value-unspecified"),
            (None, SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (None, SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
        )
        for value, state, expected, reason in cases:
            with self.subTest(value=value, state=state):
                report = make_report()
                report.manifest = ManifestModel(
                    path="AndroidManifest.xml", package="example.app", test_only=value,
                )
                ctx = make_context(report)
                record_source(ctx, "manifest", state)
                with redirect_stdout(io.StringIO()):
                    run_v7_code_quality_rules(ctx)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V7-TEST-ONLY"]
                self.assertEqual((result.outcome, result.reason_code), (expected, reason))
                self.assertEqual(result.confidence, "High")
                if value is True:
                    finding = next(item for item in report.findings if item.rule_id == "V7-TEST-ONLY")
                    self.assertEqual((finding.severity, finding.confidence, finding.status), ("Medium", "High", "Enabled"))

    def test_scoped_cleartext_not_applicable_needs_only_manifest(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(path="AndroidManifest.xml", package="example.app")
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        with redirect_stdout(io.StringIO()):
            run_v5_network_rules(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"]
        self.assertEqual(result.outcome, CheckOutcome.NOT_APPLICABLE)
        self.assertEqual(result.required_sources, ("manifest",))
        self.assertEqual(result.available_sources, ("manifest",))

    def test_scoped_cleartext_actual_positive_stays_review_when_nsc_partial(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(
            path="AndroidManifest.xml", package="example.app", network_security_config="nsc",
        )
        report.network_security = NetworkSecurityModel(
            path="res/xml/nsc.xml", exists=True, cleartext_domains=["example.test"],
        )
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.PARTIAL)
        with redirect_stdout(io.StringIO()):
            run_v5_network_rules(ctx)
        self.assertTrue(any(item.rule_id == "V5-CLEARTEXT-DOMAIN-EXCEPTIONS" for item in report.findings))
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"]
        self.assertEqual((result.outcome, result.finding_count), (CheckOutcome.REVIEW, 1))
        self.assertEqual(result.available_sources, ("manifest",))
        self.assertIn("network_security_config", " ".join(result.coverage_notes))

    def test_scoped_cleartext_reference_no_hit_and_source_precedence(self) -> None:
        cases = (
            (SourceState.COMPLETE, CheckOutcome.UNKNOWN, "semantic-negative-not-provable", "Medium"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete", "High"),
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete", "High"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete", "High"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error", "High"),
        )
        for state, outcome, reason, confidence in cases:
            with self.subTest(state=state):
                report = make_report()
                report.manifest = ManifestModel(
                    path="AndroidManifest.xml", package="example.app", network_security_config="nsc",
                )
                ctx = make_context(report)
                record_source(ctx, "manifest", SourceState.COMPLETE)
                record_source(ctx, "network_security_config", state)
                with redirect_stdout(io.StringIO()):
                    run_v5_network_rules(ctx)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"]
                self.assertEqual(
                    (result.outcome, result.reason_code, result.confidence),
                    (outcome, reason, confidence),
                )
                if state is not SourceState.COMPLETE:
                    self.assertNotIn("network_security_config", result.available_sources)

    def test_absent_required_network_source_is_unknown_and_not_available(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(
            path="AndroidManifest.xml", package="example.app", network_security_config="nsc",
        )
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        with redirect_stdout(io.StringIO()):
            run_v5_network_rules(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code),
            (CheckOutcome.UNKNOWN, "High", "required-source-unavailable"),
        )
        self.assertEqual(result.available_sources, ("manifest",))

    def test_scoped_cleartext_manifest_error_is_error_and_false_applicability_finding_fails(self) -> None:
        report = make_report()
        report.manifest = ManifestModel(network_security_config="nsc")
        ctx = make_context(report)
        record_source(ctx, "manifest", SourceState.ERROR)
        record_source(ctx, "network_security_config", SourceState.COMPLETE)
        finalize_migrated_rule_results(ctx)
        self.assertEqual(
            results_by_id(ctx)["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"].outcome,
            CheckOutcome.ERROR,
        )
