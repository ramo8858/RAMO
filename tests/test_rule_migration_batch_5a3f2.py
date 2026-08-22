from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.context import AnalysisContext
from ramo.core.rule_finalization import (
    MIGRATED_RULE_IDS,
    finalize_migrated_rule_results,
    validate_migrated_rule_results,
)
from ramo.models import (
    CheckOutcome,
    CheckResult,
    DecompiledLayout,
    Finding,
    ManifestComponent,
    ManifestModel,
    NetworkSecurityModel,
    ReportModel,
    SourceState,
)
from ramo.output import Output
from ramo.rules.detectors_network import find_permissive_hostname_verifier_hits
from ramo.rules.detectors_platform import (
    find_raw_sql_concat_hits,
    find_webview_js_interface_hits,
)
from ramo.rules.registry import LegacyOutputType, RULE_REGISTRY
from ramo.rules.v5_network import run_v5_network_rules


NEW_RULE_IDS = (
    "V5-CLEARTEXT-TRAFFIC",
    "V5-USER-ADDED-TRUST-ANCHORS",
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
)

UNMIGRATED_RULE_IDS = (
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ROOT-DETECTION",
    "V8-ANTI-DEBUG",
    "V8-INTEGRITY-CHECKS",
    "V8-EMULATOR-DETECTION",
    "V8-SAFETYNET-LEGACY",
)


def make_context(
    *,
    manifest: ManifestModel | None = None,
    network_security: NetworkSecurityModel | None = None,
) -> AnalysisContext:
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=manifest
        or ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
        network_security=network_security or NetworkSecurityModel(),
    )
    return AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))


def record_source(ctx: AnalysisContext, source_id: str, state: SourceState) -> None:
    if state is SourceState.COMPLETE:
        ctx.source_health.record_item(
            source_id,
            state,
            item_key=f"{source_id}-complete",
        )
        return
    ctx.source_health.record_item(
        source_id,
        state,
        item_key=f"{source_id}-{state.value.lower()}",
        reason_codes=("test-source-state",),
    )


def record_complete_sources(ctx: AnalysisContext) -> None:
    for source_id in (
        "manifest",
        "network_security_config",
        "jadx_source",
        "apktool_tree",
        "resource_text",
        "native_strings",
    ):
        record_source(ctx, source_id, SourceState.COMPLETE)


def run_v5(ctx: AnalysisContext) -> None:
    with redirect_stdout(io.StringIO()):
        run_v5_network_rules(ctx)


def results_by_id(ctx: AnalysisContext) -> dict[str, CheckResult]:
    return {result.rule_id: result for result in ctx.report.check_results}


def synthetic_finding(rule_id: str) -> Finding:
    """Narrow fixture for contradiction and late-mutation validation only."""
    return Finding(
        rule_id=rule_id,
        category="V5",
        title="Synthetic finalizer fixture",
        description="Narrow fixture for terminal-finalizer behavior.",
        severity="Medium",
        confidence="Medium",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the fixture.",
        references=[],
    )


class MigrationSetTests(unittest.TestCase):
    def test_exact_thirty_seven_migrated_and_exact_six_note_rules_remaining(
        self,
    ) -> None:
        registry_ids = tuple(entry.rule_id for entry in RULE_REGISTRY)
        expected_migrated = tuple(
            rule_id for rule_id in registry_ids if rule_id not in UNMIGRATED_RULE_IDS
        )
        self.assertEqual(MIGRATED_RULE_IDS, expected_migrated)
        self.assertEqual(len(MIGRATED_RULE_IDS), 37)
        remaining = tuple(
            entry for entry in RULE_REGISTRY if entry.rule_id not in MIGRATED_RULE_IDS
        )
        self.assertEqual(tuple(entry.rule_id for entry in remaining), UNMIGRATED_RULE_IDS)
        self.assertEqual(len(remaining), 6)
        self.assertTrue(
            all(entry.legacy_output_type is LegacyOutputType.NOTE for entry in remaining)
        )

        ctx = make_context()
        record_complete_sources(ctx)
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), MIGRATED_RULE_IDS)
        self.assertEqual(len(results), 37)

    def test_finalization_is_terminal_atomic_and_detects_late_findings(self) -> None:
        atomic_ctx = make_context()
        record_source(atomic_ctx, "manifest", SourceState.COMPLETE)
        atomic_ctx.report.findings.append(
            synthetic_finding("V5-USER-ADDED-TRUST-ANCHORS-SCOPED")
        )
        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(atomic_ctx)
        self.assertEqual(atomic_ctx.report.check_results, [])
        self.assertFalse(atomic_ctx.rule_result_finalization_complete)

        ctx = make_context()
        finalize_migrated_rule_results(ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)
        ctx.report.findings.append(synthetic_finding("V5-CLEARTEXT-TRAFFIC"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(ctx)


class ConditionalSourceTests(unittest.TestCase):
    def test_no_reference_contracts_use_only_complete_manifest(self) -> None:
        ctx = make_context()
        record_source(ctx, "manifest", SourceState.COMPLETE)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id in NEW_RULE_IDS:
            with self.subTest(rule_id=rule_id):
                self.assertEqual(results[rule_id].required_sources, ("manifest",))
                self.assertEqual(results[rule_id].available_sources, ("manifest",))
        self.assertEqual(
            (
                results["V5-CLEARTEXT-TRAFFIC"].outcome,
                results["V5-CLEARTEXT-TRAFFIC"].confidence,
                results["V5-CLEARTEXT-TRAFFIC"].reason_code,
            ),
            (
                CheckOutcome.UNKNOWN,
                "Medium",
                "semantic-negative-not-provable",
            ),
        )
        self.assertEqual(
            (
                results["V5-USER-ADDED-TRUST-ANCHORS"].outcome,
                results["V5-USER-ADDED-TRUST-ANCHORS"].confidence,
                results["V5-USER-ADDED-TRUST-ANCHORS"].reason_code,
            ),
            (
                CheckOutcome.UNKNOWN,
                "Medium",
                "semantic-negative-not-provable",
            ),
        )
        scoped = results["V5-USER-ADDED-TRUST-ANCHORS-SCOPED"]
        self.assertEqual(
            (scoped.outcome, scoped.confidence, scoped.reason_code),
            (
                CheckOutcome.NOT_APPLICABLE,
                "Medium",
                "network-config-not-referenced",
            ),
        )

    def test_referenced_contracts_require_both_complete_sources(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            network_security_config="network_security_config",
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.COMPLETE)
        finalize_migrated_rule_results(ctx)
        for rule_id in NEW_RULE_IDS:
            with self.subTest(rule_id=rule_id):
                result = results_by_id(ctx)[rule_id]
                self.assertEqual(
                    result.required_sources,
                    ("manifest", "network_security_config"),
                )
                self.assertEqual(
                    result.available_sources,
                    ("manifest", "network_security_config"),
                )
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (
                        CheckOutcome.UNKNOWN,
                        "Medium",
                        "semantic-negative-not-provable",
                    ),
                )
                self.assertIsNot(result.outcome, CheckOutcome.PASS)

    def test_referenced_nsc_degradation_uses_standard_precedence(self) -> None:
        cases = (
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, expected_outcome, expected_reason in cases:
            with self.subTest(state=state):
                manifest = ManifestModel(
                    path="AndroidManifest.xml",
                    package="com.acme.prod",
                    network_security_config="network_security_config",
                )
                ctx = make_context(manifest=manifest)
                record_source(ctx, "manifest", SourceState.COMPLETE)
                if state is not None:
                    record_source(ctx, "network_security_config", state)
                finalize_migrated_rule_results(ctx)
                for rule_id in NEW_RULE_IDS:
                    result = results_by_id(ctx)[rule_id]
                    self.assertEqual(
                        (result.outcome, result.confidence, result.reason_code),
                        (expected_outcome, "High", expected_reason),
                    )
                    self.assertEqual(result.available_sources, ("manifest",))
                    self.assertIsNot(result.outcome, CheckOutcome.NOT_APPLICABLE)

    def test_degraded_manifest_never_implies_no_reference(self) -> None:
        cases = (
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, expected_outcome, expected_reason in cases:
            with self.subTest(state=state):
                ctx = make_context()
                if state is not None:
                    record_source(ctx, "manifest", state)
                record_source(ctx, "network_security_config", SourceState.COMPLETE)
                finalize_migrated_rule_results(ctx)
                scoped = results_by_id(ctx)[
                    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED"
                ]
                self.assertEqual(
                    (scoped.outcome, scoped.confidence, scoped.reason_code),
                    (expected_outcome, "High", expected_reason),
                )
                self.assertEqual(
                    scoped.required_sources,
                    ("manifest", "network_security_config"),
                )
                self.assertEqual(
                    scoped.available_sources,
                    ("network_security_config",),
                )
                self.assertIsNot(scoped.outcome, CheckOutcome.NOT_APPLICABLE)


class ActualV5RuleTests(unittest.TestCase):
    def test_actual_manifest_cleartext_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            uses_cleartext_traffic=True,
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        run_v5(ctx)
        findings = [
            finding
            for finding in ctx.report.findings
            if finding.rule_id == "V5-CLEARTEXT-TRAFFIC"
        ]
        self.assertEqual(len(findings), 1)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-CLEARTEXT-TRAFFIC"]
        self.assertEqual(
            (
                result.outcome,
                result.confidence,
                result.reason_code,
                result.required_sources,
                result.finding_count,
            ),
            (
                CheckOutcome.REVIEW,
                findings[0].confidence,
                "finding-present",
                ("manifest",),
                1,
            ),
        )

    def test_actual_nsc_cleartext_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            network_security_config="network_security_config",
        )
        network = NetworkSecurityModel(
            path="res/xml/network_security_config.xml",
            exists=True,
            referenced_in_manifest=True,
            base_cleartext_permitted=True,
        )
        ctx = make_context(manifest=manifest, network_security=network)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.COMPLETE)
        run_v5(ctx)
        self.assertTrue(
            any(
                finding.rule_id == "V5-CLEARTEXT-TRAFFIC"
                for finding in ctx.report.findings
            )
        )
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-CLEARTEXT-TRAFFIC"]
        self.assertEqual(
            (result.outcome, result.reason_code, result.finding_count),
            (CheckOutcome.REVIEW, "finding-present", 1),
        )

    def test_actual_app_wide_user_anchor_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            network_security_config="network_security_config",
        )
        network = NetworkSecurityModel(
            path="res/xml/network_security_config.xml",
            exists=True,
            referenced_in_manifest=True,
            base_trusts_user_certificates=True,
        )
        ctx = make_context(manifest=manifest, network_security=network)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.COMPLETE)
        run_v5(ctx)
        findings = [
            finding
            for finding in ctx.report.findings
            if finding.rule_id == "V5-USER-ADDED-TRUST-ANCHORS"
        ]
        self.assertEqual(len(findings), 1)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-USER-ADDED-TRUST-ANCHORS"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code),
            (CheckOutcome.REVIEW, findings[0].confidence, "finding-present"),
        )

    def test_actual_scoped_user_anchor_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            network_security_config="network_security_config",
        )
        network = NetworkSecurityModel(
            path="res/xml/network_security_config.xml",
            exists=True,
            referenced_in_manifest=True,
            user_certificate_domains=["example.test"],
        )
        ctx = make_context(manifest=manifest, network_security=network)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.COMPLETE)
        run_v5(ctx)
        findings = [
            finding
            for finding in ctx.report.findings
            if finding.rule_id == "V5-USER-ADDED-TRUST-ANCHORS-SCOPED"
        ]
        self.assertEqual(len(findings), 1)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-USER-ADDED-TRUST-ANCHORS-SCOPED"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code),
            (CheckOutcome.REVIEW, findings[0].confidence, "finding-present"),
        )

    def test_actual_positive_wins_over_partial_nsc_with_symbolic_coverage(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            network_security_config="network_security_config",
        )
        network = NetworkSecurityModel(
            path="res/xml/network_security_config.xml",
            exists=True,
            referenced_in_manifest=True,
            user_certificate_domains=["example.test"],
        )
        ctx = make_context(manifest=manifest, network_security=network)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        record_source(ctx, "network_security_config", SourceState.PARTIAL)
        run_v5(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V5-USER-ADDED-TRUST-ANCHORS-SCOPED"]
        self.assertEqual(
            (
                result.outcome,
                result.available_sources,
                result.coverage_notes,
            ),
            (
                CheckOutcome.REVIEW,
                ("manifest",),
                ("Required source network_security_config is PARTIAL.",),
            ),
        )


class PriorBatchRegressionTests(unittest.TestCase):
    def test_5a3f1_and_representative_5a3b_results_remain_stable(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            allow_backup=False,
        )
        ctx = make_context(manifest=manifest)
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        allow_backup = results["V2-ALLOW-BACKUP"]
        self.assertEqual(
            (allow_backup.outcome, allow_backup.reason_code),
            (CheckOutcome.UNKNOWN, "semantic-negative-not-provable"),
        )
        self.assertIsNot(allow_backup.outcome, CheckOutcome.PASS)
        self.assertEqual(
            (
                results["V6-CUSTOM-URL-SCHEMES"].outcome,
                results["V6-CUSTOM-URL-SCHEMES"].reason_code,
            ),
            (CheckOutcome.NOT_APPLICABLE, "no-custom-scheme-declared"),
        )
        self.assertEqual(
            (
                results["V6-DEPRECATED-PERMISSIONS"].outcome,
                results["V6-DEPRECATED-PERMISSIONS"].reason_code,
            ),
            (CheckOutcome.PASS, "complete-source-safe-condition"),
        )

    def test_custom_scheme_declaration_still_prevents_not_applicable(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            components=[
                ManifestComponent(
                    kind="activity",
                    name="com.acme.prod.InternalLinkActivity",
                    exported=False,
                    effective_exported=False,
                    permission="",
                    intent_filters=1,
                    schemes=["myapp"],
                )
            ],
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        finalize_migrated_rule_results(ctx)
        custom = results_by_id(ctx)["V6-CUSTOM-URL-SCHEMES"]
        self.assertEqual(
            (custom.outcome, custom.reason_code),
            (CheckOutcome.UNKNOWN, "semantic-negative-not-provable"),
        )

    def test_hostname_raw_sql_and_webview_js_corrections_remain_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "First.java"
            second = Path(temp_dir) / "Second.java"
            first.write_text(
                "class First implements HostnameVerifier { "
                "public boolean verify(String host, SSLSession session) { "
                "return true; } }",
                encoding="utf-8",
            )
            second.write_text(
                "class Second { Object verifier = ALLOW_ALL_HOSTNAME_VERIFIER; }",
                encoding="utf-8",
            )
            forward = find_permissive_hostname_verifier_hits([str(first), str(second)])
            reverse = find_permissive_hostname_verifier_hits([str(second), str(first)])
            self.assertEqual(
                {(Path(item.path).name, item.line_no) for item in forward},
                {(Path(item.path).name, item.line_no) for item in reverse},
            )

            sql_path = Path(temp_dir) / "SqlProbe.java"
            sql_path.write_text(
                "class SqlProbe { void lookup() { "
                "String input = intent.getStringExtra(\"name\"); "
                "db.rawQuery(\"SELECT * FROM users WHERE name='\" + input + \"'\", null); "
                "} }",
                encoding="utf-8",
            )
            self.assertEqual(len(find_raw_sql_concat_hits([str(sql_path)])), 1)

            webview_path = Path(temp_dir) / "WebViewProbe.java"
            webview_path.write_text(
                "class WebViewProbe { "
                "@JavascriptInterface void unrelated() { } "
                "void configure() { "
                "first.getSettings().setJavaScriptEnabled(true); "
                "second.addJavascriptInterface(bridge, \"bridge\"); "
                "} }",
                encoding="utf-8",
            )
            self.assertEqual(
                find_webview_js_interface_hits([str(webview_path)]),
                [],
            )


if __name__ == "__main__":
    unittest.main()
