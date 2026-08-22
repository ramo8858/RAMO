from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.context import AnalysisContext
from ramo.core.rule_finalization import (
    CONTRACTS_BY_RULE_ID,
    MIGRATED_RULE_IDS,
    finalize_migrated_rule_results,
    validate_migrated_rule_results,
)
from ramo.models import (
    CheckOutcome,
    DecompiledLayout,
    Finding,
    ManifestComponent,
    ManifestModel,
    ReportModel,
    SourceState,
)
from ramo.output import Output
from ramo.rules.detectors_network import find_permissive_hostname_verifier_hits
from ramo.rules.detectors_platform import (
    find_raw_sql_concat_hits,
    find_webview_js_interface_hits,
)
from ramo.rules.registry import RULE_REGISTRY
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v6_platform import run_v6_platform_rules


NEW_RULE_IDS = (
    "V2-ALLOW-BACKUP",
    "V6-CUSTOM-URL-SCHEMES",
)

UNMIGRATED_RULE_IDS = (
    "V5-CLEARTEXT-TRAFFIC",
    "V5-USER-ADDED-TRUST-ANCHORS",
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ROOT-DETECTION",
    "V8-ANTI-DEBUG",
    "V8-INTEGRITY-CHECKS",
    "V8-EMULATOR-DETECTION",
    "V8-SAFETYNET-LEGACY",
)


def make_context(*, manifest: ManifestModel | None = None) -> AnalysisContext:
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
    )
    return AnalysisContext(
        report,
        DecompiledLayout(),
        Output(enable_color=False),
    )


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


def results_by_id(ctx: AnalysisContext) -> dict[str, object]:
    return {result.rule_id: result for result in ctx.report.check_results}


def synthetic_finding(rule_id: str) -> Finding:
    """Narrow fixture used only for finalizer integrity checks."""
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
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
    def test_exact_thirty_four_migrated_and_exact_nine_remaining_in_registry_order(
        self,
    ) -> None:
        registry_ids = tuple(entry.rule_id for entry in RULE_REGISTRY)
        expected_migrated = tuple(
            rule_id for rule_id in registry_ids if rule_id not in UNMIGRATED_RULE_IDS
        )
        self.assertEqual(MIGRATED_RULE_IDS, expected_migrated)
        self.assertEqual(len(MIGRATED_RULE_IDS), 34)
        self.assertEqual(
            tuple(
                rule_id
                for rule_id in registry_ids
                if rule_id not in MIGRATED_RULE_IDS
            ),
            UNMIGRATED_RULE_IDS,
        )
        self.assertEqual(len(UNMIGRATED_RULE_IDS), 9)

        ctx = make_context()
        record_complete_sources(ctx)
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), MIGRATED_RULE_IDS)
        self.assertEqual(len(results), 34)

    def test_finalization_is_terminal_atomic_and_detects_late_findings(self) -> None:
        atomic_ctx = make_context()
        record_source(atomic_ctx, "manifest", SourceState.COMPLETE)
        atomic_ctx.report.findings.append(
            synthetic_finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS")
        )
        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(atomic_ctx)
        self.assertEqual(atomic_ctx.report.check_results, [])
        self.assertFalse(atomic_ctx.rule_result_finalization_complete)

        ctx = make_context()
        finalize_migrated_rule_results(ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)
        ctx.report.findings.append(synthetic_finding("V2-ALLOW-BACKUP"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(ctx)


class SourceContractTests(unittest.TestCase):
    def test_new_contracts_require_only_manifest_and_complete_is_available(self) -> None:
        self.assertEqual(
            {
                rule_id: CONTRACTS_BY_RULE_ID[rule_id].required_sources
                for rule_id in NEW_RULE_IDS
            },
            {rule_id: ("manifest",) for rule_id in NEW_RULE_IDS},
        )
        ctx = make_context()
        record_source(ctx, "manifest", SourceState.COMPLETE)
        finalize_migrated_rule_results(ctx)
        for rule_id in NEW_RULE_IDS:
            with self.subTest(rule_id=rule_id):
                result = results_by_id(ctx)[rule_id]
                self.assertEqual(result.required_sources, ("manifest",))
                self.assertEqual(result.available_sources, ("manifest",))

    def test_degraded_and_absent_manifest_are_unavailable_for_both_rules(self) -> None:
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
                finalize_migrated_rule_results(ctx)
                for rule_id in NEW_RULE_IDS:
                    result = results_by_id(ctx)[rule_id]
                    self.assertEqual(
                        (result.outcome, result.confidence, result.reason_code),
                        (expected_outcome, "High", expected_reason),
                    )
                    self.assertEqual(result.available_sources, ())
                    self.assertIsNot(result.outcome, CheckOutcome.NOT_APPLICABLE)


class AllowBackupTests(unittest.TestCase):
    def _run_v2(self, ctx: AnalysisContext) -> None:
        with redirect_stdout(io.StringIO()):
            run_v2_storage_rules(ctx)

    def test_actual_allow_backup_true_finding_finalizes_as_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            allow_backup=True,
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        self._run_v2(ctx)
        findings = [
            finding
            for finding in ctx.report.findings
            if finding.rule_id == "V2-ALLOW-BACKUP"
        ]
        self.assertEqual(len(findings), 1)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V2-ALLOW-BACKUP"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code, result.finding_count),
            (CheckOutcome.REVIEW, findings[0].confidence, "finding-present", 1),
        )

    def test_complete_false_and_unspecified_are_unknown_medium_never_pass(self) -> None:
        for allow_backup in (False, None):
            with self.subTest(allow_backup=allow_backup):
                manifest = ManifestModel(
                    path="AndroidManifest.xml",
                    package="com.acme.prod",
                    allow_backup=allow_backup,
                )
                ctx = make_context(manifest=manifest)
                record_source(ctx, "manifest", SourceState.COMPLETE)
                self._run_v2(ctx)
                self.assertFalse(
                    any(
                        finding.rule_id == "V2-ALLOW-BACKUP"
                        for finding in ctx.report.findings
                    )
                )
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V2-ALLOW-BACKUP"]
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (
                        CheckOutcome.UNKNOWN,
                        "Medium",
                        "semantic-negative-not-provable",
                    ),
                )
                self.assertIsNot(result.outcome, CheckOutcome.PASS)
                self.assertIsNot(result.outcome, CheckOutcome.NOT_APPLICABLE)

    def test_actual_positive_wins_over_degraded_manifest_with_coverage_visible(
        self,
    ) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            allow_backup=True,
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.ERROR)
        self._run_v2(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V2-ALLOW-BACKUP"]
        self.assertEqual(
            (
                result.outcome,
                result.confidence,
                result.reason_code,
                result.available_sources,
                result.coverage_notes,
            ),
            (
                CheckOutcome.REVIEW,
                "High",
                "finding-present",
                (),
                ("Required source manifest is ERROR.",),
            ),
        )


class CustomUrlSchemeTests(unittest.TestCase):
    def _run_v6(self, ctx: AnalysisContext) -> None:
        with redirect_stdout(io.StringIO()):
            run_v6_platform_rules(ctx)

    def test_actual_custom_scheme_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            components=[
                ManifestComponent(
                    kind="activity",
                    name="com.acme.prod.DeepLinkActivity",
                    exported=True,
                    effective_exported=True,
                    permission="com.acme.prod.SIGNATURE",
                    intent_filters=1,
                    browsable=True,
                    schemes=["myapp"],
                )
            ],
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        self._run_v6(ctx)
        findings = [
            finding
            for finding in ctx.report.findings
            if finding.rule_id == "V6-CUSTOM-URL-SCHEMES"
        ]
        self.assertEqual(len(findings), 1)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-CUSTOM-URL-SCHEMES"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code, result.finding_count),
            (CheckOutcome.REVIEW, findings[0].confidence, "finding-present", 1),
        )

    def test_complete_no_scheme_and_http_only_are_not_applicable(self) -> None:
        manifests = (
            ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
            ManifestModel(
                path="AndroidManifest.xml",
                package="com.acme.prod",
                components=[
                    ManifestComponent(
                        kind="activity",
                        name="com.acme.prod.WebLinkActivity",
                        exported=False,
                        effective_exported=False,
                        permission="",
                        intent_filters=1,
                        browsable=True,
                        schemes=["http", "HTTPS"],
                    )
                ],
            ),
        )
        for manifest in manifests:
            with self.subTest(schemes=manifest.components[0].schemes if manifest.components else []):
                ctx = make_context(manifest=manifest)
                record_source(ctx, "manifest", SourceState.COMPLETE)
                self._run_v6(ctx)
                self.assertFalse(
                    any(
                        finding.rule_id == "V6-CUSTOM-URL-SCHEMES"
                        for finding in ctx.report.findings
                    )
                )
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V6-CUSTOM-URL-SCHEMES"]
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (
                        CheckOutcome.NOT_APPLICABLE,
                        "Medium",
                        "no-custom-scheme-declared",
                    ),
                )

    def test_declared_custom_scheme_without_finding_is_unknown_not_na_or_pass(
        self,
    ) -> None:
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
                    browsable=True,
                    schemes=["myapp"],
                )
            ],
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.COMPLETE)
        self._run_v6(ctx)
        self.assertFalse(
            any(
                finding.rule_id == "V6-CUSTOM-URL-SCHEMES"
                for finding in ctx.report.findings
            )
        )
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-CUSTOM-URL-SCHEMES"]
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code),
            (
                CheckOutcome.UNKNOWN,
                "Medium",
                "semantic-negative-not-provable",
            ),
        )
        self.assertIsNot(result.outcome, CheckOutcome.NOT_APPLICABLE)
        self.assertIsNot(result.outcome, CheckOutcome.PASS)

    def test_actual_positive_remains_review_with_partial_manifest(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            components=[
                ManifestComponent(
                    kind="activity",
                    name="com.acme.prod.DeepLinkActivity",
                    exported=True,
                    effective_exported=True,
                    permission="com.acme.prod.SIGNATURE",
                    intent_filters=1,
                    browsable=True,
                    schemes=["myapp"],
                )
            ],
        )
        ctx = make_context(manifest=manifest)
        record_source(ctx, "manifest", SourceState.PARTIAL)
        self._run_v6(ctx)
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V6-CUSTOM-URL-SCHEMES"]
        self.assertEqual(
            (
                result.outcome,
                result.reason_code,
                result.available_sources,
                result.coverage_notes,
            ),
            (
                CheckOutcome.REVIEW,
                "finding-present",
                (),
                ("Required source manifest is PARTIAL.",),
            ),
        )


class PriorBatchRegressionTests(unittest.TestCase):
    def test_representative_5a3b_pass_and_5a3c_unknown_remain_stable(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        self.assertEqual(
            (
                results["V6-DEPRECATED-PERMISSIONS"].outcome,
                results["V6-DEPRECATED-PERMISSIONS"].reason_code,
            ),
            (CheckOutcome.PASS, "complete-source-safe-condition"),
        )
        self.assertEqual(
            (
                results["V3-STATIC-IV-NONCE"].outcome,
                results["V3-STATIC-IV-NONCE"].reason_code,
            ),
            (CheckOutcome.UNKNOWN, "semantic-negative-not-provable"),
        )

    def test_hostname_verifier_correction_is_order_independent(self) -> None:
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

    def test_raw_sql_and_webview_js_corrections_remain_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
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
