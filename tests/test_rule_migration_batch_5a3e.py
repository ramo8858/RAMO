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
    Evidence,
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
from ramo.rules.v6_platform import run_v6_platform_rules


NEW_RULE_IDS = (
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
    "V6-RAW-SQL-CONCAT",
    "V6-OS-COMMAND-EXEC",
    "V6-WEBVIEW-JS-INTERFACE",
    "V6-WEBVIEW-FILE-ACCESS",
    "V6-WEBVIEW-DEBUGGING",
)

EXPECTED_SOURCES = {
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION": ("manifest",),
    "V6-RAW-SQL-CONCAT": ("jadx_source",),
    "V6-OS-COMMAND-EXEC": ("jadx_source", "apktool_tree"),
    "V6-WEBVIEW-JS-INTERFACE": ("jadx_source",),
    "V6-WEBVIEW-FILE-ACCESS": ("jadx_source",),
    "V6-WEBVIEW-DEBUGGING": ("jadx_source",),
}

UNMIGRATED_RULE_IDS = (
    "V2-ALLOW-BACKUP",
    "V5-CLEARTEXT-TRAFFIC",
    "V5-USER-ADDED-TRUST-ANCHORS",
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
    "V6-CUSTOM-URL-SCHEMES",
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ROOT-DETECTION",
    "V8-ANTI-DEBUG",
    "V8-INTEGRITY-CHECKS",
    "V8-EMULATOR-DETECTION",
    "V8-SAFETYNET-LEGACY",
)


def make_context(
    layout: DecompiledLayout | None = None,
    *,
    manifest: ManifestModel | None = None,
    max_evidence: int = 20,
) -> AnalysisContext:
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=manifest or ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
        ),
    )
    return AnalysisContext(
        report,
        layout or DecompiledLayout(),
        Output(enable_color=False),
        max_evidence=max_evidence,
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
    """Narrow fixture used only for atomicity and late-mutation checks."""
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


class MigrationSetAndSourceTests(unittest.TestCase):
    def test_exact_thirty_two_migrated_ids_and_eleven_unmigrated_ids(self) -> None:
        registry_ids = tuple(entry.rule_id for entry in RULE_REGISTRY)
        expected_migrated = tuple(
            rule_id for rule_id in registry_ids if rule_id not in UNMIGRATED_RULE_IDS
        )
        self.assertEqual(MIGRATED_RULE_IDS, expected_migrated)
        self.assertEqual(len(MIGRATED_RULE_IDS), 32)
        self.assertEqual(
            tuple(rule_id for rule_id in registry_ids if rule_id not in MIGRATED_RULE_IDS),
            UNMIGRATED_RULE_IDS,
        )
        self.assertNotIn("V6-CUSTOM-URL-SCHEMES", CONTRACTS_BY_RULE_ID)

        ctx = make_context()
        record_complete_sources(ctx)
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), MIGRATED_RULE_IDS)
        self.assertEqual(len(results), 32)
        self.assertFalse({result.rule_id for result in results} & set(UNMIGRATED_RULE_IDS))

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
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)
        ctx.report.findings.append(synthetic_finding("V6-WEBVIEW-DEBUGGING"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(ctx)

    def test_new_contracts_have_exact_sources_and_review_outcomes(self) -> None:
        self.assertEqual(
            {
                rule_id: CONTRACTS_BY_RULE_ID[rule_id].required_sources
                for rule_id in NEW_RULE_IDS
            },
            EXPECTED_SOURCES,
        )
        self.assertTrue(
            all(
                CONTRACTS_BY_RULE_ID[rule_id].positive_outcome is CheckOutcome.REVIEW
                for rule_id in NEW_RULE_IDS
            )
        )

    def test_complete_sources_are_available_and_zero_hits_are_unknown_medium(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id, required_sources in EXPECTED_SOURCES.items():
            with self.subTest(rule_id=rule_id):
                result = results[rule_id]
                self.assertEqual(result.required_sources, required_sources)
                self.assertEqual(result.available_sources, required_sources)
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (
                        CheckOutcome.UNKNOWN,
                        "Medium",
                        "semantic-negative-not-provable",
                    ),
                )
                self.assertIsNot(result.outcome, CheckOutcome.PASS)

    def test_degraded_and_absent_sources_are_not_available(self) -> None:
        cases = (
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, expected_outcome, expected_reason in cases:
            with self.subTest(state=state):
                ctx = make_context()
                if state is not None:
                    record_source(ctx, "jadx_source", state)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V6-WEBVIEW-DEBUGGING"]
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (expected_outcome, "High", expected_reason),
                )
                self.assertNotIn("jadx_source", result.available_sources)
                state_label = state.value if state is not None else "UNAVAILABLE"
                self.assertEqual(
                    result.coverage_notes,
                    (f"Required source jadx_source is {state_label}.",),
                )


class ActualV6RuleTests(unittest.TestCase):
    def _java_context(
        self,
        source: str,
        *,
        max_evidence: int = 20,
    ) -> tuple[tempfile.TemporaryDirectory[str], AnalysisContext, Path]:
        temp_dir = tempfile.TemporaryDirectory()
        source_path = (
            Path(temp_dir.name)
            / "sources"
            / "com"
            / "acme"
            / "prod"
            / "Probe.java"
        )
        source_path.parent.mkdir(parents=True)
        source_path.write_text(source, encoding="utf-8")
        ctx = make_context(
            DecompiledLayout(java_files=[str(source_path)]),
            max_evidence=max_evidence,
        )
        return temp_dir, ctx, source_path

    def _run_v6(self, ctx: AnalysisContext) -> None:
        with redirect_stdout(io.StringIO()):
            run_v6_platform_rules(ctx)

    def _assert_java_positive(self, source: str, rule_id: str) -> Finding:
        temp_dir, ctx, _ = self._java_context(source)
        try:
            record_complete_sources(ctx)
            self._run_v6(ctx)
            findings = [item for item in ctx.report.findings if item.rule_id == rule_id]
            self.assertEqual(len(findings), 1)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)[rule_id]
            self.assertEqual(
                (result.outcome, result.reason_code, result.finding_count),
                (CheckOutcome.REVIEW, "finding-present", 1),
            )
            self.assertEqual(result.confidence, findings[0].confidence)
            return findings[0]
        finally:
            temp_dir.cleanup()

    def test_actual_exported_component_positive_is_review(self) -> None:
        manifest = ManifestModel(
            path="AndroidManifest.xml",
            package="com.acme.prod",
            components=[
                ManifestComponent(
                    kind="activity",
                    name="com.acme.prod.DeepLinkActivity",
                    exported=True,
                    effective_exported=True,
                    permission="",
                    intent_filters=1,
                    browsable=True,
                )
            ],
        )
        ctx = make_context(manifest=manifest)
        record_complete_sources(ctx)
        self._run_v6(ctx)
        self.assertEqual(
            [item.rule_id for item in ctx.report.findings],
            ["V6-EXPORTED-COMPONENTS-NO-PERMISSION"],
        )
        finalize_migrated_rule_results(ctx)
        self.assertIs(
            results_by_id(ctx)["V6-EXPORTED-COMPONENTS-NO-PERMISSION"].outcome,
            CheckOutcome.REVIEW,
        )

    def test_actual_non_sql_v6_positives_are_review(self) -> None:
        cases = (
            (
                "class Probe { void check() { Runtime.getRuntime().exec(\"id\"); } }",
                "V6-OS-COMMAND-EXEC",
            ),
            (
                "class Probe { void configure() { settings.setAllowFileAccess(true); } }",
                "V6-WEBVIEW-FILE-ACCESS",
            ),
            (
                "class Probe { void configure() { WebView.setWebContentsDebuggingEnabled(true); } }",
                "V6-WEBVIEW-DEBUGGING",
            ),
        )
        for source, rule_id in cases:
            with self.subTest(rule_id=rule_id):
                self._assert_java_positive(source, rule_id)

    def test_actual_os_exec_positive_survives_degraded_apktool(self) -> None:
        temp_dir, ctx, _ = self._java_context(
            "class Probe { void check() { Runtime.getRuntime().exec(\"id\"); } }"
        )
        try:
            record_source(ctx, "jadx_source", SourceState.COMPLETE)
            record_source(ctx, "apktool_tree", SourceState.PARTIAL)
            self._run_v6(ctx)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)["V6-OS-COMMAND-EXEC"]
            self.assertEqual(
                (result.outcome, result.available_sources, result.coverage_notes),
                (
                    CheckOutcome.REVIEW,
                    ("jadx_source",),
                    ("Required source apktool_tree is PARTIAL.",),
                ),
            )
        finally:
            temp_dir.cleanup()

    def test_raw_sql_suspicious_case_is_review_not_confirmed(self) -> None:
        source = (
            "class Probe {\n"
            "  void lookup() {\n"
            "    String input = intent.getStringExtra(\"name\");\n"
            "    db.rawQuery(\"SELECT * FROM users WHERE name='\" + input + \"'\", null);\n"
            "  }\n"
            "}\n"
        )
        temp_dir, ctx, source_path = self._java_context(source)
        try:
            detector_hits = find_raw_sql_concat_hits([str(source_path)])
            self.assertEqual(len(detector_hits), 1)
            record_complete_sources(ctx)
            self._run_v6(ctx)
            finding = next(
                item for item in ctx.report.findings if item.rule_id == "V6-RAW-SQL-CONCAT"
            )
            self.assertNotEqual(finding.status, "Confirmed")
            self.assertEqual(finding.evidence_groups, {"sql_sink": 1})
            self.assertEqual(len(finding.evidences), 1)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)["V6-RAW-SQL-CONCAT"]
            self.assertEqual(
                (result.outcome, result.reason_code, result.finding_count),
                (CheckOutcome.REVIEW, "finding-present", 1),
            )
        finally:
            temp_dir.cleanup()

    def test_raw_sql_safe_and_incomplete_correlations_do_not_trigger(self) -> None:
        cases = (
            (
                "class Probe {\n"
                "  void lookup() {\n"
                "    String input = intent.getStringExtra(\"name\");\n"
                "    String[] selectionArgs = new String[] { input };\n"
                "    db.rawQuery(\"SELECT * FROM users WHERE name=?\", selectionArgs);\n"
                "  }\n"
                "}\n"
            ),
            (
                "class Probe {\n"
                "  void lookup() {\n"
                "    String value = getValue();\n"
                "    db.rawQuery(\"SELECT * FROM users WHERE name='\" + value + \"'\", null);\n"
                "  }\n"
                "}\n"
            ),
            (
                "class Probe {\n"
                "  void collect() { String input = intent.getStringExtra(\"name\"); }\n"
                "  void lookup() {\n"
                "    String value = getValue();\n"
                "    db.rawQuery(\"SELECT * FROM users WHERE name='\" + value + \"'\", null);\n"
                "  }\n"
                "}\n"
            ),
        )
        for source in cases:
            with self.subTest(source=source.splitlines()[1]):
                temp_dir, ctx, source_path = self._java_context(source)
                try:
                    self.assertEqual(find_raw_sql_concat_hits([str(source_path)]), [])
                    record_source(ctx, "jadx_source", SourceState.COMPLETE)
                    self._run_v6(ctx)
                    self.assertFalse(
                        any(
                            item.rule_id == "V6-RAW-SQL-CONCAT"
                            for item in ctx.report.findings
                        )
                    )
                    finalize_migrated_rule_results(ctx)
                    result = results_by_id(ctx)["V6-RAW-SQL-CONCAT"]
                    self.assertEqual(
                        (result.outcome, result.confidence),
                        (CheckOutcome.UNKNOWN, "Medium"),
                    )
                finally:
                    temp_dir.cleanup()

    def test_webview_same_receiver_positive_is_review_only(self) -> None:
        source = (
            "class Probe {\n"
            "  void configure() {\n"
            "    webView.getSettings().setJavaScriptEnabled(true);\n"
            "    webView.addJavascriptInterface(bridge, \"bridge\");\n"
            "  }\n"
            "}\n"
        )
        temp_dir, ctx, source_path = self._java_context(source)
        try:
            hits = find_webview_js_interface_hits([str(source_path)])
            self.assertEqual({item.group for item in hits}, {"js_enabled", "interface_added"})
            record_complete_sources(ctx)
            self._run_v6(ctx)
            finding = next(
                item
                for item in ctx.report.findings
                if item.rule_id == "V6-WEBVIEW-JS-INTERFACE"
            )
            self.assertNotEqual(finding.status, "Confirmed")
            finalize_migrated_rule_results(ctx)
            self.assertIs(
                results_by_id(ctx)["V6-WEBVIEW-JS-INTERFACE"].outcome,
                CheckOutcome.REVIEW,
            )
        finally:
            temp_dir.cleanup()

    def test_webview_different_receiver_and_unrelated_annotation_are_negative(self) -> None:
        cases = (
            (
                "class Probe { void configure() { first.getSettings().setJavaScriptEnabled(true); "
                "second.addJavascriptInterface(bridge, \"bridge\"); } }"
            ),
            (
                "class Probe {\n"
                "  @JavascriptInterface void unrelated() { }\n"
                "  void configure() {\n"
                "    first.getSettings().setJavaScriptEnabled(true);\n"
                "    second.addJavascriptInterface(bridge, \"bridge\");\n"
                "  }\n"
                "}\n"
            ),
        )
        for source in cases:
            with self.subTest(annotation="@JavascriptInterface" in source):
                temp_dir, ctx, source_path = self._java_context(source)
                try:
                    self.assertEqual(find_webview_js_interface_hits([str(source_path)]), [])
                    record_source(ctx, "jadx_source", SourceState.COMPLETE)
                    self._run_v6(ctx)
                    self.assertFalse(
                        any(
                            item.rule_id == "V6-WEBVIEW-JS-INTERFACE"
                            for item in ctx.report.findings
                        )
                    )
                    finalize_migrated_rule_results(ctx)
                    result = results_by_id(ctx)["V6-WEBVIEW-JS-INTERFACE"]
                    self.assertEqual(
                        (result.outcome, result.confidence),
                        (CheckOutcome.UNKNOWN, "Medium"),
                    )
                finally:
                    temp_dir.cleanup()

    def test_webview_remote_evidence_requires_same_receiver_correlation(self) -> None:
        positive = (
            "class Probe {\n"
            "  void configure() {\n"
            "    webView.getSettings().setJavaScriptEnabled(true);\n"
            "    webView.addJavascriptInterface(bridge, \"bridge\");\n"
            "    webView.loadUrl(\"https://remote.acme.invalid/page\");\n"
            "  }\n"
            "}\n"
        )
        temp_dir, ctx, source_path = self._java_context(positive)
        try:
            hits = find_webview_js_interface_hits([str(source_path)])
            self.assertEqual(
                {item.group for item in hits},
                {"js_enabled", "interface_added", "remote_loader"},
            )
            record_complete_sources(ctx)
            self._run_v6(ctx)
            finding = next(
                item
                for item in ctx.report.findings
                if item.rule_id == "V6-WEBVIEW-JS-INTERFACE"
            )
            self.assertEqual(finding.evidence_groups["remote_loader"], 1)
            self.assertNotEqual(finding.status, "Confirmed")
            finalize_migrated_rule_results(ctx)
            self.assertIs(
                results_by_id(ctx)["V6-WEBVIEW-JS-INTERFACE"].outcome,
                CheckOutcome.REVIEW,
            )
        finally:
            temp_dir.cleanup()

        mismatch = (
            "class Probe { void configure() { "
            "first.getSettings().setJavaScriptEnabled(true); "
            "second.addJavascriptInterface(bridge, \"bridge\"); "
            "second.loadUrl(\"https://remote.acme.invalid/page\"); } }"
        )
        temp_dir, _, source_path = self._java_context(mismatch)
        try:
            self.assertEqual(find_webview_js_interface_hits([str(source_path)]), [])
        finally:
            temp_dir.cleanup()

        unrelated_loader = (
            "class Probe { void configure() { "
            "webView.getSettings().setJavaScriptEnabled(true); "
            "webView.addJavascriptInterface(bridge, \"bridge\"); "
            "otherView.loadUrl(\"https://remote.acme.invalid/page\"); } }"
        )
        temp_dir, _, source_path = self._java_context(unrelated_loader)
        try:
            hits = find_webview_js_interface_hits([str(source_path)])
            self.assertEqual(
                {item.group for item in hits},
                {"js_enabled", "interface_added"},
            )
        finally:
            temp_dir.cleanup()

    def test_webview_same_line_group_identity_preserves_deduped_bounded_storage(self) -> None:
        source = (
            "class Probe { void configure() { "
            "webView.getSettings().setJavaScriptEnabled(true); "
            "webView.addJavascriptInterface(bridge, \"bridge\"); } }"
        )
        temp_dir, ctx, source_path = self._java_context(source, max_evidence=1)
        try:
            hits = find_webview_js_interface_hits([str(source_path)])
            self.assertEqual(len(hits), 2)
            self.assertEqual({item.group for item in hits}, {"js_enabled", "interface_added"})
            self.assertEqual(len({(item.path, item.line_no, item.snippet) for item in hits}), 1)
            record_complete_sources(ctx)
            self._run_v6(ctx)
            finding = next(
                item
                for item in ctx.report.findings
                if item.rule_id == "V6-WEBVIEW-JS-INTERFACE"
            )
            self.assertEqual(
                finding.evidence_groups,
                {"js_enabled": 1, "interface_added": 1},
            )
            self.assertEqual(len(finding.evidences), 1)
            self.assertLessEqual(len(finding.evidences), ctx.max_evidence)
        finally:
            temp_dir.cleanup()

    def test_webview_suppressor_evidence_does_not_reappear(self) -> None:
        ctx = make_context(max_evidence=1)
        suppressed = Evidence(
            path="sources/com/acme/prod/test/Probe.java",
            line_no=1,
            snippet="webView.getSettings().setJavaScriptEnabled(true);",
            source_type="java",
            group="js_enabled",
        )
        with redirect_stdout(io.StringIO()):
            finding = ctx.add_finding(
                rule_id="V6-WEBVIEW-JS-INTERFACE",
                category="V6",
                title="Synthetic profile-boundary fixture",
                description="Tests suppression before selected-evidence storage.",
                severity="Medium",
                confidence="Medium",
                status="Observed",
                recommendation="Review.",
                references=[],
                evidences=[suppressed],
                evidences_by_group={
                    "js_enabled": [suppressed],
                    "interface_added": [suppressed],
                },
            )
        self.assertIsNone(finding)
        self.assertEqual(ctx.report.findings, [])


class PriorBatchRegressionTests(unittest.TestCase):
    def test_representative_prior_results_remain_stable(self) -> None:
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

    def test_hostname_verifier_cross_file_fallback_is_order_independent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "First.java"
            second = Path(temp_dir) / "Second.java"
            first.write_text(
                "class First implements HostnameVerifier { "
                "public boolean verify(String host, SSLSession session) { return true; } }",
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
            self.assertEqual({Path(item.path).name for item in forward}, {"First.java", "Second.java"})


if __name__ == "__main__":
    unittest.main()
