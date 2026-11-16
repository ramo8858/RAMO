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
    ManifestModel,
    ReportModel,
    SourceState,
)
from ramo.output import Output
from ramo.rules.detectors_network import find_permissive_hostname_verifier_hits
from ramo.rules.registry import RULE_REGISTRY
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules
from ramo.rules.v4_auth import run_v4_auth_rules
from ramo.rules.v5_network import run_v5_network_rules
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules


NEW_RULE_IDS = (
    "V4-THIRD-PARTY-COOKIES",
    "V4-SENSITIVE-COOKIE-MANAGEMENT",
    "V4-WEBVIEW-SAVE-PASSWORD",
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
    "V5-HTTP-URL-LITERALS",
    "V5-WEAK-TLS",
    "V5-TRUSTMANAGER-ACCEPT-ALL",
    "V5-HOSTNAME-VERIFIER-BYPASS",
    "V5-WEBVIEW-SSL-BYPASS",
    "V5-SENSITIVE-ARTIFACTS-IN-APP",
)

EXPECTED_SOURCES = {
    "V4-THIRD-PARTY-COOKIES": ("jadx_source",),
    "V4-SENSITIVE-COOKIE-MANAGEMENT": ("jadx_source",),
    "V4-WEBVIEW-SAVE-PASSWORD": ("jadx_source",),
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION": ("jadx_source",),
    "V5-HTTP-URL-LITERALS": ("jadx_source", "apktool_tree", "resource_text"),
    "V5-WEAK-TLS": ("jadx_source", "apktool_tree"),
    "V5-TRUSTMANAGER-ACCEPT-ALL": ("jadx_source",),
    "V5-HOSTNAME-VERIFIER-BYPASS": ("jadx_source",),
    "V5-WEBVIEW-SSL-BYPASS": ("jadx_source", "apktool_tree"),
    "V5-SENSITIVE-ARTIFACTS-IN-APP": ("apktool_tree",),
}


def make_context(layout: DecompiledLayout | None = None, *, max_evidence: int = 20) -> AnalysisContext:
    report = ReportModel(
        tool_name="RAMO", tool_tagline="Static review", tool_version="test",
        apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
    )
    return AnalysisContext(report, layout or DecompiledLayout(), Output(enable_color=False), max_evidence=max_evidence)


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


def record_complete_sources(ctx: AnalysisContext) -> None:
    for source_id in ("manifest", "jadx_source", "apktool_tree", "resource_text", "native_strings"):
        record_source(ctx, source_id, SourceState.COMPLETE)


def results_by_id(ctx: AnalysisContext) -> dict[str, object]:
    return {result.rule_id: result for result in ctx.report.check_results}


def synthetic_finding(rule_id: str) -> Finding:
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
    def test_current_migrated_ids_follow_registry_order(self) -> None:
        expected = (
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
            *NEW_RULE_IDS[:4],
            "V5-CLEARTEXT-TRAFFIC",
            "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
            *NEW_RULE_IDS[4:-1],
            "V5-USER-ADDED-TRUST-ANCHORS",
            "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
            NEW_RULE_IDS[-1],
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
        )
        self.assertEqual(MIGRATED_RULE_IDS, expected)
        self.assertEqual(set(CONTRACTS_BY_RULE_ID), set(expected))

        ctx = make_context()
        record_complete_sources(ctx)
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), expected)
        self.assertEqual(len(results), 43)
        self.assertFalse(
            set(result.rule_id for result in results)
            & ({entry.rule_id for entry in RULE_REGISTRY} - set(expected))
        )

    def test_finalization_is_terminal_atomic_and_detects_late_mutation(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        ctx.report.findings.append(synthetic_finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS"))
        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(ctx)
        self.assertEqual(ctx.report.check_results, [])
        self.assertFalse(ctx.rule_result_finalization_complete)

        clean_ctx = make_context()
        record_complete_sources(clean_ctx)
        finalize_migrated_rule_results(clean_ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(clean_ctx)
        clean_ctx.report.findings.append(synthetic_finding("V5-WEAK-TLS"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(clean_ctx)


class SourceContractTests(unittest.TestCase):
    def test_each_new_contract_has_exact_required_sources(self) -> None:
        self.assertEqual(
            {rule_id: CONTRACTS_BY_RULE_ID[rule_id].required_sources for rule_id in NEW_RULE_IDS},
            EXPECTED_SOURCES,
        )

    def test_complete_and_degraded_source_availability(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id, required_sources in EXPECTED_SOURCES.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(results[rule_id].available_sources, required_sources)

        cases = (
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, outcome, reason in cases:
            with self.subTest(state=state):
                degraded_ctx = make_context()
                record_source(degraded_ctx, "jadx_source", SourceState.COMPLETE)
                if state is not None:
                    record_source(degraded_ctx, "apktool_tree", state)
                finalize_migrated_rule_results(degraded_ctx)
                result = results_by_id(degraded_ctx)["V5-WEAK-TLS"]
                self.assertEqual((result.outcome, result.confidence, result.reason_code), (outcome, "High", reason))
                self.assertEqual(result.available_sources, ("jadx_source",))
                self.assertEqual(result.coverage_notes, (f"Required source apktool_tree is {(state.value if state else 'UNAVAILABLE')}.",))


class RuleExecutionTests(unittest.TestCase):
    def _java_context(self, source: str) -> tuple[tempfile.TemporaryDirectory[str], AnalysisContext]:
        temp_dir = tempfile.TemporaryDirectory()
        source_path = Path(temp_dir.name) / "src" / "com" / "acme" / "prod" / "Probe.java"
        source_path.parent.mkdir(parents=True)
        source_path.write_text(source, encoding="utf-8")
        return temp_dir, make_context(DecompiledLayout(java_files=[str(source_path)]))

    def _assert_actual_positive(self, source: str, rule_id: str, expected: CheckOutcome, *, runner: str) -> None:
        temp_dir, ctx = self._java_context(source)
        try:
            record_complete_sources(ctx)
            with redirect_stdout(io.StringIO()):
                if runner == "v4":
                    run_v4_auth_rules(ctx)
                else:
                    run_v5_network_rules(ctx)
            findings = [item for item in ctx.report.findings if item.rule_id == rule_id]
            self.assertEqual(len(findings), 1)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)[rule_id]
            self.assertEqual((result.outcome, result.finding_count), (expected, 1))
            self.assertEqual(result.confidence, findings[0].confidence)
        finally:
            temp_dir.cleanup()

    def test_actual_v4_positive_outcomes(self) -> None:
        cases = (
            ("webSettings.setAcceptThirdPartyCookies(webView, true);", "V4-THIRD-PARTY-COOKIES"),
            ("void f() {\nCookieManager.getInstance();\nsetCookie(\"session\", token);\n}", "V4-SENSITIVE-COOKIE-MANAGEMENT"),
            ("webSettings.setSavePassword(true);", "V4-WEBVIEW-SAVE-PASSWORD"),
            ("builder.setInvalidatedByBiometricEnrollment(false);", "V4-BIOMETRIC-ENROLLMENT-INVALIDATION"),
        )
        for source, rule_id in cases:
            with self.subTest(rule_id=rule_id):
                self._assert_actual_positive(source, rule_id, CheckOutcome.REVIEW, runner="v4")

    def test_actual_v5_positive_outcomes(self) -> None:
        cases = (
            ('new URL("http://legacy.acme.invalid");', "V5-HTTP-URL-LITERALS", CheckOutcome.REVIEW),
            ('javax.net.ssl.SSLContext.getInstance("TLSv1");', "V5-WEAK-TLS", CheckOutcome.FAIL),
            (
                "class Trust implements X509TrustManager {\n"
                "void checkServerTrusted(X509Certificate[] chain, String authType) { }\n"
                "}",
                "V5-TRUSTMANAGER-ACCEPT-ALL", CheckOutcome.FAIL,
            ),
            (
                "class Verify implements HostnameVerifier {\n"
                "boolean verify(String host, SSLSession session) { return true; }\n"
                "}",
                "V5-HOSTNAME-VERIFIER-BYPASS", CheckOutcome.FAIL,
            ),
            (
                "void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) { handler.proceed(); }",
                "V5-WEBVIEW-SSL-BYPASS", CheckOutcome.FAIL,
            ),
        )
        for source, rule_id, expected in cases:
            with self.subTest(rule_id=rule_id):
                self._assert_actual_positive(source, rule_id, expected, runner="v5")

    def test_actual_artifact_positive_is_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            artifact = Path(temp_dir) / "apktool" / "assets" / "release.jks"
            artifact.parent.mkdir(parents=True)
            artifact.write_bytes(b"synthetic")
            ctx = make_context(DecompiledLayout(apktool_dir=str(artifact.parents[1])))
            record_complete_sources(ctx)
            with redirect_stdout(io.StringIO()):
                run_v5_network_rules(ctx)
            self.assertTrue(any(item.rule_id == "V5-SENSITIVE-ARTIFACTS-IN-APP" for item in ctx.report.findings))
            finalize_migrated_rule_results(ctx)
            self.assertEqual(results_by_id(ctx)["V5-SENSITIVE-ARTIFACTS-IN-APP"].outcome, CheckOutcome.REVIEW)

    def test_zero_hit_complete_is_unknown_never_pass(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id in (
            "V4-THIRD-PARTY-COOKIES",
            "V5-HTTP-URL-LITERALS",
            "V5-TRUSTMANAGER-ACCEPT-ALL",
            "V5-SENSITIVE-ARTIFACTS-IN-APP",
        ):
            with self.subTest(rule_id=rule_id):
                result = results[rule_id]
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (CheckOutcome.UNKNOWN, "Medium", "semantic-negative-not-provable"),
                )
                self.assertIsNot(result.outcome, CheckOutcome.PASS)

    def test_actual_positive_ignores_degraded_required_coverage(self) -> None:
        cases = (
            ('new URL("http://legacy.acme.invalid");', "V5-HTTP-URL-LITERALS", CheckOutcome.REVIEW, "resource_text", SourceState.PARTIAL),
            ('javax.net.ssl.SSLContext.getInstance("TLSv1");', "V5-WEAK-TLS", CheckOutcome.FAIL, "apktool_tree", SourceState.ERROR),
        )
        for source, rule_id, expected, degraded_source, state in cases:
            with self.subTest(rule_id=rule_id):
                temp_dir, ctx = self._java_context(source)
                try:
                    for source_id in ("jadx_source", "apktool_tree", "resource_text"):
                        record_source(ctx, source_id, state if source_id == degraded_source else SourceState.COMPLETE)
                    with redirect_stdout(io.StringIO()):
                        run_v5_network_rules(ctx)
                    finalize_migrated_rule_results(ctx)
                    result = results_by_id(ctx)[rule_id]
                    self.assertEqual(result.outcome, expected)
                    self.assertNotIn(degraded_source, result.available_sources)
                    self.assertEqual(result.coverage_notes, (f"Required source {degraded_source} is {state.value}.",))
                finally:
                    temp_dir.cleanup()


class HostnameVerifierCorrectionTests(unittest.TestCase):
    def _files(self) -> tuple[tempfile.TemporaryDirectory[str], str, str]:
        temp_dir = tempfile.TemporaryDirectory()
        root = Path(temp_dir.name) / "src" / "com" / "acme" / "prod"
        root.mkdir(parents=True)
        body = root / "Body.java"
        constant = root / "Constant.java"
        body.write_text(
            "class Body implements HostnameVerifier {\n"
            "boolean verify(String host, SSLSession session) { return true; }\n"
            "}",
            encoding="utf-8",
        )
        constant.write_text("HostnameVerifier verifier = ALLOW_ALL_HOSTNAME_VERIFIER;", encoding="utf-8")
        return temp_dir, str(body), str(constant)

    def test_body_and_constant_hits_are_independent_of_file_order(self) -> None:
        temp_dir, body, constant = self._files()
        try:
            forward = find_permissive_hostname_verifier_hits([body, constant])
            reverse = find_permissive_hostname_verifier_hits([constant, body])
            self.assertEqual({item.path for item in forward}, {body, constant})
            self.assertEqual({item.path for item in reverse}, {body, constant})
            self.assertEqual(forward, find_permissive_hostname_verifier_hits([body, constant]))
            self.assertEqual(len(forward), len({(item.path, item.line_no, item.snippet) for item in forward}))
        finally:
            temp_dir.cleanup()

    def test_constant_only_body_only_and_safe_verifiers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "src" / "com" / "acme" / "prod"
            root.mkdir(parents=True)
            constant = root / "Constant.java"
            body = root / "Body.java"
            safe = root / "Safe.java"
            constant.write_text("HostnameVerifier verifier = NO_VERIFY;", encoding="utf-8")
            body.write_text(
                "class Body implements HostnameVerifier { boolean verify(String h, SSLSession s) { return true; } }",
                encoding="utf-8",
            )
            safe.write_text(
                "class Safe implements HostnameVerifier { boolean verify(String h, SSLSession s) { return h.equalsIgnoreCase(\"api.acme.invalid\"); } }",
                encoding="utf-8",
            )
            self.assertEqual(len(find_permissive_hostname_verifier_hits([str(constant)])), 1)
            self.assertEqual(len(find_permissive_hostname_verifier_hits([str(body)])), 1)
            self.assertEqual(find_permissive_hostname_verifier_hits([str(safe)]), [])

    def test_actual_hostname_finding_finalizes_to_fail_and_zero_hit_is_unknown(self) -> None:
        temp_dir, body, _ = self._files()
        try:
            ctx = make_context(DecompiledLayout(java_files=[body]))
            record_source(ctx, "jadx_source", SourceState.COMPLETE)
            with redirect_stdout(io.StringIO()):
                run_v5_network_rules(ctx)
            finalize_migrated_rule_results(ctx)
            self.assertEqual(results_by_id(ctx)["V5-HOSTNAME-VERIFIER-BYPASS"].outcome, CheckOutcome.FAIL)
        finally:
            temp_dir.cleanup()

        zero_ctx = make_context()
        record_source(zero_ctx, "jadx_source", SourceState.COMPLETE)
        finalize_migrated_rule_results(zero_ctx)
        result = results_by_id(zero_ctx)["V5-HOSTNAME-VERIFIER-BYPASS"]
        self.assertEqual((result.outcome, result.confidence), (CheckOutcome.UNKNOWN, "Medium"))


class SelectedEvidenceAndPriorBatchTests(unittest.TestCase):
    def test_actual_http_profiled_finding_stays_linked_to_final_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = Path(temp_dir) / "src" / "com" / "acme" / "prod" / "Probe.java"
            source_path.parent.mkdir(parents=True)
            source_path.write_text('new URL("http://legacy.acme.invalid");', encoding="utf-8")
            ctx = make_context(DecompiledLayout(java_files=[str(source_path)]))
            record_complete_sources(ctx)
            with redirect_stdout(io.StringIO()):
                run_v5_network_rules(ctx)
            finding = next(item for item in ctx.report.findings if item.rule_id == "V5-HTTP-URL-LITERALS")
            self.assertEqual(len(finding.evidences), 1)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)["V5-HTTP-URL-LITERALS"]
            self.assertEqual((result.outcome, result.finding_count, result.confidence), (CheckOutcome.REVIEW, 1, finding.confidence))

    def test_http_profile_suppressed_and_out_of_candidate_evidence_cannot_reappear(self) -> None:
        ctx = make_context(max_evidence=1)
        selected = Evidence("src/com/acme/prod/Probe.java", 1, "http://legacy.acme.invalid", "java")
        suppressed = Evidence("src/test/Probe.java", 2, "http://test.acme.invalid", "java")
        out_of_candidate = Evidence("src/com/acme/prod/Other.java", 3, "http://other.acme.invalid", "java")
        with redirect_stdout(io.StringIO()):
            emitted = ctx.add_finding(
                rule_id="V5-HTTP-URL-LITERALS",
                category="V5",
                title="Synthetic HTTP profile fixture",
                description="Synthetic selected-evidence regression fixture.",
                severity="Low",
                confidence="Medium",
                status="Observed",
                recommendation="Use HTTPS.",
                references=[],
                evidences=[selected, suppressed, out_of_candidate],
                evidences_by_group={"http_url": [selected, suppressed, out_of_candidate]},
            )
        self.assertIsNotNone(emitted)
        self.assertEqual(emitted.evidences, [selected])
        self.assertNotIn(suppressed, emitted.evidences)
        self.assertNotIn(out_of_candidate, emitted.evidences)

    def test_representative_prior_contracts_remain_unchanged(self) -> None:
        ctx = make_context()
        ctx.report.manifest.debuggable = False
        record_complete_sources(ctx)
        ctx.report.findings.append(
            Finding(
                rule_id="V2-HARDCODED-SECRETS", category="V2", title="Confirmed secret",
                description="Prior-batch status fixture.", severity="High", confidence="High",
                status="Confirmed", source_type="synthetic", recommendation="Remove it.", references=[],
            )
        )
        with redirect_stdout(io.StringIO()):
            run_v3_crypto_rules(ctx)
            run_v6_platform_rules(ctx)
            run_v7_code_quality_rules(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        self.assertEqual(results["V6-DEPRECATED-PERMISSIONS"].outcome, CheckOutcome.PASS)
        self.assertEqual(results["V3-STATIC-IV-NONCE"].outcome, CheckOutcome.UNKNOWN)
        self.assertEqual(results["V2-HARDCODED-SECRETS"].outcome, CheckOutcome.FAIL)
