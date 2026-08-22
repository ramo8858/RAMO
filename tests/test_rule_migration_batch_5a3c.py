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
from ramo.rules.registry import RULE_REGISTRY
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules
from ramo.rules.v5_network import run_v5_network_rules
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules


NEW_RULE_IDS = (
    "V2-WORLD-READABLE-WRITABLE",
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
    "V2-EXTERNAL-STORAGE-SENSITIVE",
    "V2-SENSITIVE-LOGGING",
    "V2-CLIPBOARD-SENSITIVE",
    "V2-HARDCODED-SECRETS",
    "V3-WEAK-HASH",
    "V3-WEAK-CIPHER",
    "V3-STATIC-IV-NONCE",
    "V3-HARDCODED-CRYPTO-KEY",
    "V3-WEAK-PRNG",
    "V3-NONCRYPTO-RANDOM-SENSITIVE",
)

EXPECTED_SOURCES = {
    "V2-WORLD-READABLE-WRITABLE": ("jadx_source", "apktool_tree"),
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE": ("jadx_source", "apktool_tree"),
    "V2-EXTERNAL-STORAGE-SENSITIVE": ("jadx_source", "apktool_tree"),
    "V2-SENSITIVE-LOGGING": ("jadx_source", "apktool_tree"),
    "V2-CLIPBOARD-SENSITIVE": ("jadx_source", "apktool_tree"),
    "V2-HARDCODED-SECRETS": (
        "jadx_source", "apktool_tree", "resource_text", "native_strings",
    ),
    "V3-WEAK-HASH": ("jadx_source", "apktool_tree"),
    "V3-WEAK-CIPHER": ("jadx_source", "apktool_tree"),
    "V3-STATIC-IV-NONCE": ("jadx_source",),
    "V3-HARDCODED-CRYPTO-KEY": ("jadx_source",),
    "V3-WEAK-PRNG": ("jadx_source", "apktool_tree"),
    "V3-NONCRYPTO-RANDOM-SENSITIVE": ("jadx_source", "apktool_tree"),
}


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO", tool_tagline="Static review", tool_version="test",
        apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
    )


def make_context(*, java_files: list[str] | None = None) -> AnalysisContext:
    layout = DecompiledLayout(java_files=java_files or [])
    return AnalysisContext(make_report(), layout, Output(enable_color=False), max_evidence=20)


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


def run_v2_v3(ctx: AnalysisContext) -> None:
    with redirect_stdout(io.StringIO()):
        run_v2_storage_rules(ctx)
        run_v3_crypto_rules(ctx)


def results_by_id(ctx: AnalysisContext) -> dict[str, object]:
    return {result.rule_id: result for result in ctx.report.check_results}


def finding(rule_id: str, *, status: str = "Risky", confidence: str = "Medium") -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finalizer policy finding",
        description="Narrow fixture for finalizer policy that detectors cannot isolate.",
        severity="Medium",
        confidence=confidence,
        status=status,
        source_type="synthetic",
        recommendation="Review the synthetic fixture.",
        references=[],
    )


class MigrationSetTests(unittest.TestCase):
    def test_current_migrated_ids_use_global_registry_order(self) -> None:
        expected = NEW_RULE_IDS[:5] + ("V2-ALLOW-BACKUP",) + NEW_RULE_IDS[5:] + (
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
        )
        self.assertEqual(MIGRATED_RULE_IDS, expected)
        self.assertEqual(set(CONTRACTS_BY_RULE_ID), set(expected))

        ctx = make_context()
        record_complete_sources(ctx)
        with redirect_stdout(io.StringIO()):
            run_v2_storage_rules(ctx)
            run_v3_crypto_rules(ctx)
            run_v5_network_rules(ctx)
            run_v6_platform_rules(ctx)
            run_v7_code_quality_rules(ctx)
        results = finalize_migrated_rule_results(ctx)

        self.assertEqual(tuple(result.rule_id for result in results), expected)
        self.assertEqual(len(results), 43)
        other_ids = {entry.rule_id for entry in RULE_REGISTRY} - set(expected)
        self.assertFalse(set(result.rule_id for result in results) & other_ids)

    def test_finalization_remains_terminal_atomic_and_consistent(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        ctx.report.findings.append(finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS"))
        with self.assertRaisesRegex(ValueError, "applicability is false"):
            finalize_migrated_rule_results(ctx)
        self.assertEqual(ctx.report.check_results, [])
        self.assertFalse(ctx.rule_result_finalization_complete)

        clean_ctx = make_context()
        record_complete_sources(clean_ctx)
        finalize_migrated_rule_results(clean_ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(clean_ctx)
        clean_ctx.report.findings.append(finding("V3-WEAK-HASH"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(clean_ctx)


class SourceContractTests(unittest.TestCase):
    def test_each_new_contract_has_exact_required_sources(self) -> None:
        self.assertEqual(
            {rule_id: CONTRACTS_BY_RULE_ID[rule_id].required_sources for rule_id in NEW_RULE_IDS},
            EXPECTED_SOURCES,
        )

    def test_complete_sources_are_available_in_contract_order(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id, required_sources in EXPECTED_SOURCES.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(results[rule_id].available_sources, required_sources)

    def test_degraded_or_absent_sources_are_not_available(self) -> None:
        cases = (
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, outcome, reason_code in cases:
            with self.subTest(state=state):
                ctx = make_context()
                record_source(ctx, "jadx_source", SourceState.COMPLETE)
                if state is not None:
                    record_source(ctx, "apktool_tree", state)
                finalize_migrated_rule_results(ctx)
                result = results_by_id(ctx)["V2-WORLD-READABLE-WRITABLE"]
                self.assertEqual((result.outcome, result.confidence, result.reason_code), (outcome, "High", reason_code))
                self.assertEqual(result.available_sources, ("jadx_source",))
                self.assertIn("apktool_tree", " ".join(result.coverage_notes))


class PositiveOutcomeTests(unittest.TestCase):
    def _run_fixture(self, source: str, rule_id: str, expected: CheckOutcome) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = Path(temp_dir) / "src" / "com" / "acme" / "prod" / "Probe.java"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(source, encoding="utf-8")
            ctx = make_context(java_files=[str(source_path)])
            record_complete_sources(ctx)
            run_v2_v3(ctx)
            matches = [item for item in ctx.report.findings if item.rule_id == rule_id]
            self.assertEqual(len(matches), 1)
            finalize_migrated_rule_results(ctx)
            result = results_by_id(ctx)[rule_id]
            self.assertEqual((result.outcome, result.finding_count), (expected, 1))
            self.assertEqual(result.confidence, matches[0].confidence)

    def test_actual_v2_positive_outcomes(self) -> None:
        cases = (
            ("int mode = MODE_WORLD_READABLE;", "V2-WORLD-READABLE-WRITABLE", CheckOutcome.FAIL),
            (
                "void save() {\nSharedPreferences prefs = getSharedPreferences(\"p\", 0);\n"
                "prefs.edit().putString(\"token\", token).apply();\n}",
                "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE", CheckOutcome.REVIEW,
            ),
            (
                "void save() {\nFile dir = getExternalFilesDir(null);\n"
                "new FileOutputStream(dir + \"/token\").write(token.getBytes());\n}",
                "V2-EXTERNAL-STORAGE-SENSITIVE", CheckOutcome.REVIEW,
            ),
            ("void log() { Log.d(\"tag\", \"token=\" + token); }", "V2-SENSITIVE-LOGGING", CheckOutcome.REVIEW),
            (
                "void copy() { ClipData clip = ClipData.newPlainText(\"token\", token);\n"
                "clipboard.setPrimaryClip(clip); }",
                "V2-CLIPBOARD-SENSITIVE", CheckOutcome.REVIEW,
            ),
            (
                'String apiKey = "AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";',
                "V2-HARDCODED-SECRETS", CheckOutcome.FAIL,
            ),
        )
        for source, rule_id, expected in cases:
            with self.subTest(rule_id=rule_id):
                self._run_fixture(source, rule_id, expected)

    def test_actual_v3_positive_outcomes(self) -> None:
        cases = (
            ('MessageDigest.getInstance("MD5");', "V3-WEAK-HASH", CheckOutcome.FAIL),
            ('Cipher.getInstance("AES/ECB/PKCS5Padding");', "V3-WEAK-CIPHER", CheckOutcome.FAIL),
            ('new IvParameterSpec(new byte[] {1, 2, 3, 4});', "V3-STATIC-IV-NONCE", CheckOutcome.REVIEW),
            ('new SecretKeySpec("1234567890abcdef".getBytes(), "AES");', "V3-HARDCODED-CRYPTO-KEY", CheckOutcome.REVIEW),
            ('SecureRandom.getInstance("SHA1PRNG");', "V3-WEAK-PRNG", CheckOutcome.FAIL),
            (
                "void make() { Random random = new Random();\nString token = String.valueOf(random.nextInt()); }",
                "V3-NONCRYPTO-RANDOM-SENSITIVE", CheckOutcome.REVIEW,
            ),
        )
        for source, rule_id, expected in cases:
            with self.subTest(rule_id=rule_id):
                self._run_fixture(source, rule_id, expected)

    def test_positive_findings_override_degraded_coverage(self) -> None:
        cases = (
            ("int mode = MODE_WORLD_READABLE;", "V2-WORLD-READABLE-WRITABLE", SourceState.PARTIAL),
            ('MessageDigest.getInstance("MD5");', "V3-WEAK-HASH", SourceState.ERROR),
        )
        for source, rule_id, degraded_state in cases:
            with self.subTest(rule_id=rule_id, degraded_state=degraded_state):
                with tempfile.TemporaryDirectory() as temp_dir:
                    source_path = Path(temp_dir) / "src" / "com" / "acme" / "prod" / "Probe.java"
                    source_path.parent.mkdir(parents=True)
                    source_path.write_text(source, encoding="utf-8")
                    ctx = make_context(java_files=[str(source_path)])
                    record_source(ctx, "jadx_source", SourceState.COMPLETE)
                    record_source(ctx, "apktool_tree", degraded_state)
                    run_v2_v3(ctx)
                    finalize_migrated_rule_results(ctx)
                    result = results_by_id(ctx)[rule_id]
                    self.assertEqual(result.outcome, CheckOutcome.FAIL)
                    self.assertEqual(result.available_sources, ("jadx_source",))
                    self.assertEqual(
                        result.coverage_notes,
                        (f"Required source apktool_tree is {degraded_state.value}.",),
                    )


class HeuristicNegativeAndSecretPolicyTests(unittest.TestCase):
    def test_complete_zero_hits_are_unknown_never_pass(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        for rule_id in (
            "V2-WORLD-READABLE-WRITABLE",
            "V3-STATIC-IV-NONCE",
            "V2-HARDCODED-SECRETS",
        ):
            with self.subTest(rule_id=rule_id):
                result = results[rule_id]
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (CheckOutcome.UNKNOWN, "Medium", "semantic-negative-not-provable"),
                )
                self.assertIsNot(result.outcome, CheckOutcome.PASS)

    def test_hardcoded_secret_uses_confirmed_status_and_strongest_confidence(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        ctx.report.findings.extend((
            finding("V2-HARDCODED-SECRETS", status="Risky", confidence="Medium"),
            finding("V2-HARDCODED-SECRETS", status="Confirmed", confidence="High"),
        ))
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V2-HARDCODED-SECRETS"]
        self.assertEqual((result.outcome, result.confidence, result.finding_count), (CheckOutcome.FAIL, "High", 2))

    def test_hardcoded_secret_nonconfirmed_findings_are_review_under_native_degradation(self) -> None:
        ctx = make_context()
        for source_id in ("jadx_source", "apktool_tree", "resource_text"):
            record_source(ctx, source_id, SourceState.COMPLETE)
        record_source(ctx, "native_strings", SourceState.PARTIAL)
        ctx.report.findings.extend((
            finding("V2-HARDCODED-SECRETS", status="Observed", confidence="Low"),
            finding("V2-HARDCODED-SECRETS", status="Risky", confidence="Medium"),
        ))
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V2-HARDCODED-SECRETS"]
        self.assertEqual((result.outcome, result.confidence), (CheckOutcome.REVIEW, "Medium"))
        self.assertNotIn("native_strings", result.available_sources)

    def test_confirmed_hardcoded_secret_survives_native_string_degradation(self) -> None:
        ctx = make_context()
        for source_id in ("jadx_source", "apktool_tree", "resource_text"):
            record_source(ctx, source_id, SourceState.COMPLETE)
        record_source(ctx, "native_strings", SourceState.PARTIAL)
        ctx.report.findings.append(
            finding("V2-HARDCODED-SECRETS", status="Confirmed", confidence="High")
        )
        finalize_migrated_rule_results(ctx)
        result = results_by_id(ctx)["V2-HARDCODED-SECRETS"]
        self.assertEqual((result.outcome, result.confidence), (CheckOutcome.FAIL, "High"))
        self.assertNotIn("native_strings", result.available_sources)


class SelectedEvidenceAndCompatibilityTests(unittest.TestCase):
    def test_actual_profiled_logging_and_secret_findings_link_to_final_results(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = Path(temp_dir) / "src" / "com" / "acme" / "prod" / "Probe.java"
            source_path.parent.mkdir(parents=True)
            source_path.write_text(
                "class Probe {\n"
                "void log() { Log.d(\"tag\", \"token=\" + token); }\n"
                'String apiKey = "AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";\n'
                "}",
                encoding="utf-8",
            )
            ctx = make_context(java_files=[str(source_path)])
            record_complete_sources(ctx)
            with redirect_stdout(io.StringIO()):
                run_v2_storage_rules(ctx)
            final_findings = {
                item.rule_id: item
                for item in ctx.report.findings
                if item.rule_id in {"V2-SENSITIVE-LOGGING", "V2-HARDCODED-SECRETS"}
            }
            self.assertEqual(set(final_findings), {"V2-SENSITIVE-LOGGING", "V2-HARDCODED-SECRETS"})
            self.assertTrue(all(item.evidences for item in final_findings.values()))
            finalize_migrated_rule_results(ctx)
            results = results_by_id(ctx)
            for rule_id, final_finding in final_findings.items():
                with self.subTest(rule_id=rule_id):
                    self.assertEqual(results[rule_id].finding_count, 1)
                    self.assertEqual(results[rule_id].confidence, final_finding.confidence)

    def test_profiled_v2_secret_evidence_excludes_suppressed_path_without_resurrection(self) -> None:
        ctx = make_context()
        selected = Evidence(
            "src/com/acme/prod/Probe.java", 10,
            'String apiKey = "AbCdEfGhIjKlMnOpQrStUvWxYz123456";', "java",
        )
        suppressed = Evidence(
            "src/test/Probe.java", 11,
            'String apiKey = "ZyXwVuTsRqPoNmLkJiHgFeDcBa654321";', "java",
        )
        with redirect_stdout(io.StringIO()):
            emitted = ctx.add_finding(
                rule_id="V2-HARDCODED-SECRETS",
                category="V2",
                title="Synthetic secret profile fixture",
                description="Synthetic selected-evidence regression fixture.",
                severity="High",
                confidence="High",
                status="Risky",
                recommendation="Remove hardcoded secrets.",
                references=[],
                evidences=[selected, suppressed],
                evidences_by_group={"secret_value": [selected, suppressed]},
            )
        self.assertIsNotNone(emitted)
        self.assertEqual(emitted.evidences, [selected])
        self.assertNotIn(suppressed, emitted.evidences)
        self.assertEqual(len(emitted.evidences), 1)

    def test_existing_5a3b_negative_contracts_remain_unchanged(self) -> None:
        ctx = make_context()
        ctx.report.manifest.debuggable = False
        ctx.report.manifest.test_only = False
        record_complete_sources(ctx)
        with redirect_stdout(io.StringIO()):
            run_v5_network_rules(ctx)
            run_v6_platform_rules(ctx)
            run_v7_code_quality_rules(ctx)
        finalize_migrated_rule_results(ctx)
        results = results_by_id(ctx)
        self.assertEqual(results["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"].outcome, CheckOutcome.NOT_APPLICABLE)
        self.assertEqual(results["V6-DEPRECATED-PERMISSIONS"].outcome, CheckOutcome.PASS)
        self.assertEqual(results["V7-DEBUGGABLE"].outcome, CheckOutcome.PASS)
        self.assertEqual(results["V7-TEST-ONLY"].outcome, CheckOutcome.PASS)
