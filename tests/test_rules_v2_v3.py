import unittest
from contextlib import contextmanager
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.models import DecompiledLayout, Evidence, ReportModel
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules


APP_JAVA_PATH = "src/main/java/com/acme/App.java"
APP_KT_PATH = "src/main/java/com/acme/Crypto.kt"
MANIFEST_PATH = "AndroidManifest.xml"


class CapturingOutput:
    def __init__(self):
        self.raw_lines = []
        self.colors = []

    def c(self, text):
        self.colors.append(text)

    def line(self, text=""):
        self.raw_lines.append(text)

    def hr(self, ch="-", n=82):
        self.line(ch * n)


def ev(path=APP_JAVA_PATH, line=1, snippet="evidence", source_type="java", group=""):
    return Evidence(path=path, line_no=line, snippet=snippet, source_type=source_type, group=group)


def make_report(*, allow_backup=False):
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Test",
        tool_version="test",
        apk_path="app.apk",
        apk_name="app.apk",
        output_base="out",
        started_at="2026-06-16T00:00:00Z",
    )
    report.manifest.package = "com.acme"
    report.manifest.path = MANIFEST_PATH
    report.manifest.allow_backup = allow_backup
    return report


def make_context(*, report=None, layout=None, max_evidence=200):
    report = report or make_report()
    layout = layout or DecompiledLayout(
        manifest_path=MANIFEST_PATH,
        java_files=[APP_JAVA_PATH],
        kotlin_files=[APP_KT_PATH],
    )
    out = CapturingOutput()
    return report, out, AnalysisContext(report, layout, out, max_evidence=max_evidence)


@contextmanager
def assert_no_external_work():
    with (
        mock.patch("subprocess.run") as subprocess_run,
        mock.patch("subprocess.Popen") as subprocess_popen,
        mock.patch("ramo.core.commands.run_command") as run_command,
    ):
        yield
        subprocess_run.assert_not_called()
        subprocess_popen.assert_not_called()
        run_command.assert_not_called()


def assert_finding(
    test,
    finding,
    *,
    rule_id,
    category,
    severity,
    confidence,
    status,
    evidence_count,
    tags,
    decision_reason="",
    evidence_groups=None,
):
    test.assertEqual(finding.rule_id, rule_id)
    test.assertEqual(finding.category, category)
    test.assertEqual(finding.severity, severity)
    test.assertEqual(finding.confidence, confidence)
    test.assertEqual(finding.status, status)
    test.assertEqual(finding.evidence_count_total, evidence_count)
    test.assertEqual(len(finding.evidences), evidence_count)
    test.assertEqual(finding.tags, tags)
    test.assertEqual(finding.decision_reason, decision_reason)
    test.assertEqual(finding.evidence_groups, evidence_groups or {})


class TestV2RuleBehavior(unittest.TestCase):
    def test_v2_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context(report=make_report(allow_backup=False))

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=[]),
        ):
            run_v2_storage_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v2_positive_cases_emit_all_rule_ids_in_current_order(self):
        report, _, ctx = make_context(report=make_report(allow_backup=True))
        world = [ev(line=10, snippet="openFileOutput(name, MODE_WORLD_READABLE)")]
        plaintext = [ev(line=20, snippet='prefs.edit().putString("token", token).apply()')]
        external = [ev(line=30, snippet="getExternalFilesDir(null); writeText(password)")]
        logging = [ev(line=40, snippet='Log.d("auth", token)')]
        clipboard = [ev(line=50, snippet='setPrimaryClip(ClipData.newPlainText("token", token))')]
        secret = [ev(line=60, snippet="sk_live_ABCDEFGHIJKLMNOP")]

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=world),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=plaintext),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=external),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=logging),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=clipboard),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=secret),
        ):
            run_v2_storage_rules(ctx)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            [
                "V2-WORLD-READABLE-WRITABLE",
                "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
                "V2-EXTERNAL-STORAGE-SENSITIVE",
                "V2-SENSITIVE-LOGGING",
                "V2-CLIPBOARD-SENSITIVE",
                "V2-ALLOW-BACKUP",
                "V2-HARDCODED-SECRETS",
            ],
        )
        self.assertEqual(report.notes, [])
        expected = [
            (
                "V2-WORLD-READABLE-WRITABLE", "High", "High", "Confirmed",
                ["storage", "file-permissions"], "", {},
            ),
            (
                "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE", "Medium", "Medium", "Observed",
                ["storage", "shared-preferences", "secret", "review-required"], "", {},
            ),
            (
                "V2-EXTERNAL-STORAGE-SENSITIVE", "Medium", "Medium", "Observed",
                ["storage", "external-storage", "privacy", "review-required"], "", {},
            ),
            (
                "V2-SENSITIVE-LOGGING", "Medium", "Medium", "Risky",
                ["logging", "privacy", "secret", "review-required"],
                "score=2; groups=log_sink:1,sensitive_identifier:1",
                {"log_sink": 1, "sensitive_identifier": 1},
            ),
            (
                "V2-CLIPBOARD-SENSITIVE", "Medium", "Medium", "Observed",
                ["clipboard", "privacy", "secret", "review-required"], "", {},
            ),
            (
                "V2-ALLOW-BACKUP", "Medium", "High", "Enabled",
                ["manifest", "backup", "misconfiguration"], "", {},
            ),
            (
                "V2-HARDCODED-SECRETS", "High", "High", "Confirmed",
                ["secret", "hardcoded", "storage", "review-required"],
                "strong evidence: Confirmed; score=2; groups=secret_value:1",
                {"secret_value": 1},
            ),
        ]
        for finding, (rule_id, severity, confidence, status, tags, reason, groups) in zip(report.findings, expected):
            with self.subTest(rule_id=rule_id):
                assert_finding(
                    self,
                    finding,
                    rule_id=rule_id,
                    category="V2",
                    severity=severity,
                    confidence=confidence,
                    status=status,
                    evidence_count=1,
                    tags=tags,
                    decision_reason=reason,
                    evidence_groups=groups,
                )

    def test_v2_hardcoded_secret_generic_assignment_is_downgraded_observation(self):
        report, _, ctx = make_context()
        generic_secret = [ev(line=70, snippet="apiKey=ProdCredential12345")]

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=generic_secret),
        ):
            run_v2_storage_rules(ctx)

        self.assertEqual(len(report.findings), 1)
        assert_finding(
            self,
            report.findings[0],
            rule_id="V2-HARDCODED-SECRETS",
            category="V2",
            severity="Low",
            confidence="Medium",
            status="Observed",
            evidence_count=1,
            tags=["secret", "hardcoded", "storage", "review-required"],
            decision_reason="downgraded: observation-only condition met; score=3; groups=secret_value:1,sensitive_identifier:1",
            evidence_groups={"secret_value": 1, "sensitive_identifier": 1},
        )
        self.assertEqual(report.notes, [])

    def test_v2_hardcoded_secret_test_path_is_filtered_to_suppression_note(self):
        report, _, ctx = make_context()
        test_secret = [
            ev(
                path="src/test/java/com/acme/Secrets.java",
                line=3,
                snippet="sk_live_ABCDEFGHIJKLMNOP",
            )
        ]

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=test_secret),
        ):
            run_v2_storage_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            ["[V2-HARDCODED-SECRETS] SUPPRESSED: missing required evidence groups: secret_value"],
        )

    def test_v2_sensitive_logging_profile_records_group_counts_for_multiple_hits(self):
        report, _, ctx = make_context()
        logging = [
            ev(line=41, snippet='Log.d("auth", token)'),
            ev(line=42, snippet='logger.info("session", sessionId)'),
        ]

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=logging),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=[]),
        ):
            run_v2_storage_rules(ctx)

        self.assertEqual(len(report.findings), 1)
        assert_finding(
            self,
            report.findings[0],
            rule_id="V2-SENSITIVE-LOGGING",
            category="V2",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            evidence_count=2,
            tags=["logging", "privacy", "secret", "review-required"],
            decision_reason="score=4; groups=log_sink:2,sensitive_identifier:2",
            evidence_groups={"log_sink": 2, "sensitive_identifier": 2},
        )
        self.assertEqual(report.notes, [])


class TestV3RuleBehavior(unittest.TestCase):
    def test_v3_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context()

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v3_crypto.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v3_crypto.find_noncrypto_random_sensitive_hits", return_value=[]),
        ):
            run_v3_crypto_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v3_positive_cases_emit_all_rule_ids_in_current_order(self):
        report, _, ctx = make_context()
        weak_hash = [ev(line=10, snippet='MessageDigest.getInstance("MD5")')]
        weak_cipher = [ev(line=20, snippet='Cipher.getInstance("AES/ECB/PKCS5Padding")')]
        static_iv = [ev(line=30, snippet='new IvParameterSpec("1234567890123456".getBytes())')]
        hardcoded_key = [ev(line=40, snippet='new SecretKeySpec("1234567890123456".getBytes())')]
        weak_prng = [ev(line=50, snippet='SecureRandom.getInstance("SHA1PRNG")')]
        random = [ev(line=60, snippet="new Random().nextInt(); token = value")]

        with (
            assert_no_external_work(),
            mock.patch(
                "ramo.rules.v3_crypto.search_text_files",
                side_effect=[weak_hash, weak_cipher, static_iv, hardcoded_key, weak_prng],
            ),
            mock.patch("ramo.rules.v3_crypto.find_noncrypto_random_sensitive_hits", return_value=random),
        ):
            run_v3_crypto_rules(ctx)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            [
                "V3-WEAK-HASH",
                "V3-WEAK-CIPHER",
                "V3-STATIC-IV-NONCE",
                "V3-HARDCODED-CRYPTO-KEY",
                "V3-WEAK-PRNG",
                "V3-NONCRYPTO-RANDOM-SENSITIVE",
            ],
        )
        self.assertEqual(report.notes, [])
        expected = [
            ("V3-WEAK-HASH", "High", "High", "Confirmed", ["crypto", "weak-hash"]),
            ("V3-WEAK-CIPHER", "High", "High", "Confirmed", ["crypto", "weak-cipher"]),
            ("V3-STATIC-IV-NONCE", "High", "Medium", "Risky", ["crypto", "iv", "nonce"]),
            ("V3-HARDCODED-CRYPTO-KEY", "High", "High", "Risky", ["crypto", "key-management", "hardcoded-key"]),
            ("V3-WEAK-PRNG", "Medium", "High", "Confirmed", ["crypto", "random"]),
            ("V3-NONCRYPTO-RANDOM-SENSITIVE", "Medium", "Medium", "Observed", ["crypto", "random", "token", "review-required"]),
        ]
        for finding, (rule_id, severity, confidence, status, tags) in zip(report.findings, expected):
            with self.subTest(rule_id=rule_id):
                assert_finding(
                    self,
                    finding,
                    rule_id=rule_id,
                    category="V3",
                    severity=severity,
                    confidence=confidence,
                    status=status,
                    evidence_count=1,
                    tags=tags,
                )

    def test_v3_noncrypto_random_three_hits_remains_risky_under_legacy_heuristic(self):
        report, _, ctx = make_context()
        random_hits = [
            ev(line=61, snippet="val token = Random().nextInt()"),
            ev(line=62, snippet="val resetToken = Math.random()"),
            ev(line=63, snippet="val otp = Random().nextInt()"),
        ]

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v3_crypto.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v3_crypto.find_noncrypto_random_sensitive_hits", return_value=random_hits),
        ):
            run_v3_crypto_rules(ctx)

        self.assertEqual(len(report.findings), 1)
        assert_finding(
            self,
            report.findings[0],
            rule_id="V3-NONCRYPTO-RANDOM-SENSITIVE",
            category="V3",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            evidence_count=3,
            tags=["crypto", "random", "token", "review-required"],
        )
        self.assertEqual(report.notes, [])

    def test_v3_weak_hash_preserves_multiple_evidence_count_and_confirmed_status(self):
        report, _, ctx = make_context()
        weak_hash_hits = [
            ev(line=11, snippet='MessageDigest.getInstance("MD5")'),
            ev(line=12, snippet='Mac.getInstance("HmacMD5")'),
        ]

        with (
            assert_no_external_work(),
            mock.patch(
                "ramo.rules.v3_crypto.search_text_files",
                side_effect=[weak_hash_hits, [], [], [], []],
            ),
            mock.patch("ramo.rules.v3_crypto.find_noncrypto_random_sensitive_hits", return_value=[]),
        ):
            run_v3_crypto_rules(ctx)

        self.assertEqual(len(report.findings), 1)
        assert_finding(
            self,
            report.findings[0],
            rule_id="V3-WEAK-HASH",
            category="V3",
            severity="High",
            confidence="High",
            status="Confirmed",
            evidence_count=2,
            tags=["crypto", "weak-hash"],
        )
        self.assertEqual(report.notes, [])


class TestV2V3ContextIsolation(unittest.TestCase):
    def test_separate_reports_and_contexts_do_not_share_findings_evidence_or_notes(self):
        first_report, _, first_ctx = make_context(report=make_report(allow_backup=True))
        second_report, _, second_ctx = make_context(report=make_report(allow_backup=True))

        with (
            assert_no_external_work(),
            mock.patch("ramo.rules.v2_storage.search_text_files", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_plaintext_shared_prefs_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_external_storage_sensitive_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_logging_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_sensitive_clipboard_hits", return_value=[]),
            mock.patch("ramo.rules.v2_storage.find_hardcoded_secret_hits", return_value=[]),
        ):
            run_v2_storage_rules(first_ctx)
            run_v2_storage_rules(second_ctx)

        self.assertEqual([finding.rule_id for finding in first_report.findings], ["V2-ALLOW-BACKUP"])
        self.assertEqual([finding.rule_id for finding in second_report.findings], ["V2-ALLOW-BACKUP"])
        self.assertIsNot(first_report, second_report)
        self.assertIsNot(first_report.findings, second_report.findings)
        self.assertIsNot(first_report.notes, second_report.notes)
        self.assertIsNot(first_report.findings[0], second_report.findings[0])
        self.assertIsNot(first_report.findings[0].evidences, second_report.findings[0].evidences)
        self.assertIsNot(first_report.findings[0].evidences[0], second_report.findings[0].evidences[0])
        self.assertEqual(len(first_report.findings[0].evidences), 1)
        self.assertEqual(len(second_report.findings[0].evidences), 1)
        self.assertEqual(first_report.findings[0].evidence_count_total, 1)
        self.assertEqual(second_report.findings[0].evidence_count_total, 1)

        first_report.notes.append("only first report")
        first_report.findings[0].evidences.append(ev(line=99, snippet="extra evidence"))
        first_report.findings[0].evidences[0].snippet = "mutated allowBackup evidence"

        self.assertEqual(second_report.notes, [])
        self.assertEqual([finding.rule_id for finding in second_report.findings], ["V2-ALLOW-BACKUP"])
        self.assertEqual(len(second_report.findings[0].evidences), 1)
        self.assertEqual(second_report.findings[0].evidence_count_total, 1)
        self.assertEqual(second_report.findings[0].evidences[0].snippet, 'android:allowBackup="true"')


if __name__ == "__main__":
    unittest.main()
