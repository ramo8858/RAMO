import unittest
from contextlib import contextmanager
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.models import DecompiledLayout, Evidence, NetworkSecurityModel, ReportModel
from ramo.rules.v4_auth import run_v4_auth_rules
from ramo.rules.v5_network import run_v5_network_rules


APP_JAVA_PATH = "src/main/java/com/acme/App.java"
APP_KT_PATH = "src/main/java/com/acme/Network.kt"
MANIFEST_PATH = "AndroidManifest.xml"
NSC_PATH = "res/xml/network_security_config.xml"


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


def make_report(*, uses_cleartext=False, network_security=None):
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
    report.manifest.uses_cleartext_traffic = uses_cleartext
    if network_security is not None:
        report.network_security = network_security
    return report


def make_context(*, report=None, layout=None, max_evidence=200):
    report = report or make_report()
    layout = layout or DecompiledLayout(
        manifest_path=MANIFEST_PATH,
        java_files=[APP_JAVA_PATH],
        kotlin_files=[APP_KT_PATH],
        xml_files=[NSC_PATH],
    )
    out = CapturingOutput()
    return report, out, AnalysisContext(report, layout, out, max_evidence=max_evidence)


def network_model(**overrides):
    model = NetworkSecurityModel(path=NSC_PATH)
    for key, value in overrides.items():
        setattr(model, key, value)
    return model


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


@contextmanager
def patch_v4_sources(*, search_results=None, cookie_hits=None):
    if search_results is None:
        search_results = [[], [], []]
    if cookie_hits is None:
        cookie_hits = []
    with (
        mock.patch("ramo.rules.v4_auth.search_text_files", side_effect=search_results),
        mock.patch("ramo.rules.v4_auth.correlate_group_hits", return_value=cookie_hits),
    ):
        yield


@contextmanager
def patch_v5_sources(
    *,
    http_hits=None,
    weak_tls_hits=None,
    trustmanager_hits=None,
    hostname_hits=None,
    webview_ssl_hits=None,
    artifact_hits=None,
):
    with (
        mock.patch("ramo.rules.v5_network.find_http_url_hits", return_value=http_hits or []),
        mock.patch("ramo.rules.v5_network.search_text_files", return_value=weak_tls_hits or []),
        mock.patch("ramo.rules.v5_network.find_permissive_trustmanager_hits", return_value=trustmanager_hits or []),
        mock.patch("ramo.rules.v5_network.find_permissive_hostname_verifier_hits", return_value=hostname_hits or []),
        mock.patch("ramo.rules.v5_network.find_webview_ssl_bypass_hits", return_value=webview_ssl_hits or []),
        mock.patch("ramo.rules.v5_network.find_sensitive_artifact_files", return_value=artifact_hits or []),
    ):
        yield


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
    stored_evidence_count=None,
    truncated_count=0,
):
    if stored_evidence_count is None:
        stored_evidence_count = evidence_count
    test.assertEqual(finding.rule_id, rule_id)
    test.assertEqual(finding.category, category)
    test.assertEqual(finding.severity, severity)
    test.assertEqual(finding.confidence, confidence)
    test.assertEqual(finding.status, status)
    test.assertEqual(finding.evidence_count_total, evidence_count)
    test.assertEqual(len(finding.evidences), stored_evidence_count)
    test.assertEqual(finding.truncated_evidence_count, truncated_count)
    test.assertEqual(finding.suppressed_count, truncated_count)
    test.assertEqual(finding.tags, tags)
    test.assertEqual(finding.decision_reason, decision_reason)
    test.assertEqual(finding.evidence_groups, evidence_groups or {})


class TestV4RuleBehavior(unittest.TestCase):
    def test_v4_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context()

        with assert_no_external_work(), patch_v4_sources():
            run_v4_auth_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v4_positive_cases_emit_all_rule_ids_in_current_order(self):
        report, _, ctx = make_context()
        third_party_cookie = [ev(line=10, snippet="CookieManager.setAcceptCookie(true)")]
        sensitive_cookie = [
            ev(line=20, snippet="CookieManager.getInstance()", group="cookie_api"),
            ev(line=21, snippet='setCookie(url, "session=token")', group="sensitive_cookie"),
        ]
        save_password = [ev(line=30, snippet="webView.setSavePassword(true)")]
        biometric = [ev(line=40, snippet="setInvalidatedByBiometricEnrollment(false)")]

        with (
            assert_no_external_work(),
            patch_v4_sources(
                search_results=[third_party_cookie, save_password, biometric],
                cookie_hits=sensitive_cookie,
            ),
        ):
            run_v4_auth_rules(ctx)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            [
                "V4-THIRD-PARTY-COOKIES",
                "V4-SENSITIVE-COOKIE-MANAGEMENT",
                "V4-WEBVIEW-SAVE-PASSWORD",
                "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
            ],
        )
        expected = [
            ("V4-THIRD-PARTY-COOKIES", "Medium", "High", "Enabled", 1, ["auth", "cookies", "session"]),
            ("V4-SENSITIVE-COOKIE-MANAGEMENT", "Medium", "Medium", "Risky", 2, ["auth", "cookies", "session"]),
            ("V4-WEBVIEW-SAVE-PASSWORD", "Medium", "High", "Enabled", 1, ["auth", "webview", "password"]),
            ("V4-BIOMETRIC-ENROLLMENT-INVALIDATION", "Low", "High", "Enabled", 1, ["auth", "biometric", "keystore"]),
        ]
        for finding, (rule_id, severity, confidence, status, count, tags) in zip(report.findings, expected):
            with self.subTest(rule_id=rule_id):
                assert_finding(
                    self,
                    finding,
                    rule_id=rule_id,
                    category="V4",
                    severity=severity,
                    confidence=confidence,
                    status=status,
                    evidence_count=count,
                    tags=tags,
                )
        self.assertEqual(report.notes, [])

    def test_v4_sensitive_cookie_multiple_hits_preserve_evidence_count(self):
        report, _, ctx = make_context()
        sensitive_cookie = [
            ev(line=50, snippet="CookieManager.getInstance()", group="cookie_api"),
            ev(line=51, snippet='setCookie(url, "refresh_token=abc")', group="sensitive_cookie"),
            ev(line=52, snippet='setCookie(url, "jwt=abc")', group="sensitive_cookie"),
        ]

        with assert_no_external_work(), patch_v4_sources(cookie_hits=sensitive_cookie):
            run_v4_auth_rules(ctx)

        self.assertEqual(len(report.findings), 1)
        assert_finding(
            self,
            report.findings[0],
            rule_id="V4-SENSITIVE-COOKIE-MANAGEMENT",
            category="V4",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            evidence_count=3,
            tags=["auth", "cookies", "session"],
        )
        self.assertEqual(report.notes, [])


class TestV5RuleBehavior(unittest.TestCase):
    def test_v5_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context()

        with assert_no_external_work(), patch_v5_sources():
            run_v5_network_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v5_app_wide_positive_cases_emit_current_order(self):
        network = network_model(
            base_cleartext_permitted=True,
            cleartext_domains=["api.acme.test"],
            base_trusts_user_certificates=True,
        )
        report, _, ctx = make_context(report=make_report(uses_cleartext=True, network_security=network))
        http = [ev(line=10, snippet="http://api.acme.test")]
        weak_tls = [ev(line=20, snippet='SSLContext.getInstance("TLSv1")')]
        trustmanager = [ev(line=30, snippet="checkServerTrusted(...) { }")]
        hostname = [ev(line=40, snippet="boolean verify(...) { return true; }")]
        webview = [ev(line=50, snippet="handler.proceed()")]
        artifact = [ev(path="assets/release.jks", line=None, snippet="Java KeyStore artifact shipped with app", source_type="resource")]

        with (
            assert_no_external_work(),
            patch_v5_sources(
                http_hits=http,
                weak_tls_hits=weak_tls,
                trustmanager_hits=trustmanager,
                hostname_hits=hostname,
                webview_ssl_hits=webview,
                artifact_hits=artifact,
            ),
        ):
            run_v5_network_rules(ctx)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            [
                "V5-CLEARTEXT-TRAFFIC",
                "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
                "V5-HTTP-URL-LITERALS",
                "V5-WEAK-TLS",
                "V5-TRUSTMANAGER-ACCEPT-ALL",
                "V5-HOSTNAME-VERIFIER-BYPASS",
                "V5-WEBVIEW-SSL-BYPASS",
                "V5-USER-ADDED-TRUST-ANCHORS",
                "V5-SENSITIVE-ARTIFACTS-IN-APP",
            ],
        )
        expected = [
            (
                "V5-CLEARTEXT-TRAFFIC", "Medium", "High", "Confirmed", 2,
                ["network", "cleartext", "misconfiguration"],
                "strong evidence: Confirmed; score=2; groups=app_wide_cleartext:2",
                {"app_wide_cleartext": 2},
            ),
            (
                "V5-CLEARTEXT-DOMAIN-EXCEPTIONS", "Low", "Medium", "Observed", 1,
                ["network", "cleartext", "review-required"],
                "score=1; groups=scoped_cleartext:1",
                {"scoped_cleartext": 1},
            ),
            (
                "V5-HTTP-URL-LITERALS", "Low", "Medium", "Observed", 1,
                ["network", "http", "review-required"],
                "score=1; groups=http_url:1",
                {"http_url": 1},
            ),
            ("V5-WEAK-TLS", "High", "High", "Confirmed", 1, ["network", "tls", "legacy"], "", {}),
            ("V5-TRUSTMANAGER-ACCEPT-ALL", "High", "High", "Confirmed", 1, ["network", "trustmanager", "certificate-validation"], "", {}),
            ("V5-HOSTNAME-VERIFIER-BYPASS", "High", "High", "Confirmed", 1, ["network", "hostname-verifier", "tls"], "", {}),
            ("V5-WEBVIEW-SSL-BYPASS", "High", "High", "Confirmed", 1, ["network", "webview", "ssl"], "", {}),
            ("V5-USER-ADDED-TRUST-ANCHORS", "Medium", "High", "Enabled", 1, ["network", "trust-anchors", "nsc", "misconfiguration"], "", {}),
            ("V5-SENSITIVE-ARTIFACTS-IN-APP", "Medium", "High", "Observed", 1, ["network", "keystore", "artifact", "review-required"], "", {}),
        ]
        for finding, (rule_id, severity, confidence, status, count, tags, reason, groups) in zip(report.findings, expected):
            with self.subTest(rule_id=rule_id):
                assert_finding(
                    self,
                    finding,
                    rule_id=rule_id,
                    category="V5",
                    severity=severity,
                    confidence=confidence,
                    status=status,
                    evidence_count=count,
                    tags=tags,
                    decision_reason=reason,
                    evidence_groups=groups,
                )
        self.assertEqual(report.notes, [])

    def test_v5_scoped_user_ca_profile_is_observed_with_decision_reason(self):
        network = network_model(user_certificate_domains=["api.acme.test"])
        report, _, ctx = make_context(report=make_report(network_security=network))

        with assert_no_external_work(), patch_v5_sources():
            run_v5_network_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V5-USER-ADDED-TRUST-ANCHORS-SCOPED"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
            category="V5",
            severity="Low",
            confidence="Medium",
            status="Observed",
            evidence_count=1,
            tags=["network", "trust-anchors", "nsc", "review-required"],
            decision_reason="downgraded: observation-only condition met; score=1; groups=scoped_user_ca:1",
            evidence_groups={"scoped_user_ca": 1},
        )
        self.assertEqual(report.notes, [])

    def test_v5_cleartext_domain_profile_is_scoped_observation(self):
        network = network_model(cleartext_domains=["dev.acme.test"])
        report, _, ctx = make_context(report=make_report(network_security=network))

        with assert_no_external_work(), patch_v5_sources():
            run_v5_network_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
            category="V5",
            severity="Low",
            confidence="Medium",
            status="Observed",
            evidence_count=1,
            tags=["network", "cleartext", "review-required"],
            decision_reason="downgraded: observation-only condition met; score=1; groups=scoped_cleartext:1",
            evidence_groups={"scoped_cleartext": 1},
        )
        self.assertEqual(report.notes, [])

    def test_v5_cleartext_manifest_only_profile_remains_enabled_with_medium_confidence(self):
        report, _, ctx = make_context(report=make_report(uses_cleartext=True))

        with assert_no_external_work(), patch_v5_sources():
            run_v5_network_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V5-CLEARTEXT-TRAFFIC"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V5-CLEARTEXT-TRAFFIC",
            category="V5",
            severity="Medium",
            confidence="Medium",
            status="Enabled",
            evidence_count=1,
            tags=["network", "cleartext", "misconfiguration"],
            decision_reason="score=1; groups=app_wide_cleartext:1",
            evidence_groups={"app_wide_cleartext": 1},
        )
        self.assertEqual(report.notes, [])

    def test_v5_http_url_test_path_is_filtered_to_suppression_note(self):
        report, _, ctx = make_context()
        http = [ev(path="src/test/java/com/acme/ApiTest.java", line=9, snippet="http://api.acme.test")]

        with assert_no_external_work(), patch_v5_sources(http_hits=http):
            run_v5_network_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            ["[V5-HTTP-URL-LITERALS] SUPPRESSED: missing required evidence groups: http_url"],
        )

    def test_v5_http_url_duplicate_evidence_dedupes_finding_but_counts_profile_group(self):
        report, _, ctx = make_context()
        first = ev(line=12, snippet="http://api.acme.test")
        duplicate = ev(line=12, snippet="http://api.acme.test")

        with assert_no_external_work(), patch_v5_sources(http_hits=[first, duplicate]):
            run_v5_network_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V5-HTTP-URL-LITERALS"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V5-HTTP-URL-LITERALS",
            category="V5",
            severity="Low",
            confidence="Medium",
            status="Observed",
            evidence_count=1,
            tags=["network", "http", "review-required"],
            decision_reason="score=2; groups=http_url:2",
            evidence_groups={"http_url": 2},
            stored_evidence_count=1,
        )
        self.assertEqual(report.notes, [])

    def test_v5_weak_tls_honors_context_max_evidence_limit(self):
        report, _, ctx = make_context(max_evidence=1)
        weak_tls = [
            ev(line=20, snippet='SSLContext.getInstance("TLSv1")'),
            ev(line=21, snippet='SSLContext.getInstance("TLSv1.1")'),
            ev(line=22, snippet="tlsVersions(TLS_1_0)"),
        ]

        with assert_no_external_work(), patch_v5_sources(weak_tls_hits=weak_tls):
            run_v5_network_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V5-WEAK-TLS"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V5-WEAK-TLS",
            category="V5",
            severity="High",
            confidence="High",
            status="Confirmed",
            evidence_count=3,
            stored_evidence_count=1,
            truncated_count=2,
            tags=["network", "tls", "legacy"],
        )
        self.assertEqual(report.notes, [])


class TestV4V5Isolation(unittest.TestCase):
    def test_v5_reports_findings_notes_and_evidence_objects_are_isolated(self):
        first_network = network_model(cleartext_domains=["one.acme.test"])
        second_network = network_model(cleartext_domains=["two.acme.test"])
        first_report, _, first_ctx = make_context(report=make_report(network_security=first_network))
        second_report, _, second_ctx = make_context(report=make_report(network_security=second_network))

        with assert_no_external_work(), patch_v5_sources():
            run_v5_network_rules(first_ctx)
            run_v5_network_rules(second_ctx)

        self.assertEqual([finding.rule_id for finding in first_report.findings], ["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"])
        self.assertEqual([finding.rule_id for finding in second_report.findings], ["V5-CLEARTEXT-DOMAIN-EXCEPTIONS"])
        self.assertIsNot(first_report, second_report)
        self.assertIsNot(first_report.findings, second_report.findings)
        self.assertIsNot(first_report.notes, second_report.notes)
        self.assertIsNot(first_report.findings[0], second_report.findings[0])
        self.assertIsNot(first_report.findings[0].evidences, second_report.findings[0].evidences)
        self.assertIsNot(first_report.findings[0].evidences[0], second_report.findings[0].evidences[0])

        first_report.notes.append("only first report")
        first_report.findings[0].evidences.append(ev(line=99, snippet="extra evidence"))
        first_report.findings[0].evidences[0].snippet = "mutated first evidence"

        self.assertEqual(second_report.notes, [])
        self.assertEqual(len(second_report.findings), 1)
        self.assertEqual(len(second_report.findings[0].evidences), 1)
        self.assertEqual(second_report.findings[0].evidence_count_total, 1)
        self.assertEqual(second_report.findings[0].evidences[0].snippet, "cleartext domains=two.acme.test")


if __name__ == "__main__":
    unittest.main()
