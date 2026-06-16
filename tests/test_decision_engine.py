import unittest

from ramo.core.context import AnalysisContext
from ramo.core.decision import RULE_DECISION_PROFILES, evaluate_rule_decision
from ramo.models import (
    DecompiledLayout,
    Evidence,
    NetworkSecurityModel,
    ReportModel,
    RuleDecisionProfile,
)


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


def ev(path="src/main/java/com/acme/App.java", line=1, snippet="signal", source_type="java", group=""):
    return Evidence(path=path, line_no=line, snippet=snippet, source_type=source_type, group=group)


def make_report(network_security=None):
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
    if network_security is not None:
        report.network_security = network_security
    return report


def make_context(max_evidence=200, network_security=None):
    report = make_report(network_security=network_security)
    out = CapturingOutput()
    return report, out, AnalysisContext(report, DecompiledLayout(), out, max_evidence=max_evidence)


def add_context_finding(ctx, *, rule_id="X-CUSTOM", evidences=None, **overrides):
    if evidences is None:
        evidences = [ev()]
    kwargs = {
        "rule_id": rule_id,
        "category": "V2",
        "title": "Synthetic finding",
        "description": "Synthetic description",
        "severity": "High",
        "confidence": "High",
        "status": "Risky",
        "recommendation": "Fix the issue.",
        "references": ["ref"],
        "evidences": evidences,
        "tags": ["tag-a"],
    }
    kwargs.update(overrides)
    return ctx.add_finding(**kwargs)


class TestDecisionEngineProfiles(unittest.TestCase):
    def test_registered_decision_profile_ids_are_exact_stable_set(self):
        self.assertEqual(
            set(RULE_DECISION_PROFILES),
            {
                "V2-HARDCODED-SECRETS",
                "V2-SENSITIVE-LOGGING",
                "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
                "V5-CLEARTEXT-TRAFFIC",
                "V5-HTTP-URL-LITERALS",
                "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
                "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
                "V6-RAW-SQL-CONCAT",
                "V6-WEBVIEW-JS-INTERFACE",
            },
        )

    def test_unknown_rule_preserves_inputs_and_profile_default_group_is_used(self):
        report, _, ctx = make_context()
        unknown = add_context_finding(
            ctx,
            rule_id="X-NO-PROFILE",
            severity="Critical",
            confidence="High",
            status="Confirmed",
            evidences=[ev(snippet="unknown rule evidence")],
        )

        self.assertEqual(unknown.severity, "Critical")
        self.assertEqual(unknown.confidence, "High")
        self.assertEqual(unknown.status, "Confirmed")
        self.assertEqual(unknown.decision_reason, "")
        self.assertEqual(unknown.evidence_groups, {})
        self.assertEqual(unknown.tags, ["tag-a"])

        profiled = add_context_finding(
            ctx,
            rule_id="V5-HTTP-URL-LITERALS",
            category="V5",
            severity="High",
            confidence="High",
            status="Risky",
            evidences=[ev(line=2, snippet='String url = "http://api.acme.test";')],
        )

        self.assertEqual(profiled.severity, "Low")
        self.assertEqual(profiled.confidence, "Medium")
        self.assertEqual(profiled.status, "Observed")
        self.assertEqual(profiled.decision_reason, "score=1; groups=http_url:1")
        self.assertEqual(profiled.evidence_groups, {"http_url": 1})
        self.assertEqual(report.findings, [unknown, profiled])

    def test_score_below_equal_and_above_threshold(self):
        profile = RuleDecisionProfile(
            rule_id="T-SCORE",
            minimum_score=2,
            default_status="Risky",
        )
        one = [ev(line=1, snippet="one")]
        two = [ev(line=1, snippet="one"), ev(line=2, snippet="two")]
        three = two + [ev(line=3, snippet="three")]

        below = evaluate_rule_decision(
            "T-SCORE",
            {"score_group": one},
            profile,
            severity="High",
            confidence="High",
            status="Risky",
        )
        equal = evaluate_rule_decision(
            "T-SCORE",
            {"score_group": two},
            profile,
            severity="High",
            confidence="High",
            status="Risky",
        )
        above = evaluate_rule_decision(
            "T-SCORE",
            {"score_group": three},
            profile,
            severity="High",
            confidence="High",
            status="Risky",
        )

        self.assertFalse(below.should_emit)
        self.assertEqual(below.reason, "evidence score 1 below minimum 2")
        self.assertEqual(below.suppressed_by, ["low_score"])
        self.assertTrue(equal.should_emit)
        self.assertEqual(equal.reason, "score=2; groups=score_group:2")
        self.assertTrue(above.should_emit)
        self.assertEqual(above.reason, "score=3; groups=score_group:3")

    def test_required_groups_and_same_evidence_across_required_groups(self):
        profile = RULE_DECISION_PROFILES["V6-RAW-SQL-CONCAT"]
        shared = ev(line=10, snippet='db.rawQuery("select " + input, null)')

        missing = evaluate_rule_decision(
            "V6-RAW-SQL-CONCAT",
            {"sql_sink": [shared], "concat_or_format": [shared]},
            profile,
            severity="Medium",
            confidence="Medium",
            status="Risky",
        )
        satisfied = evaluate_rule_decision(
            "V6-RAW-SQL-CONCAT",
            {"sql_sink": [shared], "concat_or_format": [shared], "tainted_input": [shared]},
            profile,
            severity="Medium",
            confidence="Medium",
            status="Risky",
        )

        self.assertFalse(missing.should_emit)
        self.assertEqual(missing.reason, "missing required evidence groups: tainted_input")
        self.assertEqual(missing.suppressed_by, ["missing:tainted_input"])
        self.assertEqual(missing.evidence_groups, {"sql_sink": 1, "concat_or_format": 1})
        self.assertTrue(satisfied.should_emit)
        self.assertEqual(satisfied.status, "Confirmed")
        self.assertEqual(satisfied.selected_evidences, [shared])
        self.assertEqual(
            satisfied.reason,
            "strong evidence: Confirmed; score=3; groups=concat_or_format:1,sql_sink:1,tainted_input:1",
        )

    def test_group_weights_repeated_evidence_multiple_groups_and_unknown_groups(self):
        profile = RuleDecisionProfile(
            rule_id="T-WEIGHTS",
            required_evidence_groups=("primary",),
            minimum_score=5,
            group_weights={"primary": 2, "secondary": 3},
            default_status="Risky",
        )
        first = ev(line=1, snippet="primary")
        second = ev(line=2, snippet="secondary")
        third = ev(line=3, snippet="unknown")

        result = evaluate_rule_decision(
            "T-WEIGHTS",
            {"primary": [first, first], "secondary": [second], "unknown": [third]},
            profile,
            severity="High",
            confidence="High",
            status="Risky",
        )

        self.assertTrue(result.should_emit)
        self.assertEqual(result.evidence_groups, {"primary": 2, "secondary": 1, "unknown": 1})
        self.assertEqual(result.reason, "score=8; groups=primary:2,secondary:1,unknown:1")
        self.assertEqual(result.selected_evidences, [first, second, third])

    def test_suppression_fields_for_filtered_and_negative_evidence(self):
        secret_profile = RULE_DECISION_PROFILES["V2-HARDCODED-SECRETS"]
        dropped = ev(
            path="src/test/java/com/acme/Secrets.java",
            line=1,
            snippet='String key = "sk_live_ABCDEFGHIJKLMNOP";',
        )
        kept = ev(line=2, snippet='String key = "sk_live_QRSTUVWXYZabcdef";')

        emitted = evaluate_rule_decision(
            "V2-HARDCODED-SECRETS",
            {"secret_value": [dropped, kept]},
            secret_profile,
            severity="High",
            confidence="High",
            status="Risky",
        )

        self.assertTrue(emitted.should_emit)
        self.assertEqual(emitted.suppressed_by, ["secret_value:test_or_sample_path"])
        self.assertEqual(emitted.reason, "strong evidence: Confirmed; score=2; groups=secret_value:1")
        self.assertTrue(emitted.review_required)

        sql_profile = RULE_DECISION_PROFILES["V6-RAW-SQL-CONCAT"]
        sql = ev(line=10, snippet='db.rawQuery("select " + input, null)')
        negative = evaluate_rule_decision(
            "V6-RAW-SQL-CONCAT",
            {
                "sql_sink": [sql],
                "concat_or_format": [sql],
                "tainted_input": [sql],
                "safe_marker": [ev(line=11, snippet="selectionArgs")],
            },
            sql_profile,
            severity="High",
            confidence="High",
            status="Confirmed",
        )

        self.assertFalse(negative.should_emit)
        self.assertEqual(negative.suppressed_by, ["negative:safe_marker"])
        self.assertEqual(negative.reason, "suppressed by negative evidence group 'safe_marker'")
        self.assertFalse(negative.review_required)

    def test_exact_severity_confidence_and_status_behavior(self):
        secret_profile = RULE_DECISION_PROFILES["V2-HARDCODED-SECRETS"]
        generic_secret = evaluate_rule_decision(
            "V2-HARDCODED-SECRETS",
            {"secret_value": [ev(snippet='String sessionSecret = "prodCredential";')]},
            secret_profile,
            severity="Critical",
            confidence="High",
            status="Confirmed",
        )

        self.assertTrue(generic_secret.should_emit)
        self.assertEqual(generic_secret.severity, "Low")
        self.assertEqual(generic_secret.confidence, "Medium")
        self.assertEqual(generic_secret.status, "Observed")
        self.assertEqual(
            generic_secret.reason,
            "downgraded: observation-only condition met; score=2; groups=secret_value:1",
        )

        network = NetworkSecurityModel(base_cleartext_permitted=True)
        _, _, ctx = make_context(network_security=network)
        cleartext = evaluate_rule_decision(
            "V5-CLEARTEXT-TRAFFIC",
            {"app_wide_cleartext": [ev(source_type="xml", snippet='cleartextTrafficPermitted="true"')]},
            RULE_DECISION_PROFILES["V5-CLEARTEXT-TRAFFIC"],
            severity="Critical",
            confidence="High",
            status="Enabled",
            context=ctx,
        )

        self.assertTrue(cleartext.should_emit)
        self.assertEqual(cleartext.severity, "Medium")
        self.assertEqual(cleartext.confidence, "High")
        self.assertEqual(cleartext.status, "Confirmed")
        self.assertEqual(cleartext.reason, "strong evidence: Confirmed; score=1; groups=app_wide_cleartext:1")
        self.assertFalse(cleartext.review_required)

    def test_selected_evidence_ordering_grouping_and_duplicate_behavior(self):
        profile = RuleDecisionProfile(
            rule_id="T-ORDER",
            required_evidence_groups=("first_group",),
            minimum_score=1,
        )
        first = ev(path="a.java", line=1, snippet="first")
        first_duplicate = ev(path="a.java", line=1, snippet="first")
        second = ev(path="b.java", line=2, snippet="second")
        second_duplicate_different_source = ev(path="b.java", line=2, snippet="second", source_type="xml")
        third = ev(path="c.java", line=3, snippet="third")

        result = evaluate_rule_decision(
            "T-ORDER",
            {
                "first_group": [first, first_duplicate, second],
                "second_group": [second_duplicate_different_source, third],
            },
            profile,
            severity="High",
            confidence="High",
            status="Risky",
        )

        self.assertTrue(result.should_emit)
        self.assertEqual(result.evidence_groups, {"first_group": 3, "second_group": 2})
        self.assertEqual(result.selected_evidences, [first, second, third])
        self.assertEqual(result.reason, "score=5; groups=first_group:3,second_group:2")


class TestAnalysisContextDecisionIntegration(unittest.TestCase):
    def test_add_finding_preserves_profile_fields_and_emits_report_finding(self):
        report, out, ctx = make_context()
        first = ev(line=1, snippet='String base = "http://api.acme.test";')
        second = ev(line=2, snippet='String other = "http://cdn.acme.test";')

        finding = add_context_finding(
            ctx,
            rule_id="V5-HTTP-URL-LITERALS",
            category="V5",
            title="HTTP literals",
            description="HTTP URLs found.",
            severity="High",
            confidence="High",
            status="Risky",
            evidences=[first, second],
            tags=["network"],
            evidences_by_group={"http_url": [first, second]},
        )

        self.assertIs(finding, report.findings[0])
        self.assertEqual(finding.rule_id, "V5-HTTP-URL-LITERALS")
        self.assertEqual(finding.category, "V5")
        self.assertEqual(finding.severity, "Low")
        self.assertEqual(finding.confidence, "Medium")
        self.assertEqual(finding.status, "Observed")
        self.assertEqual(finding.evidences, [first, second])
        self.assertEqual(finding.decision_reason, "score=2; groups=http_url:2")
        self.assertEqual(finding.evidence_groups, {"http_url": 2})
        self.assertEqual(finding.evidence_count_total, 2)
        self.assertEqual(finding.truncated_evidence_count, 0)
        self.assertEqual(finding.suppressed_count, 0)
        self.assertEqual(finding.tags, ["network", "review-required"])
        self.assertIn("    Rule: V5-HTTP-URL-LITERALS", out.raw_lines)
        self.assertIn(f"    - {first.grep_like()}", out.raw_lines)

    def test_context_emits_original_limited_evidence_after_profile_filtering(self):
        report, _, ctx = make_context()
        filtered = ev(
            path="src/test/java/com/acme/Secrets.java",
            line=1,
            snippet='String key = "sk_live_ABCDEFGHIJKLMNOP";',
        )
        retained = ev(
            path="src/main/java/com/acme/Secrets.java",
            line=2,
            snippet='String key = "sk_live_QRSTUVWXYZabcdef";',
        )
        evidences_by_group = {"secret_value": [filtered, retained]}

        decision = evaluate_rule_decision(
            "V2-HARDCODED-SECRETS",
            evidences_by_group,
            RULE_DECISION_PROFILES["V2-HARDCODED-SECRETS"],
            severity="High",
            confidence="High",
            status="Risky",
        )

        self.assertTrue(decision.should_emit)
        self.assertEqual(decision.selected_evidences, [retained])
        self.assertNotIn(filtered, decision.selected_evidences)
        self.assertEqual(decision.suppressed_by, ["secret_value:test_or_sample_path"])
        self.assertTrue(decision.review_required)

        # Baseline: AnalysisContext currently stores the original limited evidence
        # rather than DecisionResult.selected_evidences.
        finding = add_context_finding(
            ctx,
            rule_id="V2-HARDCODED-SECRETS",
            evidences=[filtered, retained],
            evidences_by_group=evidences_by_group,
        )

        self.assertIs(finding, report.findings[0])
        self.assertEqual(finding.evidences, [filtered, retained])
        self.assertIn(filtered, finding.evidences)
        self.assertNotEqual(decision.selected_evidences, finding.evidences)
        self.assertEqual(finding.evidence_count_total, 2)
        self.assertEqual(finding.truncated_evidence_count, 0)
        self.assertEqual(finding.suppressed_count, 0)
        self.assertEqual(finding.tags, ["tag-a", "review-required"])

    def test_suppressed_finding_adds_note_and_does_not_change_findings(self):
        report, out, ctx = make_context()
        sql = ev(line=10, snippet='db.rawQuery("select " + input, null)')

        finding = add_context_finding(
            ctx,
            rule_id="V6-RAW-SQL-CONCAT",
            category="V6",
            evidences=[sql],
            evidences_by_group={
                "sql_sink": [sql],
                "concat_or_format": [sql],
                "tainted_input": [sql],
                "safe_marker": [ev(line=11, snippet="selectionArgs")],
            },
        )

        note = "[V6-RAW-SQL-CONCAT] SUPPRESSED: suppressed by negative evidence group 'safe_marker'"
        self.assertIsNone(finding)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [note])
        self.assertIn(f"[*] {note}", out.raw_lines)

    def test_evidence_limit_below_equal_and_above_limit(self):
        cases = (
            ("below", 1, 1, 1, 0),
            ("equal", 2, 2, 2, 0),
            ("above", 3, 2, 3, 1),
        )
        for label, evidence_count, stored_count, total_count, truncated_count in cases:
            with self.subTest(label=label):
                _, _, ctx = make_context(max_evidence=2)
                evidences = [
                    ev(line=i, snippet=f"limit evidence {i}")
                    for i in range(1, evidence_count + 1)
                ]

                finding = add_context_finding(
                    ctx,
                    rule_id=f"X-LIMIT-{label.upper()}",
                    evidences=evidences,
                )

                self.assertEqual(len(finding.evidences), stored_count)
                self.assertEqual(finding.evidence_count_total, total_count)
                self.assertEqual(finding.truncated_evidence_count, truncated_count)
                self.assertEqual(finding.suppressed_count, truncated_count)

    def test_add_note_preserves_order_and_deduplicates_report_notes(self):
        report, out, ctx = make_context()

        ctx.add_note("first note")
        ctx.add_note("second note")
        ctx.add_note("first note")

        self.assertEqual(report.notes, ["first note", "second note"])
        self.assertEqual(
            out.raw_lines,
            ["[*] first note", "[*] second note", "[*] first note"],
        )

    def test_independent_reports_and_contexts_are_isolated(self):
        report_one, _, ctx_one = make_context()
        report_two, _, ctx_two = make_context()

        ctx_one.add_note("only report one")
        finding_one = add_context_finding(
            ctx_one,
            rule_id="X-ONE",
            evidences=[ev(line=1, snippet="one")],
        )
        finding_two = add_context_finding(
            ctx_two,
            rule_id="X-TWO",
            evidences=[ev(line=2, snippet="two")],
        )

        self.assertEqual(report_one.notes, ["only report one"])
        self.assertEqual(report_two.notes, [])
        self.assertEqual(report_one.findings, [finding_one])
        self.assertEqual(report_two.findings, [finding_two])
        self.assertEqual(report_one.findings[0].rule_id, "X-ONE")
        self.assertEqual(report_two.findings[0].rule_id, "X-TWO")


if __name__ == "__main__":
    unittest.main()
