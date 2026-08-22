from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout

from ramo.core.context import AnalysisContext
from ramo.models import DecompiledLayout, Evidence, ReportModel
from ramo.output import Output
from ramo.reporting.json_reporter import report_to_dict


def make_context(*, max_evidence: int = 10) -> AnalysisContext:
    report = ReportModel(
        tool_name="RAMO", tool_tagline="Static review", tool_version="test",
        apk_path="Synthetic.apk", apk_name="Synthetic.apk", output_base="reports",
        started_at="2026-08-22T00:00:00Z",
    )
    return AnalysisContext(report, DecompiledLayout(), Output(enable_color=False), max_evidence=max_evidence)


def evidence(path: str, line_no: int, snippet: str) -> Evidence:
    return Evidence(path=path, line_no=line_no, snippet=snippet, source_type="java")


def add_http_finding(
    ctx: AnalysisContext,
    candidates: list[Evidence],
    group: list[Evidence],
):
    with redirect_stdout(io.StringIO()):
        return ctx.add_finding(
            rule_id="V5-HTTP-URL-LITERALS",
            category="V5",
            title="HTTP literal",
            description="Synthetic profile-evidence fixture.",
            severity="Low",
            confidence="Medium",
            status="Observed",
            recommendation="Use HTTPS.",
            references=[],
            evidences=candidates,
            evidences_by_group={"http_url": group},
        )


class SelectedEvidenceStorageTests(unittest.TestCase):
    def test_profile_suppressor_evidence_is_not_stored(self) -> None:
        ctx = make_context()
        documentation = evidence("/workspace/docs/Readme.java", 1, "http://docs.example.test")
        app = evidence("/workspace/app/Main.java", 2, "http://api.example.test")
        finding = add_http_finding(ctx, [documentation, app], [documentation, app])
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidences, [app])
        self.assertEqual((finding.severity, finding.confidence, finding.status), ("Low", "Medium", "Observed"))

    def test_selected_evidence_uses_original_bounded_candidate_order(self) -> None:
        ctx = make_context()
        first = evidence("/workspace/app/Main.java", 1, "http://one.example.test")
        second = evidence("/workspace/app/Main.java", 2, "http://two.example.test")
        third = evidence("/workspace/app/Main.java", 3, "http://three.example.test")
        finding = add_http_finding(ctx, [first, second, third], [third, first, second])
        assert finding is not None
        self.assertEqual(finding.evidences, [first, second, third])

    def test_group_evidence_outside_bounded_candidates_cannot_be_stored(self) -> None:
        ctx = make_context()
        candidate = evidence("/workspace/app/Main.java", 1, "http://api.example.test")
        outside = evidence("/workspace/app/Other.java", 9, "http://outside.example.test")
        finding = add_http_finding(ctx, [candidate], [outside, candidate])
        assert finding is not None
        self.assertEqual(finding.evidences, [candidate])

    def test_duplicates_are_not_resurrected_and_storage_stays_bounded(self) -> None:
        ctx = make_context(max_evidence=1)
        first = evidence("/workspace/app/Main.java", 1, "http://one.example.test")
        duplicate = evidence("/workspace/app/Main.java", 1, "http://duplicate-text.example.test")
        second = evidence("/workspace/app/Main.java", 2, "http://two.example.test")
        finding = add_http_finding(ctx, [first, duplicate, second], [second, duplicate, first, first])
        assert finding is not None
        self.assertEqual(finding.evidences, [first])
        self.assertEqual((finding.evidence_count_total, finding.truncated_evidence_count), (1, 0))

    def test_duplicate_group_evidence_is_not_resurrected_across_groups(self) -> None:
        ctx = make_context()
        shared = evidence("/workspace/app/Main.java", 1, "Log.d(\"token\", token)")
        with redirect_stdout(io.StringIO()):
            finding = ctx.add_finding(
                rule_id="V2-SENSITIVE-LOGGING",
                category="V2",
                title="Sensitive logging",
                description="Synthetic multi-group profile fixture.",
                severity="Medium",
                confidence="Medium",
                status="Risky",
                recommendation="Remove sensitive logs.",
                references=[],
                evidences=[shared],
                evidences_by_group={
                    "log_sink": [shared, shared],
                    "sensitive_identifier": [shared, shared],
                },
            )
        assert finding is not None
        self.assertEqual(finding.evidences, [shared])

    def test_unprofiled_finding_behavior_is_unchanged(self) -> None:
        ctx = make_context(max_evidence=1)
        first = evidence("/workspace/app/Main.java", 1, "MessageDigest.getInstance(\"MD5\")")
        second = evidence("/workspace/app/Main.java", 2, "MessageDigest.getInstance(\"SHA-1\")")
        with redirect_stdout(io.StringIO()):
            finding = ctx.add_finding(
                rule_id="V3-WEAK-HASH",
                category="V3",
                title="Weak hash",
                description="Synthetic unprofiled fixture.",
                severity="High",
                confidence="High",
                status="Confirmed",
                recommendation="Use a stronger digest.",
                references=[],
                evidences=[first, second],
            )
        assert finding is not None
        self.assertEqual(finding.evidences, [first])
        self.assertEqual((finding.evidence_count_total, finding.truncated_evidence_count), (2, 1))
        self.assertEqual((finding.severity, finding.confidence, finding.status), ("High", "High", "Confirmed"))

    def test_selected_evidence_still_uses_public_privacy_boundary(self) -> None:
        ctx = make_context()
        raw = evidence(r"C:\private\app\Main.java", 1, "http://api.example.test")
        finding = add_http_finding(ctx, [raw], [raw])
        assert finding is not None
        public = report_to_dict(ctx.report)
        public_path = public["findings"][0]["evidences"][0]["path"]
        self.assertNotEqual(public_path, raw.path)
        self.assertEqual(finding.evidences[0].path, raw.path)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
