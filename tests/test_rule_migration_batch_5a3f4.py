from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ramo.core.context import AnalysisContext
from ramo.core.path_privacy import PathPrivacy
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
    ReportModel,
    RuleNote,
    SourceState,
)
from ramo.output import Output
from ramo.reporting.html_helpers import html_escape
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.rules.registry import LegacyOutputType, RULE_REGISTRY, RULES_BY_ID
from ramo.rules.v8_resilience import run_v8_resilience_rules


RULE_ID = "V8-SAFETYNET-LEGACY"
TRUTHFUL_TITLE = "Legacy SafetyNet references observed"
OLD_ABSENCE_CLAIM = "without local Play Integrity references"
NO_PLAY_MESSAGE = (
    "[V8-SAFETYNET-LEGACY] Legacy SafetyNet references observed: "
    "observed 1 evidence lines across 1 files."
)
CO_PRESENCE_MESSAGE = (
    "[V8-SAFETYNET-LEGACY] Legacy SafetyNet references observed; "
    "Play Integrity references also observed: observed 1 evidence lines across 1 files."
)
FORBIDDEN_ABSENCE_WORDING = (
    "without play integrity",
    "no play integrity",
    "play integrity absent",
    "play integrity not detected",
    "migration missing",
    "replacement missing",
)


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
    )


def make_context(
    layout: DecompiledLayout | None = None,
    *,
    report: ReportModel | None = None,
    out: Output | None = None,
) -> AnalysisContext:
    return AnalysisContext(
        report or make_report(),
        layout or DecompiledLayout(),
        out or Output(enable_color=False),
        max_evidence=20,
    )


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


def record_complete_required_sources(ctx: AnalysisContext) -> None:
    record_source(ctx, "jadx_source", SourceState.COMPLETE)
    record_source(ctx, "apktool_tree", SourceState.COMPLETE)


def result_for(ctx: AnalysisContext, rule_id: str = RULE_ID) -> CheckResult:
    return next(result for result in ctx.report.check_results if result.rule_id == rule_id)


def synthetic_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finalizer fixture",
        description="Manual contradiction fixture for final consistency validation.",
        severity="Medium",
        confidence="Medium",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the fixture.",
        references=[],
    )


def run_synthetic_sources(
    sources: tuple[tuple[str, str], ...],
) -> tuple[AnalysisContext, str, str]:
    with tempfile.TemporaryDirectory() as temp_dir:
        paths: list[str] = []
        for name, content in sources:
            path = Path(temp_dir) / name
            path.write_text(content, encoding="utf-8")
            paths.append(str(path))
        ctx = make_context(DecompiledLayout(java_files=paths))
        stream = io.StringIO()
        with redirect_stdout(stream):
            run_v8_resilience_rules(ctx)
        return ctx, stream.getvalue(), temp_dir


def safety_rule_notes(ctx: AnalysisContext) -> list[RuleNote]:
    return [note for note in ctx.report.rule_notes if note.rule_id == RULE_ID]


def safety_legacy_notes(ctx: AnalysisContext) -> list[str]:
    return [note for note in ctx.report.notes if note.startswith(f"[{RULE_ID}]")]


class SafetyNetDetectorSemanticsTests(unittest.TestCase):
    def assert_no_absence_claim(self, *values: str) -> None:
        rendered = "\n".join(values).lower()
        self.assertNotIn(OLD_ABSENCE_CLAIM.lower(), rendered)
        for wording in FORBIDDEN_ABSENCE_WORDING:
            self.assertNotIn(wording, rendered)

    def test_safetynet_only_emits_one_truthful_structured_and_legacy_note(self) -> None:
        ctx, console, _ = run_synthetic_sources(((
            "Legacy.java",
            "class Legacy { void check() { SafetyNet.getClient(this).attest(); } }",
        ),))
        structured = safety_rule_notes(ctx)
        legacy = safety_legacy_notes(ctx)
        self.assertEqual(len(structured), 1)
        self.assertEqual(len(legacy), 1)
        self.assertEqual(structured[0].message, NO_PLAY_MESSAGE)
        self.assertTrue(legacy[0].startswith(f"{NO_PLAY_MESSAGE} Sample: "))
        self.assertEqual(ctx.report.notes.count(legacy[0]), 1)
        self.assertFalse(any(finding.rule_id == RULE_ID for finding in ctx.report.findings))
        self.assertNotIn("Play Integrity", structured[0].message)
        self.assert_no_absence_claim(structured[0].message, legacy[0], console)

    def test_same_file_copresence_emits_one_positive_context_note_and_review(self) -> None:
        ctx, _, _ = run_synthetic_sources(((
            "Modernizing.java",
            "class Modernizing { void check() { SafetyNet.getClient(this).attest(); "
            "IntegrityManager.requestIntegrityToken(); } }",
        ),))
        record_complete_required_sources(ctx)
        self.assertEqual([note.message for note in safety_rule_notes(ctx)], [CO_PRESENCE_MESSAGE])
        self.assertEqual(len(safety_legacy_notes(ctx)), 1)
        self.assertIn("Play Integrity references also observed", safety_legacy_notes(ctx)[0])
        self.assert_no_absence_claim(safety_rule_notes(ctx)[0].message, safety_legacy_notes(ctx)[0])
        finalize_migrated_rule_results(ctx)
        self.assertEqual(result_for(ctx).outcome, CheckOutcome.REVIEW)

    def test_cross_file_copresence_never_suppresses_safetynet(self) -> None:
        ctx, _, _ = run_synthetic_sources((
            ("Legacy.java", "class Legacy { Object client = SafetyNet.getClient(this); }"),
            ("Modern.java", "class Modern { Object manager = new IntegrityManager(); }"),
        ))
        record_complete_required_sources(ctx)
        self.assertEqual([note.message for note in safety_rule_notes(ctx)], [CO_PRESENCE_MESSAGE])
        self.assertEqual(len(safety_legacy_notes(ctx)), 1)
        finalize_migrated_rule_results(ctx)
        self.assertEqual((result_for(ctx).outcome, result_for(ctx).note_count), (CheckOutcome.REVIEW, 1))

    def test_play_integrity_only_and_neither_create_no_safetynet_observation(self) -> None:
        cases = (
            ("play-only", "class Modern { void check() { IntegrityManager.requestIntegrityToken(); } }"),
            ("neither", "class Neutral { void check() { System.out.println(\"ok\"); } }"),
        )
        for name, content in cases:
            with self.subTest(name=name):
                ctx, _, _ = run_synthetic_sources(((f"{name}.java", content),))
                record_complete_required_sources(ctx)
                self.assertEqual(safety_rule_notes(ctx), [])
                self.assertEqual(safety_legacy_notes(ctx), [])
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx)
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (CheckOutcome.UNKNOWN, "Medium", "semantic-negative-not-provable"),
                )
                self.assertNotIn(result.outcome, {CheckOutcome.PASS, CheckOutcome.NOT_APPLICABLE})

    def test_multiple_safetynet_hits_produce_one_bounded_deterministic_summary(self) -> None:
        ctx, _, _ = run_synthetic_sources(((
            "Legacy.java",
            "class Legacy {\n"
            "  Object first = new SafetyNetClient();\n"
            "  Object second = SafetyNet.getClient(this);\n"
            "  void check() { client.attest(); }\n"
            "}",
        ),))
        structured = safety_rule_notes(ctx)
        self.assertEqual(len(structured), 1)
        self.assertEqual(len(safety_legacy_notes(ctx)), 1)
        self.assertEqual(
            structured[0].message,
            "[V8-SAFETYNET-LEGACY] Legacy SafetyNet references observed: "
            "observed 3 evidence lines across 1 files.",
        )
        self.assertLessEqual(len(structured[0].message), 2000)


class SafetyNetCheckResultTests(unittest.TestCase):
    def test_contract_and_actual_positive_are_exact(self) -> None:
        contract = CONTRACTS_BY_RULE_ID[RULE_ID]
        self.assertEqual(contract.required_sources, ("jadx_source", "apktool_tree"))
        self.assertIs(contract.positive_outcome, CheckOutcome.REVIEW)
        ctx, _, _ = run_synthetic_sources(((
            "Legacy.java",
            "class Legacy { Object client = SafetyNet.getClient(this); }",
        ),))
        record_complete_required_sources(ctx)
        finalize_migrated_rule_results(ctx)
        result = result_for(ctx)
        self.assertEqual(
            (
                result.outcome,
                result.confidence,
                result.reason_code,
                result.finding_count,
                result.note_count,
                result.required_sources,
                result.available_sources,
            ),
            (
                CheckOutcome.REVIEW,
                "Medium",
                "note-present",
                0,
                1,
                ("jadx_source", "apktool_tree"),
                ("jadx_source", "apktool_tree"),
            ),
        )

    def test_zero_note_source_precedence_is_exact(self) -> None:
        cases = (
            ("jadx_source", SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            ("apktool_tree", SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            ("apktool_tree", SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            ("apktool_tree", SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            ("apktool_tree", SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
        )
        for source_id, state, outcome, reason in cases:
            with self.subTest(source_id=source_id, state=state):
                ctx = make_context()
                other = "apktool_tree" if source_id == "jadx_source" else "jadx_source"
                record_source(ctx, other, SourceState.COMPLETE)
                record_source(ctx, source_id, state)
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx)
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (outcome, "High", reason),
                )
                self.assertEqual(result.available_sources, (other,))

        unavailable = make_context()
        record_source(unavailable, "jadx_source", SourceState.COMPLETE)
        finalize_migrated_rule_results(unavailable)
        self.assertEqual(
            (
                result_for(unavailable).outcome,
                result_for(unavailable).confidence,
                result_for(unavailable).reason_code,
                result_for(unavailable).available_sources,
            ),
            (CheckOutcome.UNKNOWN, "High", "required-source-unavailable", ("jadx_source",)),
        )

    def test_positive_wins_over_each_partial_required_source(self) -> None:
        for partial_source in ("jadx_source", "apktool_tree"):
            with self.subTest(partial_source=partial_source):
                ctx, _, _ = run_synthetic_sources(((
                    "Legacy.java",
                    "class Legacy { Object client = SafetyNet.getClient(this); }",
                ),))
                other = "apktool_tree" if partial_source == "jadx_source" else "jadx_source"
                record_source(ctx, partial_source, SourceState.PARTIAL)
                record_source(ctx, other, SourceState.COMPLETE)
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx)
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code, result.note_count),
                    (CheckOutcome.REVIEW, "Medium", "note-present", 1),
                )
                self.assertEqual(result.available_sources, (other,))
                self.assertEqual(
                    result.coverage_notes,
                    (f"Required source {partial_source} is PARTIAL.",),
                )


class FinalMigrationAndSafetyTests(unittest.TestCase):
    def test_registry_contracts_and_results_are_exactly_forty_three_in_order(self) -> None:
        registry_ids = tuple(entry.rule_id for entry in RULE_REGISTRY)
        self.assertEqual(len(registry_ids), 43)
        self.assertEqual(len(MIGRATED_RULE_IDS), 43)
        self.assertEqual(MIGRATED_RULE_IDS, registry_ids)
        self.assertEqual(tuple(CONTRACTS_BY_RULE_ID), registry_ids)
        self.assertEqual(set(registry_ids) - set(MIGRATED_RULE_IDS), set())

        identity = RULES_BY_ID[RULE_ID]
        self.assertEqual(
            (identity.rule_id, identity.title, identity.category, identity.legacy_output_type),
            (RULE_ID, TRUTHFUL_TITLE, "V8", LegacyOutputType.NOTE),
        )
        self.assertNotIn(OLD_ABSENCE_CLAIM, identity.title)

        ctx = make_context()
        finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in ctx.report.check_results), registry_ids)
        for result in ctx.report.check_results:
            kind = RULES_BY_ID[result.rule_id].legacy_output_type
            if kind is LegacyOutputType.FINDING:
                self.assertEqual(result.note_count, 0)
            else:
                self.assertEqual(result.finding_count, 0)

    def test_finalization_is_terminal_and_detects_late_observations(self) -> None:
        ctx = make_context()
        finalize_migrated_rule_results(ctx)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)
        with redirect_stdout(io.StringIO()):
            ctx.add_rule_note(RULE_ID, NO_PLAY_MESSAGE)
        with self.assertRaisesRegex(ValueError, "note_count mismatch"):
            validate_migrated_rule_results(ctx)

        finding_ctx = make_context()
        finalize_migrated_rule_results(finding_ctx)
        finding_ctx.report.findings.append(synthetic_finding("V5-WEAK-TLS"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(finding_ctx)

    def test_mixed_safetynet_state_and_wrong_note_count_fail_atomically(self) -> None:
        mixed = make_context()
        mixed.report.rule_notes.append(RuleNote(RULE_ID, NO_PLAY_MESSAGE))
        mixed.report.findings.append(synthetic_finding(RULE_ID))
        with self.assertRaisesRegex(ValueError, "NOTE registry rule.*cannot link Findings"):
            finalize_migrated_rule_results(mixed)
        self.assertEqual(mixed.report.check_results, [])
        self.assertFalse(mixed.rule_result_finalization_complete)

        wrong = make_context()
        wrong.report.rule_notes.append(RuleNote(RULE_ID, NO_PLAY_MESSAGE))
        with self.assertRaisesRegex(ValueError, "note_count mismatch"):
            wrong.record_check_result(CheckResult(
                rule_id=RULE_ID,
                outcome=CheckOutcome.REVIEW,
                confidence="Medium",
                reason_code="note-present",
                required_sources=("jadx_source", "apktool_tree"),
                note_count=2,
            ))
        self.assertEqual(wrong.report.check_results, [])


class SafetyNetPrivacyAndReportingTests(unittest.TestCase):
    def test_public_outputs_are_safe_unmutated_and_not_human_duplicated(self) -> None:
        secret = "SyntheticSafetyNetSecretForTestOnly"
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "Legacy.java"
            source.write_text(
                "class Legacy { String token = \""
                + secret
                + "\"; void check() { SafetyNet.getClient(this).attest(); } }",
                encoding="utf-8",
            )
            txt_path = Path(temp_dir) / "report.txt"
            privacy = PathPrivacy(repository_root=temp_dir)
            out = Output(
                enable_color=False,
                txt_path=txt_path,
                text_sanitizer=privacy.sanitize_text,
                external_text_sanitizer=lambda text: privacy.sanitize_text(text, external=True),
                path_formatter=privacy.public_path,
            )
            ctx = make_context(DecompiledLayout(java_files=[str(source)]), out=out)
            record_complete_required_sources(ctx)
            stream = io.StringIO()
            try:
                with redirect_stdout(stream):
                    run_v8_resilience_rules(ctx)
                    finalize_migrated_rule_results(ctx)
                    ctx.emit_check_results()
            finally:
                out.close()
            console = stream.getvalue()
            txt = txt_path.read_text(encoding="utf-8")
            legacy = safety_legacy_notes(ctx)[0]
            internal_note = safety_rule_notes(ctx)[0]
            internal_message = internal_note.message
            public = report_to_dict(ctx.report, privacy)
            html = build_html_report(ctx.report, [], privacy)

        public_text = json.dumps(public, ensure_ascii=False)
        for rendered in (public_text, html, console, txt):
            self.assertNotIn(temp_dir, rendered)
            self.assertNotIn(secret, rendered)
            self.assertNotIn(OLD_ABSENCE_CLAIM, rendered)
        self.assertEqual(public["rule_notes"][-1]["rule_id"], RULE_ID)
        self.assertEqual(public["check_results"][-1]["note_count"], 1)
        self.assertEqual(internal_note.message, internal_message)
        self.assertEqual(console.count(legacy), 1)
        self.assertEqual(txt.count(legacy), 1)
        self.assertEqual(html.count(html_escape(legacy)), 1)
        self.assertNotIn("Structured RuleNotes", html)


if __name__ == "__main__":
    unittest.main()
