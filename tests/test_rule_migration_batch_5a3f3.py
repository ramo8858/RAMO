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
    ManifestModel,
    ReportModel,
    RuleNote,
    SourceState,
)
from ramo.output import Output
from ramo.rules.registry import LegacyOutputType, RULE_REGISTRY, RULES_BY_ID
from ramo.rules.v7_code_quality import run_v7_code_quality_rules
from ramo.rules.v8_resilience import run_v8_resilience_rules


NEW_RULE_IDS = (
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ROOT-DETECTION",
    "V8-ANTI-DEBUG",
    "V8-INTEGRITY-CHECKS",
    "V8-EMULATOR-DETECTION",
)

EXPECTED_SOURCES = {
    "V7-WEAK-OBFUSCATION-HEURISTIC": ("jadx_source",),
    "V8-ROOT-DETECTION": ("jadx_source", "apktool_tree", "native_strings"),
    "V8-ANTI-DEBUG": ("jadx_source", "apktool_tree"),
    "V8-INTEGRITY-CHECKS": ("jadx_source",),
    "V8-EMULATOR-DETECTION": ("jadx_source", "apktool_tree", "native_strings"),
}


def make_context(layout: DecompiledLayout | None = None) -> AnalysisContext:
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-22T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
    )
    return AnalysisContext(
        report,
        layout or DecompiledLayout(),
        Output(enable_color=False),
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


def result_for(ctx: AnalysisContext, rule_id: str):
    return next(result for result in ctx.report.check_results if result.rule_id == rule_id)


def synthetic_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=rule_id[:2],
        title="Synthetic finalizer fixture",
        description="Manual contradiction fixture for terminal validation only.",
        severity="Medium",
        confidence="Medium",
        status="Observed",
        source_type="synthetic",
        recommendation="Review the fixture.",
        references=[],
    )


def run_v8(ctx: AnalysisContext) -> None:
    with redirect_stdout(io.StringIO()):
        run_v8_resilience_rules(ctx)


class MigrationBoundaryAndFinalizationTests(unittest.TestCase):
    def test_exact_forty_two_migrated_and_only_safetynet_remains_note_kind(self) -> None:
        registry_ids = tuple(entry.rule_id for entry in RULE_REGISTRY)
        self.assertEqual(len(registry_ids), 43)
        self.assertEqual(len(MIGRATED_RULE_IDS), 42)
        self.assertEqual(
            MIGRATED_RULE_IDS,
            tuple(rule_id for rule_id in registry_ids if rule_id != "V8-SAFETYNET-LEGACY"),
        )
        remaining = tuple(rule_id for rule_id in registry_ids if rule_id not in MIGRATED_RULE_IDS)
        self.assertEqual(remaining, ("V8-SAFETYNET-LEGACY",))
        self.assertIs(
            RULES_BY_ID[remaining[0]].legacy_output_type,
            LegacyOutputType.NOTE,
        )

    def test_five_contracts_have_exact_sources_and_review_outcomes(self) -> None:
        self.assertEqual(
            {rule_id: CONTRACTS_BY_RULE_ID[rule_id].required_sources for rule_id in NEW_RULE_IDS},
            EXPECTED_SOURCES,
        )
        self.assertTrue(
            all(CONTRACTS_BY_RULE_ID[rule_id].positive_outcome is CheckOutcome.REVIEW for rule_id in NEW_RULE_IDS)
        )

    def test_finalizer_preserves_registry_order_is_terminal_and_detects_late_mutations(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        results = finalize_migrated_rule_results(ctx)
        self.assertEqual(tuple(result.rule_id for result in results), MIGRATED_RULE_IDS)
        with self.assertRaisesRegex(RuntimeError, "already complete"):
            finalize_migrated_rule_results(ctx)

        with redirect_stdout(io.StringIO()):
            ctx.add_rule_note("V8-ANTI-DEBUG", "Late anti-debug observation.")
        with self.assertRaisesRegex(ValueError, "note_count mismatch"):
            validate_migrated_rule_results(ctx)

        finding_ctx = make_context()
        record_complete_sources(finding_ctx)
        finalize_migrated_rule_results(finding_ctx)
        finding_ctx.report.findings.append(synthetic_finding("V5-WEAK-TLS"))
        with self.assertRaisesRegex(ValueError, "finding_count mismatch"):
            validate_migrated_rule_results(finding_ctx)

    def test_mixed_note_rule_observations_fail_finalization_atomically(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        ctx.report.rule_notes.append(RuleNote("V8-ANTI-DEBUG", "Observed."))
        ctx.report.findings.append(synthetic_finding("V8-ANTI-DEBUG"))
        with self.assertRaisesRegex(ValueError, "NOTE registry rule.*cannot link Findings"):
            finalize_migrated_rule_results(ctx)
        self.assertEqual(ctx.report.check_results, [])
        self.assertFalse(ctx.rule_result_finalization_complete)


class NoteDecisionContractTests(unittest.TestCase):
    def test_complete_zero_notes_are_unknown_medium_for_all_five(self) -> None:
        ctx = make_context()
        record_complete_sources(ctx)
        finalize_migrated_rule_results(ctx)
        for rule_id in NEW_RULE_IDS:
            with self.subTest(rule_id=rule_id):
                result = result_for(ctx, rule_id)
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
                        CheckOutcome.UNKNOWN,
                        "Medium",
                        "semantic-negative-not-provable",
                        0,
                        0,
                        EXPECTED_SOURCES[rule_id],
                        EXPECTED_SOURCES[rule_id],
                    ),
                )

    def test_zero_note_degraded_source_precedence_and_complete_only_availability(self) -> None:
        cases = (
            (SourceState.ERROR, CheckOutcome.ERROR, "required-source-error"),
            (SourceState.PARTIAL, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.MISSING, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (SourceState.UNSUPPORTED, CheckOutcome.UNKNOWN, "required-source-incomplete"),
            (None, CheckOutcome.UNKNOWN, "required-source-unavailable"),
        )
        for state, outcome, reason in cases:
            with self.subTest(state=state):
                ctx = make_context()
                record_source(ctx, "jadx_source", SourceState.COMPLETE)
                if state is not None:
                    record_source(ctx, "apktool_tree", state)
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx, "V8-ANTI-DEBUG")
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code),
                    (outcome, "High", reason),
                )
                self.assertEqual(result.available_sources, ("jadx_source",))


class ActualFiveRuleTests(unittest.TestCase):
    def test_actual_v7_positive_preserves_legacy_note_and_is_review(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "HardeningProbe.java"
            source.write_text(
                "\n".join(f"class DescriptiveClassName{index:02d} {{}}" for index in range(40)),
                encoding="utf-8",
            )
            layout = DecompiledLayout(
                jadx_dir=temp_dir,
                sources_root=temp_dir,
                java_files=[str(source)],
            )
            ctx = make_context(layout)
            record_source(ctx, "jadx_source", SourceState.COMPLETE)
            with redirect_stdout(io.StringIO()):
                run_v7_code_quality_rules(ctx)
        notes = [note for note in ctx.report.rule_notes if note.rule_id == NEW_RULE_IDS[0]]
        self.assertEqual(len(notes), 1)
        legacy = [
            message
            for message in ctx.report.notes
            if message.startswith("[V7-WEAK-OBFUSCATION-HEURISTIC]")
        ]
        self.assertEqual(len(legacy), 1)
        self.assertIn(f"path={temp_dir}", legacy[0])
        self.assertNotIn("path=", notes[0].message)
        self.assertFalse(any(finding.rule_id == NEW_RULE_IDS[0] for finding in ctx.report.findings))
        finalize_migrated_rule_results(ctx)
        result = result_for(ctx, NEW_RULE_IDS[0])
        self.assertEqual(
            (result.outcome, result.confidence, result.reason_code, result.finding_count, result.note_count),
            (CheckOutcome.REVIEW, "Medium", "note-present", 0, 1),
        )

    def test_actual_v8_positive_contracts_preserve_legacy_notes(self) -> None:
        cases = (
            ("V8-ROOT-DETECTION", 'class Probe { void check() { Runtime.getRuntime().exec("/system/xbin/su"); } }'),
            ("V8-ANTI-DEBUG", "class Probe { boolean check() { return Debug.isDebuggerConnected(); } }"),
            ("V8-INTEGRITY-CHECKS", "class Probe { void check() { pm.getPackageInfo(name, PackageManager.GET_SIGNATURES); } }"),
            ("V8-EMULATOR-DETECTION", 'class Probe { boolean check() { return Build.MODEL.contains("generic"); } }'),
        )
        for rule_id, content in cases:
            with self.subTest(rule_id=rule_id), tempfile.TemporaryDirectory() as temp_dir:
                source = Path(temp_dir) / "Probe.java"
                source.write_text(content, encoding="utf-8")
                ctx = make_context(DecompiledLayout(java_files=[str(source)]))
                record_complete_sources(ctx)
                run_v8(ctx)
                notes = [note for note in ctx.report.rule_notes if note.rule_id == rule_id]
                self.assertEqual(len(notes), 1)
                legacy = [
                    message
                    for message in ctx.report.notes
                    if message.startswith(f"[{rule_id}]")
                ]
                self.assertEqual(len(legacy), 1)
                self.assertIn("Sample:", legacy[0])
                self.assertNotIn("Sample:", notes[0].message)
                self.assertNotIn(temp_dir, notes[0].message)
                self.assertFalse(any(finding.rule_id == rule_id for finding in ctx.report.findings))
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx, rule_id)
                self.assertEqual(
                    (result.outcome, result.confidence, result.reason_code, result.finding_count, result.note_count),
                    (CheckOutcome.REVIEW, "Medium", "note-present", 0, 1),
                )

    def test_root_and_emulator_positive_survive_degraded_native_strings(self) -> None:
        cases = (
            ("V8-ROOT-DETECTION", 'class Probe { void check() { Runtime.getRuntime().exec("/system/xbin/su"); } }'),
            ("V8-EMULATOR-DETECTION", 'class Probe { boolean check() { return Build.MODEL.contains("generic"); } }'),
        )
        for rule_id, content in cases:
            with self.subTest(rule_id=rule_id), tempfile.TemporaryDirectory() as temp_dir:
                source = Path(temp_dir) / "Probe.java"
                source.write_text(content, encoding="utf-8")
                ctx = make_context(DecompiledLayout(java_files=[str(source)]))
                record_source(ctx, "jadx_source", SourceState.COMPLETE)
                record_source(ctx, "apktool_tree", SourceState.COMPLETE)
                record_source(ctx, "native_strings", SourceState.PARTIAL)
                run_v8(ctx)
                finalize_migrated_rule_results(ctx)
                result = result_for(ctx, rule_id)
                self.assertEqual(result.outcome, CheckOutcome.REVIEW)
                self.assertEqual(result.available_sources, ("jadx_source", "apktool_tree"))
                self.assertEqual(
                    result.coverage_notes,
                    ("Required source native_strings is PARTIAL.",),
                )


class SafetyNetRegressionTests(unittest.TestCase):
    def test_safetynet_remains_legacy_plain_note_only_without_check_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "LegacyAttestation.java"
            source.write_text(
                "class LegacyAttestation { void check() { SafetyNet.getClient(this).attest(); } }",
                encoding="utf-8",
            )
            ctx = make_context(DecompiledLayout(java_files=[str(source)]))
            record_complete_sources(ctx)
            run_v8(ctx)
        legacy = [note for note in ctx.report.notes if note.startswith("[V8-SAFETYNET-LEGACY]")]
        self.assertEqual(len(legacy), 1)
        self.assertFalse(any(note.rule_id == "V8-SAFETYNET-LEGACY" for note in ctx.report.rule_notes))
        finalize_migrated_rule_results(ctx)
        self.assertNotIn("V8-SAFETYNET-LEGACY", {result.rule_id for result in ctx.report.check_results})


if __name__ == "__main__":
    unittest.main()
