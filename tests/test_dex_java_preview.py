"""Exercise the private WebView preview through synthetic DEX and fake JADX."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from itertools import islice
from pathlib import Path
from unittest.mock import patch

from ramo.core.dex_jadx import JadxLimits
from ramo.core.rule_finalization import finalize_migrated_rule_results
from ramo.core.source_health import validate_source_result
from ramo.models import CheckOutcome, DecompiledLayout, SourceResult, SourceState
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.tests import dex_java_preview
from ramo.tests.test_dex_2 import class_dex
from ramo.tests.test_dex_java_evidence import _DexJavaEvidenceFixture
from ramo.tests.test_rule_migration_batch_5a3e import make_context, record_source


_CALL = "WebView.setWebContentsDebuggingEnabled(true);"
_DISABLED = "WebView.setWebContentsDebuggingEnabled(false);"
_RULE_ID = "V6-WEBVIEW-DEBUGGING"


def java(*lines: str, name: str = "Good") -> str:
    return "\n".join(("package safe;", f"class {name} {{", "  void configure(boolean flag) {", *lines, "  }", "}", ""))


class DexJavaPreviewTests(_DexJavaEvidenceFixture):
    def preview(self, *, limits=JadxLimits()):
        with self.fake_jadx(handoff=True):
            return dex_java_preview._preview_webview_debugging(
                self.apk, trusted_offline_environment=True, limits=limits,
            )

    def test_positive_uses_physical_ordinal_and_java_line_without_path_or_source_leaks(self):
        self.write_apk(("assets/synthetic.txt", b"resources"), ("classes.dex", self.dex))
        self.add_plan(self.dex, [("safe/Good.java", java(_CALL + " // {WORKSPACE} synthetic-secret"))])
        real_open = Path.open

        def guard_open(path, *args, **kwargs):
            self.assertFalse(path.as_posix().startswith("dex/"))
            return real_open(path, *args, **kwargs)

        with (
            patch.object(Path, "open", guard_open),
            patch("ramo.search.text.read_text_lines_cached", side_effect=AssertionError("path-based search")),
            redirect_stdout(io.StringIO()) as console,
            redirect_stderr(io.StringIO()) as errors,
        ):
            evaluation, handoff, preview = self.preview()

        self.assertEqual(handoff, ("committed", "ok", ((1, 1),)))
        self.assertEqual(evaluation.runs[0].exit_code, 0)
        self.assertTrue(all(not workspace.exists() for workspace in self.launches))
        self.assertFalse(preview.ownership_verified)
        self.assertEqual(
            (preview.source.state, preview.source.observed_items, preview.source.skipped_items),
            (SourceState.PARTIAL, 1, 0),
        )
        self.assertEqual((preview.check.outcome, preview.check.available_sources, preview.check.finding_count), (CheckOutcome.REVIEW, (), 1))
        finding = preview.finding
        self.assertEqual((finding.rule_id, finding.severity, finding.confidence, finding.status), (_RULE_ID, "Medium", "High", "Enabled"))
        self.assertEqual([asdict(location) for location in finding.evidence], [{"logical_id": "dex/1/000001.java", "line_no": 4}])
        serialized = json.dumps([asdict(evaluation), asdict(preview)])
        for marker in ("synthetic-secret", "safe/Good.java", "class Good", _CALL, "ramo-scan-", "fingerprint", "private-original.apk"):
            self.assertNotIn(marker, serialized)
        self.assertEqual((console.getvalue(), errors.getvalue()), ("", ""))

    def test_literal_false_commits_partial_unknown_without_finding(self):
        self.add_plan(self.dex, [("safe/Good.java", java(_DISABLED))])
        _, handoff, preview = self.preview()
        self.assertEqual(handoff, ("committed", "ok", ((0, 0),)))
        self.assertEqual((preview.source.state, preview.check.outcome), (SourceState.PARTIAL, CheckOutcome.UNKNOWN))
        self.assertEqual((preview.source.observed_items, preview.source.failed_items, preview.source.skipped_items), (1, 0, 0))
        with self.assertRaisesRegex(ValueError, "PARTIAL requires a failed or skipped item"):
            validate_source_result(SourceResult(**asdict(preview.source)))
        self.assertEqual(preview.check.reason_code, "required-source-incomplete")
        self.assertEqual(preview.check.finding_count, 0)
        self.assertIsNone(preview.finding)

    def test_lexical_matches_agree_with_the_existing_rule(self):
        source = java(
            "// " + _CALL,
            "/* " + _CALL + " */",
            _DISABLED,
            "WebView.setWebContentsDebuggingEnabled(",
            "    true);",
            "WebView.setWebContentsDebuggingEnabled(flag);",
            'String example = "' + _CALL + '";',
            "int value = 1; // " + _CALL,
            "WebView.SETWEBCONTENTSDEBUGGINGENABLED ( TrUe );",
        )
        self.add_plan(self.dex, [("safe/Good.java", source)], exit_code=3)
        evaluation, handoff, preview = self.preview()
        self.assertEqual(evaluation.runs[0].exit_code, 3)
        self.assertEqual(handoff.values, ((0, 3),))
        self.assertEqual([location.line_no for location in preview.finding.evidence], [10, 11, 12])

        legacy_file = self.root / "Good.java"
        legacy_file.write_text(source, encoding="utf-8")
        ctx = make_context(DecompiledLayout(java_files=[str(legacy_file)]))
        record_source(ctx, "jadx_source", SourceState.PARTIAL)
        with redirect_stdout(io.StringIO()):
            run_v6_platform_rules(ctx)
        legacy, = ctx.report.findings
        self.assertEqual([ev.line_no for ev in legacy.evidences], [10, 11, 12])
        self.assertIn("String example", legacy.evidences[0].snippet)
        self.assertEqual((preview.finding.title, preview.finding.severity, preview.finding.status), (legacy.title, legacy.severity, legacy.status))
        legacy_check = next(check for check in finalize_migrated_rule_results(ctx) if check.rule_id == _RULE_ID)
        self.assertEqual(preview.check, legacy_check)

    def test_java_lines_preserve_legacy_splitlines_boundaries(self):
        text = "one\r\ntwo\rthree\n\v\f\x1c\x1d\x1e\x85\u2028\u2029last"
        for source in ("", text, text + "\n"):
            with self.subTest(source=source):
                self.assertEqual(list(dex_java_preview._java_lines(source.encode(), float("inf"))), source.splitlines())

    def test_quarantined_java_cannot_contribute_a_match(self):
        dex = class_dex("Lsafe/Good;", "Lsafe/Wrong;")
        self.write_apk(("classes.dex", dex))
        self.add_plan(dex, [("safe/Good.java", java(_DISABLED)), ("safe/Wrong.java", java(_CALL, name="Other"))])
        matching_lines = dex_java_preview._matching_lines

        def only_accepted(raw, *args):
            self.assertEqual(raw, java(_DISABLED).encode())
            return matching_lines(raw, *args)

        with patch.object(dex_java_preview, "_matching_lines", side_effect=only_accepted) as matcher:
            evaluation, handoff, preview = self.preview()
        self.assertEqual(matcher.call_count, 1)
        self.assertEqual(evaluation.runs[0].output.quarantined_java_files, 1)
        self.assertEqual(handoff.values, ((0, 0),))
        self.assertIs(preview.check.outcome, CheckOutcome.UNKNOWN)
        self.assertIsNone(preview.finding)

    def test_malformed_java_or_missing_evidence_produces_no_preview(self):
        for files, reason in (
            ([("safe/Good.java", java(_CALL).removesuffix("}\n"))], "java-output-no-verified-files"),
            ([], "java-output-missing"),
        ):
            with self.subTest(reason=reason):
                self.add_plan(self.dex, files)
                with patch.object(dex_java_preview, "_matching_lines", side_effect=AssertionError("invalid Java read")) as matcher:
                    _, handoff, preview = self.preview()
                matcher.assert_not_called()
                self.assertEqual(handoff, ("failed", reason, ()))
                self.assertIsNone(preview)

    def test_later_dex_failure_or_output_budget_discards_first_dex_match(self):
        other = class_dex("Lsafe/Other;")
        self.write_apk(("classes.dex", self.dex), ("classes2.dex", other))
        self.add_plan(self.dex, [("safe/Good.java", java(_CALL))])
        for files, exit_code, limits, reason in (
            ([], 3, JadxLimits(), "jadx-nonzero-exit"),
            ([("safe/Other.java", java(_CALL, name="Other"))], 0, JadxLimits(max_java_files=1), "java-output-budget"),
        ):
            with self.subTest(reason=reason):
                self.add_plan(other, files, exit_code=exit_code)
                with patch.object(dex_java_preview, "_matching_lines", wraps=dex_java_preview._matching_lines) as matcher:
                    evaluation, handoff, preview = self.preview(limits=limits)
                self.assertEqual(matcher.call_count, 1)
                self.assertEqual(evaluation.runs[0].output.accepted_java_files, 1)
                self.assertEqual(handoff, ("failed", reason, ()))
                self.assertIsNone(preview)

    def test_consumer_failure_or_incomplete_delivery_publishes_nothing(self):
        dex = class_dex("Lsafe/Good;", "Lsafe/Other;")
        self.write_apk(("classes.dex", dex))
        self.add_plan(dex, [("safe/Good.java", java(_CALL)), ("safe/Other.java", java(_DISABLED, name="Other"))])
        real_evaluate = dex_java_preview._evaluate_dex_jadx_with_evidence

        for raises, reason in ((True, "java-evidence-consumer-failed"), (False, "java-evidence-consumer-incomplete")):
            def evaluate(snapshot, consumer, **options):
                def consume(items):
                    count = consumer(islice(items, 1))
                    self.assertEqual(count, 1)
                    if raises:
                        raise ValueError(str(self.root) + " synthetic-private-consumer-message")
                    return count

                return real_evaluate(snapshot, consume, **options)

            with self.subTest(reason=reason), patch.object(dex_java_preview, "_evaluate_dex_jadx_with_evidence", side_effect=evaluate):
                evaluation, handoff, preview = self.preview()
                self.assertEqual(handoff, ("failed", reason, ()))
                self.assertIsNone(preview)
                self.assertNotIn("synthetic-private-consumer-message", json.dumps(asdict(evaluation)))

    def test_evidence_caps_still_drain_all_dex_files_for_handoff(self):
        first = class_dex("Lsafe/Good;", "Lsafe/Second;")
        second = class_dex("Lsafe/Other;", "Lsafe/Spare;")
        self.write_apk(("classes.dex", first), ("classes2.dex", second))
        self.add_plan(first, [("safe/Good.java", java(*([_CALL] * 22))), ("safe/Second.java", java(*([_CALL] * 5), name="Second"))])
        self.add_plan(second, [("safe/Other.java", java(*([_CALL] * 22), name="Other")), ("safe/Spare.java", java(_CALL, name="Spare"))])
        evaluation, handoff, preview = self.preview()
        self.assertEqual(handoff, ("committed", "ok", ((0, 25), (1, 15))))
        self.assertEqual([run.output.accepted_java_files for run in evaluation.runs], [2, 2])
        self.assertEqual((preview.source.state, preview.source.observed_items, preview.source.skipped_items), (SourceState.PARTIAL, 3, 1))
        expected = [
            (f"dex/{ordinal}/{file_number:06d}.java", line)
            for ordinal, file_number, count in ((0, 1, 20), (0, 2, 5), (1, 1, 15))
            for line in range(4, 4 + count)
        ]
        self.assertEqual([(item.logical_id, item.line_no) for item in preview.finding.evidence], expected)

    def test_consumer_deadline_discards_even_an_already_staged_match(self):
        self.add_plan(self.dex, [("safe/Good.java", java(_CALL))])
        # Before the file, at the first line, then after its staged match.
        with patch.object(dex_java_preview, "_check_time", side_effect=[None, None, TimeoutError("synthetic deadline")]):
            _, handoff, preview = self.preview()
        self.assertEqual(handoff, ("failed", "java-evidence-consumer-failed", ()))
        self.assertIsNone(preview)
