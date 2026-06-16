import unittest
from contextlib import contextmanager
from unittest import mock

from ramo.core.context import AnalysisContext
from ramo.models import (
    DecompiledLayout,
    Evidence,
    ManifestComponent,
    ObfuscationStats,
    ReportModel,
)
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules
from ramo.rules.v8_resilience import run_v8_resilience_rules


APP_JAVA_PATH = "src/main/java/com/acme/App.java"
APP_KT_PATH = "src/main/java/com/acme/App.kt"
MANIFEST_PATH = "AndroidManifest.xml"
SOURCES_ROOT = "sources"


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


def make_report(*, debuggable=False, test_only=False, permissions=None, components=None):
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
    report.manifest.debuggable = debuggable
    report.manifest.test_only = test_only
    report.manifest.permissions = list(permissions or [])
    report.manifest.components = list(components or [])
    return report


def make_context(*, report=None, layout=None, max_evidence=200):
    report = report or make_report()
    layout = layout or DecompiledLayout(
        manifest_path=MANIFEST_PATH,
        sources_root=SOURCES_ROOT,
        java_files=[APP_JAVA_PATH],
        kotlin_files=[APP_KT_PATH],
    )
    out = CapturingOutput()
    return report, out, AnalysisContext(report, layout, out, max_evidence=max_evidence)


def exported_component(
    *,
    kind="activity",
    name="com.acme.DeepLinkActivity",
    intent_filters=1,
    browsable=False,
    schemes=None,
):
    return ManifestComponent(
        kind=kind,
        name=name,
        exported=True,
        effective_exported=True,
        permission="",
        intent_filters=intent_filters,
        browsable=browsable,
        schemes=list(schemes or []),
    )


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
def patch_v6_sources(*, sql_hits=None, js_hits=None, search_results=None):
    if search_results is None:
        search_results = [[], [], []]
    with (
        mock.patch("ramo.rules.v6_platform.find_raw_sql_concat_hits", return_value=sql_hits or []),
        mock.patch("ramo.rules.v6_platform.find_webview_js_interface_hits", return_value=js_hits or []),
        mock.patch("ramo.rules.v6_platform.search_text_files", side_effect=search_results),
    ):
        yield


@contextmanager
def patch_v7_obfuscation(result=None):
    with mock.patch("ramo.rules.v7_code_quality.analyze_obfuscation", return_value=result):
        yield


@contextmanager
def patch_v8_sources(
    *,
    root_text=None,
    root_library=None,
    root_native=None,
    anti_debug=None,
    integrity=None,
    emulator_text=None,
    emulator_native=None,
    safety_net=None,
    play_integrity=None,
):
    with (
        mock.patch("ramo.rules.v8_resilience.correlate_group_hits", side_effect=[root_text or [], emulator_text or []]),
        mock.patch("ramo.rules.v8_resilience.correlate_group_hits_binary", side_effect=[root_native or [], emulator_native or []]),
        mock.patch(
            "ramo.rules.v8_resilience.search_text_files",
            side_effect=[root_library or [], anti_debug or [], integrity or [], safety_net or [], play_integrity or []],
        ),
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


class TestV6RuleBehavior(unittest.TestCase):
    def test_v6_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context()

        with assert_no_external_work(), patch_v6_sources():
            run_v6_platform_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v6_positive_cases_emit_all_rule_ids_in_current_order(self):
        component = exported_component(browsable=True, schemes=["acme"])
        report, _, ctx = make_context(
            report=make_report(
                permissions=["android.permission.GET_TASKS"],
                components=[component],
            )
        )
        sql = ev(line=30, snippet='db.rawQuery("select " + input, null)')
        os_exec = [ev(line=40, snippet="Runtime.getRuntime().exec(command)")]
        js_hits = [
            ev(line=50, snippet="webView.getSettings().setJavaScriptEnabled(true)", group="js_enabled"),
            ev(line=51, snippet='webView.addJavascriptInterface(bridge, "bridge")', group="interface_added"),
            ev(line=52, snippet='webView.loadUrl("https://acme.test")', group="remote_loader"),
        ]
        file_access = [ev(line=60, snippet="settings.setAllowFileAccess(true)")]
        webview_debug = [ev(line=70, snippet="WebView.setWebContentsDebuggingEnabled(true)")]

        with (
            assert_no_external_work(),
            patch_v6_sources(
                sql_hits=[sql],
                js_hits=js_hits,
                search_results=[os_exec, file_access, webview_debug],
            ),
        ):
            run_v6_platform_rules(ctx)

        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            [
                "V6-DEPRECATED-PERMISSIONS",
                "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
                "V6-CUSTOM-URL-SCHEMES",
                "V6-RAW-SQL-CONCAT",
                "V6-OS-COMMAND-EXEC",
                "V6-WEBVIEW-JS-INTERFACE",
                "V6-WEBVIEW-FILE-ACCESS",
                "V6-WEBVIEW-DEBUGGING",
            ],
        )
        expected = [
            ("V6-DEPRECATED-PERMISSIONS", "Medium", "High", "Risky", 1, ["manifest", "permissions", "review-required"], "", {}),
            (
                "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
                "Low",
                "Medium",
                "Observed",
                1,
                ["manifest", "exported", "component", "review-required"],
                "downgraded: observation-only condition met; score=2; groups=exported_component:1,external_reachability:1",
                {"exported_component": 1, "external_reachability": 1},
            ),
            ("V6-CUSTOM-URL-SCHEMES", "Low", "Medium", "Observed", 1, ["manifest", "deeplink", "intent-filter", "review-required"], "", {}),
            (
                "V6-RAW-SQL-CONCAT",
                "Medium",
                "Medium",
                "Confirmed",
                1,
                ["platform", "sql", "injection", "review-required"],
                "strong evidence: Confirmed; score=3; groups=concat_or_format:1,sql_sink:1,tainted_input:1",
                {"sql_sink": 1, "concat_or_format": 1, "tainted_input": 1},
            ),
            ("V6-OS-COMMAND-EXEC", "Medium", "Medium", "Observed", 1, ["platform", "command-exec", "review-required"], "", {}),
            (
                "V6-WEBVIEW-JS-INTERFACE",
                "Medium",
                "Medium",
                "Confirmed",
                3,
                ["platform", "webview", "js-interface", "review-required"],
                "strong evidence: Confirmed; score=3; groups=interface_added:1,js_enabled:1,remote_loader:1",
                {"js_enabled": 1, "interface_added": 1, "remote_loader": 1},
            ),
            ("V6-WEBVIEW-FILE-ACCESS", "Medium", "Medium", "Enabled", 1, ["platform", "webview", "file-access", "misconfiguration"], "", {}),
            ("V6-WEBVIEW-DEBUGGING", "Medium", "High", "Enabled", 1, ["platform", "webview", "debugging", "misconfiguration"], "", {}),
        ]
        for finding, (rule_id, severity, confidence, status, count, tags, reason, groups) in zip(report.findings, expected):
            with self.subTest(rule_id=rule_id):
                assert_finding(
                    self,
                    finding,
                    rule_id=rule_id,
                    category="V6",
                    severity=severity,
                    confidence=confidence,
                    status=status,
                    evidence_count=count,
                    tags=tags,
                    decision_reason=reason,
                    evidence_groups=groups,
                )
        self.assertEqual(report.notes, [])

    def test_v6_exported_component_profile_multiple_components_avoids_single_evidence_downgrade(self):
        components = [
            exported_component(kind="service", name="com.acme.SyncService", intent_filters=1),
            exported_component(kind="provider", name="com.acme.FilesProvider", intent_filters=0),
        ]
        report, _, ctx = make_context(report=make_report(components=components))

        with assert_no_external_work(), patch_v6_sources():
            run_v6_platform_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V6-EXPORTED-COMPONENTS-NO-PERMISSION"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V6-EXPORTED-COMPONENTS-NO-PERMISSION",
            category="V6",
            severity="Medium",
            confidence="Medium",
            status="Observed",
            evidence_count=2,
            tags=["manifest", "exported", "component", "review-required"],
            decision_reason="score=4; groups=exported_component:2,external_reachability:2",
            evidence_groups={"exported_component": 2, "external_reachability": 2},
        )
        self.assertEqual(report.notes, [])

    def test_v6_raw_sql_profile_uses_same_evidence_across_required_groups(self):
        report, _, ctx = make_context()
        sql = ev(line=80, snippet='db.rawQuery("select * from users where id=" + input, null)')

        with assert_no_external_work(), patch_v6_sources(sql_hits=[sql]):
            run_v6_platform_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V6-RAW-SQL-CONCAT"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V6-RAW-SQL-CONCAT",
            category="V6",
            severity="Medium",
            confidence="Medium",
            status="Confirmed",
            evidence_count=1,
            tags=["platform", "sql", "injection", "review-required"],
            decision_reason="strong evidence: Confirmed; score=3; groups=concat_or_format:1,sql_sink:1,tainted_input:1",
            evidence_groups={"sql_sink": 1, "concat_or_format": 1, "tainted_input": 1},
        )
        self.assertIs(report.findings[0].evidences[0], sql)
        self.assertEqual(report.notes, [])

    def test_v6_raw_sql_safe_marker_negative_group_suppresses_profile_via_context(self):
        report, _, ctx = make_context()
        sql = ev(line=90, snippet='db.rawQuery("select * from users where id=" + input, null)')
        safe = ev(line=91, snippet="selectionArgs")

        with assert_no_external_work():
            finding = ctx.add_finding(
                rule_id="V6-RAW-SQL-CONCAT",
                category="V6",
                title="Synthetic raw SQL",
                description="Synthetic raw SQL profile exercise.",
                severity="Medium",
                confidence="Medium",
                status="Risky",
                recommendation="Use parameterized queries.",
                references=["ref"],
                evidences=[sql],
                tags=["platform", "sql", "injection", "review-required"],
                evidences_by_group={
                    "sql_sink": [sql],
                    "concat_or_format": [sql],
                    "tainted_input": [sql],
                    "safe_marker": [safe],
                },
            )

        self.assertIsNone(finding)
        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            ["[V6-RAW-SQL-CONCAT] SUPPRESSED: suppressed by negative evidence group 'safe_marker'"],
        )

    def test_v6_webview_js_missing_interface_group_is_suppressed_to_note(self):
        report, _, ctx = make_context()
        js_hits = [ev(line=100, snippet="webView.getSettings().setJavaScriptEnabled(true)", group="js_enabled")]

        with assert_no_external_work(), patch_v6_sources(js_hits=js_hits):
            run_v6_platform_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            ["[V6-WEBVIEW-JS-INTERFACE] SUPPRESSED: missing required evidence groups: interface_added"],
        )

    def test_v6_os_command_legacy_heuristic_clamps_high_confidence_to_medium(self):
        report, _, ctx = make_context()
        os_exec = [ev(line=110, snippet="new ProcessBuilder(command).start()")]

        with assert_no_external_work(), patch_v6_sources(search_results=[os_exec, [], []]):
            run_v6_platform_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V6-OS-COMMAND-EXEC"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V6-OS-COMMAND-EXEC",
            category="V6",
            severity="Medium",
            confidence="Medium",
            status="Observed",
            evidence_count=1,
            tags=["platform", "command-exec", "review-required"],
        )

    def test_v6_webview_file_access_honors_context_max_evidence_limit(self):
        report, _, ctx = make_context(max_evidence=1)
        file_access = [
            ev(line=120, snippet="settings.setAllowFileAccess(true)"),
            ev(line=121, snippet="settings.setAllowContentAccess(true)"),
            ev(line=122, snippet="settings.setAllowUniversalAccessFromFileURLs(true)"),
        ]

        with assert_no_external_work(), patch_v6_sources(search_results=[[], file_access, []]):
            run_v6_platform_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V6-WEBVIEW-FILE-ACCESS"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V6-WEBVIEW-FILE-ACCESS",
            category="V6",
            severity="Medium",
            confidence="Medium",
            status="Enabled",
            evidence_count=3,
            stored_evidence_count=1,
            truncated_count=2,
            tags=["platform", "webview", "file-access", "misconfiguration"],
        )


class TestV7RuleBehavior(unittest.TestCase):
    def test_v7_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context(report=make_report(debuggable=False, test_only=False))

        with assert_no_external_work(), patch_v7_obfuscation(None):
            run_v7_code_quality_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v7_findings_and_obfuscation_note_emit_in_current_order(self):
        report, _, ctx = make_context(report=make_report(debuggable=True, test_only=True))
        obf = ObfuscationStats(
            class_count=40,
            short_name_ratio=0.0,
            median_length=12.0,
            average_length=12.5,
            examples=[],
        )

        with assert_no_external_work(), patch_v7_obfuscation(obf):
            run_v7_code_quality_rules(ctx)

        self.assertEqual([finding.rule_id for finding in report.findings], ["V7-DEBUGGABLE", "V7-TEST-ONLY"])
        assert_finding(
            self,
            report.findings[0],
            rule_id="V7-DEBUGGABLE",
            category="V7",
            severity="High",
            confidence="High",
            status="Enabled",
            evidence_count=1,
            tags=["manifest", "debuggable", "misconfiguration"],
        )
        assert_finding(
            self,
            report.findings[1],
            rule_id="V7-TEST-ONLY",
            category="V7",
            severity="Medium",
            confidence="High",
            status="Enabled",
            evidence_count=1,
            tags=["manifest", "test-only", "misconfiguration"],
        )
        self.assertEqual(
            report.notes,
            [
                "[V7-WEAK-OBFUSCATION-HEURISTIC] Heuristic hardening note: class_count=40, "
                "short_name_ratio=0.00, median_length=12.00, average_length=12.50, examples=<none>, path=sources"
            ],
        )

    def test_v7_repeated_obfuscation_note_dedupes_report_notes_but_prints_each_time(self):
        report, out, ctx = make_context()
        obf = ObfuscationStats(
            class_count=41,
            short_name_ratio=0.0,
            median_length=10.0,
            average_length=10.0,
            examples=["A"],
        )
        expected_note = (
            "[V7-WEAK-OBFUSCATION-HEURISTIC] Heuristic hardening note: class_count=41, "
            "short_name_ratio=0.00, median_length=10.00, average_length=10.00, examples=A, path=sources"
        )

        with assert_no_external_work(), patch_v7_obfuscation(obf):
            run_v7_code_quality_rules(ctx)
            run_v7_code_quality_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [expected_note])
        self.assertEqual(out.raw_lines.count(f"[*] {expected_note}"), 2)


class TestV8RuleBehavior(unittest.TestCase):
    def test_v8_runner_no_hit_behavior_emits_no_findings_or_notes(self):
        report, _, ctx = make_context()

        with assert_no_external_work(), patch_v8_sources():
            run_v8_resilience_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])

    def test_v8_multi_indicator_notes_emit_in_current_order_and_remain_note_only(self):
        report, _, ctx = make_context()
        root = [ev(line=10, snippet="which su")]
        anti = [ev(line=20, snippet="Debug.isDebuggerConnected()")]
        integrity = [ev(line=30, snippet="getPackageInfo(GET_SIGNATURES)")]
        emulator = [ev(line=40, snippet="Build.MODEL generic")]
        safety_net = [ev(line=50, snippet="SafetyNet.getClient(ctx).attest()")]

        with (
            assert_no_external_work(),
            patch_v8_sources(
                root_text=root,
                anti_debug=anti,
                integrity=integrity,
                emulator_text=emulator,
                safety_net=safety_net,
            ),
        ):
            run_v8_resilience_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            [
                "[V8-ROOT-DETECTION] Root-detection logic observed: observed 1 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:10:which su",
                "[V8-ANTI-DEBUG] Anti-debug logic observed: observed 1 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:20:Debug.isDebuggerConnected()",
                "[V8-INTEGRITY-CHECKS] Integrity or self-check logic observed: observed 1 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:30:getPackageInfo(GET_SIGNATURES)",
                "[V8-EMULATOR-DETECTION] Emulator-detection logic observed: observed 1 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:40:Build.MODEL generic",
                "[V8-SAFETYNET-LEGACY] Legacy SafetyNet references observed without local Play Integrity references: observed 1 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:50:SafetyNet.getClient(ctx).attest()",
            ],
        )

    def test_v8_single_anti_debug_note_records_exact_count_and_sample(self):
        report, _, ctx = make_context()
        anti = [
            ev(line=21, snippet="Debug.isDebuggerConnected()"),
            ev(line=22, snippet="TracerPid"),
        ]

        with assert_no_external_work(), patch_v8_sources(anti_debug=anti):
            run_v8_resilience_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            report.notes,
            [
                "[V8-ANTI-DEBUG] Anti-debug logic observed: observed 2 evidence lines across 1 files. Sample: "
                "src/main/java/com/acme/App.java:21:Debug.isDebuggerConnected(); src/main/java/com/acme/App.java:22:TracerPid"
            ],
        )

    def test_v8_safetynet_note_is_omitted_when_play_integrity_is_present(self):
        report, _, ctx = make_context()
        safety_net = [ev(line=60, snippet="SafetyNet.getClient(ctx).attest()")]
        play_integrity = [ev(line=61, snippet="IntegrityManager.requestIntegrityToken")]

        with assert_no_external_work(), patch_v8_sources(safety_net=safety_net, play_integrity=play_integrity):
            run_v8_resilience_rules(ctx)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.notes, [])


class TestV6V7V8Isolation(unittest.TestCase):
    def test_v7_reports_findings_notes_and_evidence_objects_are_isolated(self):
        first_report, _, first_ctx = make_context(report=make_report(debuggable=True))
        second_report, _, second_ctx = make_context(report=make_report(debuggable=True))
        obf = ObfuscationStats(
            class_count=40,
            short_name_ratio=0.0,
            median_length=11.0,
            average_length=11.0,
            examples=[],
        )

        with assert_no_external_work(), patch_v7_obfuscation(obf):
            run_v7_code_quality_rules(first_ctx)
            run_v7_code_quality_rules(second_ctx)

        self.assertIsNot(first_report, second_report)
        self.assertIsNot(first_report.findings, second_report.findings)
        self.assertIsNot(first_report.notes, second_report.notes)
        self.assertEqual([finding.rule_id for finding in first_report.findings], ["V7-DEBUGGABLE"])
        self.assertEqual([finding.rule_id for finding in second_report.findings], ["V7-DEBUGGABLE"])
        self.assertIsNot(first_report.findings[0], second_report.findings[0])
        self.assertIsNot(first_report.findings[0].evidences, second_report.findings[0].evidences)
        self.assertIsNot(first_report.findings[0].evidences[0], second_report.findings[0].evidences[0])
        self.assertEqual(len(first_report.notes), 1)
        self.assertEqual(len(second_report.notes), 1)

        first_report.notes.append("only first report")
        first_report.findings[0].evidences.append(ev(line=99, snippet="extra evidence"))
        first_report.findings[0].evidences[0].snippet = "mutated debuggable evidence"

        self.assertEqual(len(second_report.notes), 1)
        self.assertEqual(len(second_report.findings), 1)
        self.assertEqual(len(second_report.findings[0].evidences), 1)
        self.assertEqual(second_report.findings[0].evidence_count_total, 1)
        self.assertEqual(second_report.findings[0].evidences[0].snippet, 'android:debuggable="true"')


if __name__ == "__main__":
    unittest.main()
