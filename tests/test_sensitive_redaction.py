from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from ramo.cli import main as cli_main
from ramo.core.context import AnalysisContext
from ramo.core.path_privacy import PathPrivacy, safe_error_message
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.models import (
    DecompiledLayout,
    Evidence,
    Finding,
    ReportModel,
    ToolRun,
)
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.reporting.html_helpers import evidence_viewer_filename_for_path
from ramo.scanner import build_evidence_viewer_html, write_evidence_viewers


SYNTHETIC_SECRET = "SyntheticSecretForTestOnly"
SYNTHETIC_TOKEN = "fake-token-for-unit-test"
SYNTHETIC_JWT = (
    "eyJhbGciOiJub25lIn0."
    "eyJzdWIiOiJzeW50aGV0aWMifQ."
    "c3ludGhldGljLXNpZ25hdHVyZQ"
)
SYNTHETIC_GITHUB_TOKEN = "ghp_SyntheticTokenForUnitTestOnly123456"
SYNTHETIC_PRIVATE_KEY_BODY = "U3ludGhldGljUHJpdmF0ZUtleUZpeHR1cmU="


def make_report(*, apk_path: str, output_base: str, evidence_path: str) -> ReportModel:
    finding = Finding(
        rule_id="V5-SYNTHETIC",
        category="V5",
        title=f"Synthetic finding password={SYNTHETIC_SECRET}",
        description=f'client_secret="{SYNTHETIC_SECRET}"',
        severity="Low",
        confidence="Medium",
        status="Observed",
        source_type="java",
        recommendation=f"Rotate access_token={SYNTHETIC_TOKEN}",
        references=[
            f"https://example.test/help?token={SYNTHETIC_SECRET}&mode=test"
        ],
        evidences=[
            Evidence(
                path=evidence_path,
                line_no=2,
                snippet=f'password="{SYNTHETIC_SECRET}"',
                source_type="java",
                group="secret_value",
            )
        ],
        tags=[f"api_key={SYNTHETIC_SECRET}"],
        evidence_count_total=1,
        decision_reason=f"Authorization: Bearer {SYNTHETIC_TOKEN}",
    )
    report = ReportModel(
        tool_name="RAMO",
        tool_tagline="Synthetic test report",
        tool_version="test",
        apk_path=apk_path,
        apk_name="Synthetic.apk",
        output_base=output_base,
        started_at="2026-08-21T00:00:00",
        warnings=[f"Authorization: Basic {SYNTHETIC_SECRET}"],
        notes=[f"failed URL https://alice:{SYNTHETIC_SECRET}@example.test/api"],
        tool_runs=[
            ToolRun(
                name="synthetic-tool",
                command=["synthetic-tool", f"--token={SYNTHETIC_SECRET}"],
                status="failed",
                output_tail=[f"password={SYNTHETIC_SECRET}"],
                note=f"client_secret={SYNTHETIC_SECRET}",
            )
        ],
        findings=[finding],
    )
    report.manifest.path = evidence_path.replace("jadx/sources/Foo.java", "apktool/AndroidManifest.xml")
    report.manifest.package = "com.example.app"
    report.manifest.application_label = f"password={SYNTHETIC_SECRET}"
    report.manifest.parse_error = f"token={SYNTHETIC_SECRET}"
    report.network_security.parse_error = f"api_key={SYNTHETIC_SECRET}"
    return report


class RedactionAssertions(unittest.TestCase):
    def assert_secret_absent(self, secret: str, rendered: str) -> None:
        self.assertFalse(
            secret in rendered,
            "recognized synthetic secret remained in public output",
        )


class SensitiveRedactorUnitTests(RedactionAssertions):
    def setUp(self) -> None:
        self.redactor = SensitiveRedactor()

    def test_secret_like_assignments_and_call_syntax(self) -> None:
        cases = (
            (
                f'password="{SYNTHETIC_SECRET}"',
                'password="<redacted:password>"',
            ),
            (
                f'"client_secret": "{SYNTHETIC_SECRET}"',
                '"client_secret": "<redacted:secret>"',
            ),
            (
                f"apiKey('{SYNTHETIC_SECRET}')",
                "apiKey('<redacted:api-key>')",
            ),
            (
                f"aws_access_key_id={SYNTHETIC_SECRET}",
                "aws_access_key_id=<redacted:credential>",
            ),
        )
        for raw, expected in cases:
            with self.subTest(expected=expected):
                rendered = self.redactor.redact_text(raw)
                self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
                self.assertEqual(rendered, expected)

    def test_escaped_double_quote_and_backslash_are_consumed(self) -> None:
        cases = (
            r'password="Synthetic\"SecretForTestOnly"',
            r'password="Synthetic\\SecretForTestOnly"',
        )
        for raw in cases:
            with self.subTest(escape=raw.count("\\")):
                rendered = self.redactor.redact_text(raw)
                self.assertFalse(
                    "SecretForTestOnly" in rendered,
                    "escaped quoted secret suffix remained public",
                )
                self.assertEqual(rendered, 'password="<redacted:password>"')

    def test_escaped_single_quote_is_consumed(self) -> None:
        raw = r"client_secret='Synthetic\'SecretForTestOnly'"

        rendered = self.redactor.redact_text(raw)

        self.assertFalse(
            "SecretForTestOnly" in rendered,
            "escaped quoted secret suffix remained public",
        )
        self.assertEqual(rendered, "client_secret='<redacted:secret>'")

    def test_json_style_escaped_quote_is_consumed(self) -> None:
        raw = r'"password": "Synthetic\"SecretForTestOnly"'

        rendered = self.redactor.redact_text(raw)

        self.assertFalse(
            "SecretForTestOnly" in rendered,
            "JSON escaped secret suffix remained public",
        )
        self.assertEqual(rendered, '"password": "<redacted:password>"')

    def test_quoted_call_escaped_quote_is_consumed(self) -> None:
        raw = r'apiKey("Synthetic\"SecretForTestOnly")'

        rendered = self.redactor.redact_text(raw)

        self.assertFalse(
            "SecretForTestOnly" in rendered,
            "quoted call secret suffix remained public",
        )
        self.assertEqual(rendered, 'apiKey("<redacted:api-key>")')

    def test_redact_argv_supports_secret_long_option_pairs(self) -> None:
        expected_categories = {
            "--password": "password",
            "--passwd": "password",
            "--pwd": "password",
            "--secret": "secret",
            "--client-secret": "secret",
            "--client_secret": "secret",
            "--api-key": "api-key",
            "--api_key": "api-key",
            "--apikey": "api-key",
            "--x-api-key": "api-key",
            "--access-token": "token",
            "--access_token": "token",
            "--auth-token": "token",
            "--auth_token": "token",
            "--refresh-token": "token",
            "--refresh_token": "token",
            "--bearer-token": "token",
            "--bearer_token": "token",
            "--token": "token",
            "--aws-secret-access-key": "secret",
            "--aws_secret_access_key": "secret",
            "--aws-access-key-id": "credential",
            "--aws_access_key_id": "credential",
        }
        for option, category in expected_categories.items():
            with self.subTest(option=option):
                rendered = self.redactor.redact_argv(
                    ["tool", option, SYNTHETIC_SECRET]
                )
                self.assert_secret_absent(SYNTHETIC_SECRET, " ".join(rendered))
                self.assertEqual(
                    rendered,
                    ["tool", option, f"<redacted:{category}>"],
                )

    def test_redact_argv_keeps_equals_protection_and_unrelated_pairs(self) -> None:
        equals = self.redactor.redact_argv(
            ["tool", f"--token={SYNTHETIC_SECRET}"]
        )
        ordinary = [
            "tool",
            "--output",
            "report.json",
            "-p",
            "com.example.app",
            "--token",
        ]

        self.assert_secret_absent(SYNTHETIC_SECRET, " ".join(equals))
        self.assertEqual(equals, ["tool", "--token=<redacted:token>"])
        self.assertEqual(self.redactor.redact_argv(ordinary), ordinary)

        missing_then_secret = self.redactor.redact_argv(
            ["tool", "--token", "--password", SYNTHETIC_SECRET]
        )
        self.assert_secret_absent(
            SYNTHETIC_SECRET,
            " ".join(missing_then_secret),
        )
        self.assertEqual(
            missing_then_secret,
            ["tool", "--token", "--password", "<redacted:password>"],
        )

    def test_bearer_and_basic_authorization_credentials(self) -> None:
        bearer = self.redactor.redact_text(
            f"Authorization: Bearer {SYNTHETIC_JWT}"
        )
        basic = self.redactor.redact_text(
            "Authorization = \"Basic dXNlcjpwYXNz\""
        )
        standalone = self.redactor.redact_text(f"Bearer {SYNTHETIC_TOKEN}")

        self.assert_secret_absent(SYNTHETIC_JWT, bearer)
        self.assert_secret_absent("dXNlcjpwYXNz", basic)
        self.assert_secret_absent(SYNTHETIC_TOKEN, standalone)
        self.assertEqual(bearer, "Authorization: Bearer <redacted:token>")
        self.assertEqual(
            basic,
            'Authorization = "Basic <redacted:credential>"',
        )
        self.assertEqual(standalone, "Bearer <redacted:token>")

    def test_http_userinfo_and_sensitive_query_values(self) -> None:
        userinfo = self.redactor.redact_text(
            f"https://alice:{SYNTHETIC_SECRET}@example.test/api"
        )
        query = self.redactor.redact_text(
            f"https://example.test/api?token={SYNTHETIC_SECRET}&mode=test"
        )

        self.assert_secret_absent(SYNTHETIC_SECRET, userinfo + query)
        self.assertEqual(
            userinfo,
            "https://alice:<redacted:credential>@example.test/api",
        )
        self.assertEqual(
            query,
            "https://example.test/api?token=<redacted:token>&mode=test",
        )

    def test_private_key_block_is_redacted_without_exposing_length(self) -> None:
        raw = (
            "before\n"
            "-----BEGIN PRIVATE KEY-----\n"
            f"{SYNTHETIC_PRIVATE_KEY_BODY}\n"
            "-----END PRIVATE KEY-----\n"
            "after"
        )

        rendered = self.redactor.redact_text(raw)

        self.assert_secret_absent(SYNTHETIC_PRIVATE_KEY_BODY, rendered)
        self.assertNotIn("BEGIN PRIVATE KEY", rendered)
        self.assertIn("<redacted:private-key>", rendered)
        self.assertEqual(rendered.count("<redacted:private-key>"), 1)
        self.assertLess(rendered.count("\n"), raw.count("\n"))

    def test_unterminated_private_key_tail_fails_closed(self) -> None:
        raw = (
            "diagnostic before\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"{SYNTHETIC_PRIVATE_KEY_BODY}\n"
            "truncated synthetic material"
        )

        rendered = self.redactor.redact_text(raw)

        self.assert_secret_absent(SYNTHETIC_PRIVATE_KEY_BODY, rendered)
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY", rendered)
        self.assertNotIn("truncated synthetic material", rendered)
        self.assertIn("diagnostic before", rendered)
        self.assertIn("<redacted:private-key>", rendered)

    def test_narrow_standalone_token_formats(self) -> None:
        fixtures = (
            SYNTHETIC_JWT,
            SYNTHETIC_GITHUB_TOKEN,
            "github_pat_SyntheticTokenForUnitTestOnly_123456",
            "xoxb-Synthetic-Token-For-Test-Only",
            "sk_live_SyntheticKeyForTestOnly123",
            "AIzaSyntheticGoogleKeyForTestOnly123456",
        )
        rendered = self.redactor.redact_text(" ".join(fixtures))

        for fixture in fixtures:
            self.assert_secret_absent(fixture, rendered)
        self.assertGreaterEqual(rendered.count("<redacted:"), len(fixtures))

    def test_false_positive_controls_remain_byte_for_byte(self) -> None:
        safe_values = (
            "sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "certificate fingerprint 00112233445566778899AABBCCDDEEFF",
            "com.example.app com.example.Safe V5-SYNTHETIC CVE-2025-1234",
            "https://example.test/reference/path?mode=test",
            "/data/data/com.example/files/state.json jadx/a.java apktool/b.xml",
            "550e8400-e29b-41d4-a716-446655440000 version=1.2.3",
            "generic Base64 U3ludGhldGljR2VuZXJpY0RhdGE=",
            "hex constant 0xDEADBEEFCAFEBABE",
            (
                "-----BEGIN CERTIFICATE-----\n"
                "U3ludGhldGljUHVibGljQ2VydGlmaWNhdGU=\n"
                "-----END CERTIFICATE-----"
            ),
        )
        text = "\n".join(safe_values)

        self.assertEqual(self.redactor.redact_text(text), text)


class SensitiveRedactionBoundaryTests(RedactionAssertions):
    def test_direct_json_and_html_redact_public_copy_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace = root / "ramo-scan-synthetic"
            evidence_path = workspace / "jadx" / "sources" / "Foo.java"
            report = make_report(
                apk_path=str(root / "private" / "Synthetic.apk"),
                output_base=str(root / "reports"),
                evidence_path=str(evidence_path),
            )
            privacy = PathPrivacy(
                apk_path=report.apk_path,
                output_root=report.output_base,
                repository_root=root / "repository",
            )
            privacy.bind_workspace(
                workspace_root=workspace,
                jadx_root=workspace / "jadx",
                apktool_root=workspace / "apktool",
            )
            live_snapshot = json.dumps(asdict(report), ensure_ascii=False)

            public_dict = report_to_dict(report, privacy)
            json_text = json.dumps(public_dict, ensure_ascii=False)
            html_text = build_html_report(report, [], privacy)

            for rendered in (json_text, html_text):
                self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
                self.assert_secret_absent(SYNTHETIC_TOKEN, rendered)
                self.assertNotIn("ramo-scan-synthetic", rendered)
            self.assertIn("jadx/sources/Foo.java", json_text)
            self.assertIn("jadx/sources/Foo.java", html_text)
            self.assertEqual(set(public_dict), set(asdict(report)) - {"source_recovery"})
            self.assertTrue(
                json.dumps(asdict(report), ensure_ascii=False) == live_snapshot,
                "live report was unexpectedly mutated",
            )
            self.assertTrue(
                SYNTHETIC_SECRET in report.findings[0].evidences[0].snippet,
                "live evidence was unexpectedly mutated",
            )

    def test_tool_runs_warnings_notes_and_finding_free_text_are_redacted(self) -> None:
        report = make_report(
            apk_path="Synthetic.apk",
            output_base="reports",
            evidence_path="jadx/sources/Foo.java",
        )

        public = report_to_dict(report)
        rendered = json.dumps(public, ensure_ascii=False)

        self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
        self.assert_secret_absent(SYNTHETIC_TOKEN, rendered)
        self.assertIn("<redacted:password>", rendered)
        self.assertIn("<redacted:token>", rendered)
        self.assertEqual(public["findings"][0]["rule_id"], "V5-SYNTHETIC")
        self.assertEqual(public["findings"][0]["status"], "Observed")

    def test_output_console_txt_and_raw_lines_are_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            txt_path = Path(temp_dir) / "synthetic.txt"
            privacy = PathPrivacy()
            stream = io.StringIO()
            out = Output(
                enable_color=False,
                txt_path=txt_path,
                text_sanitizer=privacy.sanitize_text,
                external_text_sanitizer=lambda text: privacy.sanitize_text(
                    text,
                    external=True,
                ),
            )
            try:
                with redirect_stdout(stream):
                    out.line(
                        f'password="{SYNTHETIC_SECRET}" at /tmp/ramo-private/x'
                    )
                    out.line(
                        out.external_text(
                            f"Authorization: Bearer {SYNTHETIC_TOKEN}"
                        )
                    )
                    out.line(
                        f"$ {' '.join(out.redact_argv(['tool', '--token', SYNTHETIC_SECRET]))}"
                    )
            finally:
                out.close()

            rendered = (
                stream.getvalue()
                + txt_path.read_text(encoding="utf-8")
                + "\n".join(out.raw_lines)
            )
            self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
            self.assert_secret_absent(SYNTHETIC_TOKEN, rendered)
            self.assertNotIn("/tmp/ramo-private", rendered)
            self.assertIn("private-path", rendered)

    def test_safe_error_message_redacts_credentials_and_keeps_context(self) -> None:
        error = RuntimeError(
            f"authentication failed token={SYNTHETIC_SECRET}; "
            f"URL https://alice:{SYNTHETIC_SECRET}@example.test/api"
        )

        rendered = safe_error_message(error)

        self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
        self.assertIn("authentication failed", rendered)
        self.assertIn("example.test/api", rendered)

    def test_cli_failure_does_not_print_exception_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            stream = io.StringIO()
            with (
                patch("ramo.cli.is_linux", return_value=True),
                patch("ramo.cli.tool_exists", return_value=True),
                patch(
                    "ramo.cli.scan_apk",
                    side_effect=RuntimeError(f"token={SYNTHETIC_SECRET}"),
                ),
                redirect_stdout(stream),
            ):
                exit_code = cli_main(
                    ["-p", "Synthetic.apk", "--out", temp_dir, "--no-color"]
                )

        rendered = stream.getvalue()
        self.assertEqual(exit_code, 1)
        self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
        self.assertIn("Scan failed for Synthetic.apk", rendered)

    def test_analysis_context_public_evidence_redacts_without_mutation(self) -> None:
        report = make_report(
            apk_path="Synthetic.apk",
            output_base="reports",
            evidence_path="jadx/sources/Foo.java",
        )
        out = Output(enable_color=False)
        context = AnalysisContext(
            report,
            DecompiledLayout(),
            out,
            max_evidence=10,
        )
        evidence = Evidence(
            "jadx/sources/Foo.java",
            7,
            f'password="{SYNTHETIC_SECRET}"',
            "java",
        )

        rendered = context.public_evidence_text(evidence)

        self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
        self.assertIn("jadx/sources/Foo.java:7:", rendered)
        self.assertTrue(
            SYNTHETIC_SECRET in evidence.snippet,
            "live evidence was unexpectedly mutated",
        )

    def test_split_tool_command_is_redacted_in_json_and_html_without_mutation(self) -> None:
        report = make_report(
            apk_path="Synthetic.apk",
            output_base="reports",
            evidence_path="jadx/sources/Foo.java",
        )
        live_command = ["synthetic-tool", "--token", SYNTHETIC_SECRET]
        report.tool_runs[0].command = list(live_command)

        public = report_to_dict(report)
        json_text = json.dumps(public, ensure_ascii=False)
        html_text = build_html_report(report, [])

        self.assert_secret_absent(SYNTHETIC_SECRET, json_text)
        self.assert_secret_absent(SYNTHETIC_SECRET, html_text)
        self.assertEqual(
            public["tool_runs"][0]["command"],
            ["synthetic-tool", "--token", "<redacted:token>"],
        )
        self.assertTrue(
            report.tool_runs[0].command == live_command,
            "live ToolRun command was unexpectedly mutated",
        )

    def test_evidence_viewer_redacts_complete_text_and_keeps_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = Path(temp_dir) / "ramo-scan-viewer"
            source = workspace / "jadx" / "sources" / "Foo.java"
            source.parent.mkdir(parents=True)
            raw_source = (
                "class Safe {\n"
                f'password="{SYNTHETIC_SECRET}"\n'
                "-----BEGIN PRIVATE KEY-----\n"
                f"{SYNTHETIC_PRIVATE_KEY_BODY}\n"
                "-----END PRIVATE KEY-----\n"
                "}"
            )
            source.write_text(raw_source, encoding="utf-8")
            report = make_report(
                apk_path=str(Path(temp_dir) / "Synthetic.apk"),
                output_base=str(Path(temp_dir) / "reports"),
                evidence_path=str(source),
            )
            privacy = PathPrivacy(
                apk_path=report.apk_path,
                output_root=report.output_base,
            )
            privacy.bind_workspace(
                workspace_root=workspace,
                jadx_root=workspace / "jadx",
                apktool_root=workspace / "apktool",
            )

            html = build_evidence_viewer_html(report, str(source), privacy)

            self.assert_secret_absent(SYNTHETIC_SECRET, html)
            self.assert_secret_absent(SYNTHETIC_PRIVATE_KEY_BODY, html)
            self.assertNotIn("BEGIN PRIVATE KEY", html)
            self.assertIn("&lt;redacted:private-key&gt;", html)
            self.assertIn("id='L1'", html)
            self.assertIn("id='L4'", html)
            self.assertIn("jadx/sources/Foo.java", html)
            self.assertNotIn("ramo-scan-viewer", html)
            self.assertTrue(
                source.read_text(encoding="utf-8") == raw_source,
                "physical evidence source was unexpectedly mutated",
            )

    def test_secret_bearing_path_is_redacted_before_viewer_filename_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = Path(temp_dir) / "ramo-scan-viewer-name"
            source = (
                workspace
                / "jadx"
                / "sources"
                / f"token={SYNTHETIC_SECRET}.java"
            )
            source.parent.mkdir(parents=True)
            source.write_text("class Safe {}", encoding="utf-8")
            report = make_report(
                apk_path=str(Path(temp_dir) / "Synthetic.apk"),
                output_base=str(Path(temp_dir) / "reports"),
                evidence_path=str(source),
            )
            privacy = PathPrivacy(
                apk_path=report.apk_path,
                output_root=report.output_base,
            )
            privacy.bind_workspace(
                workspace_root=workspace,
                jadx_root=workspace / "jadx",
                apktool_root=workspace / "apktool",
            )
            html_path = Path(temp_dir) / "reports" / "report.html"
            html_path.parent.mkdir(parents=True)
            safe_public_path = SensitiveRedactor().redact_text(
                privacy.public_path(source)
            )

            count = write_evidence_viewers(report, html_path, privacy)
            viewer_files = list((html_path.parent / "evidence_viewer").glob("*.html"))

            self.assertEqual(count, 1)
            self.assertEqual(len(viewer_files), 1)
            self.assert_secret_absent(SYNTHETIC_SECRET, viewer_files[0].name)
            self.assertEqual(
                viewer_files[0].name,
                evidence_viewer_filename_for_path(safe_public_path),
            )
            viewer_html = viewer_files[0].read_text(encoding="utf-8")
            self.assert_secret_absent(SYNTHETIC_SECRET, viewer_html)

    def test_path_privacy_then_secret_redaction_preserves_safe_context(self) -> None:
        privacy = PathPrivacy()
        redactor = SensitiveRedactor()
        raw = (
            f"https://example.test/api?token={SYNTHETIC_SECRET}&mode=test "
            "/data/data/com.example/files/state.json "
            "/tmp/ramo-private/Foo.java"
        )

        path_safe = privacy.sanitize_text(raw, external=True)
        rendered = redactor.redact_text(path_safe)

        self.assert_secret_absent(SYNTHETIC_SECRET, rendered)
        self.assertIn("https://example.test/api?token=<redacted:token>&mode=test", rendered)
        self.assertIn("/data/data/com.example/files/state.json", rendered)
        self.assertNotIn("/tmp/ramo-private", rendered)
        self.assertIn("private-path", rendered)


if __name__ == "__main__":
    unittest.main()
