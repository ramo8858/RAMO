from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from ramo import cli
from ramo.core.context import AnalysisContext
from ramo.core.ingestion import ApkPreflightError, ApkPreflightResult
from ramo.core.path_privacy import (
    PRIVATE_PATH_LABEL,
    PathPrivacy,
    portable_filename,
    public_report_copy,
    safe_error_message,
)
from ramo.models import (
    Evidence,
    DecompiledLayout,
    Finding,
    ManifestModel,
    ReportModel,
    ToolRun,
)
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.scanner import build_evidence_viewer_html, scan_apk
from ramo.tests.runtime_fakes import TestRuntimeContainment


def make_report(*, apk_path: str, output_base: str, evidence_path: str) -> ReportModel:
    finding = Finding(
        rule_id="V5-SYNTHETIC",
        category="V5",
        title="Synthetic finding",
        description="Normal evidence for com.example.Safe and https://example.test/a/b",
        severity="Low",
        confidence="Medium",
        status="Observed",
        source_type="java",
        recommendation="Review com.example.Safe.",
        references=["https://example.test/reference/path"],
        evidences=[
            Evidence(
                path=evidence_path,
                line_no=7,
                snippet="class com.example.Safe uses https://example.test/a/b",
                source_type="java",
            )
        ],
        evidence_count_total=1,
    )
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Synthetic",
        tool_version="test",
        apk_path=apk_path,
        apk_name=portable_filename(apk_path, "apk"),
        output_base=output_base,
        started_at="2026-08-20 00:00:00",
        manifest=ManifestModel(),
        findings=[finding],
    )


class PortablePathMappingTests(unittest.TestCase):
    def test_windows_absolute_apk_keeps_only_filename(self) -> None:
        raw = r"C:\Users\Alice\Private Apps\Bank-A.apk"
        privacy = PathPrivacy(apk_path=raw)
        self.assertEqual(privacy.public_path(raw), "Bank-A.apk")
        self.assertNotIn(r"C:\Users", privacy.public_path(raw))
        unc = r"\\server\private-share\Bank-B.apk"
        self.assertEqual(PathPrivacy(apk_path=unc).public_path(unc), "Bank-B.apk")

    def test_posix_absolute_apk_keeps_only_filename(self) -> None:
        raw = "/home/alice/private/Bank-A.apk"
        privacy = PathPrivacy(apk_path=raw)
        self.assertEqual(privacy.public_path(raw), "Bank-A.apk")
        self.assertNotIn("/home/alice", privacy.public_path(raw))

    def test_windows_workspace_sources_get_deterministic_labels(self) -> None:
        workspace = r"C:\Users\Alice\AppData\Local\Temp\ramo-scan-a1b2"
        privacy = PathPrivacy(apk_path=r"C:\private\sample.apk")
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=workspace + r"\jadx",
            apktool_root=workspace + r"\apktool",
        )
        self.assertEqual(
            privacy.public_path(workspace + r"\jadx\sources\com\example\Foo.java"),
            "jadx/sources/com/example/Foo.java",
        )
        self.assertEqual(
            privacy.public_path(workspace + r"\apktool\AndroidManifest.xml"),
            "apktool/AndroidManifest.xml",
        )
        self.assertNotIn("ramo-scan-a1b2", privacy.sanitize_text(workspace + r"\jadx\x.java"))

    def test_posix_workspace_sources_get_deterministic_labels(self) -> None:
        workspace = "/tmp/ramo-scan-z9y8"
        privacy = PathPrivacy(apk_path="/home/alice/sample.apk")
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=f"{workspace}/jadx",
            apktool_root=f"{workspace}/apktool",
        )
        self.assertEqual(
            privacy.public_path(f"{workspace}/jadx/sources/com/example/Foo.java"),
            "jadx/sources/com/example/Foo.java",
        )
        self.assertEqual(
            privacy.public_path(f"{workspace}/apktool/res/xml/network_security_config.xml"),
            "apktool/res/xml/network_security_config.xml",
        )

    def test_unknown_absolute_and_traversal_paths_fail_closed(self) -> None:
        privacy = PathPrivacy(apk_path="/home/alice/sample.apk")
        self.assertEqual(privacy.public_path("/unmapped/private/source.java"), PRIVATE_PATH_LABEL)
        self.assertEqual(privacy.public_path(r"\\server\share\secret\source.java"), PRIVATE_PATH_LABEL)
        self.assertEqual(privacy.public_path("jadx/../private/source.java"), PRIVATE_PATH_LABEL)
        self.assertNotIn("..", privacy.public_path("jadx/../private/source.java"))

    def test_safe_relative_evidence_and_non_paths_are_preserved(self) -> None:
        privacy = PathPrivacy()
        self.assertEqual(privacy.public_path("sources/com/example/Foo.java"), "sources/com/example/Foo.java")
        text = "https://example.test/a/b com.example.Safe V5-SYNTHETIC"
        self.assertEqual(privacy.sanitize_text(text), text)

    def test_url_is_protected_before_registered_root_replacement(self) -> None:
        repository = "/media/sf_RAMO-Work/ramo"
        privacy = PathPrivacy(repository_root=repository)
        url = f"https://example.test{repository}/reference"

        self.assertEqual(privacy.sanitize_text(url), url)
        self.assertEqual(privacy.sanitize_text(url, external=True), url)
        self.assertEqual(
            privacy.sanitize_text(f"physical {repository}/scanner.py; URL {url}"),
            f"physical repository-artifact/scanner.py; URL {url}",
        )

    def test_local_file_uris_fail_closed_while_safe_uri_schemes_remain_exact(self) -> None:
        privacy = PathPrivacy()
        local_uris = (
            "file:///home/alice/private/secret.txt",
            "file:///tmp/ramo-scan-secret/jadx/Foo.java",
            "file:///C:/Users/Alice/private/file.txt",
            "file://server/share/private/file.txt",
            "jar:file:///tmp/ramo-scan-secret/archive.jar!/entry.txt",
        )
        for uri in local_uris:
            with self.subTest(uri=uri):
                self.assertEqual(privacy.public_path(uri), PRIVATE_PATH_LABEL)
                for external in (False, True):
                    rendered = privacy.sanitize_text(
                        f"failed at {uri}",
                        external=external,
                    )
                    self.assertEqual(rendered, f"failed at {PRIVATE_PATH_LABEL}")
                    self.assertNotIn(uri, rendered)

        safe_uris = (
            "https://example.test/reference/path",
            "http://example.test/reference/path",
            "content://com.example.provider/items/1",
            "android.resource://com.example/raw/config",
        )
        for uri in safe_uris:
            with self.subTest(uri=uri):
                self.assertEqual(privacy.public_path(uri), uri)
                self.assertEqual(privacy.sanitize_text(uri), uri)
                self.assertEqual(privacy.sanitize_text(uri, external=True), uri)

    def test_safe_error_message_hides_local_file_uri(self) -> None:
        uri = "file:///tmp/ramo-scan-secret/jadx/Foo.java"

        rendered = safe_error_message(OSError(f"failed at {uri}"))

        self.assertEqual(rendered, "failed at private-path")
        self.assertNotIn("/tmp/ramo-scan-secret", rendered)
        self.assertNotIn("ramo-scan-secret", rendered)

    def test_android_application_paths_are_narrowly_preserved_but_dev_is_private(self) -> None:
        privacy = PathPrivacy()
        approved = (
            "/data/data/com.example/files/x",
            "/data/user/0/com.example/files/x",
            "/data/user_de/0/com.example/files/x",
            "/sdcard/Android/data/com.example/files/x",
            "/storage/emulated/0/Android/data/com.example/files/x",
        )
        rendered = privacy.sanitize_text(
            " ".join((*approved, "/dev/shm/ramo-private", "/home/alice/private/file")),
            external=True,
        )

        for path in approved:
            self.assertIn(path, rendered)
        self.assertNotIn("/dev/shm/ramo-private", rendered)
        self.assertNotIn("/home/alice/private/file", rendered)
        self.assertGreaterEqual(rendered.count(PRIVATE_PATH_LABEL), 2)
        self.assertIn(
            approved[0],
            safe_error_message(OSError(f"application path {approved[0]}")),
        )
        self.assertNotIn(
            "/dev/shm/ramo-private",
            safe_error_message(OSError("host path /dev/shm/ramo-private")),
        )


class PublicReportBoundaryTests(unittest.TestCase):
    def test_html_reporter_does_not_render_direct_raw_log_lines(self) -> None:
        apk = "/home/alice/private/Bank-A.apk"
        repository = "/media/sf_RAMO-Work/ramo"
        workspace = "/tmp/ramo-scan-secret-log"
        report = make_report(
            apk_path=apk,
            output_base=f"{repository}/reports",
            evidence_path=f"{workspace}/jadx/sources/Foo.java",
        )
        url = "https://logs.example.test/a/b"
        android_path = "/data/data/com.example/files/state.json"
        harmless_marker = "RAW-LOG-CONTENT-MUST-NOT-BE-SERIALIZED"
        raw_lines = [
            r"opened C:\Users\Alice\private\file.txt",
            "failed at /home/alice/private/file.txt",
            f"workspace artifact {workspace}/jadx/sources/Foo.java",
            f"repository artifact {repository}/scanner.py",
            r"UNC artifact \\server\share\private\file.txt",
            f"safe values {url} {android_path} {harmless_marker}",
        ]

        html = build_html_report(report, raw_lines)

        for private_value in (
            r"C:\Users\Alice",
            "/home/alice",
            workspace,
            repository,
            r"\\server\share\private\file.txt",
        ):
            self.assertNotIn(private_value, html)
        self.assertNotIn("ramo-scan-secret-log", html)
        self.assertNotIn(url, html)
        self.assertNotIn(android_path, html)
        self.assertNotIn(harmless_marker, html)
        self.assertNotIn("Raw scan log", html)

    def test_finding_free_text_paths_are_private_in_json_and_html(self) -> None:
        apk = "/home/alice/private/Bank-A.apk"
        repository = "/media/sf_RAMO-Work/ramo"
        workspace = "/tmp/ramo-scan-finding-secret"
        report = make_report(
            apk_path=apk,
            output_base=f"{repository}/reports",
            evidence_path=f"{workspace}/jadx/sources/Foo.java",
        )
        finding = report.findings[0]
        url = "https://findings.example.test/reference/path"
        android_path = "/data/data/com.example/files/state.json"
        finding.title = r"Finding from C:\Users\Alice\private\Foo.java"
        finding.description = (
            f"Workspace source {workspace}/jadx/sources/Foo.java; "
            f"local URI file://{workspace}/jadx/sources/Foo.java; "
            f"application location {android_path}; class com.example.Safe"
        )
        finding.recommendation = f"Review repository source {repository}/rules/v5_network.py"
        finding.references = [url, "/home/alice/private/reference.txt"]
        original_values = (
            finding.title,
            finding.description,
            finding.recommendation,
            list(finding.references),
        )
        privacy = PathPrivacy(
            apk_path=apk,
            output_root=report.output_base,
            repository_root=repository,
        )
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=f"{workspace}/jadx",
            apktool_root=f"{workspace}/apktool",
        )

        public_dict = report_to_dict(report, privacy)
        json_text = json.dumps(public_dict, ensure_ascii=False)
        html_text = build_html_report(report, [], privacy)

        for rendered in (json_text, html_text):
            self.assertNotIn(r"C:\Users\Alice", rendered)
            self.assertNotIn("/home/alice", rendered)
            self.assertNotIn(workspace, rendered)
            self.assertNotIn(repository, rendered)
            self.assertNotIn("ramo-scan-finding-secret", rendered)
            self.assertIn(url, rendered)
            self.assertIn(android_path, rendered)
            self.assertIn("com.example.Safe", rendered)
            self.assertIn("V5-SYNTHETIC", rendered)

        self.assertEqual(public_dict["findings"][0]["rule_id"], "V5-SYNTHETIC")
        self.assertEqual(
            (
                finding.title,
                finding.description,
                finding.recommendation,
                finding.references,
            ),
            original_values,
        )

    def test_json_and_html_remove_windows_paths_including_hidden_attributes(self) -> None:
        apk = r"C:\Users\Alice\Private\Bank-A.apk"
        workspace = r"C:\Users\Alice\AppData\Local\Temp\ramo-scan-secret123"
        repository = r"C:\RAMO-Work\ramo"
        output = repository + r"\private-reports"
        source = workspace + r"\jadx\sources\com\example\Foo.java"
        report = make_report(apk_path=apk, output_base=output, evidence_path=source)
        report.manifest.path = workspace + r"\apktool\AndroidManifest.xml"
        report.tool_runs.append(
            ToolRun(
                name="jadx",
                command=["jadx", apk, "-d", workspace + r"\jadx"],
                status="failed",
                output_tail=["failed while reading " + source],
            )
        )
        privacy = PathPrivacy(apk_path=apk, output_root=output, repository_root=repository)
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=workspace + r"\jadx",
            apktool_root=workspace + r"\apktool",
        )

        public_dict = report_to_dict(report, privacy)
        self.assertEqual(set(public_dict), set(asdict(report)) - {"source_recovery"})
        self.assertNotIn("apk_entry_ordinal", public_dict["findings"][0]["evidences"][0])
        self.assertNotIn("byte_offset", public_dict["findings"][0]["evidences"][0])
        self.assertIsInstance(public_dict["tool_runs"][0]["command"], list)
        self.assertIsInstance(public_dict["findings"][0]["evidences"][0]["path"], str)
        json_text = json.dumps(public_dict, ensure_ascii=False)
        html_text = build_html_report(report, [], privacy)

        for rendered in (json_text, html_text):
            self.assertNotIn(r"C:\Users", rendered)
            self.assertNotIn(repository, rendered)
            self.assertNotIn("ramo-scan-secret123", rendered)
            self.assertNotIn(workspace, rendered)
            self.assertIn("Bank-A.apk", rendered)
            self.assertIn("jadx/sources/com/example/Foo.java", rendered)
            self.assertIn("https://example.test/a/b", rendered)
            self.assertIn("com.example.Safe", rendered)
            self.assertIn("V5-SYNTHETIC", rendered)

        self.assertIn("data-path='jadx/sources/com/example/Foo.java'", html_text)
        self.assertEqual(report.findings[0].evidences[0].path, source)

    def test_reporters_fail_closed_without_an_explicit_workspace_mapper(self) -> None:
        apk = r"C:\Users\Alice\Private\Bank-A.apk"
        source = r"C:\Users\Alice\Temp\ramo-scan-hidden\jadx\sources\Foo.java"
        report = make_report(
            apk_path=apk,
            output_base=r"C:\Users\Alice\Reports",
            evidence_path=source,
        )

        rendered = json.dumps(report_to_dict(report)) + build_html_report(report, [])

        self.assertNotIn(r"C:\Users", rendered)
        self.assertNotIn("ramo-scan-hidden", rendered)
        self.assertIn(PRIVATE_PATH_LABEL, rendered)

    def test_kali_shared_repository_and_temp_prefixes_are_absent(self) -> None:
        apk = "/home/analyst/private/Bank-A.apk"
        repository = "/media/sf_RAMO-Work/ramo"
        output = f"{repository}/reports"
        workspace = "/tmp/ramo-scan-random987"
        source = f"{workspace}/apktool/AndroidManifest.xml"
        report = make_report(apk_path=apk, output_base=output, evidence_path=source)
        privacy = PathPrivacy(apk_path=apk, output_root=output, repository_root=repository)
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=f"{workspace}/jadx",
            apktool_root=f"{workspace}/apktool",
        )

        rendered = json.dumps(report_to_dict(report, privacy)) + build_html_report(report, [], privacy)
        self.assertNotIn("/home/analyst", rendered)
        self.assertNotIn("/media/sf_RAMO-Work", rendered)
        self.assertNotIn("/tmp/ramo-scan-", rendered)
        self.assertNotIn("random987", rendered)
        self.assertIn("apktool/AndroidManifest.xml", rendered)

    def test_public_copy_does_not_break_internal_physical_file_access(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = Path(temp_dir) / "ramo-scan-internal"
            source = workspace / "jadx" / "sources" / "com" / "example" / "Foo.java"
            source.parent.mkdir(parents=True)
            source.write_text("class Foo {}", encoding="utf-8")
            apk = Path(temp_dir) / "private" / "sample.apk"
            output = Path(temp_dir) / "reports"
            report = make_report(
                apk_path=str(apk),
                output_base=str(output),
                evidence_path=str(source),
            )
            privacy = PathPrivacy(apk_path=apk, output_root=output)
            privacy.bind_workspace(
                workspace_root=workspace,
                jadx_root=workspace / "jadx",
                apktool_root=workspace / "apktool",
            )

            public = public_report_copy(report, privacy)

            self.assertEqual(Path(report.findings[0].evidences[0].path).read_text(encoding="utf-8"), "class Foo {}")
            self.assertEqual(public.findings[0].evidences[0].path, "jadx/sources/com/example/Foo.java")
            self.assertEqual(report.findings[0].evidences[0].path, str(source))

    def test_evidence_viewer_reads_physical_file_but_displays_logical_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace = Path(temp_dir) / "ramo-scan-viewer123"
            source = workspace / "jadx" / "sources" / "Foo.java"
            source.parent.mkdir(parents=True)
            source.write_text("class Foo {}", encoding="utf-8")
            report = make_report(
                apk_path=str(Path(temp_dir) / "private" / "sample.apk"),
                output_base=str(Path(temp_dir) / "reports"),
                evidence_path=str(source),
            )
            privacy = PathPrivacy(apk_path=report.apk_path, output_root=report.output_base)
            privacy.bind_workspace(
                workspace_root=workspace,
                jadx_root=workspace / "jadx",
                apktool_root=workspace / "apktool",
            )

            html = build_evidence_viewer_html(report, str(source), privacy)

            self.assertIn("class Foo {}", html)
            self.assertIn("jadx/sources/Foo.java", html)
            self.assertNotIn(str(workspace), html)
            self.assertNotIn("ramo-scan-viewer123", html)

    def test_mocked_scan_keeps_physical_analysis_paths_out_of_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            apk = root / "private-input" / "Bank-A.apk"
            apk.parent.mkdir()
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("AndroidManifest.xml", b"<manifest package='synthetic' />")
            output = root / "private-reports"
            workspace_parent = root / "workspace-parent"
            workspace_parent.mkdir()
            observed_physical_paths: list[str] = []

            def fake_run_command(out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
                del what, timeout_seconds, resource_limits, runtime_containment
                workspace = Path(cwd)
                if cmd[0] == "jadx":
                    source = workspace / "jadx" / "sources" / "com" / "example" / "Foo.java"
                    source.parent.mkdir(parents=True)
                    source.write_text("class Foo {}", encoding="utf-8")
                    manifest = workspace / "jadx" / "resources" / "AndroidManifest.xml"
                    manifest.parent.mkdir(parents=True)
                    manifest.write_text("<manifest package='synthetic'/>", encoding="utf-8")
                    out.line(f"synthetic tool wrote {source}")
                return ToolRun(
                    name=cmd[0],
                    command=list(cmd),
                    status="success",
                    exit_code=0,
                    output_tail=[f"tool cwd was {workspace}"],
                )

            def fake_analyze(
                report,
                layout,
                out,
                *,
                max_evidence,
                native_inventory=None,
                native_scan_analysis=None,
            ):
                del max_evidence
                self.assertIsNotNone(native_inventory)
                self.assertIsNotNone(native_scan_analysis)
                physical_source = layout.java_files[0]
                observed_physical_paths.append(physical_source)
                self.assertEqual(Path(physical_source).read_text(encoding="utf-8"), "class Foo {}")
                report.manifest = ManifestModel(path=layout.manifest_path, package="synthetic")
                report.findings.append(
                    Finding(
                        rule_id="V5-SYNTHETIC",
                        category="V5",
                        title="Synthetic",
                        description="Synthetic",
                        severity="Low",
                        confidence="Medium",
                        status="Observed",
                        source_type="java",
                        recommendation="Review",
                        references=[],
                        evidences=[Evidence(physical_source, 1, "class Foo {}", "java")],
                        evidence_count_total=1,
                    )
                )
                out.line(f"evidence {physical_source}")

            terminal = io.StringIO()
            with (
                patch("ramo.scanner.run_command", side_effect=fake_run_command),
                patch("ramo.scanner.tool_exists", return_value=True),
                patch("ramo.scanner.analyze_layout", side_effect=fake_analyze),
                redirect_stdout(terminal),
            ):
                ok, txt_path, html_path, json_path = scan_apk(
                    apk,
                    enable_log=True,
                    out_base=output,
                    no_color=True,
                    timeout_seconds=30,
                    max_evidence=10,
                    skip_apktool=False,
                    workspace_parent=workspace_parent,
                    runtime_containment=TestRuntimeContainment(),
                )

            self.assertTrue(ok)
            self.assertTrue(observed_physical_paths)
            self.assertFalse(Path(observed_physical_paths[0]).exists())
            persisted = terminal.getvalue()
            for report_path in (txt_path, html_path, json_path):
                self.assertIsNotNone(report_path)
                persisted += report_path.read_text(encoding="utf-8")
            viewer_files = list((html_path.parent / "evidence_viewer").glob("*.html"))
            self.assertEqual(len(viewer_files), 1)
            persisted += viewer_files[0].read_text(encoding="utf-8")

            self.assertNotIn(str(root), persisted)
            self.assertNotIn(str(apk), persisted)
            self.assertNotIn("ramo-scan-", persisted)
            self.assertIn("Bank-A.apk", persisted)
            self.assertIn("jadx/sources/com/example/Foo.java", persisted)


class ConsoleAndErrorBoundaryTests(unittest.TestCase):
    def test_analysis_context_formats_evidence_paths_at_console_boundary(self) -> None:
        privacy = PathPrivacy(apk_path="/home/alice/sample.apk")
        out = Output(enable_color=False, path_formatter=privacy.public_path)
        report = make_report(
            apk_path="/home/alice/sample.apk",
            output_base="/home/alice/reports",
            evidence_path="relative/Foo.java",
        )
        context = AnalysisContext(report, DecompiledLayout(), out, max_evidence=10)
        evidence = Evidence("/unmapped/private/Foo.java", 4, "safe snippet", "java")

        rendered = context.public_evidence_text(evidence)

        self.assertEqual(rendered, "private-path:4:safe snippet")
        self.assertEqual(evidence.path, "/unmapped/private/Foo.java")

    def test_output_sanitizes_apk_workspace_repository_and_report_paths(self) -> None:
        apk = "/home/alice/private/sample.apk"
        workspace = "/tmp/ramo-scan-console123"
        repository = "/media/sf_RAMO-Work/ramo"
        output = f"{repository}/reports"
        privacy = PathPrivacy(apk_path=apk, output_root=output, repository_root=repository)
        privacy.bind_workspace(
            workspace_root=workspace,
            jadx_root=f"{workspace}/jadx",
            apktool_root=f"{workspace}/apktool",
        )
        stream = io.StringIO()
        out = Output(
            enable_color=False,
            text_sanitizer=privacy.sanitize_text,
            external_text_sanitizer=lambda text: privacy.sanitize_text(text, external=True),
            path_formatter=privacy.public_path,
        )
        with redirect_stdout(stream):
            out.line(f"APK {apk}")
            out.line(f"$ jadx {apk} -d {workspace}/jadx")
            out.line(f"report {output}/RAMO_sample.json")
            out.line(f"source {workspace}/apktool/AndroidManifest.xml")
            out.line(f"evidence {out.path_label('/custom/private/Foo.java')}: /data/data/com.example")
            out.line(out.external_text("tool failed at /custom/private/Foo.java"))

        rendered = stream.getvalue() + "\n".join(out.raw_lines)
        self.assertNotIn("/home/alice", rendered)
        self.assertNotIn("/tmp/ramo-scan-", rendered)
        self.assertNotIn("/media/sf_RAMO-Work", rendered)
        self.assertIn("sample.apk", rendered)
        self.assertIn("jadx", rendered)
        self.assertIn("apktool/AndroidManifest.xml", rendered)
        self.assertNotIn("/custom/private", rendered)
        self.assertIn("/data/data/com.example", rendered)

    def test_error_sanitization_preserves_safe_message_and_hides_paths(self) -> None:
        self.assertEqual(safe_error_message(RuntimeError("synthetic timeout")), "synthetic timeout")
        for message in (
            r"cannot open C:\Users\Alice\private\sample.apk",
            "cannot open /home/alice/private/sample.apk",
            r"cannot open \\server\share\private\sample.apk",
        ):
            with self.subTest(message=message):
                rendered = safe_error_message(OSError(message))
                self.assertNotIn("Alice", rendered)
                self.assertNotIn("/home/alice", rendered)
                self.assertNotIn("server", rendered)

        preflight = ApkPreflightError(
            ApkPreflightResult(
                ok=False,
                reason_code="invalid-zip",
                message="The APK is not a valid ZIP archive.",
            )
        )
        self.assertIn("invalid-zip", safe_error_message(preflight))

    def test_cli_failure_uses_apk_filename_and_safe_error(self) -> None:
        raw_apk = r"C:\Users\Alice\Private\Bank-A.apk"
        stream = io.StringIO()
        with (
            patch("ramo.cli.is_linux", return_value=True),
            patch("ramo.cli.tool_exists", return_value=True),
            patch("ramo.cli.ensure_dir"),
            patch(
                "ramo.cli.scan_apk",
                side_effect=OSError(f"cannot read {raw_apk}"),
            ),
            redirect_stdout(stream),
        ):
            result = cli.main(["--path", raw_apk, "--out", "."])

        rendered = stream.getvalue()
        self.assertEqual(result, 1)
        self.assertNotIn(r"C:\Users", rendered)
        self.assertNotIn("Alice", rendered)
        self.assertIn("Bank-A.apk", rendered)


if __name__ == "__main__":
    unittest.main()
