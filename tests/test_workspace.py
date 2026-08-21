from __future__ import annotations

import io
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import ramo.core.workspace as workspace_module
from ramo.core.commands import run_command
from ramo.core.workspace import _create_owned_child, temporary_scan_workspace
from ramo.models import DecompiledLayout, ToolRun
from ramo.output import Output
from ramo.scanner import scan_apk
from ramo.tests.runtime_fakes import TestRuntimeContainment


class WorkspaceLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.workspace_parent = self.root / "workspace-parent"
        self.workspace_parent.mkdir()
        self.out_base = self.root / "reports"

    def write_valid_apk(self, name: str = "synthetic.apk") -> Path:
        apk = self.root / name
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("AndroidManifest.xml", b"<manifest package='synthetic' />")
        return apk

    @staticmethod
    def tool_run(status: str = "success") -> ToolRun:
        return ToolRun(
            name="synthetic tool",
            command=[],
            status=status,
            exit_code=0 if status == "success" else None,
        )

    def scan(self, apk: Path, *, enable_log: bool = False):
        return scan_apk(
            apk,
            enable_log=enable_log,
            out_base=self.out_base,
            no_color=True,
            timeout_seconds=30,
            max_evidence=10,
            skip_apktool=False,
            workspace_parent=self.workspace_parent,
            runtime_containment=TestRuntimeContainment(),
        )

    def scanner_patches(self, *, analyze_side_effect=None):
        layout = DecompiledLayout(java_files=["synthetic.java"])
        return (
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout", return_value=layout),
            patch("ramo.scanner.analyze_layout", side_effect=analyze_side_effect),
        )

    def test_two_scans_use_unique_contained_paths_and_do_not_reuse_files(self) -> None:
        apk = self.write_valid_apk()
        calls: list[tuple[Path, list[str]]] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del what, timeout_seconds, resource_limits, runtime_containment
            workspace_root = Path(cwd)
            calls.append((workspace_root, cmd))
            if cmd[0] == "jadx":
                marker = workspace_root / "prior-scan-marker"
                self.assertFalse(marker.exists())
                marker.write_text("owned by this scan", encoding="utf-8")
            return self.tool_run()

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            self.scan(apk)
            self.scan(apk)

        self.assertEqual(len(calls), 4)
        first_root = calls[0][0]
        second_root = calls[2][0]
        self.assertNotEqual(first_root, second_root)
        self.assertFalse(first_root.exists())
        self.assertFalse(second_root.exists())

        for index in (0, 2):
            workspace_root, jadx_cmd = calls[index]
            apktool_root, apktool_cmd = calls[index + 1]
            self.assertEqual(workspace_root, apktool_root)
            self.assertEqual(Path(jadx_cmd[jadx_cmd.index("-d") + 1]), workspace_root / "jadx")
            self.assertEqual(Path(apktool_cmd[apktool_cmd.index("-o") + 1]), workspace_root / "apktool")

    def test_default_workspace_is_outside_cwd_and_repository(self) -> None:
        current_directory = Path.cwd().resolve()
        project_root = Path(workspace_module.__file__).resolve().parents[1]
        project_container = project_root.parent

        with temporary_scan_workspace() as workspace:
            workspace_root = workspace.root
            self.assertTrue(workspace_root.exists())
            self.assertNotEqual(workspace_root, current_directory)
            self.assertNotEqual(workspace_root, project_root)
            self.assertNotIn(current_directory, workspace_root.parents)
            self.assertNotIn(project_root, workspace_root.parents)
            self.assertNotIn(project_container, workspace_root.parents)

        self.assertFalse(workspace_root.exists())

    def test_cleanup_removes_only_the_owned_child(self) -> None:
        sentinel = self.workspace_parent / "caller-owned.txt"
        sentinel.write_text("keep", encoding="utf-8")

        with temporary_scan_workspace(parent=self.workspace_parent) as workspace:
            workspace_root = workspace.root
            self.assertTrue(workspace.jadx_dir.is_dir())
            self.assertTrue(workspace.apktool_dir.is_dir())

        self.assertFalse(workspace_root.exists())
        self.assertTrue(self.workspace_parent.is_dir())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_generated_workspace_child_cannot_escape(self) -> None:
        with temporary_scan_workspace(parent=self.workspace_parent) as workspace:
            with self.assertRaises(ValueError):
                _create_owned_child(workspace.root, "../escape")
        self.assertFalse((self.workspace_parent / "escape").exists())

    def test_workspace_is_removed_when_jadx_fails(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            return self.tool_run("failed" if cmd[0] == "jadx" else "success")

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            self.scan(apk)

        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_workspace_is_removed_when_apktool_fails(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            return self.tool_run("failed" if cmd[0] == "apktool" else "success")

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            self.scan(apk)

        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_workspace_is_removed_after_timeout_status(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            return self.tool_run("timeout" if cmd[0] == "jadx" else "success")

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            self.scan(apk)

        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_workspace_is_removed_when_tool_boundary_raises(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def raise_timeout(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del cmd, what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            raise TimeoutError("synthetic timeout")

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=raise_timeout),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(TimeoutError):
                self.scan(apk)

        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_workspace_is_removed_when_analysis_raises(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del cmd, what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            return self.tool_run()

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches(
            analyze_side_effect=RuntimeError("synthetic analysis failure")
        )
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(RuntimeError):
                self.scan(apk)

        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_requested_reports_survive_workspace_cleanup(self) -> None:
        apk = self.write_valid_apk()
        roots: list[Path] = []

        def fake_run_command(_out, *, cmd, what, timeout_seconds, cwd=None, resource_limits=None, runtime_containment=None):
            del cmd, what, timeout_seconds, resource_limits, runtime_containment
            roots.append(Path(cwd))
            return self.tool_run()

        tool_exists_patch, layout_patch, analyze_patch = self.scanner_patches()
        with (
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            tool_exists_patch,
            layout_patch,
            analyze_patch,
            redirect_stdout(io.StringIO()),
        ):
            ok, txt_path, html_path, json_path = self.scan(apk, enable_log=True)

        self.assertTrue(ok)
        self.assertFalse(roots[0].exists())
        for report_path in (txt_path, html_path, json_path):
            self.assertIsNotNone(report_path)
            self.assertTrue(report_path.is_file())

    def test_command_capture_uses_supplied_workspace_directory(self) -> None:
        out = Output(enable_color=False)

        with temporary_scan_workspace(parent=self.workspace_parent) as workspace:
            with (
                patch(
                    "ramo.core.commands.tempfile.NamedTemporaryFile",
                    wraps=tempfile.NamedTemporaryFile,
                ) as named_temporary_file,
                redirect_stdout(io.StringIO()),
            ):
                result = run_command(
                    out,
                    cmd=[sys.executable, "-c", "print('synthetic output')"],
                    what="synthetic tool",
                    timeout_seconds=1,
                    cwd=workspace.root,
                    runtime_containment=TestRuntimeContainment(),
                )

            self.assertEqual(result.status, "success")
            self.assertEqual(
                named_temporary_file.call_args.kwargs["dir"],
                str(workspace.root),
            )

    def test_timed_out_process_is_killed_and_reaped_before_cleanup(self) -> None:
        out = Output(enable_color=False)
        processes: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        with temporary_scan_workspace(parent=self.workspace_parent) as workspace:
            workspace_root = workspace.root
            with (
                patch("ramo.core.commands.subprocess.Popen", side_effect=recording_popen),
                redirect_stdout(io.StringIO()),
            ):
                result = run_command(
                    out,
                    cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                    what="synthetic tool",
                    timeout_seconds=0.05,
                    cwd=workspace.root,
                    runtime_containment=TestRuntimeContainment(),
                )

            self.assertEqual(result.status, "timeout")
            self.assertEqual(len(processes), 1)
            self.assertIsNotNone(processes[0].poll())

        self.assertFalse(workspace_root.exists())


if __name__ == "__main__":
    unittest.main()
