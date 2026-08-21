from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from ramo.core.commands import run_command
from ramo.core.path_privacy import PathPrivacy, safe_error_message
from ramo.core.resource_limits import (
    DEFAULT_RESOURCE_LIMITS,
    TOOL_OUTPUT_LIMIT,
    WORKSPACE_AUDIT_ERROR,
    WORKSPACE_BYTE_LIMIT,
    WORKSPACE_ENTRY_LIMIT,
    WORKSPACE_FILE_SIZE_LIMIT,
    WORKSPACE_SPECIAL_FILE,
    WORKSPACE_SYMLINK,
    ResourceLimitError,
    ResourceLimits,
    WorkspaceUsage,
    audit_workspace,
)
from ramo.models import DecompiledLayout, ToolRun
from ramo.output import Output
from ramo.scanner import scan_apk
from ramo.tests.runtime_fakes import TestRuntimeContainment


SYNTHETIC_SECRET = "SyntheticSecretForTestOnly"


def _limits(**overrides: int) -> ResourceLimits:
    return replace(DEFAULT_RESOURCE_LIMITS, **overrides)


class _SyntheticScandir:
    def __init__(self, entries: list[object]) -> None:
        self._entries = iter(entries)
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._entries)

    def close(self) -> None:
        self.closed = True


class _TrackingScandir(_SyntheticScandir):
    def __init__(self, entries: list[object], tracker: dict[str, int]) -> None:
        super().__init__(entries)
        self._tracker = tracker
        tracker["opened"] += 1
        tracker["current"] += 1
        tracker["maximum"] = max(tracker["maximum"], tracker["current"])

    def close(self) -> None:
        if not self.closed:
            self._tracker["closed"] += 1
            self._tracker["current"] -= 1
        super().close()


class _SyntheticEntry:
    def __init__(self, path: Path, mode: int, size: int = 0) -> None:
        self.path = str(path)
        self._metadata = os.stat_result(
            (mode, 0, 0, 0, 0, 0, size, 0, 0, 0)
        )

    def stat(self, *, follow_symlinks: bool):
        if follow_symlinks:
            raise AssertionError("synthetic audit entry was followed")
        return self._metadata


class ToolOutputLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def run_writer(
        self,
        size: int,
        *,
        output_cap: int,
        tail_cap: int = 64,
        timeout: float = 5,
        payload: bytes | None = None,
        output: Output | None = None,
    ) -> ToolRun:
        data = payload if payload is not None else b"x" * size
        script = (
            "import sys; "
            f"sys.stdout.buffer.write({data!r}); "
            "sys.stdout.buffer.flush()"
        )
        with redirect_stdout(io.StringIO()):
            return run_command(
                output or Output(enable_color=False),
                cmd=[sys.executable, "-c", script],
                what="synthetic writer",
                timeout_seconds=timeout,
                cwd=self.root,
                resource_limits=_limits(
                    max_tool_output_bytes=output_cap,
                    max_tool_output_tail_bytes=tail_cap,
                ),
                runtime_containment=TestRuntimeContainment(),
            )

    def inherited_pipe_command(
        self,
        *,
        direct_action: str,
    ) -> tuple[list[str], Path, Path, Path]:
        stop = self.root / "release-descendant"
        ready = self.root / "descendant-ready"
        done = self.root / "descendant-done"
        descendant_script = (
            "import os,pathlib,sys,time\n"
            "stop=pathlib.Path(sys.argv[1])\n"
            "ready=pathlib.Path(sys.argv[2])\n"
            "done=pathlib.Path(sys.argv[3])\n"
            "os.chdir(sys.argv[4])\n"
            "ready.write_text('ready', encoding='utf-8')\n"
            "deadline=time.monotonic()+1.5\n"
            "while not stop.exists() and time.monotonic()<deadline:\n"
            "    time.sleep(0.01)\n"
            "done.write_text('done', encoding='utf-8')\n"
        )
        direct_script = (
            "import pathlib,subprocess,sys,time\n"
            f"descendant={descendant_script!r}\n"
            f"stop={str(stop)!r}\n"
            f"ready={str(ready)!r}\n"
            f"done={str(done)!r}\n"
            f"outside_cwd={str(self.root.parent)!r}\n"
            "subprocess.Popen([sys.executable,'-c',descendant,stop,ready,done,outside_cwd])\n"
            "wait_deadline=time.monotonic()+1.0\n"
            "while not pathlib.Path(ready).exists() and time.monotonic()<wait_deadline:\n"
            "    time.sleep(0.01)\n"
            f"{direct_action}\n"
        )
        return [sys.executable, "-c", direct_script], stop, ready, done

    def release_descendant(self, stop: Path, done: Path) -> None:
        stop.write_text("release", encoding="utf-8")
        deadline = time.monotonic() + 1.0
        while not done.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(done.exists(), "synthetic descendant did not exit promptly")

    def test_output_below_cap_succeeds(self) -> None:
        result = self.run_writer(31, output_cap=32)
        self.assertEqual(result.status, "success")
        self.assertEqual("".join(result.output_tail), "x" * 31)

    def test_output_exactly_at_cap_succeeds(self) -> None:
        result = self.run_writer(32, output_cap=32)
        self.assertEqual(result.status, "success")

    def test_output_cap_plus_one_is_resource_limit(self) -> None:
        result = self.run_writer(33, output_cap=32)
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(TOOL_OUTPUT_LIMIT, result.note)

    def test_noisy_child_never_grows_capture_above_cap_or_leaves_it_behind(self) -> None:
        observed_sizes: list[int] = []
        original_unlink = Path.unlink

        def inspect_then_unlink(path: Path, missing_ok: bool = False) -> None:
            if path.exists():
                observed_sizes.append(path.stat().st_size)
            original_unlink(path, missing_ok=missing_ok)

        script = "import os\nchunk=b'x'*4096\nwhile True: os.write(1, chunk)"
        with (
            patch("ramo.core.commands.Path.unlink", new=inspect_then_unlink),
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", script],
                what="noisy synthetic writer",
                timeout_seconds=5,
                cwd=self.root,
                resource_limits=_limits(
                    max_tool_output_bytes=257,
                    max_tool_output_tail_bytes=31,
                ),
                runtime_containment=TestRuntimeContainment(),
            )

        self.assertEqual(result.status, "resource-limit")
        self.assertEqual(observed_sizes, [257])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_diagnostic_tail_is_byte_bounded(self) -> None:
        result = self.run_writer(200, output_cap=32, tail_cap=17)
        retained = "\n".join(result.output_tail).encode("utf-8")
        self.assertLessEqual(len(retained), 17)

        binary_result = self.run_writer(
            20,
            output_cap=8,
            tail_cap=7,
            payload=b"\xff" * 20,
        )
        binary_retained = "\n".join(binary_result.output_tail).encode("utf-8")
        self.assertLessEqual(len(binary_retained), 7)

    def test_output_limited_child_is_terminated_and_reaped(self) -> None:
        processes: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        script = "import os\nchunk=b'x'*4096\nwhile True: os.write(1, chunk)"
        with (
            patch("ramo.core.commands.subprocess.Popen", side_effect=recording_popen),
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", script],
                what="noisy synthetic writer",
                timeout_seconds=5,
                cwd=self.root,
                resource_limits=_limits(max_tool_output_bytes=64),
                runtime_containment=TestRuntimeContainment(),
            )

        self.assertEqual(result.status, "resource-limit")
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())
        self.assertIsNotNone(result.exit_code)

    def test_timeout_child_is_still_terminated_and_reaped(self) -> None:
        processes: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        with (
            patch("ramo.core.commands.subprocess.Popen", side_effect=recording_popen),
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                what="sleeping synthetic child",
                timeout_seconds=0.05,
                cwd=self.root,
                resource_limits=_limits(max_tool_output_bytes=64),
                runtime_containment=TestRuntimeContainment(),
            )

        self.assertEqual(result.status, "timeout")
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())
        self.assertIsNotNone(result.exit_code)

    def test_timeout_is_distinct_from_output_limit(self) -> None:
        timeout_result = self.run_writer(
            0,
            output_cap=32,
            timeout=0,
            payload=b"",
        )
        overflow_result = self.run_writer(33, output_cap=32)
        self.assertEqual(timeout_result.status, "timeout")
        self.assertEqual(overflow_result.status, "resource-limit")

    def test_visible_output_limit_tail_still_redacts_secrets(self) -> None:
        payload = f"token={SYNTHETIC_SECRET}\n".encode("utf-8")
        terminal = io.StringIO()
        with redirect_stdout(terminal):
            result = run_command(
                Output(enable_color=False),
                cmd=[
                    sys.executable,
                    "-c",
                    f"import sys; sys.stdout.write({payload.decode()!r})",
                ],
                what="synthetic secret writer",
                timeout_seconds=5,
                cwd=self.root,
                resource_limits=_limits(
                    max_tool_output_bytes=8,
                    max_tool_output_tail_bytes=64,
                ),
                runtime_containment=TestRuntimeContainment(),
            )

        self.assertEqual(result.status, "resource-limit")
        self.assertNotIn(SYNTHETIC_SECRET, terminal.getvalue())
        self.assertIn("<redacted:token>", terminal.getvalue())

    def test_inherited_pipe_after_direct_exit_fails_bounded_and_leaks_no_reader(self) -> None:
        workspace = self.root / "capture-workspace"
        workspace.mkdir()
        command, stop, ready, done = self.inherited_pipe_command(direct_action="pass")
        processes: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        started = time.monotonic()
        try:
            with (
                patch("ramo.core.commands.subprocess.Popen", side_effect=recording_popen),
                redirect_stdout(io.StringIO()),
            ):
                result = run_command(
                    Output(enable_color=False),
                    cmd=command,
                    what="inherited-pipe synthetic child",
                    timeout_seconds=2,
                    cwd=workspace,
                    runtime_containment=TestRuntimeContainment(),
                )
        finally:
            self.release_descendant(stop, done)

        elapsed = time.monotonic() - started
        self.assertTrue(ready.exists())
        self.assertLess(elapsed, 1.0)
        self.assertEqual(result.status, "failed")
        self.assertIn("bounded output capture", result.note)
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())
        self.assertFalse(
            any(thread.name == "ramo-tool-output-reader" for thread in threading.enumerate())
        )
        self.assertEqual(list(workspace.iterdir()), [])

    def test_timeout_cleanup_is_bounded_when_descendant_holds_pipe(self) -> None:
        workspace = self.root / "timeout-workspace"
        workspace.mkdir()
        command, stop, ready, done = self.inherited_pipe_command(
            direct_action="time.sleep(30)"
        )
        started = time.monotonic()
        try:
            with redirect_stdout(io.StringIO()):
                result = run_command(
                    Output(enable_color=False),
                    cmd=command,
                    what="inherited-pipe timeout child",
                    timeout_seconds=0.3,
                    cwd=workspace,
                    runtime_containment=TestRuntimeContainment(),
                )
        finally:
            self.release_descendant(stop, done)

        self.assertTrue(ready.exists())
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(result.status, "timeout")
        self.assertIsNotNone(result.exit_code)
        self.assertFalse(
            any(thread.name == "ramo-tool-output-reader" for thread in threading.enumerate())
        )
        self.assertEqual(list(workspace.iterdir()), [])

    def test_output_limit_cleanup_is_bounded_when_descendant_holds_pipe(self) -> None:
        workspace = self.root / "overflow-workspace"
        workspace.mkdir()
        command, stop, ready, done = self.inherited_pipe_command(
            direct_action=(
                "sys.stdout.buffer.write(b'x'*65); "
                "sys.stdout.buffer.flush(); time.sleep(30)"
            )
        )
        started = time.monotonic()
        try:
            with redirect_stdout(io.StringIO()):
                result = run_command(
                    Output(enable_color=False),
                    cmd=command,
                    what="inherited-pipe overflow child",
                    timeout_seconds=2,
                    cwd=workspace,
                    resource_limits=_limits(max_tool_output_bytes=64),
                    runtime_containment=TestRuntimeContainment(),
                )
        finally:
            self.release_descendant(stop, done)

        self.assertTrue(ready.exists())
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(TOOL_OUTPUT_LIMIT, result.note)
        self.assertIsNotNone(result.exit_code)
        self.assertFalse(
            any(thread.name == "ramo-tool-output-reader" for thread in threading.enumerate())
        )
        self.assertEqual(list(workspace.iterdir()), [])


class WorkspaceAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name) / "workspace"
        self.root.mkdir()

    def assert_reason(self, reason_code: str, action) -> ResourceLimitError:
        with self.assertRaises(ResourceLimitError) as raised:
            action()
        self.assertEqual(raised.exception.result.reason_code, reason_code)
        return raised.exception

    def deep_tree_scandir(
        self,
        depth: int,
    ) -> tuple[dict[str, list[object]], dict[str, int]]:
        entries_by_directory: dict[str, list[object]] = {}
        directory = self.root
        for index in range(depth):
            child = directory / f"level-{index}"
            entries_by_directory[str(directory)] = [
                _SyntheticEntry(child, stat.S_IFDIR | 0o700)
            ]
            directory = child
        entries_by_directory[str(directory)] = [
            _SyntheticEntry(directory / "payload.bin", stat.S_IFREG | 0o600, 3)
        ]
        tracker = {"opened": 0, "closed": 0, "current": 0, "maximum": 0}
        return entries_by_directory, tracker

    def test_small_regular_workspace_passes(self) -> None:
        nested = self.root / "nested"
        nested.mkdir()
        (self.root / "one.bin").write_bytes(b"123")
        (nested / "two.bin").write_bytes(b"4567")

        usage = audit_workspace(
            self.root,
            _limits(
                max_workspace_entries=3,
                max_workspace_bytes=7,
                max_single_workspace_file_bytes=4,
            ),
        )

        self.assertEqual(usage, WorkspaceUsage(3, 7, 4))

    def test_deep_tree_keeps_only_one_scandir_handle_open(self) -> None:
        entries_by_directory, tracker = self.deep_tree_scandir(depth=50)

        def fake_scandir(path):
            return _TrackingScandir(entries_by_directory[str(Path(path))], tracker)

        with patch("ramo.core.resource_limits.os.scandir", side_effect=fake_scandir):
            usage = audit_workspace(self.root)

        self.assertEqual(usage, WorkspaceUsage(51, 3, 3))
        self.assertEqual(tracker["maximum"], 1)
        self.assertEqual(tracker["current"], 0)
        self.assertEqual(tracker["opened"], 51)
        self.assertEqual(tracker["closed"], tracker["opened"])

    def test_deep_tree_limit_exit_closes_the_active_scandir_handle(self) -> None:
        entries_by_directory, tracker = self.deep_tree_scandir(depth=50)

        def fake_scandir(path):
            return _TrackingScandir(entries_by_directory[str(Path(path))], tracker)

        with patch("ramo.core.resource_limits.os.scandir", side_effect=fake_scandir):
            self.assert_reason(
                WORKSPACE_ENTRY_LIMIT,
                lambda: audit_workspace(
                    self.root,
                    _limits(max_workspace_entries=5),
                ),
            )

        self.assertEqual(tracker["maximum"], 1)
        self.assertEqual(tracker["current"], 0)
        self.assertEqual(tracker["closed"], tracker["opened"])

    def test_entry_limit_stops_before_inspecting_excess_entry(self) -> None:
        class NeverStatEntry:
            def stat(self, *, follow_symlinks: bool):
                raise AssertionError("entry should not be inspected after count limit")

        class OneEntryIterator:
            def __init__(self) -> None:
                self.next_calls = 0
                self.closed = False

            def __iter__(self):
                return self

            def __next__(self):
                self.next_calls += 1
                if self.next_calls > 1:
                    raise AssertionError("auditor continued after entry limit")
                return NeverStatEntry()

            def close(self) -> None:
                self.closed = True

        iterator = OneEntryIterator()
        with patch("ramo.core.resource_limits.os.scandir", return_value=iterator):
            self.assert_reason(
                WORKSPACE_ENTRY_LIMIT,
                lambda: audit_workspace(
                    self.root,
                    _limits(max_workspace_entries=0),
                ),
            )
        self.assertEqual(iterator.next_calls, 1)
        self.assertTrue(iterator.closed)

    def test_total_workspace_byte_limit_fails(self) -> None:
        (self.root / "one.bin").write_bytes(b"123")
        (self.root / "two.bin").write_bytes(b"456")
        self.assert_reason(
            WORKSPACE_BYTE_LIMIT,
            lambda: audit_workspace(
                self.root,
                _limits(
                    max_workspace_bytes=5,
                    max_single_workspace_file_bytes=10,
                ),
            ),
        )

    def test_single_file_size_limit_fails(self) -> None:
        (self.root / "large.bin").write_bytes(b"1234")
        self.assert_reason(
            WORKSPACE_FILE_SIZE_LIMIT,
            lambda: audit_workspace(
                self.root,
                _limits(max_single_workspace_file_bytes=3),
            ),
        )

    def test_internal_symlink_is_rejected_without_following(self) -> None:
        class LinkEntry:
            path = str(self.root / "link.bin")

            def __init__(self) -> None:
                self.follow_values: list[bool] = []

            def stat(self, *, follow_symlinks: bool):
                self.follow_values.append(follow_symlinks)
                return os.stat_result((stat.S_IFLNK, 0, 0, 0, 0, 0, 0, 0, 0, 0))

        entry = LinkEntry()
        with patch(
            "ramo.core.resource_limits.os.scandir",
            return_value=_SyntheticScandir([entry]),
        ):
            self.assert_reason(
                WORKSPACE_SYMLINK,
                lambda: audit_workspace(self.root),
            )
        self.assertEqual(entry.follow_values, [False])

    def test_external_symlink_is_rejected_and_target_is_not_traversed(self) -> None:
        outside = self.root.parent / "outside" / "do-not-read.bin"

        class ExternalLinkEntry:
            path = str(self.root / "outside-link")

            def stat(self, *, follow_symlinks: bool):
                self.assertFalse(follow_symlinks)
                return os.stat_result((stat.S_IFLNK, 0, 0, 0, 0, 0, 0, 0, 0, 0))

        entry = ExternalLinkEntry()
        entry.assertFalse = self.assertFalse
        with patch(
            "ramo.core.resource_limits.os.scandir",
            return_value=_SyntheticScandir([entry]),
        ) as scandir:
            self.assert_reason(
                WORKSPACE_SYMLINK,
                lambda: audit_workspace(self.root),
            )
        scandir.assert_called_once_with(self.root)
        self.assertFalse(outside.exists())

    def test_special_file_is_rejected_when_fixture_is_supported(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO fixture is not supported by this Python platform.")
        fifo = self.root / "synthetic.fifo"
        try:
            os.mkfifo(fifo)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"FIFO fixture unavailable: {exc.__class__.__name__}")

        self.assert_reason(
            WORKSPACE_SPECIAL_FILE,
            lambda: audit_workspace(self.root),
        )

    def test_unexpected_root_stat_failure_fails_closed(self) -> None:
        with patch(
            "ramo.core.resource_limits.os.stat",
            side_effect=OSError("synthetic stat failure"),
        ):
            error = self.assert_reason(
                WORKSPACE_AUDIT_ERROR,
                lambda: audit_workspace(self.root),
            )
        self.assertNotIn(str(self.root), str(error))

    def test_unexpected_scandir_failure_fails_closed(self) -> None:
        with patch(
            "ramo.core.resource_limits.os.scandir",
            side_effect=OSError("synthetic scandir failure"),
        ):
            error = self.assert_reason(
                WORKSPACE_AUDIT_ERROR,
                lambda: audit_workspace(self.root),
            )
        self.assertNotIn(str(self.root), str(error))


class ScannerResourceGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.workspace_parent = self.root / "workspace-parent"
        self.workspace_parent.mkdir()
        self.apk = self.root / "synthetic.apk"
        with zipfile.ZipFile(self.apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(
                "AndroidManifest.xml",
                b"<manifest package='synthetic' />",
            )

    def scan(self, limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS):
        return scan_apk(
            self.apk,
            enable_log=False,
            out_base=self.root / "reports",
            no_color=True,
            timeout_seconds=5,
            max_evidence=5,
            skip_apktool=False,
            resource_limits=limits,
            workspace_parent=self.workspace_parent,
            runtime_containment=TestRuntimeContainment(),
        )

    @staticmethod
    def tool_run(status: str = "success") -> ToolRun:
        return ToolRun(
            name="synthetic tool",
            command=[],
            status=status,
            exit_code=0 if status == "success" else 1,
            note=TOOL_OUTPUT_LIMIT if status == "resource-limit" else "",
        )

    def test_jadx_output_limit_blocks_apktool_analyzers_and_cleans_workspace(self) -> None:
        roots: list[Path] = []

        def limited_run(_out, *, cwd=None, **_kwargs):
            roots.append(Path(cwd))
            return self.tool_run("resource-limit")

        with (
            patch("ramo.scanner.run_command", side_effect=limited_run) as command,
            patch("ramo.scanner.tool_exists") as tool_exists,
            patch("ramo.scanner.collect_layout") as collect,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                self.scan()

        self.assertEqual(raised.exception.result.reason_code, TOOL_OUTPUT_LIMIT)
        self.assertEqual(command.call_count, 1)
        tool_exists.assert_not_called()
        collect.assert_not_called()
        analyze.assert_not_called()
        self.assertTrue(roots)
        self.assertFalse(roots[0].exists())

    def test_jadx_audit_failure_blocks_apktool_and_analyzers(self) -> None:
        failure = ResourceLimitError(
            WORKSPACE_ENTRY_LIMIT,
            "Generated workspace output exceeds the entry-count limit.",
        )
        with (
            patch("ramo.scanner.run_command", return_value=self.tool_run()) as command,
            patch("ramo.scanner.audit_workspace", side_effect=failure),
            patch("ramo.scanner.tool_exists") as tool_exists,
            patch("ramo.scanner.collect_layout") as collect,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                self.scan()

        self.assertEqual(raised.exception.result.reason_code, WORKSPACE_ENTRY_LIMIT)
        self.assertEqual(command.call_count, 1)
        tool_exists.assert_not_called()
        collect.assert_not_called()
        analyze.assert_not_called()

    def test_apktool_audit_failure_blocks_analyzers(self) -> None:
        failure = ResourceLimitError(
            WORKSPACE_BYTE_LIMIT,
            "Generated workspace output exceeds the total byte limit.",
        )
        usage = WorkspaceUsage(entries=2, total_file_bytes=0, largest_file_bytes=0)
        with (
            patch("ramo.scanner.run_command", return_value=self.tool_run()) as command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.audit_workspace", side_effect=[usage, failure]) as audit,
            patch("ramo.scanner.collect_layout") as collect,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                self.scan()

        self.assertEqual(raised.exception.result.reason_code, WORKSPACE_BYTE_LIMIT)
        self.assertEqual(command.call_count, 2)
        self.assertEqual(audit.call_count, 2)
        collect.assert_not_called()
        analyze.assert_not_called()

    def test_apktool_output_limit_blocks_analyzers(self) -> None:
        with (
            patch(
                "ramo.scanner.run_command",
                side_effect=[self.tool_run(), self.tool_run("resource-limit")],
            ) as command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout") as collect,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                self.scan()

        self.assertEqual(raised.exception.result.reason_code, TOOL_OUTPUT_LIMIT)
        self.assertEqual(command.call_count, 2)
        collect.assert_not_called()
        analyze.assert_not_called()

    def test_scanner_injects_one_policy_into_commands_and_both_audits(self) -> None:
        limits = _limits(max_tool_output_bytes=123, max_workspace_entries=7)
        layout = DecompiledLayout(java_files=["synthetic.java"])
        with (
            patch("ramo.scanner.run_command", return_value=self.tool_run()) as command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.audit_workspace", return_value=WorkspaceUsage(2, 0, 0)) as audit,
            patch("ramo.scanner.collect_layout", return_value=layout),
            patch("ramo.scanner.analyze_layout"),
            redirect_stdout(io.StringIO()),
        ):
            ok, *_ = self.scan(limits)

        self.assertTrue(ok)
        self.assertEqual(command.call_count, 2)
        self.assertEqual(audit.call_count, 2)
        for call in command.call_args_list:
            self.assertIs(call.kwargs["resource_limits"], limits)
        for call in audit.call_args_list:
            self.assertIs(call.args[1], limits)


class ResourceBoundaryCompatibilityTests(unittest.TestCase):
    def test_production_resource_defaults_match_milestone_policy(self) -> None:
        self.assertEqual(DEFAULT_RESOURCE_LIMITS.max_tool_output_bytes, 8 * 1024 * 1024)
        self.assertEqual(DEFAULT_RESOURCE_LIMITS.max_tool_output_tail_bytes, 64 * 1024)
        self.assertEqual(DEFAULT_RESOURCE_LIMITS.max_workspace_entries, 250_000)
        self.assertEqual(DEFAULT_RESOURCE_LIMITS.max_workspace_bytes, 8 * 1024**3)
        self.assertEqual(
            DEFAULT_RESOURCE_LIMITS.max_single_workspace_file_bytes,
            2 * 1024**3,
        )

    def test_resource_error_message_keeps_reason_and_applies_privacy_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            private_root = Path(temp_dir) / "ramo-scan-private"
            privacy = PathPrivacy(repository_root=private_root)
            error = ResourceLimitError(
                WORKSPACE_AUDIT_ERROR,
                f"audit failed at {private_root} token={SYNTHETIC_SECRET}",
            )

            public = safe_error_message(error, privacy)

        self.assertIn(WORKSPACE_AUDIT_ERROR, public)
        self.assertNotIn(str(private_root), public)
        self.assertNotIn(SYNTHETIC_SECRET, public)
        self.assertIn("<redacted:token>", public)

    def test_tool_run_list_and_schema_shape_remain_compatible(self) -> None:
        run = ToolRun(
            name="synthetic",
            command=["tool"],
            status="resource-limit",
            exit_code=1,
            duration_seconds=0.1,
            output_tail=["bounded"],
            note=TOOL_OUTPUT_LIMIT,
        )
        runs = [run]

        self.assertIsInstance(runs, list)
        self.assertEqual(
            set(asdict(run)),
            {
                "name",
                "command",
                "status",
                "exit_code",
                "duration_seconds",
                "output_tail",
                "note",
            },
        )


if __name__ == "__main__":
    unittest.main()
