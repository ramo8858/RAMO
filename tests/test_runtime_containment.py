from __future__ import annotations

import io
import math
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from ramo.core.commands import run_command
from ramo.core.path_privacy import PathPrivacy
from ramo.core.resource_limits import (
    DEFAULT_RESOURCE_LIMITS,
    GIB,
    WORKSPACE_BYTE_LIMIT,
    WORKSPACE_ENTRY_LIMIT,
    WORKSPACE_FILE_SIZE_LIMIT,
    ResourceLimitError,
)
from ramo.core.runtime_containment import (
    DEFAULT_RUNTIME_CONTAINMENT_POLICY,
    RUNTIME_CONTAINMENT_UNAVAILABLE,
    RUNTIME_CPU_LIMIT,
    RUNTIME_DESCENDANT_LEAK,
    RUNTIME_FREE_SPACE_LIMIT,
    RUNTIME_MEMORY_LIMIT,
    RUNTIME_MONITOR_ERROR,
    RUNTIME_PROCESS_LIMIT,
    LinuxProcessGroupMonitor,
    LinuxRuntimeContainment,
    ProcStat,
    RuntimeContainmentError,
    RuntimeContainmentPolicy,
    RuntimeFailure,
    RuntimeSnapshot,
    aggregate_runtime_snapshot,
    choose_terminal_failure,
    create_runtime_containment,
    evaluate_runtime_snapshot,
    parse_proc_stat,
)
from ramo.models import DecompiledLayout, ToolRun
from ramo.output import Output
from ramo.scanner import scan_apk
from ramo.tests.runtime_fakes import DirectProcessTestMonitor, TestRuntimeContainment


SYNTHETIC_SECRET = "SyntheticSecretForTestOnly"


class _SyntheticProcEntry:
    def __init__(self, pid: int) -> None:
        self.name = str(pid)
        self.path = f"/proc/{pid}"


class _SyntheticProcScandir:
    def __init__(self, pids: list[int]) -> None:
        self._entries = iter(_SyntheticProcEntry(pid) for pid in pids)
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._entries)

    def close(self) -> None:
        self.closed = True


def _proc_test_monitor(
    *,
    process_group_id: int = 77,
    max_processes: int = 64,
) -> LinuxProcessGroupMonitor:
    monitor = object.__new__(LinuxProcessGroupMonitor)
    monitor.process_group_id = process_group_id
    monitor.policy = replace(
        DEFAULT_RUNTIME_CONTAINMENT_POLICY,
        max_process_group_processes=max_processes,
    )
    monitor.page_size = 4096
    monitor.clock_ticks_per_second = 100
    monitor._current_cpu_ticks = {}
    monitor._retired_cpu_ticks = 0
    return monitor


def _proc_stat_line(
    *,
    pid: int = 123,
    comm: str = "synthetic worker",
    state: str = "S",
    process_group_id: int = 77,
    user_ticks: int = 11,
    system_ticks: int = 7,
    start_time_ticks: int = 999,
    rss_pages: int = 5,
) -> str:
    fields = [
        state,
        "1",
        str(process_group_id),
        str(process_group_id),
        "0",
        "-1",
        "0",
        "0",
        "0",
        "0",
        "0",
        str(user_ticks),
        str(system_ticks),
        "0",
        "0",
        "20",
        "0",
        "1",
        "0",
        str(start_time_ticks),
        "4096",
        str(rss_pages),
    ]
    return f"{pid} ({comm}) {' '.join(fields)}\n"


class RuntimePolicyAndParserTests(unittest.TestCase):
    def test_production_policy_defaults_are_exact(self) -> None:
        policy = DEFAULT_RUNTIME_CONTAINMENT_POLICY
        self.assertEqual(policy.max_process_group_processes, 64)
        self.assertEqual(policy.max_group_rss_bytes, 4 * GIB)
        self.assertEqual(policy.max_group_cpu_seconds, 1800.0)
        self.assertEqual(policy.max_physical_memory_fraction, 0.75)
        self.assertEqual(policy.process_sample_interval_seconds, 0.20)
        self.assertEqual(policy.workspace_audit_interval_seconds, 0.75)
        self.assertEqual(policy.min_free_space_bytes, GIB)
        self.assertEqual(policy.termination_grace_seconds, 0.50)

    def test_policy_rejects_invalid_integer_and_float_values(self) -> None:
        invalid = {
            "max_process_group_processes": (0, -1, True, 1.5),
            "max_group_rss_bytes": (0, -1, True, 1.5),
            "max_group_cpu_seconds": (0, -1, True, math.inf, math.nan),
            "max_physical_memory_fraction": (0, -1, 1.01, True, math.inf, math.nan),
            "process_sample_interval_seconds": (0, -1, True, math.inf, math.nan),
            "workspace_audit_interval_seconds": (0, -1, True, math.inf, math.nan),
            "min_free_space_bytes": (-1, True, 1.5),
            "termination_grace_seconds": (0, -1, True, math.inf, math.nan),
        }
        for field_name, values in invalid.items():
            for value in values:
                with self.subTest(field_name=field_name, value=value):
                    with self.assertRaises(ValueError):
                        replace(
                            DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                            **{field_name: value},
                        )

    def test_proc_stat_parser_handles_spaces_and_parentheses_in_comm(self) -> None:
        parsed = parse_proc_stat(
            _proc_stat_line(comm="worker (nested) name) with spaces")
        )
        self.assertEqual(parsed.pid, 123)
        self.assertEqual(parsed.process_group_id, 77)
        self.assertEqual(parsed.cpu_ticks, 18)
        self.assertEqual(parsed.start_time_ticks, 999)
        self.assertEqual(parsed.rss_pages, 5)

    def test_proc_stat_parser_accepts_unrelated_zero_process_group(self) -> None:
        parsed = parse_proc_stat(_proc_stat_line(process_group_id=0))
        self.assertEqual(parsed.pid, 123)
        self.assertEqual(parsed.process_group_id, 0)

    def test_owned_process_group_zero_remains_rejected(self) -> None:
        with self.assertRaises(RuntimeContainmentError) as constructor_error:
            LinuxProcessGroupMonitor(
                process_group_id=0,
                workspace_root=Path("."),
                resource_limits=DEFAULT_RESOURCE_LIMITS,
                policy=DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                effective_memory_limit_bytes=GIB,
            )
        self.assertEqual(
            constructor_error.exception.failure.reason_code,
            RUNTIME_MONITOR_ERROR,
        )

        monitor = object.__new__(LinuxProcessGroupMonitor)
        monitor.process_group_id = 0
        with self.assertRaises(RuntimeContainmentError) as signal_error:
            monitor._validate_signal_target()
        self.assertEqual(
            signal_error.exception.failure.reason_code,
            RUNTIME_MONITOR_ERROR,
        )

    def test_proc_stat_parser_rejects_truncated_and_invalid_records(self) -> None:
        for value in (
            "123 no-parentheses S 1 2",
            "123 (name) S 1 2",
            _proc_stat_line(pid=-1),
            _proc_stat_line(process_group_id=-1),
            _proc_stat_line(rss_pages=-1),
            _proc_stat_line(state="TOO-LONG"),
        ):
            with self.subTest(value=value[:40]):
                with self.assertRaises(ValueError):
                    parse_proc_stat(value)

    def test_snapshot_aggregation_uses_rss_and_user_plus_system_cpu(self) -> None:
        stats = [
            parse_proc_stat(
                _proc_stat_line(pid=1, rss_pages=3, user_ticks=7, system_ticks=2)
            ),
            parse_proc_stat(
                _proc_stat_line(pid=2, rss_pages=5, user_ticks=4, system_ticks=3)
            ),
        ]
        snapshot = aggregate_runtime_snapshot(
            stats,
            page_size=4096,
            clock_ticks_per_second=100,
        )
        self.assertEqual(snapshot.process_count, 2)
        self.assertEqual(snapshot.rss_bytes, 8 * 4096)
        self.assertEqual(snapshot.cpu_seconds, 0.16)

    def test_snapshot_limit_decisions_are_stable(self) -> None:
        policy = replace(
            DEFAULT_RUNTIME_CONTAINMENT_POLICY,
            max_process_group_processes=2,
            max_group_cpu_seconds=2.0,
        )
        cases = (
            (RuntimeSnapshot(3, 0, 0), 100, RUNTIME_PROCESS_LIMIT),
            (RuntimeSnapshot(1, 101, 0), 100, RUNTIME_MEMORY_LIMIT),
            (RuntimeSnapshot(1, 10, 2.01), 100, RUNTIME_CPU_LIMIT),
            (RuntimeSnapshot(2, 100, 2.0), 100, None),
        )
        for snapshot, memory_limit, expected in cases:
            with self.subTest(snapshot=snapshot):
                failure = evaluate_runtime_snapshot(
                    snapshot,
                    policy,
                    effective_memory_limit_bytes=memory_limit,
                )
                self.assertEqual(failure.reason_code if failure else None, expected)

    def test_snapshot_decision_prioritizes_process_then_memory_then_cpu(self) -> None:
        policy = replace(
            DEFAULT_RUNTIME_CONTAINMENT_POLICY,
            max_process_group_processes=1,
            max_group_cpu_seconds=0.1,
        )
        failure = evaluate_runtime_snapshot(
            RuntimeSnapshot(2, 999, 9.0),
            policy,
            effective_memory_limit_bytes=1,
        )
        self.assertEqual(failure.reason_code, RUNTIME_PROCESS_LIMIT)

    def test_monitor_retains_observed_cpu_from_exited_processes(self) -> None:
        monitor = object.__new__(LinuxProcessGroupMonitor)
        monitor.policy = DEFAULT_RUNTIME_CONTAINMENT_POLICY
        monitor.page_size = 4096
        monitor.clock_ticks_per_second = 100
        monitor._current_cpu_ticks = {}
        monitor._retired_cpu_ticks = 0
        observed = ProcStat(123, 77, "R", 20, 5, 999, 2)
        with patch.object(
            monitor,
            "_read_group_stats",
            side_effect=[[observed], []],
        ):
            first = monitor._snapshot()
            second = monitor._snapshot()
        self.assertEqual(first.cpu_seconds, 0.25)
        self.assertEqual(second.cpu_seconds, 0.25)
        self.assertEqual(second.process_count, 0)
        self.assertEqual(len(monitor._current_cpu_ticks), 0)

    def test_terminal_precedence_is_output_runtime_timeout_then_success(self) -> None:
        failures = [
            RuntimeFailure("timeout", "timeout"),
            RuntimeFailure(RUNTIME_CPU_LIMIT, "cpu"),
            RuntimeFailure("tool-output-limit", "output"),
        ]
        chosen = choose_terminal_failure(failures)
        self.assertEqual(chosen.reason_code, "tool-output-limit")
        self.assertEqual(
            choose_terminal_failure(failures[:2]).reason_code,
            RUNTIME_CPU_LIMIT,
        )
        self.assertIsNone(choose_terminal_failure([]))

    def test_host_aware_memory_ceiling_uses_smaller_value(self) -> None:
        backend = LinuxRuntimeContainment(
            replace(
                DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                max_group_rss_bytes=4 * GIB,
                max_physical_memory_fraction=0.75,
            )
        )
        with patch(
            "ramo.core.runtime_containment._physical_memory_bytes",
            return_value=2 * GIB,
        ):
            self.assertEqual(backend.effective_memory_limit_bytes, int(1.5 * GIB))

    def test_physical_memory_detection_failure_fails_closed(self) -> None:
        backend = LinuxRuntimeContainment()
        with patch(
            "ramo.core.runtime_containment._physical_memory_bytes",
            side_effect=OSError("private physical path"),
        ):
            with self.assertRaises(RuntimeContainmentError) as raised:
                _ = backend.effective_memory_limit_bytes
        self.assertEqual(raised.exception.failure.reason_code, RUNTIME_MONITOR_ERROR)
        self.assertNotIn("private", str(raised.exception))


class ProcGroupEnumerationTests(unittest.TestCase):
    @staticmethod
    def _owned_stat_open(path, *_args, **_kwargs):
        normalized = str(path).replace("\\", "/")
        pid = int(normalized.split("/")[-2])
        return io.StringIO(_proc_stat_line(pid=pid, process_group_id=77))

    def test_unrelated_zero_pgrp_entry_does_not_fail_monitoring(self) -> None:
        scandir = _SyntheticProcScandir([10])
        monitor = _proc_test_monitor()
        with (
            patch("ramo.core.runtime_containment.os.scandir", return_value=scandir),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=0,
                create=True,
            ),
            patch("builtins.open", side_effect=AssertionError("unrelated stat opened")),
        ):
            stats = monitor._read_group_stats(max_members=65)
        self.assertEqual(stats, [])
        self.assertTrue(scandir.closed)

    def test_unrelated_pid_is_filtered_before_stat_open(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([11]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=88,
                create=True,
            ),
            patch("builtins.open") as stat_open,
        ):
            self.assertEqual(monitor._read_group_stats(max_members=65), [])
        stat_open.assert_not_called()

    def test_owned_pid_stat_is_read_and_included(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([12]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ),
            patch("builtins.open", side_effect=self._owned_stat_open) as stat_open,
        ):
            stats = monitor._read_group_stats(max_members=65)
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0].pid, 12)
        self.assertEqual(stats[0].process_group_id, 77)
        self.assertEqual(stat_open.call_count, 1)

    def test_pid_disappearing_during_membership_query_is_skipped(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([13]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                side_effect=ProcessLookupError,
                create=True,
            ),
            patch("builtins.open") as stat_open,
        ):
            self.assertEqual(monitor._read_group_stats(max_members=65), [])
        stat_open.assert_not_called()

    def test_owned_pid_disappearing_before_stat_read_is_skipped(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([14]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ),
            patch("builtins.open", side_effect=FileNotFoundError),
        ):
            self.assertEqual(monitor._read_group_stats(max_members=65), [])

    def test_pid_reuse_or_group_change_is_not_attributed_to_owned_group(self) -> None:
        monitor = _proc_test_monitor()

        def changed_stat_open(_path, *_args, **_kwargs):
            return io.StringIO(_proc_stat_line(pid=15, process_group_id=88))

        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([15]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ),
            patch("builtins.open", side_effect=changed_stat_open),
        ):
            self.assertEqual(monitor._read_group_stats(max_members=65), [])

    def test_unexpected_membership_query_error_fails_closed(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([16]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                side_effect=PermissionError("synthetic membership denial"),
                create=True,
            ),
        ):
            with self.assertRaises(RuntimeContainmentError) as raised:
                monitor._read_group_stats(max_members=65)
        self.assertEqual(raised.exception.failure.reason_code, RUNTIME_MONITOR_ERROR)
        self.assertNotIn("membership", str(raised.exception))

    def test_malformed_owned_stat_fails_closed(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([17]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ),
            patch("builtins.open", return_value=io.StringIO("malformed")),
        ):
            with self.assertRaises(RuntimeContainmentError) as raised:
                monitor._read_group_stats(max_members=65)
        self.assertEqual(raised.exception.failure.reason_code, RUNTIME_MONITOR_ERROR)

    def test_owned_stat_with_mismatched_pid_fails_closed(self) -> None:
        monitor = _proc_test_monitor()
        with (
            patch(
                "ramo.core.runtime_containment.os.scandir",
                return_value=_SyntheticProcScandir([18]),
            ),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ),
            patch(
                "builtins.open",
                return_value=io.StringIO(
                    _proc_stat_line(pid=19, process_group_id=77)
                ),
            ),
        ):
            with self.assertRaises(RuntimeContainmentError) as raised:
                monitor._read_group_stats(max_members=65)
        self.assertEqual(raised.exception.failure.reason_code, RUNTIME_MONITOR_ERROR)

    def test_process_collection_stops_at_limit_plus_one(self) -> None:
        monitor = _proc_test_monitor(max_processes=3)
        scandir = _SyntheticProcScandir(list(range(1, 101)))
        with (
            patch("ramo.core.runtime_containment.os.scandir", return_value=scandir),
            patch(
                "ramo.core.runtime_containment.os.getpgid",
                return_value=77,
                create=True,
            ) as getpgid,
            patch("builtins.open", side_effect=self._owned_stat_open) as stat_open,
        ):
            snapshot = monitor._snapshot()
        self.assertEqual(snapshot.process_count, 4)
        self.assertEqual(getpgid.call_count, 4)
        self.assertEqual(stat_open.call_count, 4)
        self.assertTrue(scandir.closed)
        failure = evaluate_runtime_snapshot(
            snapshot,
            monitor.policy,
            effective_memory_limit_bytes=4 * GIB,
        )
        self.assertEqual(failure.reason_code, RUNTIME_PROCESS_LIMIT)


class PortableRuntimeIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_valid_apk(self) -> Path:
        apk = self.root / "synthetic.apk"
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(
                "AndroidManifest.xml",
                b"<manifest package='synthetic' />",
            )
        return apk

    def test_unsupported_production_platform_fails_closed(self) -> None:
        with patch("ramo.core.runtime_containment.sys.platform", "win32"):
            with self.assertRaises(RuntimeContainmentError) as raised:
                create_runtime_containment()
        self.assertEqual(
            raised.exception.failure.reason_code,
            RUNTIME_CONTAINMENT_UNAVAILABLE,
        )

    def test_scanner_unsupported_gate_blocks_all_external_tools(self) -> None:
        apk = self.write_valid_apk()
        for skip_apktool in (False, True):
            with self.subTest(skip_apktool=skip_apktool):
                with (
                    patch("ramo.core.runtime_containment.sys.platform", "win32"),
                    patch("ramo.scanner.run_command") as command,
                    patch("ramo.scanner.tool_exists") as tool_exists,
                ):
                    with self.assertRaises(RuntimeContainmentError) as raised:
                        scan_apk(
                            apk,
                            enable_log=False,
                            out_base=self.root / "reports",
                            no_color=True,
                            timeout_seconds=1,
                            max_evidence=1,
                            skip_apktool=skip_apktool,
                        )
                self.assertEqual(
                    raised.exception.failure.reason_code,
                    RUNTIME_CONTAINMENT_UNAVAILABLE,
                )
                command.assert_not_called()
                tool_exists.assert_not_called()

    def test_runtime_workspace_and_free_space_failures_keep_stable_reasons(self) -> None:
        monitor = object.__new__(LinuxProcessGroupMonitor)
        monitor.workspace_root = self.root
        monitor.resource_limits = replace(
            DEFAULT_RESOURCE_LIMITS,
            max_workspace_bytes=2,
            max_single_workspace_file_bytes=10,
        )
        monitor.policy = replace(
            DEFAULT_RUNTIME_CONTAINMENT_POLICY,
            min_free_space_bytes=10,
        )
        (self.root / "fixture.bin").write_bytes(b"123")
        with patch(
            "ramo.core.runtime_containment._free_space_bytes",
            return_value=0,
        ):
            failures = monitor._workspace_failures()
        self.assertEqual(
            [failure.reason_code for failure in failures],
            [WORKSPACE_BYTE_LIMIT, RUNTIME_FREE_SPACE_LIMIT],
        )
        self.assertEqual(
            choose_terminal_failure(failures).reason_code,
            WORKSPACE_BYTE_LIMIT,
        )

    def test_free_space_is_checked_before_process_launch(self) -> None:
        backend = LinuxRuntimeContainment(
            replace(
                DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                min_free_space_bytes=10,
            )
        )
        with (
            patch.object(backend, "ensure_supported"),
            patch.object(
                type(backend),
                "effective_memory_limit_bytes",
                new_callable=lambda: property(lambda _self: 100),
            ),
            patch("ramo.core.runtime_containment._free_space_bytes", return_value=9),
            patch("ramo.core.commands.subprocess.Popen") as popen,
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=["synthetic-tool"],
                what="synthetic tool",
                timeout_seconds=1,
                cwd=self.root,
                runtime_containment=backend,
            )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_FREE_SPACE_LIMIT, result.note)
        popen.assert_not_called()

    def test_attach_failure_uses_backend_cleanup_and_preserves_original_reason(self) -> None:
        class AttachFailingBackend(TestRuntimeContainment):
            def attach(self, proc, workspace_root, resource_limits):
                del workspace_root, resource_limits
                self.attach_calls.append(proc.pid)
                raise RuntimeContainmentError(
                    RUNTIME_CPU_LIMIT,
                    "Synthetic attach failure.",
                )

        backend = AttachFailingBackend()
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
                what="synthetic attach failure",
                timeout_seconds=2,
                cwd=self.root,
                runtime_containment=backend,
            )

        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_CPU_LIMIT, result.note)
        self.assertEqual(backend.failed_attach_cleanup_calls, [processes[0].pid])
        self.assertTrue(backend.monitor.terminated)
        self.assertTrue(backend.monitor.reaped)
        self.assertIsNotNone(processes[0].poll())

    def test_attach_cleanup_failure_replaces_original_reason_and_fails_closed(self) -> None:
        class CleanupFailingBackend(TestRuntimeContainment):
            def attach(self, proc, workspace_root, resource_limits):
                del workspace_root, resource_limits
                self.attach_calls.append(proc.pid)
                raise RuntimeContainmentError(
                    RUNTIME_CPU_LIMIT,
                    "Synthetic attach failure.",
                )

            def cleanup_failed_attach(self, proc):
                self.failed_attach_cleanup_calls.append(proc.pid)
                raise RuntimeContainmentError(
                    RUNTIME_MONITOR_ERROR,
                    "Synthetic cleanup failure.",
                )

        backend = CleanupFailingBackend()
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
                what="synthetic failed attach cleanup",
                timeout_seconds=2,
                cwd=self.root,
                runtime_containment=backend,
            )

        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_MONITOR_ERROR, result.note)
        self.assertNotIn(RUNTIME_CPU_LIMIT, result.note)
        self.assertEqual(backend.failed_attach_cleanup_calls, [processes[0].pid])
        self.assertIsNotNone(processes[0].poll())

    def test_failed_attach_cleanup_rejects_invalid_and_owned_groups(self) -> None:
        backend = LinuxRuntimeContainment()
        for process_group_id in (0, -1, True, "77", 55):
            with self.subTest(process_group_id=process_group_id):
                proc = Mock(pid=process_group_id)
                with (
                    patch(
                        "ramo.core.runtime_containment.os.getpgrp",
                        return_value=55,
                        create=True,
                    ),
                    patch(
                        "ramo.core.runtime_containment.os.killpg",
                        create=True,
                    ) as killpg,
                ):
                    with self.assertRaises(RuntimeContainmentError) as raised:
                        backend.cleanup_failed_attach(proc)
                self.assertEqual(
                    raised.exception.failure.reason_code,
                    RUNTIME_MONITOR_ERROR,
                )
                killpg.assert_not_called()

    def test_failed_attach_cleanup_treats_absent_group_as_normal_and_is_bounded(self) -> None:
        backend = LinuxRuntimeContainment(
            replace(
                DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                termination_grace_seconds=0.02,
            )
        )
        proc = Mock(pid=123)
        proc.wait.return_value = 0
        started = time.monotonic()
        with (
            patch(
                "ramo.core.runtime_containment.os.getpgrp",
                return_value=55,
                create=True,
            ),
            patch(
                "ramo.core.runtime_containment.os.killpg",
                side_effect=ProcessLookupError,
                create=True,
            ) as killpg,
        ):
            exit_code = backend.cleanup_failed_attach(proc)
        elapsed = time.monotonic() - started

        self.assertEqual(exit_code, 0)
        self.assertLess(elapsed, 0.25)
        proc.wait.assert_called_once_with(timeout=0.02)
        sent_signals = [item.args[1] for item in killpg.call_args_list]
        self.assertIn(signal.SIGTERM, sent_signals)
        self.assertNotIn(9, sent_signals)

    def test_failed_attach_cleanup_escalates_group_signal_before_direct_reap(self) -> None:
        backend = LinuxRuntimeContainment(
            replace(
                DEFAULT_RUNTIME_CONTAINMENT_POLICY,
                termination_grace_seconds=0.01,
            )
        )
        proc = Mock(pid=123)
        kill_signal = 9
        proc.wait.return_value = -kill_signal
        group_killed = False

        def signal_group(_process_group_id, signal_number):
            nonlocal group_killed
            if signal_number == kill_signal:
                group_killed = True
            elif signal_number == 0 and group_killed:
                raise ProcessLookupError

        with (
            patch(
                "ramo.core.runtime_containment.os.getpgrp",
                return_value=55,
                create=True,
            ),
            patch(
                "ramo.core.runtime_containment.signal.SIGKILL",
                kill_signal,
                create=True,
            ),
            patch(
                "ramo.core.runtime_containment.os.killpg",
                side_effect=signal_group,
                create=True,
            ) as killpg,
        ):
            exit_code = backend.cleanup_failed_attach(proc)

        sent_signals = [item.args[1] for item in killpg.call_args_list]
        self.assertEqual(exit_code, -kill_signal)
        self.assertIn(signal.SIGTERM, sent_signals)
        self.assertIn(kill_signal, sent_signals)
        self.assertLess(
            sent_signals.index(signal.SIGTERM),
            sent_signals.index(kill_signal),
        )
        proc.wait.assert_called_once_with(timeout=0.01)

    def test_monitor_exception_fails_closed_and_reaps_direct_process(self) -> None:
        monitor = DirectProcessTestMonitor(
            check_exception=OSError("/proc/999/private"),
        )
        backend = TestRuntimeContainment(monitor)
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
                what="synthetic monitor failure",
                timeout_seconds=2,
                cwd=self.root,
                runtime_containment=backend,
            )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_MONITOR_ERROR, result.note)
        self.assertNotIn("/proc", result.note)
        self.assertTrue(monitor.terminated)
        self.assertTrue(monitor.reaped)
        self.assertIsNotNone(processes[0].poll())

    def test_output_and_runtime_timeout_precedence_is_enforced_in_loop(self) -> None:
        class DelayedCpuMonitor(DirectProcessTestMonitor):
            def __init__(self) -> None:
                super().__init__()
                self.calls = 0

            def check_due(self, now: float):
                del now
                self.calls += 1
                if self.calls >= 10:
                    return RuntimeFailure(RUNTIME_CPU_LIMIT, "cpu boundary")
                return None

        output_monitor = DelayedCpuMonitor()
        with redirect_stdout(io.StringIO()):
            output_result = run_command(
                Output(enable_color=False),
                cmd=[
                    sys.executable,
                    "-c",
                    "import os,time; os.write(1,b'x'*33); time.sleep(30)",
                ],
                what="simultaneous output boundary",
                timeout_seconds=2,
                cwd=self.root,
                resource_limits=replace(
                    DEFAULT_RESOURCE_LIMITS,
                    max_tool_output_bytes=32,
                ),
                runtime_containment=TestRuntimeContainment(output_monitor),
            )
        self.assertIn("tool-output-limit", output_result.note)

        runtime_monitor = DirectProcessTestMonitor(
            check_failure=RuntimeFailure(RUNTIME_CPU_LIMIT, "cpu boundary")
        )
        with redirect_stdout(io.StringIO()):
            runtime_result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                what="simultaneous runtime boundary",
                timeout_seconds=0,
                cwd=self.root,
                runtime_containment=TestRuntimeContainment(runtime_monitor),
            )
        self.assertIn(RUNTIME_CPU_LIMIT, runtime_result.note)

    def test_runtime_failure_diagnostic_is_redacted_and_path_private(self) -> None:
        class DelayedFailureMonitor(DirectProcessTestMonitor):
            def __init__(self) -> None:
                super().__init__()
                self.calls = 0

            def check_due(self, now: float):
                del now
                self.calls += 1
                if self.calls >= 3:
                    return RuntimeFailure(RUNTIME_MEMORY_LIMIT, "memory boundary")
                return None

        private_path = self.root / "private-workspace"
        private_path.mkdir()
        payload = f"token={SYNTHETIC_SECRET} path={private_path}"
        privacy = PathPrivacy(repository_root=self.root)
        terminal = io.StringIO()
        with redirect_stdout(terminal):
            result = run_command(
                Output(
                    enable_color=False,
                    text_sanitizer=privacy.sanitize_text,
                    external_text_sanitizer=lambda text: privacy.sanitize_text(
                        text,
                        external=True,
                    ),
                ),
                cmd=[
                    sys.executable,
                    "-c",
                    f"import os,time; os.write(1,{payload.encode()!r}); time.sleep(30)",
                ],
                what="synthetic runtime privacy",
                timeout_seconds=2,
                cwd=private_path,
                runtime_containment=TestRuntimeContainment(DelayedFailureMonitor()),
            )
        rendered = terminal.getvalue()
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_MEMORY_LIMIT, result.note)
        self.assertNotIn(SYNTHETIC_SECRET, rendered)
        self.assertIn("<redacted:token>", rendered)
        self.assertNotIn(str(private_path), rendered)

    def test_scanner_reuses_one_backend_for_both_tools(self) -> None:
        apk = self.write_valid_apk()
        backend = TestRuntimeContainment()
        success = ToolRun("synthetic", [], "success", exit_code=0)
        layout = DecompiledLayout(java_files=["synthetic.java"])
        with (
            patch("ramo.scanner.run_command", return_value=success) as command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout", return_value=layout),
            patch("ramo.scanner.analyze_layout"),
            redirect_stdout(io.StringIO()),
        ):
            ok, *_ = scan_apk(
                apk,
                enable_log=False,
                out_base=self.root / "reports",
                no_color=True,
                timeout_seconds=1,
                max_evidence=1,
                skip_apktool=False,
                runtime_containment=backend,
            )
        self.assertTrue(ok)
        self.assertEqual(command.call_count, 2)
        for call in command.call_args_list:
            self.assertIs(call.kwargs["runtime_containment"], backend)

    def test_jadx_runtime_failure_blocks_apktool_and_analyzers(self) -> None:
        apk = self.write_valid_apk()
        failure = ToolRun(
            "jadx",
            [],
            "resource-limit",
            note=f"{RUNTIME_PROCESS_LIMIT}: bounded",
        )
        with (
            patch("ramo.scanner.run_command", return_value=failure) as command,
            patch("ramo.scanner.tool_exists") as tool_exists,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                scan_apk(
                    apk,
                    enable_log=False,
                    out_base=self.root / "reports",
                    no_color=True,
                    timeout_seconds=1,
                    max_evidence=1,
                    skip_apktool=False,
                    runtime_containment=TestRuntimeContainment(),
                )
        self.assertEqual(raised.exception.result.reason_code, RUNTIME_PROCESS_LIMIT)
        self.assertEqual(command.call_count, 1)
        tool_exists.assert_not_called()
        analyze.assert_not_called()

    def test_apktool_runtime_failure_blocks_analyzers(self) -> None:
        apk = self.write_valid_apk()
        success = ToolRun("jadx", [], "success", exit_code=0)
        failure = ToolRun(
            "apktool",
            [],
            "resource-limit",
            note=f"{RUNTIME_CPU_LIMIT}: bounded",
        )
        with (
            patch("ramo.scanner.run_command", side_effect=[success, failure]) as command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ResourceLimitError) as raised:
                scan_apk(
                    apk,
                    enable_log=False,
                    out_base=self.root / "reports",
                    no_color=True,
                    timeout_seconds=1,
                    max_evidence=1,
                    skip_apktool=False,
                    runtime_containment=TestRuntimeContainment(),
                )
        self.assertEqual(raised.exception.result.reason_code, RUNTIME_CPU_LIMIT)
        self.assertEqual(command.call_count, 2)
        analyze.assert_not_called()


@unittest.skipUnless(
    sys.platform.startswith("linux"),
    "requires Linux /proc and process-group signaling; Windows mocks are not enforcement evidence",
)
class LinuxRuntimeContainmentLiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.processes: list[subprocess.Popen[bytes]] = []

    @contextmanager
    def outer_timeout(self, seconds: int = 8):
        previous_handler = signal.getsignal(signal.SIGALRM)

        def fail_test(_signum, _frame):
            raise TimeoutError("outer synthetic process test timeout")

        signal.signal(signal.SIGALRM, fail_test)
        signal.alarm(seconds)
        try:
            yield
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous_handler)

    def tearDown(self) -> None:
        for process in self.processes:
            try:
                if process.pid != os.getpgrp():
                    os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if process.poll() is None:
                process.wait(timeout=2)

    def run_live(
        self,
        script: str,
        *,
        timeout_seconds: float = 2,
        policy: RuntimeContainmentPolicy = DEFAULT_RUNTIME_CONTAINMENT_POLICY,
        resource_limits=DEFAULT_RESOURCE_LIMITS,
        runtime_containment=None,
    ) -> ToolRun:
        real_popen = subprocess.Popen

        def recording_popen(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            self.processes.append(process)
            return process

        with (
            self.outer_timeout(),
            patch("ramo.core.commands.subprocess.Popen", side_effect=recording_popen),
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", script],
                what="Linux synthetic tool",
                timeout_seconds=timeout_seconds,
                cwd=self.root,
                resource_limits=resource_limits,
                runtime_containment=(
                    runtime_containment or LinuxRuntimeContainment(policy)
                ),
            )
        self.assertLess(result.duration_seconds, 8)
        return result

    def assert_pid_gone(self, pid: int) -> None:
        deadline = time.monotonic() + 2
        while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(Path(f"/proc/{pid}").exists())

    @staticmethod
    def first_output_pid(result: ToolRun) -> int:
        for line in result.output_tail:
            stripped = line.strip()
            if stripped.isdecimal():
                return int(stripped)
        raise AssertionError("synthetic descendant pid was not captured")

    def fast_policy(self, **overrides) -> RuntimeContainmentPolicy:
        base = replace(
            DEFAULT_RUNTIME_CONTAINMENT_POLICY,
            process_sample_interval_seconds=0.02,
            workspace_audit_interval_seconds=0.05,
            termination_grace_seconds=0.15,
            min_free_space_bytes=0,
        )
        return replace(base, **overrides)

    def test_tool_uses_a_new_process_group(self) -> None:
        result = self.run_live("import os; print(os.getpgrp(), flush=True)")
        self.assertEqual(result.status, "success")
        self.assertNotEqual(int(result.output_tail[-1]), os.getpgrp())

    def test_timeout_terminates_same_group_descendant(self) -> None:
        script = (
            "import subprocess,sys,time\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "print(p.pid,flush=True)\n"
            "time.sleep(30)\n"
        )
        result = self.run_live(script, timeout_seconds=0.25)
        self.assertEqual(result.status, "timeout")
        self.assert_pid_gone(self.first_output_pid(result))

    def test_output_limit_terminates_same_group_descendant(self) -> None:
        script = (
            "import os,pathlib,subprocess,sys,time\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "pathlib.Path('descendant.pid').write_text(str(p.pid))\n"
            "os.write(1,b'x'*1024)\n"
            "time.sleep(30)\n"
        )
        limits = replace(DEFAULT_RESOURCE_LIMITS, max_tool_output_bytes=64)
        result = self.run_live(script, resource_limits=limits)
        self.assertEqual(result.status, "resource-limit")
        self.assertIn("tool-output-limit", result.note)
        self.assert_pid_gone(int((self.root / "descendant.pid").read_text()))

    def test_successful_parent_with_descendant_is_not_success(self) -> None:
        script = (
            "import subprocess,sys\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            "print(p.pid,flush=True)\n"
        )
        result = self.run_live(script)
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_DESCENDANT_LEAK, result.note)
        self.assert_pid_gone(self.first_output_pid(result))

    def test_process_count_limit_terminates_group(self) -> None:
        script = (
            "import pathlib,subprocess,sys,time\n"
            "ps=[subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']) for _ in range(2)]\n"
            "pathlib.Path('descendants.pid').write_text(','.join(str(p.pid) for p in ps))\n"
            "time.sleep(30)\n"
        )
        result = self.run_live(
            script,
            policy=self.fast_policy(max_process_group_processes=1),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_PROCESS_LIMIT, result.note)
        for raw_pid in (self.root / "descendants.pid").read_text().split(","):
            self.assert_pid_gone(int(raw_pid))

    def test_small_memory_fixture_crosses_tiny_rss_limit(self) -> None:
        result = self.run_live(
            "import time; data=bytearray(1024*1024); time.sleep(30)",
            policy=self.fast_policy(max_group_rss_bytes=1024),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_MEMORY_LIMIT, result.note)

    def test_short_busy_loop_crosses_tiny_cpu_limit(self) -> None:
        result = self.run_live(
            "while True: pass",
            policy=self.fast_policy(max_group_cpu_seconds=0.01),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_CPU_LIMIT, result.note)

    def test_runtime_workspace_byte_limit_stops_writer(self) -> None:
        result = self.run_live(
            "import pathlib,time; pathlib.Path('small.bin').write_bytes(b'x'*33); time.sleep(30)",
            resource_limits=replace(
                DEFAULT_RESOURCE_LIMITS,
                max_workspace_bytes=32,
                max_single_workspace_file_bytes=64,
            ),
            policy=self.fast_policy(),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(WORKSPACE_BYTE_LIMIT, result.note)

    def test_runtime_workspace_entry_limit_stops_writer(self) -> None:
        result = self.run_live(
            "import pathlib,time; [pathlib.Path(f'f{i}').write_text('x') for i in range(3)]; time.sleep(30)",
            resource_limits=replace(DEFAULT_RESOURCE_LIMITS, max_workspace_entries=2),
            policy=self.fast_policy(),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(WORKSPACE_ENTRY_LIMIT, result.note)

    def test_runtime_single_file_limit_stops_writer(self) -> None:
        result = self.run_live(
            "import pathlib,time; pathlib.Path('small.bin').write_bytes(b'x'*17); time.sleep(30)",
            resource_limits=replace(
                DEFAULT_RESOURCE_LIMITS,
                max_single_workspace_file_bytes=16,
            ),
            policy=self.fast_policy(),
        )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(WORKSPACE_FILE_SIZE_LIMIT, result.note)

    def test_mocked_free_space_drop_terminates_group(self) -> None:
        policy = self.fast_policy(min_free_space_bytes=10)
        with patch(
            "ramo.core.runtime_containment._free_space_bytes",
            side_effect=[100, 0, 0, 0],
        ):
            result = self.run_live("import time; time.sleep(30)", policy=policy)
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_FREE_SPACE_LIMIT, result.note)

    def test_monitor_failure_terminates_and_reaps_direct_child(self) -> None:
        class FailingBackend(LinuxRuntimeContainment):
            process = None

            def attach(self, proc, workspace_root, resource_limits):
                self.process = proc
                monitor = super().attach(proc, workspace_root, resource_limits)

                def fail(_now):
                    raise OSError("synthetic proc failure")

                monitor.check_due = fail
                return monitor

        backend = FailingBackend(self.fast_policy())
        with (
            self.outer_timeout(),
            redirect_stdout(io.StringIO()),
        ):
            result = run_command(
                Output(enable_color=False),
                cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                what="Linux monitor failure",
                timeout_seconds=2,
                cwd=self.root,
                runtime_containment=backend,
            )
        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_MONITOR_ERROR, result.note)
        self.assertIsNotNone(backend.process)
        self.assertIsNotNone(backend.process.poll())

    def test_attach_failure_terminates_direct_child_and_same_group_descendant(self) -> None:
        marker = self.root / "attach-descendant.pid"

        class AttachFailingBackend(LinuxRuntimeContainment):
            process = None

            def attach(self, proc, workspace_root, resource_limits):
                del workspace_root, resource_limits
                self.process = proc
                deadline = time.monotonic() + 2
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                if not marker.exists():
                    raise AssertionError("synthetic descendant marker was not created")
                raise RuntimeContainmentError(
                    RUNTIME_CPU_LIMIT,
                    "Synthetic attach failure.",
                )

        backend = AttachFailingBackend(self.fast_policy())
        script = (
            "import pathlib,subprocess,sys,time\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            f"pathlib.Path({str(marker)!r}).write_text(str(p.pid))\n"
            "time.sleep(30)\n"
        )
        result = self.run_live(script, runtime_containment=backend)

        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_CPU_LIMIT, result.note)
        self.assertIsNotNone(backend.process)
        self.assertIsNotNone(backend.process.poll())
        self.assert_pid_gone(int(marker.read_text()))

    def test_attach_failure_cleans_group_after_direct_leader_already_exited(self) -> None:
        marker = self.root / "exited-leader-descendant.pid"

        class ExitedLeaderAttachFailingBackend(LinuxRuntimeContainment):
            process = None

            def attach(self, proc, workspace_root, resource_limits):
                del workspace_root, resource_limits
                self.process = proc
                deadline = time.monotonic() + 2
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                if not marker.exists():
                    raise AssertionError("synthetic descendant marker was not created")
                while proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                if proc.poll() is None:
                    raise AssertionError("synthetic direct leader did not exit")
                raise RuntimeContainmentError(
                    RUNTIME_CPU_LIMIT,
                    "Synthetic attach failure after leader exit.",
                )

        backend = ExitedLeaderAttachFailingBackend(self.fast_policy())
        script = (
            "import pathlib,subprocess,sys\n"
            "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])\n"
            f"pathlib.Path({str(marker)!r}).write_text(str(p.pid))\n"
        )
        result = self.run_live(script, runtime_containment=backend)

        self.assertEqual(result.status, "resource-limit")
        self.assertIn(RUNTIME_CPU_LIMIT, result.note)
        self.assertIsNotNone(backend.process)
        self.assertIsNotNone(backend.process.poll())
        self.assert_pid_gone(int(marker.read_text()))

    def test_capture_file_is_deleted_after_success(self) -> None:
        result = self.run_live("print('bounded output', flush=True)")
        self.assertEqual(result.status, "success")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_workspace_context_cleans_after_runtime_failure(self) -> None:
        from ramo.core.workspace import temporary_scan_workspace

        parent = self.root / "parent"
        parent.mkdir()
        with temporary_scan_workspace(parent=parent) as workspace:
            workspace_root = workspace.root
            with redirect_stdout(io.StringIO()):
                result = run_command(
                    Output(enable_color=False),
                    cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
                    what="Linux cleanup failure",
                    timeout_seconds=0.15,
                    cwd=workspace.root,
                    runtime_containment=LinuxRuntimeContainment(self.fast_policy()),
                )
            self.assertEqual(result.status, "timeout")
        self.assertFalse(workspace_root.exists())

    def test_owned_signal_target_rejects_ramo_process_group(self) -> None:
        monitor = object.__new__(LinuxProcessGroupMonitor)
        monitor.process_group_id = os.getpgrp()
        with self.assertRaises(RuntimeContainmentError) as raised:
            monitor._validate_signal_target()
        self.assertEqual(raised.exception.failure.reason_code, RUNTIME_MONITOR_ERROR)


if __name__ == "__main__":
    unittest.main()
