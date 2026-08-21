"""Linux process-group and runtime resource containment for external tools.

This is defense in depth, not a complete sandbox. It controls processes that
remain in RAMO's owned process group; a descendant that successfully creates a
different session or process group is outside this module's guarantee.
"""

from __future__ import annotations

import math
import os
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Generator, Iterable, Optional, Protocol

from ramo.core.resource_limits import (
    GIB,
    ResourceLimitError,
    ResourceLimits,
    audit_workspace,
)


RUNTIME_CONTAINMENT_UNAVAILABLE = "runtime-containment-unavailable"
RUNTIME_MONITOR_ERROR = "runtime-monitor-error"
RUNTIME_DESCENDANT_LEAK = "runtime-descendant-leak"
RUNTIME_PROCESS_LIMIT = "runtime-process-limit"
RUNTIME_MEMORY_LIMIT = "runtime-memory-limit"
RUNTIME_CPU_LIMIT = "runtime-cpu-limit"
RUNTIME_FREE_SPACE_LIMIT = "runtime-free-space-limit"

RUNTIME_REASON_CODES = frozenset(
    {
        RUNTIME_CONTAINMENT_UNAVAILABLE,
        RUNTIME_MONITOR_ERROR,
        RUNTIME_DESCENDANT_LEAK,
        RUNTIME_PROCESS_LIMIT,
        RUNTIME_MEMORY_LIMIT,
        RUNTIME_CPU_LIMIT,
        RUNTIME_FREE_SPACE_LIMIT,
    }
)

_MAX_PROC_STAT_BYTES = 64 * 1024


@dataclass(frozen=True)
class RuntimeContainmentPolicy:
    """Injectable Linux runtime policy shared by both tools in one scan."""

    max_process_group_processes: int = 64
    max_group_rss_bytes: int = 4 * GIB
    max_group_cpu_seconds: float = 30.0 * 60.0
    max_physical_memory_fraction: float = 0.75
    process_sample_interval_seconds: float = 0.20
    workspace_audit_interval_seconds: float = 0.75
    min_free_space_bytes: int = 1 * GIB
    termination_grace_seconds: float = 0.50

    def __post_init__(self) -> None:
        positive_integers = (
            "max_process_group_processes",
            "max_group_rss_bytes",
        )
        for name in positive_integers:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer.")

        if (
            isinstance(self.min_free_space_bytes, bool)
            or not isinstance(self.min_free_space_bytes, int)
            or self.min_free_space_bytes < 0
        ):
            raise ValueError("min_free_space_bytes must be a non-negative integer.")

        positive_numbers = (
            "max_group_cpu_seconds",
            "process_sample_interval_seconds",
            "workspace_audit_interval_seconds",
            "termination_grace_seconds",
        )
        for name in positive_numbers:
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or (isinstance(value, float) and not math.isfinite(value))
                or value <= 0
            ):
                raise ValueError(f"{name} must be a positive number.")

        fraction = self.max_physical_memory_fraction
        if (
            isinstance(fraction, bool)
            or not isinstance(fraction, (int, float))
            or (isinstance(fraction, float) and not math.isfinite(fraction))
            or not 0 < fraction <= 1
        ):
            raise ValueError(
                "max_physical_memory_fraction must be greater than zero and at most one."
            )


DEFAULT_RUNTIME_CONTAINMENT_POLICY = RuntimeContainmentPolicy()


@dataclass(frozen=True)
class RuntimeFailure:
    reason_code: str
    message: str


class RuntimeContainmentError(RuntimeError):
    """Fail-closed containment error with a stable, path-neutral result."""

    def __init__(self, reason_code: str, message: str) -> None:
        self.failure = RuntimeFailure(reason_code, message)
        super().__init__(f"{reason_code}: {message}")


@dataclass(frozen=True)
class ProcStat:
    pid: int
    process_group_id: int
    state: str
    user_ticks: int
    system_ticks: int
    start_time_ticks: int
    rss_pages: int

    @property
    def identity(self) -> tuple[int, int]:
        return self.pid, self.start_time_ticks

    @property
    def cpu_ticks(self) -> int:
        return self.user_ticks + self.system_ticks


@dataclass(frozen=True)
class RuntimeSnapshot:
    process_count: int
    rss_bytes: int
    cpu_seconds: float


def parse_proc_stat(text: str) -> ProcStat:
    """Parse required Linux proc stat fields using the final comm delimiter."""

    opening = text.find("(")
    closing = text.rfind(")")
    if opening <= 0 or closing <= opening:
        raise ValueError("invalid process stat record")
    try:
        pid = int(text[:opening].strip())
    except ValueError as exc:
        raise ValueError("invalid process stat pid") from exc

    fields = text[closing + 1 :].strip().split()
    if len(fields) < 22:
        raise ValueError("incomplete process stat record")
    state = fields[0]
    try:
        process_group_id = int(fields[2])
        user_ticks = int(fields[11])
        system_ticks = int(fields[12])
        start_time_ticks = int(fields[19])
        rss_pages = int(fields[21])
    except ValueError as exc:
        raise ValueError("invalid process stat counter") from exc

    if (
        pid <= 0
        or process_group_id < 0
        or len(state) != 1
        or user_ticks < 0
        or system_ticks < 0
        or start_time_ticks < 0
        or rss_pages < 0
    ):
        raise ValueError("invalid process stat value")
    return ProcStat(
        pid=pid,
        process_group_id=process_group_id,
        state=state,
        user_ticks=user_ticks,
        system_ticks=system_ticks,
        start_time_ticks=start_time_ticks,
        rss_pages=rss_pages,
    )


def aggregate_runtime_snapshot(
    process_stats: Iterable[ProcStat],
    *,
    page_size: int,
    clock_ticks_per_second: int,
) -> RuntimeSnapshot:
    """Aggregate current same-group stats without materializing unrelated proc data."""

    if page_size <= 0 or clock_ticks_per_second <= 0:
        raise ValueError("runtime counter units must be positive")
    process_count = 0
    rss_pages = 0
    cpu_ticks = 0
    for process_stat in process_stats:
        process_count += 1
        rss_pages += process_stat.rss_pages
        cpu_ticks += process_stat.cpu_ticks
    return RuntimeSnapshot(
        process_count=process_count,
        rss_bytes=rss_pages * page_size,
        cpu_seconds=cpu_ticks / clock_ticks_per_second,
    )


def evaluate_runtime_snapshot(
    snapshot: RuntimeSnapshot,
    policy: RuntimeContainmentPolicy,
    *,
    effective_memory_limit_bytes: int,
) -> Optional[RuntimeFailure]:
    """Apply deterministic process, memory, then CPU precedence."""

    if snapshot.process_count > policy.max_process_group_processes:
        return RuntimeFailure(
            RUNTIME_PROCESS_LIMIT,
            "The external tool exceeded the process-group process limit.",
        )
    if snapshot.rss_bytes > effective_memory_limit_bytes:
        return RuntimeFailure(
            RUNTIME_MEMORY_LIMIT,
            "The external tool exceeded the aggregate resident-memory limit.",
        )
    if snapshot.cpu_seconds > policy.max_group_cpu_seconds:
        return RuntimeFailure(
            RUNTIME_CPU_LIMIT,
            "The external tool exceeded the aggregate CPU-time limit.",
        )
    return None


_REASON_PRECEDENCE = {
    "tool-output-limit": 0,
    "workspace-symlink": 10,
    "workspace-special-file": 11,
    "workspace-file-size-limit": 12,
    "workspace-entry-limit": 13,
    "workspace-byte-limit": 14,
    "workspace-audit-error": 15,
    RUNTIME_FREE_SPACE_LIMIT: 20,
    RUNTIME_PROCESS_LIMIT: 30,
    RUNTIME_MEMORY_LIMIT: 31,
    RUNTIME_CPU_LIMIT: 32,
    RUNTIME_DESCENDANT_LEAK: 40,
    RUNTIME_MONITOR_ERROR: 50,
    "timeout": 60,
}


def choose_terminal_failure(
    failures: Iterable[RuntimeFailure],
) -> Optional[RuntimeFailure]:
    """Choose one stable terminal reason independent of discovery ordering."""

    available = list(failures)
    if not available:
        return None
    return min(
        enumerate(available),
        key=lambda item: (_REASON_PRECEDENCE.get(item[1].reason_code, 100), item[0]),
    )[1]


class RuntimeProcessMonitor(Protocol):
    def check_due(self, now: float) -> Optional[RuntimeFailure]: ...

    def check_after_direct_exit(self) -> Optional[RuntimeFailure]: ...

    def terminate_and_reap(self, proc: subprocess.Popen[bytes]) -> Optional[int]: ...

    def reap_direct(self, proc: subprocess.Popen[bytes]) -> Optional[int]: ...


class RuntimeContainmentBackend(Protocol):
    def ensure_supported(self) -> None: ...

    def prepare(self, workspace_root: Path, resource_limits: ResourceLimits) -> None: ...

    def popen_kwargs(self) -> dict[str, object]: ...

    def attach(
        self,
        proc: subprocess.Popen[bytes],
        workspace_root: Path,
        resource_limits: ResourceLimits,
    ) -> RuntimeProcessMonitor: ...

    def cleanup_failed_attach(
        self,
        proc: subprocess.Popen[bytes],
    ) -> Optional[int]: ...


def _monitor_error() -> RuntimeContainmentError:
    return RuntimeContainmentError(
        RUNTIME_MONITOR_ERROR,
        "Runtime containment could not safely monitor the external tool.",
    )


def _validate_owned_process_group_id(process_group_id: int) -> None:
    try:
        ramo_process_group_id = os.getpgrp()
    except (AttributeError, OSError) as exc:
        raise _monitor_error() from exc
    if (
        isinstance(process_group_id, bool)
        or not isinstance(process_group_id, int)
        or process_group_id <= 0
        or process_group_id == ramo_process_group_id
    ):
        raise _monitor_error()


def _signal_owned_process_group(process_group_id: int, signal_number: int) -> None:
    _validate_owned_process_group_id(process_group_id)
    try:
        os.killpg(process_group_id, signal_number)
    except ProcessLookupError:
        return
    except OSError as exc:
        raise _monitor_error() from exc


def _owned_process_group_exists(process_group_id: int) -> bool:
    _validate_owned_process_group_id(process_group_id)
    try:
        os.killpg(process_group_id, 0)
    except ProcessLookupError:
        return False
    except OSError as exc:
        raise _monitor_error() from exc
    return True


def _read_positive_sysconf(name: str) -> int:
    try:
        value = os.sysconf(name)
    except (AttributeError, OSError, ValueError) as exc:
        raise _monitor_error() from exc
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _monitor_error()
    return value


def _physical_memory_bytes() -> int:
    pages = _read_positive_sysconf("SC_PHYS_PAGES")
    page_size = _read_positive_sysconf("SC_PAGE_SIZE")
    return pages * page_size


def _free_space_bytes(workspace_root: Path) -> int:
    try:
        usage = shutil.disk_usage(workspace_root)
    except OSError as exc:
        raise _monitor_error() from exc
    free = usage.free
    if isinstance(free, bool) or not isinstance(free, int) or free < 0:
        raise _monitor_error()
    return free


class LinuxRuntimeContainment:
    """Linux/Kali production backend; one instance is shared by a scan."""

    def __init__(
        self,
        policy: RuntimeContainmentPolicy = DEFAULT_RUNTIME_CONTAINMENT_POLICY,
    ) -> None:
        self.policy = policy
        self._effective_memory_limit_bytes: Optional[int] = None

    @property
    def effective_memory_limit_bytes(self) -> int:
        if self._effective_memory_limit_bytes is None:
            self._effective_memory_limit_bytes = self._resolve_effective_memory_limit()
        return self._effective_memory_limit_bytes

    def _resolve_effective_memory_limit(self) -> int:
        try:
            physical_bytes = _physical_memory_bytes()
        except RuntimeContainmentError:
            raise
        except Exception as exc:
            raise _monitor_error() from exc
        host_ceiling = int(physical_bytes * self.policy.max_physical_memory_fraction)
        effective = min(self.policy.max_group_rss_bytes, host_ceiling)
        if effective <= 0:
            raise _monitor_error()
        return effective

    def ensure_supported(self) -> None:
        if not sys.platform.startswith("linux") or not Path("/proc").is_dir():
            raise RuntimeContainmentError(
                RUNTIME_CONTAINMENT_UNAVAILABLE,
                "Runtime containment is available only on the supported Linux/Kali runtime.",
            )

    def prepare(self, workspace_root: Path, resource_limits: ResourceLimits) -> None:
        self.ensure_supported()
        _ = self.effective_memory_limit_bytes
        audit_workspace(workspace_root, resource_limits)
        if _free_space_bytes(workspace_root) < self.policy.min_free_space_bytes:
            raise RuntimeContainmentError(
                RUNTIME_FREE_SPACE_LIMIT,
                "The workspace filesystem is below the minimum free-space safety floor.",
            )

    def popen_kwargs(self) -> dict[str, object]:
        return {"start_new_session": True}

    def attach(
        self,
        proc: subprocess.Popen[bytes],
        workspace_root: Path,
        resource_limits: ResourceLimits,
    ) -> "LinuxProcessGroupMonitor":
        try:
            process_group_id = os.getpgid(proc.pid)
            ramo_process_group_id = os.getpgrp()
        except OSError as exc:
            raise _monitor_error() from exc
        if process_group_id != proc.pid or process_group_id == ramo_process_group_id:
            raise _monitor_error()
        return LinuxProcessGroupMonitor(
            process_group_id=process_group_id,
            workspace_root=workspace_root,
            resource_limits=resource_limits,
            policy=self.policy,
            effective_memory_limit_bytes=self.effective_memory_limit_bytes,
        )

    def cleanup_failed_attach(
        self,
        proc: subprocess.Popen[bytes],
    ) -> Optional[int]:
        """Clean the intended group after this backend's new-session launch fails attach."""

        intended_process_group_id = proc.pid
        _validate_owned_process_group_id(intended_process_group_id)
        cleanup_error: Optional[BaseException] = None

        try:
            _signal_owned_process_group(intended_process_group_id, signal.SIGTERM)
        except RuntimeContainmentError as exc:
            cleanup_error = exc

        deadline = time.monotonic() + self.policy.termination_grace_seconds
        while time.monotonic() < deadline:
            proc.poll()
            try:
                if not _owned_process_group_exists(intended_process_group_id):
                    break
            except RuntimeContainmentError as exc:
                cleanup_error = cleanup_error or exc
                break
            time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))

        needs_kill = True
        try:
            needs_kill = _owned_process_group_exists(intended_process_group_id)
        except RuntimeContainmentError as exc:
            cleanup_error = cleanup_error or exc
        try:
            if needs_kill:
                _signal_owned_process_group(intended_process_group_id, signal.SIGKILL)
        except RuntimeContainmentError as exc:
            cleanup_error = cleanup_error or exc

        try:
            exit_code = proc.wait(timeout=self.policy.termination_grace_seconds)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                exit_code = proc.wait(timeout=self.policy.termination_grace_seconds)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise _monitor_error() from exc

        kill_deadline = time.monotonic() + self.policy.termination_grace_seconds
        while time.monotonic() < kill_deadline:
            try:
                if not _owned_process_group_exists(intended_process_group_id):
                    break
            except RuntimeContainmentError as exc:
                cleanup_error = cleanup_error or exc
                break
            time.sleep(min(0.01, max(0.0, kill_deadline - time.monotonic())))
        else:
            cleanup_error = cleanup_error or _monitor_error()

        if cleanup_error is not None:
            raise _monitor_error() from cleanup_error
        return exit_code


def create_runtime_containment(
    policy: RuntimeContainmentPolicy = DEFAULT_RUNTIME_CONTAINMENT_POLICY,
) -> LinuxRuntimeContainment:
    backend = LinuxRuntimeContainment(policy)
    backend.ensure_supported()
    return backend


class LinuxProcessGroupMonitor:
    """Monitor and terminate one already-validated, owned Linux process group."""

    def __init__(
        self,
        *,
        process_group_id: int,
        workspace_root: Path,
        resource_limits: ResourceLimits,
        policy: RuntimeContainmentPolicy,
        effective_memory_limit_bytes: int,
    ) -> None:
        _validate_owned_process_group_id(process_group_id)
        self.process_group_id = process_group_id
        self.workspace_root = Path(workspace_root)
        self.resource_limits = resource_limits
        self.policy = policy
        self.effective_memory_limit_bytes = effective_memory_limit_bytes
        self.page_size = _read_positive_sysconf("SC_PAGE_SIZE")
        self.clock_ticks_per_second = _read_positive_sysconf("SC_CLK_TCK")
        now = time.monotonic()
        self._next_process_sample = now
        self._next_workspace_audit = now + policy.workspace_audit_interval_seconds
        self._current_cpu_ticks: dict[tuple[int, int], int] = {}
        self._retired_cpu_ticks = 0

    def _iter_group_stats(
        self,
        *,
        max_members: Optional[int] = None,
    ) -> Generator[ProcStat, None, None]:
        """Yield verified owned-group stats, stopping at an optional bound."""

        yielded = 0
        try:
            iterator = os.scandir("/proc")
        except OSError as exc:
            raise _monitor_error() from exc
        try:
            for entry in iterator:
                name = entry.name
                if not name.isascii() or not name.isdecimal():
                    continue
                pid = int(name)
                try:
                    candidate_process_group_id = os.getpgid(pid)
                except ProcessLookupError:
                    continue
                except OSError as exc:
                    raise _monitor_error() from exc
                if (
                    isinstance(candidate_process_group_id, bool)
                    or not isinstance(candidate_process_group_id, int)
                    or candidate_process_group_id < 0
                ):
                    raise _monitor_error()
                if candidate_process_group_id != self.process_group_id:
                    continue

                stat_path = os.path.join(entry.path, "stat")
                try:
                    with open(stat_path, "r", encoding="utf-8", errors="strict") as handle:
                        raw_stat = handle.read(_MAX_PROC_STAT_BYTES + 1)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except (OSError, UnicodeError) as exc:
                    raise _monitor_error() from exc
                if len(raw_stat) > _MAX_PROC_STAT_BYTES:
                    raise _monitor_error()
                try:
                    process_stat = parse_proc_stat(raw_stat)
                except ValueError as exc:
                    raise _monitor_error() from exc
                if process_stat.pid != pid:
                    raise _monitor_error()
                if process_stat.process_group_id != self.process_group_id:
                    continue

                yield process_stat
                yielded += 1
                if max_members is not None and yielded >= max_members:
                    return
        except RuntimeContainmentError:
            raise
        except OSError as exc:
            raise _monitor_error() from exc
        finally:
            try:
                iterator.close()
            except OSError as exc:
                raise _monitor_error() from exc

    def _read_group_stats(self, *, max_members: int) -> list[ProcStat]:
        return list(self._iter_group_stats(max_members=max_members))

    def _snapshot(self) -> RuntimeSnapshot:
        stats = self._read_group_stats(
            max_members=self.policy.max_process_group_processes + 1,
        )
        current = aggregate_runtime_snapshot(
            stats,
            page_size=self.page_size,
            clock_ticks_per_second=self.clock_ticks_per_second,
        )
        if len(stats) > self.policy.max_process_group_processes:
            return current

        current_identities = {item.identity for item in stats}
        for identity in tuple(self._current_cpu_ticks):
            if identity not in current_identities:
                self._retired_cpu_ticks += self._current_cpu_ticks.pop(identity)
        for item in stats:
            self._current_cpu_ticks[item.identity] = max(
                self._current_cpu_ticks.get(item.identity, 0),
                item.cpu_ticks,
            )
        observed_cpu_ticks = self._retired_cpu_ticks + sum(self._current_cpu_ticks.values())
        return RuntimeSnapshot(
            process_count=current.process_count,
            rss_bytes=current.rss_bytes,
            cpu_seconds=observed_cpu_ticks / self.clock_ticks_per_second,
        )

    def _workspace_failures(self) -> list[RuntimeFailure]:
        failures: list[RuntimeFailure] = []
        try:
            audit_workspace(self.workspace_root, self.resource_limits)
        except ResourceLimitError as exc:
            failures.append(RuntimeFailure(exc.result.reason_code, exc.result.message))
        try:
            if _free_space_bytes(self.workspace_root) < self.policy.min_free_space_bytes:
                failures.append(
                    RuntimeFailure(
                        RUNTIME_FREE_SPACE_LIMIT,
                        "The workspace filesystem is below the minimum free-space safety floor.",
                    )
                )
        except RuntimeContainmentError as exc:
            failures.append(exc.failure)
        return failures

    def check_due(self, now: float) -> Optional[RuntimeFailure]:
        failures: list[RuntimeFailure] = []
        try:
            if now >= self._next_process_sample:
                snapshot = self._snapshot()
                self._next_process_sample = now + self.policy.process_sample_interval_seconds
                process_failure = evaluate_runtime_snapshot(
                    snapshot,
                    self.policy,
                    effective_memory_limit_bytes=self.effective_memory_limit_bytes,
                )
                if process_failure is not None:
                    failures.append(process_failure)
            if now >= self._next_workspace_audit:
                failures.extend(self._workspace_failures())
                self._next_workspace_audit = (
                    now + self.policy.workspace_audit_interval_seconds
                )
        except RuntimeContainmentError as exc:
            failures.append(exc.failure)
        except Exception as exc:
            raise _monitor_error() from exc
        return choose_terminal_failure(failures)

    def check_after_direct_exit(self) -> Optional[RuntimeFailure]:
        try:
            if self._has_live_members():
                return RuntimeFailure(
                    RUNTIME_DESCENDANT_LEAK,
                    "The external tool left a process-group descendant running.",
                )
        except RuntimeContainmentError as exc:
            return exc.failure
        return None

    def _validate_signal_target(self) -> None:
        _validate_owned_process_group_id(self.process_group_id)

    def _signal_group(self, signal_number: int) -> None:
        _signal_owned_process_group(self.process_group_id, signal_number)

    def _has_live_members(self) -> bool:
        group_stats = self._iter_group_stats()
        try:
            return any(item.state != "Z" for item in group_stats)
        finally:
            group_stats.close()

    def terminate_and_reap(self, proc: subprocess.Popen[bytes]) -> Optional[int]:
        cleanup_error: Optional[BaseException] = None
        try:
            self._signal_group(signal.SIGTERM)
        except RuntimeContainmentError as exc:
            cleanup_error = exc

        deadline = time.monotonic() + self.policy.termination_grace_seconds
        while time.monotonic() < deadline:
            proc.poll()
            try:
                if not self._has_live_members():
                    break
            except RuntimeContainmentError as exc:
                cleanup_error = cleanup_error or exc
                break
            time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))

        needs_kill = True
        try:
            needs_kill = self._has_live_members()
        except RuntimeContainmentError as exc:
            cleanup_error = cleanup_error or exc
        try:
            if needs_kill:
                self._signal_group(signal.SIGKILL)
        except RuntimeContainmentError as exc:
            cleanup_error = cleanup_error or exc

        try:
            exit_code = proc.wait(timeout=self.policy.termination_grace_seconds)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                exit_code = proc.wait(timeout=self.policy.termination_grace_seconds)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise _monitor_error() from exc

        kill_deadline = time.monotonic() + self.policy.termination_grace_seconds
        while time.monotonic() < kill_deadline:
            try:
                if not self._has_live_members():
                    break
            except RuntimeContainmentError as exc:
                cleanup_error = cleanup_error or exc
                break
            time.sleep(min(0.01, max(0.0, kill_deadline - time.monotonic())))
        else:
            cleanup_error = cleanup_error or _monitor_error()

        if cleanup_error is not None:
            raise _monitor_error() from cleanup_error
        return exit_code

    def reap_direct(self, proc: subprocess.Popen[bytes]) -> Optional[int]:
        try:
            return proc.wait(timeout=self.policy.termination_grace_seconds)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise _monitor_error() from exc
