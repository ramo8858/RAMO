"""
External command execution and tool availability helpers.

Moved from RAMO_V5.py section:
  [ SECTION: COMMAND EXECUTION HELPERS ]
  is_linux and tool_exists (originally in [ SECTION: GENERIC HELPERS ])
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Optional

from ramo.constants import (
    COLOR_CYAN,
    COLOR_GREEN,
    COLOR_RED_BOLD,
    COLOR_RESET,
)
from ramo.core.resource_limits import (
    DEFAULT_RESOURCE_LIMITS,
    TOOL_OUTPUT_LIMIT,
    ResourceLimitError,
    ResourceLimits,
)
from ramo.core.runtime_containment import (
    RUNTIME_MONITOR_ERROR,
    RuntimeContainmentBackend,
    RuntimeContainmentError,
    RuntimeFailure,
    choose_terminal_failure,
    create_runtime_containment,
)
from ramo.models import ToolRun
from ramo.output import Output


_OUTPUT_READ_CHUNK_BYTES = 64 * 1024
_OUTPUT_READS_PER_CYCLE = 16
_PROCESS_POLL_SECONDS = 0.01
_OUTPUT_SHUTDOWN_GRACE_SECONDS = 0.2


@dataclass
class PrivateCommandCapture:
    """Opt-in bounded sink and replacement environment for an internal caller."""

    sink: BinaryIO
    environment: dict[str, str]
    started: bool = False


@dataclass
class _CaptureState:
    tail_limit: int
    overflow: bool = False
    tail: bytearray = field(default_factory=bytearray)

    def retain_tail(self, chunk: bytes) -> None:
        if self.tail_limit == 0:
            return
        self.tail.extend(chunk)
        excess = len(self.tail) - self.tail_limit
        if excess > 0:
            del self.tail[:excess]


def _drain_available_output(
    file_descriptor: int,
    sink: BinaryIO,
    *,
    byte_limit: int,
    written: int,
    state: _CaptureState,
) -> tuple[int, bool, bool, bool]:
    """Drain a bounded batch without waiting for a writer or requiring EOF."""

    read_any = False
    for _ in range(_OUTPUT_READS_PER_CYCLE):
        try:
            chunk = os.read(file_descriptor, _OUTPUT_READ_CHUNK_BYTES)
        except BlockingIOError:
            return written, False, read_any, False
        except OSError:
            return written, False, read_any, True
        if not chunk:
            return written, True, read_any, False

        read_any = True
        state.retain_tail(chunk)
        remaining = byte_limit - written
        if remaining > 0:
            retained = chunk[:remaining]
            sink.write(retained)
            written += len(retained)
        if len(chunk) > remaining:
            state.overflow = True
            return written, False, read_any, False
    return written, False, read_any, False


def _kill_and_reap_direct(proc: subprocess.Popen[bytes]) -> Optional[int]:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            if proc.poll() is None:
                raise
    return proc.wait(timeout=1.0)


def _cleanup_after_failed_attach(
    containment: RuntimeContainmentBackend,
    proc: subprocess.Popen[bytes],
    original_failure: RuntimeFailure,
) -> tuple[RuntimeFailure, Optional[int]]:
    """Delegate pre-monitor cleanup and fail closed if that cleanup is unreliable."""

    try:
        exit_code = containment.cleanup_failed_attach(proc)
    except RuntimeContainmentError as exc:
        try:
            exit_code = _kill_and_reap_direct(proc)
        except (OSError, subprocess.TimeoutExpired):
            exit_code = proc.poll()
        return exc.failure, exit_code
    except Exception:
        try:
            exit_code = _kill_and_reap_direct(proc)
        except (OSError, subprocess.TimeoutExpired):
            exit_code = proc.poll()
        return (
            RuntimeFailure(
                RUNTIME_MONITOR_ERROR,
                "Runtime containment could not safely clean up after an attach failure.",
            ),
            exit_code,
        )
    return original_failure, exit_code


def _resource_failure_run(
    *,
    what: str,
    cmd: list[str],
    start: float,
    failure: RuntimeFailure,
    exit_code: Optional[int] = None,
    output_tail: Optional[list[str]] = None,
) -> ToolRun:
    return ToolRun(
        name=what,
        command=cmd,
        status="resource-limit",
        exit_code=exit_code,
        duration_seconds=time.monotonic() - start,
        output_tail=output_tail or [],
        note=f"{failure.reason_code}: {failure.message}",
    )


def _tail_lines(raw_tail: bytearray) -> list[str]:
    if not raw_tail:
        return []
    decoded = bytes(raw_tail).decode("utf-8", errors="replace")
    retained_reversed: list[str] = []
    encoded_bytes = 0
    byte_limit = len(raw_tail)
    for character in reversed(decoded):
        character_bytes = len(character.encode("utf-8"))
        if encoded_bytes + character_bytes > byte_limit:
            break
        retained_reversed.append(character)
        encoded_bytes += character_bytes
    return "".join(reversed(retained_reversed)).splitlines()


def is_linux() -> bool:
    return platform.system().lower() == "linux"


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def run_command(
    out: Output,
    *,
    cmd: list[str],
    what: str,
    timeout_seconds: int,
    cwd: Optional[Path] = None,
    resource_limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    runtime_containment: Optional[RuntimeContainmentBackend] = None,
    private_capture: PrivateCommandCapture | None = None,
) -> ToolRun:
    out.c(COLOR_CYAN)
    out.line(f"[+] Running: {what}")
    out.c(COLOR_RESET)
    out.line(f"    $ {' '.join(out.redact_argv(cmd))}")
    start = time.monotonic()
    workspace_root = Path(cwd) if cwd is not None else Path.cwd()
    try:
        containment = runtime_containment or create_runtime_containment()
        containment.ensure_supported()
        containment.prepare(workspace_root, resource_limits)
        popen_kwargs = containment.popen_kwargs()
    except ResourceLimitError as exc:
        failure = RuntimeFailure(exc.result.reason_code, exc.result.message)
        return _resource_failure_run(
            what=what,
            cmd=cmd,
            start=start,
            failure=failure,
        )
    except RuntimeContainmentError as exc:
        return _resource_failure_run(
            what=what,
            cmd=cmd,
            start=start,
            failure=exc.failure,
        )
    except Exception:
        return _resource_failure_run(
            what=what,
            cmd=cmd,
            start=start,
            failure=RuntimeFailure(
                RUNTIME_MONITOR_ERROR,
                "Runtime containment could not safely prepare the external tool.",
            ),
        )

    temp_path = None
    if private_capture is None:
        with tempfile.NamedTemporaryFile(
            mode="w+b",
            delete=False,
            dir=str(cwd) if cwd else None,
        ) as handle:
            temp_path = Path(handle.name)
    else:
        popen_kwargs = {
            **popen_kwargs, "stdin": subprocess.DEVNULL, "env": private_capture.environment, "close_fds": True,
        }
    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                cwd=str(cwd) if cwd else None,
                **popen_kwargs,
            )
            if private_capture is not None:
                private_capture.started = True
        except FileNotFoundError:
            duration = time.monotonic() - start
            return ToolRun(
                name=what,
                command=cmd,
                status="failed",
                exit_code=127,
                duration_seconds=duration,
                note=f"missing executable: {cmd[0]}",
            )

        try:
            monitor = containment.attach(proc, workspace_root, resource_limits)
        except (KeyboardInterrupt, SystemExit):
            if private_capture is not None:
                try:
                    _cleanup_after_failed_attach(
                        containment, proc, RuntimeFailure(RUNTIME_MONITOR_ERROR, "Tool startup was interrupted."),
                    )
                finally:
                    if proc.stdout is not None:
                        proc.stdout.close()
            raise
        except RuntimeContainmentError as exc:
            failure, exit_code = _cleanup_after_failed_attach(
                containment,
                proc,
                exc.failure,
            )
            if proc.stdout is not None:
                proc.stdout.close()
            return _resource_failure_run(
                what=what,
                cmd=cmd,
                start=start,
                failure=failure,
                exit_code=exit_code,
            )
        except Exception:
            failure, exit_code = _cleanup_after_failed_attach(
                containment,
                proc,
                RuntimeFailure(
                    RUNTIME_MONITOR_ERROR,
                    "Runtime containment could not safely attach to the external tool.",
                ),
            )
            if proc.stdout is not None:
                proc.stdout.close()
            return _resource_failure_run(
                what=what,
                cmd=cmd,
                start=start,
                failure=failure,
                exit_code=exit_code,
            )

        if proc.stdout is None:
            try:
                monitor.terminate_and_reap(proc)
            except RuntimeContainmentError as exc:
                return _resource_failure_run(
                    what=what,
                    cmd=cmd,
                    start=start,
                    failure=exc.failure,
                    exit_code=proc.poll(),
                )
            except Exception:
                return _resource_failure_run(
                    what=what,
                    cmd=cmd,
                    start=start,
                    failure=RuntimeFailure(
                        RUNTIME_MONITOR_ERROR,
                        "Runtime containment could not safely complete process cleanup.",
                    ),
                    exit_code=proc.poll(),
                )
            duration = time.monotonic() - start
            return ToolRun(
                name=what,
                command=cmd,
                status="failed",
                duration_seconds=duration,
                note="bounded output capture could not be established",
            )

        state = _CaptureState(resource_limits.max_tool_output_tail_bytes)
        timed_out = False
        output_limited = False
        capture_failed = False
        runtime_failure: Optional[RuntimeFailure] = None
        cleanup_failure: Optional[RuntimeFailure] = None
        exit_code: Optional[int] = None
        try:
            try:
                os.set_blocking(proc.stdout.fileno(), False)
            except (AttributeError, OSError):
                capture_failed = True

            deadline = time.monotonic() + max(timeout_seconds, 0)
            direct_exit_at: Optional[float] = None
            written = 0
            eof = False
            sink_context = (
                nullcontext(private_capture.sink) if private_capture is not None else temp_path.open("wb")
            )
            with sink_context as sink:
                while not capture_failed:
                    written, eof, read_any, read_failed = _drain_available_output(
                        proc.stdout.fileno(),
                        sink,
                        byte_limit=resource_limits.max_tool_output_bytes,
                        written=written,
                        state=state,
                    )
                    if read_failed:
                        capture_failed = True
                        break
                    if state.overflow:
                        output_limited = True
                        break

                    now = time.monotonic()
                    try:
                        runtime_failure = monitor.check_due(now)
                    except RuntimeContainmentError as exc:
                        runtime_failure = exc.failure
                    except Exception:
                        runtime_failure = RuntimeFailure(
                            RUNTIME_MONITOR_ERROR,
                            "Runtime containment could not safely monitor the external tool.",
                        )
                    if runtime_failure is not None:
                        break

                    if proc.poll() is None:
                        direct_exit_at = None
                        if now >= deadline:
                            timed_out = True
                            break
                    else:
                        try:
                            runtime_failure = monitor.check_after_direct_exit()
                        except RuntimeContainmentError as exc:
                            runtime_failure = exc.failure
                        except Exception:
                            runtime_failure = RuntimeFailure(
                                RUNTIME_MONITOR_ERROR,
                                "Runtime containment could not safely inspect tool descendants.",
                            )
                        if runtime_failure is not None:
                            break
                        if eof:
                            break
                        if direct_exit_at is None:
                            direct_exit_at = now
                        elif now - direct_exit_at >= _OUTPUT_SHUTDOWN_GRACE_SECONDS:
                            capture_failed = True
                            break

                    if not read_any:
                        time.sleep(_PROCESS_POLL_SECONDS)
        except BaseException:
            if private_capture is not None:
                capture_failed = True
            raise
        finally:
            try:
                requires_group_termination = (
                    state.overflow
                    or timed_out
                    or capture_failed
                    or runtime_failure is not None
                    or proc.poll() is None
                )
                if requires_group_termination:
                    exit_code = monitor.terminate_and_reap(proc)
                else:
                    exit_code = monitor.reap_direct(proc)
            except RuntimeContainmentError as exc:
                cleanup_failure = exc.failure
                try:
                    exit_code = _kill_and_reap_direct(proc)
                except (OSError, subprocess.TimeoutExpired):
                    exit_code = proc.poll()
            except Exception:
                cleanup_failure = RuntimeFailure(
                    RUNTIME_MONITOR_ERROR,
                    "Runtime containment could not safely complete process cleanup.",
                )
                try:
                    exit_code = _kill_and_reap_direct(proc)
                except (OSError, subprocess.TimeoutExpired):
                    exit_code = proc.poll()
            finally:
                proc.stdout.close()
        if state.overflow:
            output_limited = True

        duration = time.monotonic() - start
        tail = _tail_lines(state.tail)
        terminal_failure = choose_terminal_failure(
            failure
            for failure in (
                RuntimeFailure(
                    TOOL_OUTPUT_LIMIT,
                    "Combined stdout/stderr exceeded the configured byte limit.",
                )
                if output_limited
                else None,
                runtime_failure,
                cleanup_failure,
                RuntimeFailure(
                    "timeout",
                    f"The external tool exceeded {timeout_seconds} wall-clock seconds.",
                )
                if timed_out
                else None,
            )
            if failure is not None
        )
        if terminal_failure is not None and terminal_failure.reason_code == TOOL_OUTPUT_LIMIT:
            out.c(COLOR_RED_BOLD)
            out.line(f"[!] {what} exceeded the configured output limit.")
            out.c(COLOR_RESET)
            for line in tail[-20:]:
                out.line(f"    {out.external_text(line)}")
            return ToolRun(
                name=what,
                command=cmd,
                status="resource-limit",
                exit_code=exit_code,
                duration_seconds=duration,
                output_tail=tail,
                note=f"{terminal_failure.reason_code}: {terminal_failure.message}",
            )
        if terminal_failure is not None and terminal_failure.reason_code == "timeout":
            out.c(COLOR_RED_BOLD)
            out.line(f"[!] {what} timed out after {timeout_seconds} seconds.")
            out.c(COLOR_RESET)
            for line in tail[-20:]:
                out.line(f"    {out.external_text(line)}")
            return ToolRun(
                name=what,
                command=cmd,
                status="timeout",
                exit_code=exit_code,
                duration_seconds=duration,
                output_tail=tail,
                note=f"timeout after {timeout_seconds} seconds",
            )
        if terminal_failure is not None:
            out.c(COLOR_RED_BOLD)
            out.line(f"[!] {what} was stopped by a runtime resource boundary.")
            out.c(COLOR_RESET)
            for line in tail[-20:]:
                out.line(f"    {out.external_text(line)}")
            return _resource_failure_run(
                what=what,
                cmd=cmd,
                start=start,
                failure=terminal_failure,
                exit_code=exit_code,
                output_tail=tail,
            )
        if capture_failed:
            out.c(COLOR_RED_BOLD)
            out.line(f"[!] {what} output capture failed.")
            out.c(COLOR_RESET)
            return ToolRun(
                name=what,
                command=cmd,
                status="failed",
                exit_code=exit_code,
                duration_seconds=duration,
                output_tail=tail,
                note="bounded output capture failed",
            )
        if exit_code == 0:
            out.c(COLOR_GREEN)
            out.line(f"[+] {what} completed successfully in {duration:.2f}s")
            out.c(COLOR_RESET)
            return ToolRun(
                name=what,
                command=cmd,
                status="success",
                exit_code=exit_code,
                duration_seconds=duration,
                output_tail=tail,
            )
        out.c(COLOR_RED_BOLD)
        out.line(f"[!] {what} failed with exit code {exit_code}.")
        out.c(COLOR_RESET)
        for line in tail[-20:]:
            out.line(f"    {out.external_text(line)}")
        return ToolRun(
            name=what,
            command=cmd,
            status="failed",
            exit_code=exit_code,
            duration_seconds=duration,
            output_tail=tail,
        )
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
