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
    ResourceLimits,
)
from ramo.models import ToolRun
from ramo.output import Output


_OUTPUT_READ_CHUNK_BYTES = 64 * 1024
_OUTPUT_READS_PER_CYCLE = 16
_PROCESS_POLL_SECONDS = 0.01
_OUTPUT_SHUTDOWN_GRACE_SECONDS = 0.2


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


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> Optional[int]:
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            if proc.poll() is None:
                raise
    return proc.wait()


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
) -> ToolRun:
    out.c(COLOR_CYAN)
    out.line(f"[+] Running: {what}")
    out.c(COLOR_RESET)
    out.line(f"    $ {' '.join(out.redact_argv(cmd))}")
    start = time.monotonic()
    with tempfile.NamedTemporaryFile(
        mode="w+b",
        delete=False,
        dir=str(cwd) if cwd else None,
    ) as handle:
        temp_path = Path(handle.name)
    try:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                cwd=str(cwd) if cwd else None,
            )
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

        if proc.stdout is None:
            _kill_and_reap(proc)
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
            with temp_path.open("wb") as sink:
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
                    if proc.poll() is None:
                        direct_exit_at = None
                        if now >= deadline:
                            timed_out = True
                            break
                    else:
                        if eof:
                            break
                        if direct_exit_at is None:
                            direct_exit_at = now
                        elif now - direct_exit_at >= _OUTPUT_SHUTDOWN_GRACE_SECONDS:
                            capture_failed = True
                            break

                    if not read_any:
                        time.sleep(_PROCESS_POLL_SECONDS)
        finally:
            try:
                exit_code = _kill_and_reap(proc)
            finally:
                proc.stdout.close()
        if state.overflow:
            output_limited = True

        duration = time.monotonic() - start
        tail = _tail_lines(state.tail)
        if output_limited:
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
                note=(
                    f"{TOOL_OUTPUT_LIMIT}: combined stdout/stderr exceeded "
                    "the configured byte limit"
                ),
            )
        if timed_out:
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
        try:
            temp_path.unlink(missing_ok=True)
        except Exception:
            pass
