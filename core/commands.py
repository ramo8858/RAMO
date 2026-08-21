"""
External command execution and tool availability helpers.

Moved from RAMO_V5.py section:
  [ SECTION: COMMAND EXECUTION HELPERS ]
  is_linux and tool_exists (originally in [ SECTION: GENERIC HELPERS ])
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional

from ramo.constants import (
    COLOR_CYAN,
    COLOR_GREEN,
    COLOR_RED_BOLD,
    COLOR_RESET,
)
from ramo.models import ToolRun
from ramo.output import Output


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
) -> ToolRun:
    out.c(COLOR_CYAN)
    out.line(f"[+] Running: {what}")
    out.c(COLOR_RESET)
    out.line(f"    $ {' '.join(out.redact_argv(cmd))}")
    start = time.time()
    with tempfile.NamedTemporaryFile(
        mode="w+",
        encoding="utf-8",
        errors="ignore",
        delete=False,
        dir=str(cwd) if cwd else None,
    ) as handle:
        temp_path = Path(handle.name)
    try:
        with temp_path.open("w", encoding="utf-8", errors="ignore") as sink:
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=sink,
                    stderr=subprocess.STDOUT,
                    text=True,
                    cwd=str(cwd) if cwd else None,
                )
            except FileNotFoundError:
                duration = time.time() - start
                return ToolRun(name=what, command=cmd, status="failed", exit_code=127, duration_seconds=duration, note=f"missing executable: {cmd[0]}")
            try:
                exit_code = proc.wait(timeout=timeout_seconds)
                timed_out = False
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=timeout_seconds)
                exit_code = None
                timed_out = True
        try:
            output_lines = temp_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            output_lines = []
        duration = time.time() - start
        tail = output_lines[-80:]
        if timed_out:
            out.c(COLOR_RED_BOLD)
            out.line(f"[!] {what} timed out after {timeout_seconds} seconds.")
            out.c(COLOR_RESET)
            for line in tail[-20:]:
                out.line(f"    {out.external_text(line)}")
            return ToolRun(name=what, command=cmd, status="timeout", duration_seconds=duration, output_tail=tail, note=f"timeout after {timeout_seconds} seconds")
        if exit_code == 0:
            out.c(COLOR_GREEN)
            out.line(f"[+] {what} completed successfully in {duration:.2f}s")
            out.c(COLOR_RESET)
            return ToolRun(name=what, command=cmd, status="success", exit_code=exit_code, duration_seconds=duration, output_tail=tail)
        out.c(COLOR_RED_BOLD)
        out.line(f"[!] {what} failed with exit code {exit_code}.")
        out.c(COLOR_RESET)
        for line in tail[-20:]:
            out.line(f"    {out.external_text(line)}")
        return ToolRun(name=what, command=cmd, status="failed", exit_code=exit_code, duration_seconds=duration, output_tail=tail)
    finally:
        try:
            temp_path.unlink(missing_ok=True)
        except Exception:
            pass
