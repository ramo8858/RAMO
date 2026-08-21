"""
Console output handling for RAMO.

Moved from RAMO_V5.py sections:
  [ SECTION: OUTPUT LOGGER ]
  banner() (originally at the top of [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ])
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Optional

from ramo.constants import (
    COLOR_RED_BOLD,
    COLOR_RESET,
    TOOL_NAME,
    TOOL_TAGLINE,
)


# ====================================================================
# [ SECTION: OUTPUT LOGGER ]
# ====================================================================
class Output:
    def __init__(
        self,
        *,
        enable_color: bool = True,
        txt_path: Optional[Path] = None,
        text_sanitizer: Optional[Callable[[str], str]] = None,
        external_text_sanitizer: Optional[Callable[[str], str]] = None,
        path_formatter: Optional[Callable[[str], str]] = None,
    ):
        self.enable_color = enable_color and sys.stdout.isatty()
        self.txt_path = txt_path
        self._text_sanitizer = text_sanitizer or (lambda text: text)
        self._external_text_sanitizer = external_text_sanitizer or self._text_sanitizer
        self._path_formatter = path_formatter or (lambda path: path)
        self.raw_lines: list[str] = []
        self._txt_fp = None
        if txt_path is not None:
            txt_path.parent.mkdir(parents=True, exist_ok=True)
            self._txt_fp = txt_path.open("w", encoding="utf-8", errors="ignore")

    def c(self, text: str) -> None:
        if self.enable_color:
            print(text, end="", flush=True)

    def line(self, text: str = "") -> None:
        text = self._text_sanitizer(str(text))
        print(text)
        self.raw_lines.append(text)
        if self._txt_fp is not None:
            self._txt_fp.write(text + "\n")

    def hr(self, ch: str = "-", n: int = 82) -> None:
        self.line(ch * n)

    def external_text(self, text: str) -> str:
        return self._external_text_sanitizer(str(text))

    def path_label(self, path: str) -> str:
        return self._path_formatter(str(path))

    def close(self) -> None:
        if self._txt_fp is not None:
            try:
                self._txt_fp.flush()
            finally:
                self._txt_fp.close()


def banner(out: Output) -> None:
    out.c(COLOR_RED_BOLD)
    out.line(r"  ____      _      __  __   ___  ")
    out.line(r" |  _ \    / \    |  \/  | / _ \ ")
    out.line(r" | |_) |  / _ \   | |\/| || | | |")
    out.line(r" |  _ <  / ___ \  | |  | || |_| |")
    out.line(r" |_| \_\/_/   \_\ |_|  |_| \___/ ")
    out.c(COLOR_RESET)
    out.line("")
    out.line(f" [+] {TOOL_NAME} - {TOOL_TAGLINE}")
    out.line(" [+] Static Android APK review with structured findings, Smali support, and improved HTML reporting")
    out.line("")
