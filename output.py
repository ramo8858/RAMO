"""
Console output handling for RAMO.

Moved from RAMO_V5.py sections:
  [ SECTION: OUTPUT LOGGER ]
  banner() (originally at the top of [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ])
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Callable, Optional

from ramo.constants import (
    COLOR_RED_BOLD,
    COLOR_RESET,
    TOOL_NAME,
    TOOL_TAGLINE,
)
from ramo.core.sensitive_redaction import SensitiveRedactor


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
        sensitive_redactor: Optional[SensitiveRedactor] = None,
    ):
        self.enable_color = enable_color and sys.stdout.isatty()
        self.txt_path = txt_path
        self._text_sanitizer = text_sanitizer or (lambda text: text)
        self._external_text_sanitizer = external_text_sanitizer or self._text_sanitizer
        self._path_formatter = path_formatter or (lambda path: path)
        self._sensitive_redactor = sensitive_redactor or SensitiveRedactor()
        self.raw_lines: list[str] = []
        self._txt_fp = None
        if txt_path is not None:
            txt_path.parent.mkdir(parents=True, exist_ok=True)
            self._txt_fp = txt_path.open("w", encoding="utf-8", errors="ignore")

    def c(self, text: str) -> None:
        if self.enable_color:
            print(self.public_text(text), end="", flush=True)

    def line(self, text: str = "") -> None:
        self._write_line(self.public_text(text))

    def structured_line(self, template: str, /, *fields: str | int) -> None:
        """Sanitize fields before inserting them into a tool-owned template."""
        self._write_line(template.format(*(self.public_text(str(value)) for value in fields)))

    def _write_line(self, text: str) -> None:
        print(text)
        self.raw_lines.append(text)
        if self._txt_fp is not None:
            self._txt_fp.write(text + "\n")

    def hr(self, ch: str = "-", n: int = 82) -> None:
        self.line(ch * n)

    def external_text(self, text: str) -> str:
        return self.public_text(text, external=True)

    def public_text(self, text: str, *, external: bool = False) -> str:
        sanitizer = self._external_text_sanitizer if external else self._text_sanitizer
        path_safe = sanitizer(str(text))
        return self._sensitive_redactor.redact_text(path_safe)

    def path_label(self, path: str) -> str:
        return self._sensitive_redactor.redact_text(
            self._path_formatter(str(path))
        )

    def redact_argv(self, argv: Sequence[str]) -> list[str]:
        return self._sensitive_redactor.redact_argv(argv)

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
