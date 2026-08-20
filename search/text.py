"""
Text file reading and text search helpers.

Moved from RAMO_V5.py section:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Pattern, Sequence

from ramo.core.layout import path_source_type
from ramo.models import Evidence
from ramo.search.filters import dedupe_evidences


COMMENT_ONLY_LINE_RE = re.compile(r"^\s*(?://|/\*|\*|#|<!--)")
IMPORT_OR_PACKAGE_LINE_RE = re.compile(r"^\s*(?:import|package)\b")
XML_DECL_OR_NAMESPACE_LINE_RE = re.compile(r"(?:schemas\.android\.com|www\.w3\.org|xmlpull\.org)", re.IGNORECASE)


def truncate_text(text: str, limit: int = 240) -> str:
    text = text.strip().replace("\t", " ")
    text = re.sub(r"\s+", " ", text)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


@lru_cache(maxsize=20000)
def read_text_lines_cached(path: str) -> tuple[str, ...]:
    try:
        return tuple(Path(path).read_text(encoding="utf-8", errors="ignore").splitlines())
    except Exception:
        return tuple()


def compile_any_regex(patterns: Sequence[str], *, ignore_case: bool = False) -> list[Pattern[str]]:
    flags = re.IGNORECASE if ignore_case else 0
    return [re.compile(pattern, flags) for pattern in patterns]


def should_skip_line(line: str, skip_line_regexes: Sequence[Pattern[str]]) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if COMMENT_ONLY_LINE_RE.search(line):
        return True
    if IMPORT_OR_PACKAGE_LINE_RE.search(stripped):
        return True
    if stripped.startswith("<?xml"):
        return True
    if XML_DECL_OR_NAMESPACE_LINE_RE.search(stripped) and ("xmlns:" in stripped or stripped.startswith("<manifest")):
        return True
    return any(regex.search(line) for regex in skip_line_regexes)


def search_text_files(
    paths: Sequence[str],
    *,
    regexes: Sequence[Pattern[str]],
    max_per_file: int = 20,
    max_total: int = 400,
    capture_mode: str = "line",
    skip_line_regexes: Sequence[Pattern[str]] = (),
) -> list[Evidence]:
    results: list[Evidence] = []
    for path in paths:
        lines = read_text_lines_cached(path)
        if not lines:
            continue
        per_file = 0
        for idx, line in enumerate(lines, start=1):
            if should_skip_line(line, skip_line_regexes):
                continue
            first_match = None
            for regex in regexes:
                match = regex.search(line)
                if match:
                    first_match = match
                    break
            if first_match is None:
                continue
            if capture_mode == "match":
                snippet = first_match.group(0)
            elif capture_mode == "value":
                snippet = first_match.groupdict().get("value") or first_match.group(0)
            else:
                snippet = line
            results.append(
                Evidence(
                    path=path,
                    line_no=idx,
                    snippet=truncate_text(snippet),
                    source_type=path_source_type(path),
                )
            )
            per_file += 1
            if max_per_file and per_file >= max_per_file:
                break
            if max_total and len(results) >= max_total:
                return dedupe_evidences(results)
    return dedupe_evidences(results)
