"""
Text file reading and text search helpers.

Moved from RAMO_V5.py section:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Pattern, Sequence

from ramo.core.layout import path_source_type
from ramo.models import Evidence, SourceState
from ramo.search.filters import dedupe_evidences

if TYPE_CHECKING:
    from ramo.core.source_health import SourceHealthTracker


COMMENT_ONLY_LINE_RE = re.compile(r"^\s*(?://|/\*|\*|#|<!--)")
IMPORT_OR_PACKAGE_LINE_RE = re.compile(r"^\s*(?:import|package)\b")
XML_DECL_OR_NAMESPACE_LINE_RE = re.compile(r"(?:schemas\.android\.com|www\.w3\.org|xmlpull\.org)", re.IGNORECASE)


def truncate_text(text: str, limit: int = 240) -> str:
    text = text.strip().replace("\t", " ")
    text = re.sub(r"\s+", " ", text)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


@dataclass(frozen=True)
class _TextReadResult:
    lines: tuple[str, ...]
    state: SourceState
    reason_code: str = ""


@lru_cache(maxsize=20000)
def _read_text_result_cached(path: str) -> _TextReadResult:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return _TextReadResult(lines=(), state=SourceState.ERROR, reason_code="source-read-error")
    except Exception:
        return _TextReadResult(lines=(), state=SourceState.ERROR, reason_code="source-read-error")
    try:
        text = data.decode("utf-8")
        return _TextReadResult(lines=tuple(text.splitlines()), state=SourceState.COMPLETE)
    except UnicodeError:
        # Preserve the legacy errors="ignore" evidence stream while exposing
        # that some bytes were not reliably decoded.
        text = data.decode("utf-8", errors="ignore")
        lines = tuple(text.splitlines())
        state = SourceState.PARTIAL if lines else SourceState.ERROR
        return _TextReadResult(lines=lines, state=state, reason_code="source-decode-error")


def _text_source_id(path: str) -> str:
    source_type = path_source_type(path)
    if source_type in {"java", "kotlin"}:
        return "jadx_source"
    if source_type == "smali":
        return "apktool_tree"
    return "resource_text"


def _record_text_read(
    path: str,
    result: _TextReadResult,
    source_health: "SourceHealthTracker",
) -> None:
    source_id = _text_source_id(path)
    if result.state is SourceState.COMPLETE:
        source_health.record_item(source_id, SourceState.COMPLETE, item_key=path)
    elif result.state is SourceState.PARTIAL:
        source_health.record_item(
            source_id,
            SourceState.PARTIAL,
            item_key=path,
            reason_codes=(result.reason_code,),
            coverage_notes=("One or more text items were only partially decoded.",),
            observed=True,
            failed=True,
        )
    else:
        source_health.record_item(
            source_id,
            SourceState.ERROR,
            item_key=path,
            reason_codes=(result.reason_code,),
            coverage_notes=("One or more text items could not be read reliably.",),
            observed=False,
            failed=True,
        )


def read_text_lines_cached(
    path: str,
    *,
    source_health: "SourceHealthTracker | None" = None,
) -> tuple[str, ...]:
    result = _read_text_result_cached(path)
    if source_health is not None:
        _record_text_read(path, result, source_health)
    return result.lines


def inspect_text_sources(paths: Sequence[str], source_health: "SourceHealthTracker") -> None:
    """Record readability for rule-relevant text files using the shared cache."""
    for path in sorted(set(paths)):
        read_text_lines_cached(path, source_health=source_health)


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


def _iter_text_matches(
    lines: Iterable[str], *, regexes: Sequence[Pattern[str]],
    skip_line_regexes: Sequence[Pattern[str]] = (),
) -> Iterator[tuple[int, str, re.Match[str]]]:
    """Yield the first match per eligible line without reading a filesystem path."""
    for line_no, line in enumerate(lines, start=1):
        if should_skip_line(line, skip_line_regexes):
            continue
        for regex in regexes:
            match = regex.search(line)
            if match is not None:
                yield line_no, line, match
                break


def search_text_files(
    paths: Sequence[str],
    *,
    regexes: Sequence[Pattern[str]],
    max_per_file: int = 20,
    max_total: int = 400,
    capture_mode: str = "line",
    skip_line_regexes: Sequence[Pattern[str]] = (),
    source_health: "SourceHealthTracker | None" = None,
) -> list[Evidence]:
    results: list[Evidence] = []
    for path in paths:
        lines = read_text_lines_cached(path, source_health=source_health)
        if not lines:
            continue
        per_file = 0
        for idx, line, first_match in _iter_text_matches(
            lines, regexes=regexes, skip_line_regexes=skip_line_regexes,
        ):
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
