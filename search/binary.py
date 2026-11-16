"""
Binary file string extraction and binary search helpers.

Moved from RAMO_V5.py section:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Pattern, Sequence

from ramo.constants import BINARY_STRING_RE
from ramo.models import Evidence, SourceState
from ramo.search.filters import dedupe_evidences
from ramo.search.text import truncate_text

if TYPE_CHECKING:
    from ramo.core.source_health import SourceHealthTracker


@dataclass(frozen=True)
class _BinaryReadResult:
    strings: tuple[str, ...]
    state: SourceState
    reason_code: str = ""


@lru_cache(maxsize=2000)
def _extract_ascii_strings_result_cached(
    path: str,
    *,
    min_length: int = 4,
    max_size_mb: int = 20,
) -> _BinaryReadResult:
    file_path = Path(path)
    try:
        if file_path.stat().st_size > max_size_mb * 1024 * 1024:
            return _BinaryReadResult(
                strings=(),
                state=SourceState.PARTIAL,
                reason_code="source-item-size-skipped",
            )
        data = file_path.read_bytes()
    except OSError:
        return _BinaryReadResult(strings=(), state=SourceState.ERROR, reason_code="source-read-error")
    except Exception:
        return _BinaryReadResult(strings=(), state=SourceState.ERROR, reason_code="source-read-error")
    results: list[str] = []
    for match in BINARY_STRING_RE.finditer(data):
        blob = match.group(0)
        if len(blob) < min_length:
            continue
        try:
            results.append(blob.decode("ascii", errors="ignore"))
        except Exception:
            continue
    return _BinaryReadResult(strings=tuple(results), state=SourceState.COMPLETE)


def _record_binary_read(
    path: str,
    result: _BinaryReadResult,
    source_health: "SourceHealthTracker",
) -> None:
    if result.state is SourceState.COMPLETE:
        source_health.record_item("native_strings", SourceState.COMPLETE, item_key=path)
    elif result.reason_code == "source-item-size-skipped":
        source_health.record_item(
            "native_strings",
            SourceState.PARTIAL,
            item_key=path,
            reason_codes=(result.reason_code,),
            coverage_notes=("A native item exceeded the bounded string-inspection size limit.",),
            observed=False,
            failed=False,
            skipped=True,
        )
    else:
        source_health.record_item(
            "native_strings",
            SourceState.ERROR,
            item_key=path,
            reason_codes=(result.reason_code,),
            coverage_notes=("One or more native items could not be read reliably.",),
            observed=False,
            failed=True,
        )


def extract_ascii_strings_cached(
    path: str,
    *,
    min_length: int = 4,
    max_size_mb: int = 20,
    source_health: "SourceHealthTracker | None" = None,
) -> tuple[str, ...]:
    result = _extract_ascii_strings_result_cached(
        path,
        min_length=min_length,
        max_size_mb=max_size_mb,
    )
    if source_health is not None:
        _record_binary_read(path, result, source_health)
    return result.strings


def inspect_binary_sources(paths: Sequence[str], source_health: "SourceHealthTracker") -> None:
    """Record bounded printable-string coverage for current Native inputs."""
    for path in sorted(set(paths)):
        extract_ascii_strings_cached(path, source_health=source_health)


def binary_string_offsets(path: str, indexes: set[int]) -> dict[int, int]:
    """Translate legacy string indexes to original ELF byte offsets for selected evidence."""
    try:
        with Path(path).open("rb") as source:
            data = source.read((20 << 20) + 1)
    except OSError:
        return {}
    if not indexes or len(data) > 20 << 20:
        return {}
    last = max(indexes)
    offsets = {}
    for index, match in enumerate(BINARY_STRING_RE.finditer(data), start=1):
        if index in indexes:
            offsets[index] = match.start()
        if index >= last:
            break
    return offsets


def search_binary_strings(
    paths: Sequence[str],
    *,
    regexes: Sequence[Pattern[str]],
    max_per_file: int = 20,
    max_total: int = 200,
    capture_mode: str = "line",
    source_health: "SourceHealthTracker | None" = None,
    ignored_pattern: Pattern[str] | None = None,
) -> list[Evidence]:
    """Search printable strings, optionally masking spans before matching."""
    results: list[Evidence] = []
    for path in paths:
        strings = extract_ascii_strings_cached(path, source_health=source_health)
        if not strings:
            continue
        per_file = 0
        for idx, value in enumerate(strings, start=1):
            searchable = ignored_pattern.sub(" ", value) if ignored_pattern is not None else value
            first_match = None
            for regex in regexes:
                match = regex.search(searchable)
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
                snippet = value
            results.append(Evidence(path=path, line_no=idx, snippet=truncate_text(snippet), source_type="native"))
            per_file += 1
            if max_per_file and per_file >= max_per_file:
                break
            if max_total and len(results) >= max_total:
                return dedupe_evidences(results)
    return dedupe_evidences(results)
