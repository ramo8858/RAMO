"""
Binary file string extraction and binary search helpers.

Moved from RAMO_V5.py section:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Pattern, Sequence

from ramo.constants import BINARY_STRING_RE
from ramo.models import Evidence
from ramo.search.filters import dedupe_evidences
from ramo.search.text import truncate_text


@lru_cache(maxsize=2000)
def extract_ascii_strings_cached(path: str, *, min_length: int = 4, max_size_mb: int = 20) -> tuple[str, ...]:
    file_path = Path(path)
    try:
        if file_path.stat().st_size > max_size_mb * 1024 * 1024:
            return tuple()
        data = file_path.read_bytes()
    except Exception:
        return tuple()
    results: list[str] = []
    for match in BINARY_STRING_RE.finditer(data):
        blob = match.group(0)
        if len(blob) < min_length:
            continue
        try:
            results.append(blob.decode("ascii", errors="ignore"))
        except Exception:
            continue
    return tuple(results)


def search_binary_strings(
    paths: Sequence[str],
    *,
    regexes: Sequence[Pattern[str]],
    max_per_file: int = 20,
    max_total: int = 200,
    capture_mode: str = "line",
) -> list[Evidence]:
    results: list[Evidence] = []
    for path in paths:
        strings = extract_ascii_strings_cached(path)
        if not strings:
            continue
        per_file = 0
        for idx, value in enumerate(strings, start=1):
            first_match = None
            for regex in regexes:
                match = regex.search(value)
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
