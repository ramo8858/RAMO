"""
Correlation helpers and logical block extraction.

Moved from RAMO_V5.py sections:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
  - collect_group_hits, collect_group_hits_binary, groups_within_window,
    correlate_group_hits, correlate_group_hits_binary
  - window_for_line
  block helpers originally added below window_for_line:
  - block_text, _brace_block_ranges, _smali_block_ranges,
    logical_block_ranges, iter_logical_blocks, nearest_evidence_for_group
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Optional, Pattern, Sequence

from ramo.core.layout import path_source_type
from ramo.models import Evidence
from ramo.search.binary import extract_ascii_strings_cached
from ramo.search.filters import dedupe_evidences
from ramo.search.text import read_text_lines_cached, should_skip_line, truncate_text


JAVA_KOTLIN_METHOD_START_RE = re.compile(
    r'''(?x)
    ^\s*
    (?!if\b|for\b|while\b|switch\b|catch\b|when\b|else\b|do\b|try\b)
    (?!class\b|interface\b|enum\b|object\b)
    (?:@[A-Za-z0-9_$.]+\s*)*
    (?:(?:public|private|protected|internal|static|final|synchronized|abstract|native|open|override|inline|suspend|external|operator|infix|tailrec|data)\s+)*
    (?:fun\s+)?
    [A-Za-z0-9_$.<>,?\[\]]+
    \s+
    [A-Za-z0-9_$<>]+\s*\([^;]*\)\s*(?:throws\s+[^\{]+)?\{\s*$
    '''
)
SMALI_METHOD_START_RE = re.compile(r"^\s*\.method\b")
SMALI_METHOD_END_RE = re.compile(r"^\s*\.end\s+method\b")


def collect_group_hits(
    paths: Sequence[str],
    group_patterns: dict[str, Sequence[Pattern[str]]],
    *,
    max_per_group_per_block: int = 8,
    skip_line_regexes: Sequence[Pattern[str]] = (),
) -> dict[str, list[dict[str, list[Evidence]]]]:
    out: dict[str, list[dict[str, list[Evidence]]]] = {}
    for path in paths:
        block_groups: list[dict[str, list[Evidence]]] = []
        for start, _, block_lines in iter_logical_blocks(path):
            groups: dict[str, list[Evidence]] = defaultdict(list)
            for offset, line in enumerate(block_lines, start=start):
                if should_skip_line(line, skip_line_regexes):
                    continue
                for group_name, regexes in group_patterns.items():
                    if any(regex.search(line) for regex in regexes):
                        if len(groups[group_name]) >= max_per_group_per_block:
                            continue
                        groups[group_name].append(
                            Evidence(
                                path=path,
                                line_no=offset,
                                snippet=truncate_text(line),
                                source_type=path_source_type(path),
                                group=group_name,
                            )
                        )
            if groups:
                block_groups.append({name: dedupe_evidences(items) for name, items in groups.items()})
        if block_groups:
            out[path] = block_groups
    return out


def collect_group_hits_binary(
    paths: Sequence[str],
    group_patterns: dict[str, Sequence[Pattern[str]]],
    *,
    max_per_group_per_file: int = 6,
) -> dict[str, dict[str, list[Evidence]]]:
    out: dict[str, dict[str, list[Evidence]]] = {}
    for path in paths:
        strings = extract_ascii_strings_cached(path)
        if not strings:
            continue
        file_groups: dict[str, list[Evidence]] = defaultdict(list)
        for idx, value in enumerate(strings, start=1):
            for group_name, regexes in group_patterns.items():
                if any(regex.search(value) for regex in regexes):
                    if len(file_groups[group_name]) >= max_per_group_per_file:
                        continue
                    file_groups[group_name].append(
                        Evidence(
                            path=path,
                            line_no=idx,
                            snippet=truncate_text(value),
                            source_type="native",
                            group=group_name,
                        )
                    )
        if file_groups:
            out[path] = {group: dedupe_evidences(items) for group, items in file_groups.items()}
    return out


def groups_within_window(
    group_hits: dict[str, list[Evidence]],
    required_groups: set[str],
    *,
    window: int = 20,
    forbidden_groups: Optional[set[str]] = None,
) -> tuple[bool, list[Evidence]]:
    if not required_groups.issubset(group_hits.keys()):
        return False, []
    forbidden_groups = forbidden_groups or set()

    # The previous implementation accepted any co-location inside the file window.
    # The replacement below is stricter: it finds the tightest span around one anchor
    # and only keeps the nearest evidence for each required group.
    required_items: list[Evidence] = []
    for group_name in required_groups:
        required_items.extend(group_hits.get(group_name, []))
    required_items = [ev for ev in required_items if ev.line_no is not None]
    if not required_items:
        return False, []

    best_score: Optional[tuple[int, int]] = None
    best_selected: list[Evidence] = []

    for anchor in required_items:
        anchor_line = anchor.line_no or 0
        selected: list[Evidence] = [anchor]
        min_line = anchor_line
        max_line = anchor_line
        valid = True
        for group_name in sorted(required_groups - {anchor.group}):
            nearest = nearest_evidence_for_group(group_hits.get(group_name, []), anchor_line=anchor_line, max_distance=window)
            if nearest is None:
                valid = False
                break
            selected.append(nearest)
            min_line = min(min_line, nearest.line_no or anchor_line)
            max_line = max(max_line, nearest.line_no or anchor_line)
        if not valid:
            continue
        if max_line - min_line > window:
            continue
        forbidden_present = False
        for forbidden_group in forbidden_groups:
            for ev in group_hits.get(forbidden_group, []):
                if ev.line_no is None:
                    continue
                if min_line <= ev.line_no <= max_line:
                    forbidden_present = True
                    break
            if forbidden_present:
                break
        if forbidden_present:
            continue
        score = (max_line - min_line, sum(abs((ev.line_no or anchor_line) - anchor_line) for ev in selected))
        if best_score is None or score < best_score:
            best_score = score
            best_selected = selected

    if not best_selected:
        return False, []
    return True, dedupe_evidences(best_selected)


def correlate_group_hits(
    paths: Sequence[str],
    group_patterns: dict[str, Sequence[Pattern[str]]],
    required_groups: set[str],
    *,
    window: int = 20,
    forbidden_groups: Optional[set[str]] = None,
    max_per_group_per_file: int = 12,
    skip_line_regexes: Sequence[Pattern[str]] = (),
) -> list[Evidence]:
    grouped = collect_group_hits(
        paths,
        group_patterns,
        max_per_group_per_block=min(max_per_group_per_file, 8),
        skip_line_regexes=skip_line_regexes,
    )
    results: list[Evidence] = []
    for block_groups in grouped.values():
        for groups in block_groups:
            ok, selected = groups_within_window(groups, required_groups, window=window, forbidden_groups=forbidden_groups)
            if ok:
                results.extend(selected)
    return dedupe_evidences(results)


def correlate_group_hits_binary(
    paths: Sequence[str],
    group_patterns: dict[str, Sequence[Pattern[str]]],
    required_groups: set[str],
    *,
    window: int = 20,
    forbidden_groups: Optional[set[str]] = None,
    max_per_group_per_file: int = 10,
) -> list[Evidence]:
    grouped = collect_group_hits_binary(paths, group_patterns, max_per_group_per_file=min(max_per_group_per_file, 6))
    results: list[Evidence] = []
    for groups in grouped.values():
        ok, selected = groups_within_window(groups, required_groups, window=min(window, 18), forbidden_groups=forbidden_groups)
        if ok:
            results.extend(selected)
    return dedupe_evidences(results)


def window_for_line(lines: Sequence[str], center: int, before: int = 6, after: int = 12) -> list[str]:
    start = max(0, center - before - 1)
    end = min(len(lines), center + after)
    return list(lines[start:end])


def block_text(block_lines: Sequence[str]) -> str:
    return "\n".join(block_lines)


def _brace_block_ranges(lines: Sequence[str]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    i = 0
    total = len(lines)
    while i < total:
        line = lines[i]
        if JAVA_KOTLIN_METHOD_START_RE.search(line):
            brace_depth = line.count("{") - line.count("}")
            start = i + 1
            j = i
            while j + 1 < total and brace_depth > 0:
                j += 1
                brace_depth += lines[j].count("{") - lines[j].count("}")
            end = max(start, j + 1)
            if end >= start:
                ranges.append((start, end))
            i = max(i + 1, j + 1)
            continue
        i += 1
    return ranges


def _smali_block_ranges(lines: Sequence[str]) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    start: Optional[int] = None
    for idx, line in enumerate(lines, start=1):
        if start is None and SMALI_METHOD_START_RE.search(line):
            start = idx
            continue
        if start is not None and SMALI_METHOD_END_RE.search(line):
            ranges.append((start, idx))
            start = None
    if start is not None:
        ranges.append((start, len(lines)))
    return ranges


def logical_block_ranges(path: str | Path, lines: Sequence[str]) -> list[tuple[int, int]]:
    source_type = path_source_type(path)
    if source_type == "smali":
        ranges = _smali_block_ranges(lines)
    elif source_type in {"java", "kotlin"}:
        ranges = _brace_block_ranges(lines)
    else:
        ranges = []
    if ranges:
        return ranges
    if not lines:
        return []
    # Conservative fallback: small fixed-size windows are less noisy than file-wide correlation.
    step = 28
    return [(start, min(len(lines), start + step - 1)) for start in range(1, len(lines) + 1, step)]


def iter_logical_blocks(path: str | Path) -> list[tuple[int, int, list[str]]]:
    lines = list(read_text_lines_cached(str(path)))
    blocks: list[tuple[int, int, list[str]]] = []
    for start, end in logical_block_ranges(path, lines):
        blocks.append((start, end, lines[start - 1:end]))
    return blocks


def nearest_evidence_for_group(
    evidences: Sequence[Evidence],
    *,
    anchor_line: int,
    max_distance: int,
) -> Optional[Evidence]:
    candidates = [ev for ev in evidences if ev.line_no is not None and abs(ev.line_no - anchor_line) <= max_distance]
    if not candidates:
        return None
    return min(candidates, key=lambda ev: (abs((ev.line_no or 0) - anchor_line), ev.line_no or 0))
