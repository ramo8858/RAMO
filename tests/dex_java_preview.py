"""Private WebView debugging preview for trusted synthetic DEX-3C2 fixtures."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from ramo.core.check_results import validate_check_result
from ramo.core.dex_jadx import DexJadxResult, JadxLimits, _HandoffResult, _evaluate_dex_jadx_with_evidence
from ramo.core.java_evidence import _EvidenceId
from ramo.core.rule_finalization import CONTRACTS_BY_RULE_ID
from ramo.models import CheckOutcome, CheckResult, SourceState
from ramo.rules.v6_platform import (
    _WEBVIEW_DEBUGGING_FINDING,
    _WEBVIEW_DEBUGGING_MAX_PER_FILE,
    _WEBVIEW_DEBUGGING_MAX_TOTAL,
    _WEBVIEW_DEBUGGING_PATTERNS,
)
from ramo.search.text import _iter_text_matches


_LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")


@dataclass(frozen=True)
class _JavaLocation:
    logical_id: str
    line_no: int


@dataclass(frozen=True)
class _PreviewFinding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    status: str
    evidence: tuple[_JavaLocation, ...]


@dataclass(frozen=True)
class _PreviewSource:
    """Scope-limited coverage can be partial without a failed or skipped file."""

    observed_items: int
    skipped_items: int
    source_id: str = "jadx_source"
    state: SourceState = SourceState.PARTIAL
    reason_codes: tuple[str, ...] = ("dex-java-preview-partial",)
    failed_items: int = 0
    coverage_notes: tuple[str, ...] = (
        "This preview inspects a bounded subset of recovered Java. App ownership is unverified.",
    )


@dataclass(frozen=True)
class _JavaPreview:
    source: _PreviewSource
    check: CheckResult
    finding: _PreviewFinding | None
    ownership_verified: bool = False


def _check_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise TimeoutError("dex-java-preview-timeout")


def _java_lines(raw: bytes, deadline: float) -> Iterator[str]:
    """Use splitlines boundaries without materializing an array of all lines."""
    text = raw.decode("utf-8")
    start = 0
    for number, separator in enumerate(_LINE_BREAK.finditer(text)):
        if number % 256 == 0:
            _check_time(deadline)
        yield text[start:separator.start()]
        start = separator.end()
    if start < len(text):
        yield text[start:]


def _matching_lines(raw: bytes, limit: int, deadline: float) -> Iterator[int]:
    matches = _iter_text_matches(_java_lines(raw, deadline), regexes=_WEBVIEW_DEBUGGING_PATTERNS)
    for line_no, _, _ in islice(matches, limit):
        yield line_no


def _preview_webview_debugging(
    snapshot: Path, *, trusted_offline_environment: bool = False, limits: JadxLimits = JadxLimits(),
) -> tuple[DexJadxResult, _HandoffResult, _JavaPreview | None]:
    """Inspect accepted synthetic Java and expose only committed, non-path evidence."""
    deadline = time.monotonic() + limits.batch_timeout_seconds
    staged: list[_JavaLocation] = []
    inspected = unsearched = 0

    def consume(items: Iterator[tuple[_EvidenceId, bytes]]) -> int:
        nonlocal inspected, unsearched
        start = len(staged)
        for identity, raw in items:
            _check_time(deadline)
            limit = min(_WEBVIEW_DEBUGGING_MAX_PER_FILE, _WEBVIEW_DEBUGGING_MAX_TOTAL - len(staged))
            if limit:
                inspected += 1
                logical_id = f"dex/{identity.dex_ordinal}/{identity.file_number:06d}.java"
                staged.extend(_JavaLocation(logical_id, line) for line in _matching_lines(raw, limit, deadline))
            else:
                unsearched += 1
            del raw
        _check_time(deadline)
        return len(staged) - start

    try:
        evaluation, handoff = _evaluate_dex_jadx_with_evidence(
            snapshot, consume, trusted_offline_environment=trusted_offline_environment, limits=limits,
        )
        if handoff.status != "committed":
            return evaluation, handoff, None

        source = _PreviewSource(observed_items=inspected, skipped_items=unsearched)
        contract = CONTRACTS_BY_RULE_ID[_WEBVIEW_DEBUGGING_FINDING["rule_id"]]
        finding = _PreviewFinding(**_WEBVIEW_DEBUGGING_FINDING, evidence=tuple(staged)) if staged else None
        check = validate_check_result(CheckResult(
            rule_id=contract.rule_id, outcome=contract.positive_outcome if finding else CheckOutcome.UNKNOWN,
            confidence=_WEBVIEW_DEBUGGING_FINDING["confidence"],
            reason_code="finding-present" if finding else "required-source-incomplete",
            required_sources=contract.required_sources, coverage_notes=("Required source jadx_source is PARTIAL.",),
            finding_count=int(finding is not None),
        ))
        return evaluation, handoff, _JavaPreview(source, check, finding)
    finally:
        staged.clear()
