"""Scan-local source-health validation, aggregation, and query helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from ramo.core.check_results import CHECK_SOURCE_IDS
from ramo.models import ReportModel, SourceResult, SourceState


_SOURCE_ID_SET = frozenset(CHECK_SOURCE_IDS)
_SOURCE_ORDER = {source_id: index for index, source_id in enumerate(CHECK_SOURCE_IDS)}
_REASON_CODE_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
_MAX_REASON_CODES = 20
_MAX_COVERAGE_NOTES = 20
_MAX_COVERAGE_NOTE_LENGTH = 400


def _validate_reason_codes(reason_codes: object) -> tuple[str, ...]:
    if not isinstance(reason_codes, tuple):
        raise ValueError("reason_codes must be an immutable tuple")
    if len(reason_codes) > _MAX_REASON_CODES:
        raise ValueError("reason_codes exceeds the bounded reason count")
    if len(set(reason_codes)) != len(reason_codes):
        raise ValueError("reason_codes contains duplicates")
    if tuple(sorted(reason_codes)) != reason_codes:
        raise ValueError("reason_codes must use deterministic lexical order")
    for reason_code in reason_codes:
        if not isinstance(reason_code, str) or _REASON_CODE_RE.fullmatch(reason_code) is None:
            raise ValueError("reason_codes must contain deterministic kebab-case codes")
    return reason_codes


def _validate_coverage_notes(coverage_notes: object) -> tuple[str, ...]:
    if not isinstance(coverage_notes, tuple):
        raise ValueError("coverage_notes must be an immutable tuple")
    if len(coverage_notes) > _MAX_COVERAGE_NOTES:
        raise ValueError("coverage_notes exceeds the bounded note count")
    if len(set(coverage_notes)) != len(coverage_notes):
        raise ValueError("coverage_notes contains duplicates")
    if tuple(sorted(coverage_notes)) != coverage_notes:
        raise ValueError("coverage_notes must use deterministic lexical order")
    for note in coverage_notes:
        if not isinstance(note, str) or not note.strip() or len(note) > _MAX_COVERAGE_NOTE_LENGTH:
            raise ValueError("coverage_notes must contain bounded non-empty strings")
    return coverage_notes


def validate_source_result(result: SourceResult) -> SourceResult:
    """Validate one immutable public source-health summary."""
    if not isinstance(result, SourceResult):
        raise TypeError("source result must be a SourceResult")
    if result.source_id not in _SOURCE_ID_SET:
        raise ValueError("source_id must be a supported symbolic source identifier")
    if not isinstance(result.state, SourceState):
        raise ValueError("state must be a SourceState")
    reasons = _validate_reason_codes(result.reason_codes)
    _validate_coverage_notes(result.coverage_notes)
    counters = (result.observed_items, result.failed_items, result.skipped_items)
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in counters):
        raise ValueError("source item counters must be non-negative integers")

    if result.state is SourceState.COMPLETE:
        if result.observed_items < 1 or result.failed_items or result.skipped_items:
            raise ValueError("COMPLETE requires observed items and no failed or skipped items")
        if reasons:
            raise ValueError("COMPLETE cannot contain degradation reason codes")
    else:
        if not reasons:
            raise ValueError(f"{result.state.value} requires a stable reason code")
        if result.state is SourceState.PARTIAL and not (result.failed_items or result.skipped_items):
            raise ValueError("PARTIAL requires a failed or skipped item")
        if result.state in {SourceState.MISSING, SourceState.ERROR} and result.failed_items < 1:
            raise ValueError(f"{result.state.value} requires a failed item")
        if result.state is SourceState.UNSUPPORTED and result.skipped_items < 1:
            raise ValueError("UNSUPPORTED requires a skipped item")
    return result


def ordered_source_results(results: list[SourceResult] | tuple[SourceResult, ...]) -> list[SourceResult]:
    return sorted(
        results,
        key=lambda result: (_SOURCE_ORDER.get(result.source_id, len(_SOURCE_ORDER)), result.source_id),
    )


@dataclass
class _SourceAccumulator:
    states: set[SourceState] = field(default_factory=set)
    observed_keys: set[str] = field(default_factory=set)
    failed_keys: set[str] = field(default_factory=set)
    skipped_keys: set[str] = field(default_factory=set)
    reason_codes: set[str] = field(default_factory=set)
    coverage_notes: set[str] = field(default_factory=set)


class SourceHealthTracker:
    """Aggregate source events for exactly one ReportModel/scan."""

    def __init__(self, report: ReportModel) -> None:
        self._report = report
        self._sources: dict[str, _SourceAccumulator] = {}
        existing_ids: set[str] = set()
        for result in ordered_source_results(report.source_results):
            validate_source_result(result)
            if result.source_id in existing_ids:
                raise ValueError(f"duplicate SourceResult for source {result.source_id}")
            existing_ids.add(result.source_id)
            accumulator = self._sources.setdefault(result.source_id, _SourceAccumulator())
            accumulator.states.add(result.state)
            accumulator.reason_codes.update(result.reason_codes)
            accumulator.coverage_notes.update(result.coverage_notes)
            accumulator.observed_keys.update(
                f"seed-observed-{index}" for index in range(result.observed_items)
            )
            accumulator.failed_keys.update(
                f"seed-failed-{index}" for index in range(result.failed_items)
            )
            accumulator.skipped_keys.update(
                f"seed-skipped-{index}" for index in range(result.skipped_items)
            )

    def record_item(
        self,
        source_id: str,
        state: SourceState,
        *,
        item_key: str,
        reason_codes: tuple[str, ...] = (),
        coverage_notes: tuple[str, ...] = (),
        observed: Optional[bool] = None,
        failed: Optional[bool] = None,
        skipped: Optional[bool] = None,
    ) -> SourceResult:
        """Record one item event; item_key remains internal and may be a path."""
        if source_id not in _SOURCE_ID_SET:
            raise ValueError("source_id must be a supported symbolic source identifier")
        if not isinstance(state, SourceState):
            raise ValueError("state must be a SourceState")
        if not isinstance(item_key, str) or not item_key:
            raise ValueError("item_key must be a non-empty internal identifier")
        if not isinstance(reason_codes, tuple):
            raise ValueError("reason_codes must be an immutable tuple")
        if not isinstance(coverage_notes, tuple):
            raise ValueError("coverage_notes must be an immutable tuple")
        normalized_reasons = tuple(sorted(set(reason_codes)))
        normalized_notes = tuple(sorted(set(coverage_notes)))
        _validate_reason_codes(normalized_reasons)
        _validate_coverage_notes(normalized_notes)
        if state is SourceState.COMPLETE and normalized_reasons:
            raise ValueError("COMPLETE cannot contain degradation reason codes")
        if state is not SourceState.COMPLETE and not normalized_reasons:
            raise ValueError(f"{state.value} requires a stable reason code")

        if observed is None:
            observed = state in {SourceState.COMPLETE, SourceState.PARTIAL}
        if failed is None:
            failed = state in {SourceState.PARTIAL, SourceState.MISSING, SourceState.ERROR}
        if skipped is None:
            skipped = state is SourceState.UNSUPPORTED
        if any(not isinstance(flag, bool) for flag in (observed, failed, skipped)):
            raise ValueError("source item flags must be booleans")
        if state is SourceState.COMPLETE and (not observed or failed or skipped):
            raise ValueError("COMPLETE requires an observed item without degradation")
        if state is SourceState.PARTIAL and not (failed or skipped):
            raise ValueError("PARTIAL requires a failed or skipped item")
        if state in {SourceState.MISSING, SourceState.ERROR} and not failed:
            raise ValueError(f"{state.value} requires a failed item")
        if state is SourceState.UNSUPPORTED and not skipped:
            raise ValueError("UNSUPPORTED requires a skipped item")

        accumulator = self._sources.setdefault(source_id, _SourceAccumulator())
        accumulator.states.add(state)
        accumulator.reason_codes.update(normalized_reasons)
        accumulator.coverage_notes.update(normalized_notes)
        if observed:
            accumulator.observed_keys.add(item_key)
        if failed:
            accumulator.failed_keys.add(item_key)
        if skipped:
            accumulator.skipped_keys.add(item_key)
        self._sync_report()
        result = self.result(source_id)
        if result is None:  # pragma: no cover - record_item always creates it.
            raise RuntimeError("source result was not recorded")
        return result

    def result(self, source_id: str) -> Optional[SourceResult]:
        return next(
            (result for result in self._report.source_results if result.source_id == source_id),
            None,
        )

    def source_state(self, source_id: str) -> Optional[SourceState]:
        result = self.result(source_id)
        return result.state if result is not None else None

    def required_sources_complete(self, *source_ids: str) -> bool:
        if not source_ids:
            return False
        if any(source_id not in _SOURCE_ID_SET for source_id in source_ids):
            raise ValueError("required source is not a supported symbolic identifier")
        return all(self.source_state(source_id) is SourceState.COMPLETE for source_id in source_ids)

    def _sync_report(self) -> None:
        results = [
            self._build_result(source_id, accumulator)
            for source_id, accumulator in self._sources.items()
        ]
        self._report.source_results[:] = ordered_source_results(results)
        if any(result.state is not SourceState.COMPLETE for result in results):
            self._report.partial_scan = True

    @staticmethod
    def _build_result(source_id: str, accumulator: _SourceAccumulator) -> SourceResult:
        has_observed = bool(accumulator.observed_keys)
        degraded_states = accumulator.states - {SourceState.COMPLETE}
        if has_observed and degraded_states:
            state = SourceState.PARTIAL
        elif has_observed:
            state = SourceState.COMPLETE
        elif SourceState.ERROR in degraded_states:
            state = SourceState.ERROR
        elif SourceState.MISSING in degraded_states:
            state = SourceState.MISSING
        elif SourceState.UNSUPPORTED in degraded_states:
            state = SourceState.UNSUPPORTED
        elif SourceState.PARTIAL in degraded_states:
            state = SourceState.PARTIAL
        else:
            state = SourceState.COMPLETE

        reason_codes = tuple(sorted(accumulator.reason_codes)) if state is not SourceState.COMPLETE else ()
        result = SourceResult(
            source_id=source_id,
            state=state,
            reason_codes=reason_codes,
            observed_items=len(accumulator.observed_keys),
            failed_items=len(accumulator.failed_keys),
            skipped_items=len(accumulator.skipped_keys),
            coverage_notes=tuple(sorted(accumulator.coverage_notes)),
        )
        return validate_source_result(result)
