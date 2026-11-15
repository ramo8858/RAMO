"""Validation and deterministic ordering for per-rule check decisions."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

from ramo.constants import CONFIDENCE_ORDER
from ramo.models import CheckOutcome, CheckResult
from ramo.rules.registry import RULE_ORDER, RULES_BY_ID


CHECK_SOURCE_IDS: tuple[str, ...] = (
    "manifest",
    "network_security_config",
    "jadx_source",
    "apktool_tree",
    "resource_text",
    "native_binary",
    "native_strings",
)
_CHECK_SOURCE_SET = frozenset(CHECK_SOURCE_IDS)
_SOURCE_ORDER = {source_id: index for index, source_id in enumerate(CHECK_SOURCE_IDS)}
_RULE_ID_RE = re.compile(r"V[2-8]-[A-Z0-9]+(?:-[A-Z0-9]+)*\Z")
_REASON_CODE_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
_MAX_COVERAGE_NOTES = 20
_MAX_COVERAGE_NOTE_LENGTH = 400


def _validate_sources(field_name: str, sources: object) -> tuple[str, ...]:
    if not isinstance(sources, tuple):
        raise ValueError(f"{field_name} must be an immutable tuple")
    if any(not isinstance(source_id, str) or source_id not in _CHECK_SOURCE_SET for source_id in sources):
        raise ValueError(f"{field_name} contains an unsupported symbolic source identifier")
    if len(set(sources)) != len(sources):
        raise ValueError(f"{field_name} contains duplicate source identifiers")
    expected = tuple(sorted(sources, key=_SOURCE_ORDER.__getitem__))
    if sources != expected:
        raise ValueError(f"{field_name} must follow canonical source order")
    return sources


def validate_check_result(result: CheckResult) -> CheckResult:
    """Reject a check decision that cannot satisfy the 5A.1 invariants."""
    if not isinstance(result, CheckResult):
        raise TypeError("check result must be a CheckResult")
    if (
        not isinstance(result.rule_id, str)
        or not result.rule_id
        or result.rule_id != result.rule_id.strip()
        or _RULE_ID_RE.fullmatch(result.rule_id) is None
        or result.rule_id not in RULES_BY_ID
    ):
        raise ValueError("rule_id must be a normalized registered rule identifier")
    if not isinstance(result.outcome, CheckOutcome):
        raise ValueError("outcome must be a CheckOutcome")
    if not isinstance(result.confidence, str) or result.confidence not in CONFIDENCE_ORDER:
        raise ValueError("confidence must use the supported High/Medium/Low vocabulary")
    if (
        not isinstance(result.reason_code, str)
        or len(result.reason_code) > 96
        or _REASON_CODE_RE.fullmatch(result.reason_code) is None
    ):
        raise ValueError("reason_code must be a non-empty deterministic kebab-case code")

    required = _validate_sources("required_sources", result.required_sources)
    available = _validate_sources("available_sources", result.available_sources)
    if not isinstance(result.coverage_notes, tuple):
        raise ValueError("coverage_notes must be an immutable tuple")
    if len(result.coverage_notes) > _MAX_COVERAGE_NOTES:
        raise ValueError("coverage_notes exceeds the bounded note count")
    for note in result.coverage_notes:
        if not isinstance(note, str) or not note.strip() or len(note) > _MAX_COVERAGE_NOTE_LENGTH:
            raise ValueError("coverage_notes must contain bounded non-empty strings")
    if isinstance(result.finding_count, bool) or not isinstance(result.finding_count, int) or result.finding_count < 0:
        raise ValueError("finding_count must be a non-negative integer")
    if isinstance(result.note_count, bool) or not isinstance(result.note_count, int) or result.note_count < 0:
        raise ValueError("note_count must be a non-negative integer")

    if result.outcome is CheckOutcome.PASS:
        if not required:
            raise ValueError("PASS requires explicit required_sources")
        if not set(required).issubset(available):
            raise ValueError("PASS requires every required source to be available")
        if result.finding_count or result.note_count:
            raise ValueError("PASS cannot be linked to findings or RuleNotes")
    elif result.outcome in {CheckOutcome.FAIL, CheckOutcome.REVIEW}:
        if result.finding_count + result.note_count < 1:
            raise ValueError(
                f"{result.outcome.value} requires finding linkage or RuleNote linkage"
            )
    elif result.finding_count or result.note_count:
        raise ValueError(
            f"{result.outcome.value} cannot be linked to findings or RuleNotes"
        )
    return result


def ordered_check_results(results: Iterable[CheckResult]) -> list[CheckResult]:
    """Return a new list in canonical registry order without mutating callers."""
    return sorted(results, key=lambda result: (RULE_ORDER.get(result.rule_id, len(RULE_ORDER)), result.rule_id))


def check_execution_summary(results: list[CheckResult]) -> dict:
    counts = Counter(result.outcome for result in results)
    source_limited = sum(result.reason_code in (
        "required-source-error", "required-source-unavailable", "required-source-incomplete",
    ) for result in results)
    return {
        "registered": len(RULES_BY_ID),
        "reported": len(results),
        "evaluated": len(results) - source_limited - counts[CheckOutcome.NOT_APPLICABLE],
        "source_limited": source_limited,
        "outcomes": {outcome.value: counts[outcome] for outcome in CheckOutcome},
    }


def check_execution_line(results: list[CheckResult]) -> str:
    summary = check_execution_summary(results)
    outcomes = ", ".join(f"{key}={count}" for key, count in summary["outcomes"].items())
    return (f"Checks: {summary['reported']}/{summary['registered']} reported, "
            f"{summary['evaluated']} evaluated, {summary['source_limited']} source-limited | {outcomes}")
