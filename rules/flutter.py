"""Private review of verified FL-1 metadata before production rule integration."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from ramo.models import CheckOutcome
from ramo.native.flutter import LIBAPP_BASENAME, _ANDROID_ELF_ABIS
from ramo.native.flutter_evidence import (
    FlutterBinaryEvidence,
    FlutterEvidenceBatch,
    FlutterEvidencePolicy,
    FlutterIndicator,
)
from ramo.native.models import DEFAULT_NATIVE_INVENTORY_POLICY, NativeArchiveIdentity


_LIMITS = FlutterEvidencePolicy()
# Severity and confidence describe the narrow observation, without inferring usage or ownership.
_CLASSIFICATIONS = {
    "https-url": ("Info", "Medium", "Observed", 9),
    "http-url": ("Low", "Low", "Risky", 8),
    "credential-marker": ("Low", "Low", "Risky", 7),
}


@dataclass(frozen=True)
class FlutterIndicatorLocation:
    identity: NativeArchiveIdentity
    abi: str
    indicator: FlutterIndicator


@dataclass(frozen=True)
class FlutterSecurityObservation:
    category: str
    severity: str
    confidence: str
    status: str
    locations: tuple[FlutterIndicatorLocation, ...]


@dataclass(frozen=True)
class FlutterSecurityReview:
    """Observations are grouped by category, without claiming literal equivalence."""

    coverage: Literal["observed", "partial", "unavailable", "absent"]
    outcome: CheckOutcome
    reason_codes: tuple[str, ...] = ()
    observations: tuple[FlutterSecurityObservation, ...] = ()


def _valid_binary(item: FlutterBinaryEvidence) -> bool:
    if type(item.identity) is not NativeArchiveIdentity or type(item.abi) is not str:
        return False
    if item.identity.logical_path != f"lib/{item.abi}/{LIBAPP_BASENAME}":
        return False
    if (
        type(item.indicators) is not tuple or len(item.indicators) > _LIMITS.max_file_indicators
        or type(item.reason_codes) is not tuple
        or any(type(count) is not int or count < 0 for count in (
            item.ranges_eligible, item.ranges_fully_inspected, item.oversized_text_runs,
        ))
        or item.ranges_fully_inspected > item.ranges_eligible
        or item.bytes_read > min(item.identity.uncompressed_size, _LIMITS.max_file_bytes)
    ):
        return False
    if item.coverage == "unavailable":
        return not item.indicators and item.ranges_fully_inspected == item.oversized_text_runs == 0
    if (
        item.coverage not in ("observed", "partial") or item.abi not in _ANDROID_ELF_ABIS
        or not item.ranges_eligible or not item.bytes_read
    ):
        return False
    if item.coverage == "observed" and (
        item.reason_codes or item.oversized_text_runs or item.ranges_fully_inspected != item.ranges_eligible
    ):
        return False
    if item.coverage == "partial" and not item.reason_codes:
        return False

    previous_end = total_length = 0
    for indicator in item.indicators:
        if (
            type(indicator) is not FlutterIndicator or type(indicator.category) is not str
            or type(indicator.byte_offset) is not int or type(indicator.byte_length) is not int
            or indicator.byte_offset < previous_end
            or not 0 < indicator.byte_length <= _LIMITS.max_text_bytes
        ):
            return False
        previous_end = indicator.byte_offset + indicator.byte_length
        total_length += indicator.byte_length
        classification = _CLASSIFICATIONS.get(indicator.category)
        if previous_end > item.identity.uncompressed_size or (
            classification is not None and indicator.byte_length < classification[3]
        ):
            return False
    return total_length <= item.bytes_read


def review_flutter_indicators(batch: FlutterEvidenceBatch | None) -> FlutterSecurityReview:
    """Consume only the in-process FL-1 batch after materialization cleanup."""
    if batch is None:
        return FlutterSecurityReview("unavailable", CheckOutcome.UNKNOWN, ("flutter-evidence-unavailable",))
    invalid = FlutterSecurityReview("unavailable", CheckOutcome.UNKNOWN, ("flutter-evidence-invalid",))
    if (
        type(batch) is not FlutterEvidenceBatch or type(batch.binaries) is not tuple
        or type(batch.native_inventory_complete) is not bool
        or len(batch.binaries) > DEFAULT_NATIVE_INVENTORY_POLICY.max_retained_entries
        or type(batch.bytes_read) is not int or not 0 <= batch.bytes_read <= _LIMITS.max_batch_bytes
        or any(type(item) is not FlutterBinaryEvidence or type(item.bytes_read) is not int or item.bytes_read < 0
               for item in batch.binaries)
        or sum(item.bytes_read for item in batch.binaries) != batch.bytes_read
        or sum(len(item.indicators) for item in batch.binaries if type(item.indicators) is tuple)
        > _LIMITS.max_batch_indicators
    ):
        return invalid

    groups: dict[str, list[FlutterIndicatorLocation]] = defaultdict(list)
    seen_ordinals: set[int] = set()
    seen_paths: set[str] = set()
    reasons: set[str] = set()
    usable = False
    for item in batch.binaries:
        if type(item.identity) is NativeArchiveIdentity:
            ordinal, path = item.identity.physical_index, item.identity.logical_path
            if ordinal in seen_ordinals or path in seen_paths:
                return invalid
            seen_ordinals.add(ordinal)
            seen_paths.add(path)
        if not _valid_binary(item):
            reasons.add("flutter-evidence-invalid")
            continue
        if item.coverage == "unavailable":
            continue
        usable |= not item.indicators
        for indicator in item.indicators:
            if indicator.category not in _CLASSIFICATIONS:
                reasons.add("flutter-indicator-unsupported")
                continue
            usable = True
            groups[indicator.category].append(FlutterIndicatorLocation(item.identity, item.abi, indicator))

    coverage = batch.coverage
    if reasons:
        coverage = "partial" if usable else "unavailable"
    if coverage in ("partial", "unavailable"):
        reasons.add(f"flutter-evidence-{coverage}")
    observations = []
    for category, locations in sorted(groups.items()):
        severity, confidence, status, _ = _CLASSIFICATIONS[category]
        observations.append(FlutterSecurityObservation(
            category, severity, confidence, status,
            tuple(sorted(locations, key=lambda row: (row.identity.physical_index, row.indicator.byte_offset))),
        ))
    outcome = CheckOutcome.REVIEW if any(item.status == "Risky" for item in observations) else CheckOutcome.UNKNOWN
    return FlutterSecurityReview(coverage, outcome, tuple(sorted(reasons)), tuple(observations))
