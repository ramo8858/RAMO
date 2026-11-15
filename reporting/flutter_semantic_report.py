"""Metadata-only projection shared by JSON, HTML and TXT Flutter reports."""

from __future__ import annotations

import json
from math import isfinite

from ramo.native.dart_semantic import contract
from ramo.native.dart_semantic.arm64 import CAPSTONE_VERSION
from ramo.native.dart_semantic.analysis import (
    MAX_PUBLIC_OBSERVATIONS, MAX_READ_BYTES, SUPPORTED_ABI, SUPPORTED_PROFILE, SemanticAnalysis, SemanticStatus,
)


_LIMITATIONS = [
    "candidate-runtime-profile", "partial-function-coverage", "sampled-normal-flow-only",
    "indirect-calls-unresolved", "object-pool-binding-unverified", "exception-flow-unmodeled",
    "dart-source-unavailable",
]
_RECOVERY = ("objects", "functions", "named_functions", "class_library_associations", "resolved_references",
             "partially_recovered_streams")


def _count(value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("Invalid semantic report counter.")
    return value


def _counts(data: dict[str, int], keys: tuple[str, ...]) -> dict:
    return {key: _count(data[key]) for key in keys if key in data}


def _projection(result: SemanticAnalysis) -> dict:
    observed = []
    total = _count(result.dispositions[contract.OBSERVATION]) if result.dispositions else None
    duration = result.duration_seconds
    if duration is not None and (type(duration) not in (float, int) or not isfinite(duration) or duration < 0):
        raise ValueError("Invalid semantic analysis duration.")
    if result.status is SemanticStatus.PARTIAL:
        observed = [{
            "rule_id": contract.RULE_ID,
            "status": contract.OBSERVATION,
            "severity": "informational",
            "confidence": "bounded-direct-call",
            "elf_file_offset": _count(location.elf_file_offset),
            "virtual_address": _count(location.virtual_address),
            "target_virtual_address": _count(location.target_virtual_address),
        } for location in result.observations[:MAX_PUBLIC_OBSERVATIONS]]
    return {
        "schema_version": 1,
        "status": result.status.value,
        "reason_code": result.reason_code,
        "coverage": "partial-normal-flow" if result.status is SemanticStatus.PARTIAL else "unavailable",
        "supported_profile": SUPPORTED_PROFILE,
        "supported_abi": SUPPORTED_ABI,
        "required_backend": f"capstone-{CAPSTONE_VERSION}",
        "physical_ordinal": _count(result.physical_ordinal) if result.physical_ordinal is not None else None,
        "duration_seconds": duration,
        "limitations": _LIMITATIONS.copy(),
        "budget": {
            "status": result.budget_status,
            "artifact_read_limit_bytes": MAX_READ_BYTES,
            "granted_read_bytes": _count(result.read_budget_bytes),
            "known_bytes_read": _count(result.bytes_read) if result.bytes_read is not None else None,
        },
        "function_recovery": _counts(result.recovery, _RECOVERY),
        "function_coverage": _counts(result.functions, contract.FUNCTION_COUNTS),
        "arm64_cfg": _counts(result.graph, contract.GRAPH_COUNTS),
        "call_targets": _counts(result.call_targets, contract.CALL_TARGETS),
        "detector": {
            "rule_id": contract.RULE_ID,
            "category": contract.RULE["category"],
            "call_dispositions": _counts(result.dispositions, contract.DISPOSITIONS),
            "observation_count": total,
            "observations_omitted": max(0, total - len(observed)) if total is not None else None,
            "limitations": list(contract.RULE["limitations"]),
            "guidance": contract.RULE["guidance"],
            "related_taxonomy": dict(contract.RULE["related_taxonomy"]),
            "observations": observed,
        },
    }


def build_semantic_report(result: SemanticAnalysis | None) -> dict:
    if result is None:
        result = SemanticAnalysis(SemanticStatus.DISABLED, "semantic-opt-in-required")
    try:
        projection = _projection(result)
        # Keep serialization failures in this optional section from reaching any renderer.
        json.dumps(projection, allow_nan=False)
        return projection
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return _projection(SemanticAnalysis(SemanticStatus.FAILED, "semantic-report-projection-failed"))


def semantic_report_lines(report: dict) -> list[str]:
    lines = [
        f"Dart AOT semantic analysis: {report['status']} ({report['reason_code']}) | {report['coverage']}",
        f"Supported profile: {report['supported_profile']} | ABI {report['supported_abi']}",
        f"Required semantic backend: {report['required_backend']}",
        "Semantic limitations: " + ", ".join(report["limitations"]),
    ]
    if report["physical_ordinal"] is not None:
        lines.append(f"Semantic artifact: ZIP ordinal {report['physical_ordinal']}")
    if report["duration_seconds"] is not None:
        lines.append(f"Semantic analysis duration: {report['duration_seconds']:.3f} s")
    budget = report["budget"]
    lines.append(
        f"Semantic budget: {budget['status']} | granted bytes {budget['granted_read_bytes']} | "
        f"artifact limit {budget['artifact_read_limit_bytes']} | "
        f"known bytes read {budget['known_bytes_read'] if budget['known_bytes_read'] is not None else 'unavailable'}"
    )
    for key, label in (("function_recovery", "Function recovery"), ("function_coverage", "Function coverage"),
                       ("arm64_cfg", "ARM64 and CFG"), ("call_targets", "Call targets")):
        if report[key]:
            lines.append(f"{label}: " + ", ".join(f"{name} {value}" for name, value in report[key].items()))

    detector = report["detector"]
    if detector["observation_count"] is None:
        return lines
    lines.extend([
        f"Semantic detector {detector['rule_id']} ({detector['category']}) | informational observations "
        f"{detector['observation_count']} | omitted {detector['observations_omitted']}",
        "Detector call dispositions: " + ", ".join(f"{key} {value}" for key, value in detector["call_dispositions"].items()),
        "Detector limitations: " + ", ".join(detector["limitations"]),
        "Related taxonomy: " + ", ".join(detector["related_taxonomy"].values()),
        detector["guidance"],
    ])
    for row in detector["observations"]:
        lines.append(f"  {row['rule_id']} | {row['status']} | {row['confidence']} | ELF offset {row['elf_file_offset']} | "
                     f"VA {row['virtual_address']} | target VA {row['target_virtual_address']}")
    return lines
