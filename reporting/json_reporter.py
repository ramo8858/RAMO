"""
JSON serialization for RAMO reports.

Moved from RAMO_V5.py.
"""

from __future__ import annotations

from dataclasses import asdict

from ramo.models import ReportModel


_FINDING_STANDARD_METADATA_COMPAT_FIELDS = (
    "masvs_groups",
    "masvs_controls",
    "maswe_refs",
    "mastg_tests",
    "cwe_refs",
    "mapping_strength",
    "automation_scope",
)


def report_to_dict(report: ReportModel) -> dict:
    data = asdict(report)
    # Stage 4E will intentionally expose these standard metadata fields in JSON.
    for finding in data.get("findings", []):
        for field_name in _FINDING_STANDARD_METADATA_COMPAT_FIELDS:
            finding.pop(field_name, None)
    return data
