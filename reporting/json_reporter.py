"""
JSON serialization for RAMO reports.

This module converts the in-memory ReportModel into a plain Python dict so
scanner.py can write the JSON output next to the HTML/TXT reports.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Optional, TYPE_CHECKING

from ramo.core.path_privacy import PathPrivacy, public_report_copy
from ramo.core.check_results import check_execution_summary
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.models import ReportModel

if TYPE_CHECKING:
    from ramo.reporting.native_report import NativeReport


def report_to_dict(
    report: ReportModel,
    path_privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
    *,
    native_report: NativeReport | None = None,
) -> dict:
    """Serialize a public copy without exposing physical paths or secrets."""
    data = asdict(public_report_copy(report, path_privacy, sensitive_redactor))
    if report.check_results:
        data["check_summary"] = check_execution_summary(report.check_results)
    if data["source_recovery"] is None:
        del data["source_recovery"]
    for finding in data["findings"]:
        for evidence in finding["evidences"]:
            for optional in ("apk_entry_ordinal", "byte_offset"):
                if evidence[optional] is None:
                    del evidence[optional]
    if native_report is not None:
        data["native_analysis"] = native_report
    return data
