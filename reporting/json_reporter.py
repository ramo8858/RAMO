"""
JSON serialization for RAMO reports.

Moved from RAMO_V5.py.
"""

from __future__ import annotations

from dataclasses import asdict

from ramo.models import ReportModel


def report_to_dict(report: ReportModel) -> dict:
    return asdict(report)
