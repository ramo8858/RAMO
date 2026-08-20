"""
Shared detector utilities used across multiple detector modules.

Moved from RAMO_V5.py:
  - URL_FALSE_POSITIVE_RE (used by detectors_crypto and detectors_network)
  - line_number_from_offset (used by detectors_network)
  - line_at (used by detectors_network and detectors_platform)
"""

from __future__ import annotations

import re
from typing import Sequence


URL_FALSE_POSITIVE_RE = [
    re.compile(r"schemas\.android\.com", re.IGNORECASE),
    re.compile(r"www\.w3\.org", re.IGNORECASE),
    re.compile(r"w3\.org", re.IGNORECASE),
    re.compile(r"xmlpull\.org", re.IGNORECASE),
    re.compile(r"localhost", re.IGNORECASE),
    re.compile(r"127\.0\.0\.1"),
    re.compile(r"10\.0\.2\.2"),
    re.compile(r"example\.(?:com|org|net)", re.IGNORECASE),
]


def line_number_from_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def line_at(lines: Sequence[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""
