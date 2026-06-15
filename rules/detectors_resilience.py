"""
Resilience and obfuscation detectors (V8).

Moved from RAMO_V5.py:
  - analyze_obfuscation
"""

from __future__ import annotations

import re
import statistics
from typing import Optional, Sequence

from ramo.models import ObfuscationStats
from ramo.search.text import read_text_lines_cached


def analyze_obfuscation(paths: Sequence[str]) -> Optional[ObfuscationStats]:
    class_name_re = re.compile(
        r"^\s*(?:public\s+|protected\s+|private\s+|abstract\s+|final\s+|static\s+)*(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_$]*)",
        re.MULTILINE,
    )
    names: list[str] = []
    for path in paths:
        text = "\n".join(read_text_lines_cached(path))
        if not text:
            continue
        for match in class_name_re.finditer(text):
            name = match.group(1)
            if name in {"R", "BuildConfig", "Companion", "Manifest"}:
                continue
            names.append(name)
    if not names:
        return None
    lengths = [len(name) for name in names]
    short = [name for name in names if len(name) <= 2]
    return ObfuscationStats(
        class_count=len(names),
        short_name_ratio=(len(short) / len(names)) if names else 0.0,
        median_length=float(statistics.median(lengths)),
        average_length=float(sum(lengths) / len(lengths)),
        examples=sorted(short[:8]),
    )
