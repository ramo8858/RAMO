"""
Crypto and secret-related detectors.

Moved from RAMO_V5.py:
  - count_class_buckets, looks_like_real_secret_value, is_placeholder_secret_value
  - find_hardcoded_secret_hits, find_noncrypto_random_sensitive_hits
  - PLACEHOLDER_SECRET_VALUE_RE, CODE_LIKE_SECRET_EXTS
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from ramo.models import Evidence
from ramo.core.credential_patterns import (
    GENERIC_CREDENTIAL_NAME,
    GOOGLE_API_KEY,
    REVIEW_CREDENTIAL_PATTERNS,
    STRONG_CREDENTIALS,
)
from ramo.core.layout import path_source_type
from ramo.search.filters import (
    dedupe_evidences,
    is_probably_documentation_path,
    is_probably_test_or_sample_path,
    is_values_resource_path,
)
from ramo.search.text import (
    read_text_lines_cached,
    should_skip_line,
    truncate_text,
)
from ramo.search.binary import search_binary_strings
from ramo.search.correlation import (
    block_text,
    iter_logical_blocks,
    window_for_line,
)
from ramo.rules.detectors_shared import URL_FALSE_POSITIVE_RE
from ramo.rules.firebase_config import firebase_client_keys


PLACEHOLDER_SECRET_VALUE_RE = re.compile(
    r"(?i)^(?:example|sample|test|debug|dummy|changeme|replace(?:_?me)?|your[_-]?(?:api|token|key|secret)|api[_-]?key|secret|token|password|passwd|null|none|false|true|username|value|xxx+|000+)$"
)
CODE_LIKE_SECRET_EXTS = {".java", ".kt", ".smali", ".json", ".yml", ".yaml", ".properties", ".prop", ".cfg", ".conf", ".ini", ".toml"}
_CREDENTIAL_PATTERNS = tuple(pattern for pattern, _ in STRONG_CREDENTIALS) + REVIEW_CREDENTIAL_PATTERNS
_GOOGLE_KEY_FIELD = r"(?:api[_-]?key|current[_-]?key|x-api-key|firebase[_-]?api[_-]?key|google[_-]?api[_-]?key|google_crash_reporting_api_key)"
_GOOGLE_KEY_ASSIGNMENT = re.compile(
    rf"(?<![\w$-])(?P<q>[\"']?)(?P<field>(?i:{_GOOGLE_KEY_FIELD}))(?P=q)(?![\w$-])"
    rf"\s*[:=]\s*(?P<quote>[\"'])(?P<value>{GOOGLE_API_KEY.pattern})(?P=quote)"
)
_GOOGLE_KEY_XML = re.compile(
    rf"<string\b[^<>]*\sname=(?P<quote>[\"'])(?P<field>{_GOOGLE_KEY_FIELD})(?P=quote)"
    rf"[^<>]*>\s*(?P<value>{GOOGLE_API_KEY.pattern})\s*</string>"
)


def count_class_buckets(value: str) -> int:
    buckets = 0
    if re.search(r"[a-z]", value):
        buckets += 1
    if re.search(r"[A-Z]", value):
        buckets += 1
    if re.search(r"\d", value):
        buckets += 1
    if re.search(r"[^A-Za-z0-9]", value):
        buckets += 1
    return buckets


def is_placeholder_secret_value(value: str) -> bool:
    cleaned = value.strip().strip('"\'')
    if not cleaned:
        return True
    if PLACEHOLDER_SECRET_VALUE_RE.match(cleaned):
        return True
    if cleaned.lower().startswith(("http://", "https://")):
        return True
    if len(cleaned) < 8:
        return True
    return False


def looks_like_real_secret_value(value: str) -> bool:
    cleaned = value.strip().strip('"\'')
    if is_placeholder_secret_value(cleaned):
        return False
    if len(cleaned) < 16:
        return False
    if count_class_buckets(cleaned) < 2:
        return False
    if re.fullmatch(r"[A-Fa-f0-9]{16,}", cleaned):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=]{20,}", cleaned):
        return True
    if cleaned.count(".") == 2 and len(cleaned) >= 24:
        return True
    return len(set(cleaned)) >= 8


def find_hardcoded_secret_hits(
    text_paths: Sequence[str], native_paths: Sequence[str], *, package: str = "",
) -> list[Evidence]:
    generic_assignment_patterns = [
        re.compile(
            r'''(?ix)
            (?P<name>[A-Za-z0-9_.$-]*(?:api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?key|bearer|jwt|password|passwd|pwd|pin)[A-Za-z0-9_.$-]*)
            \s*[:=]\s*
            (?P<quote>["'])
            (?P<value>[^"'\n]{12,200})
            (?P=quote)
            '''
        ),
        re.compile(
            r'''(?ix)
            ["'](?P<name>api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?key|bearer|jwt|password|passwd|pin)["']
            \s*:\s*
            ["'](?P<value>[^"'\n]{12,200})["']
            '''
        ),
    ]
    results: list[Evidence] = []
    for path in text_paths:
        if is_probably_documentation_path(path) or is_probably_test_or_sample_path(path):
            continue
        artifact = Path(path)
        suffix = artifact.suffix.lower()
        lines = read_text_lines_cached(path)
        if not lines:
            continue
        public_google_keys: set[str] | None = None
        for idx, line in enumerate(lines, start=1):
            if should_skip_line(line, URL_FALSE_POSITIVE_RE):
                continue
            if re.search(r"(?i)(?:todo|fixme|example|sample|dummy|mock)", line):
                continue
            matched = False
            outside_google_keys = GOOGLE_API_KEY.sub(" ", line) if "AIza" in line else line
            for regex in _CREDENTIAL_PATTERNS:
                match = regex.search(outside_google_keys)
                if not match:
                    continue
                value = match.group(0).strip()
                if is_placeholder_secret_value(value):
                    continue
                results.append(Evidence(path=path, line_no=idx, snippet=truncate_text(value), source_type=path_source_type(path)))
                matched = True
                break
            if matched:
                continue
            if "AIza" in line and (suffix == ".xml" or suffix in CODE_LIKE_SECRET_EXTS):
                pattern = _GOOGLE_KEY_XML if suffix == ".xml" else _GOOGLE_KEY_ASSIGNMENT
                for match in pattern.finditer(line):
                    if public_google_keys is None:
                        public_google_keys = firebase_client_keys(artifact, package=package)
                    if match["value"] not in public_google_keys:
                        snippet = f'Google API key field ({match["field"]}, usage unverified): {match["value"]}'
                        results.append(Evidence(path, idx, snippet, path_source_type(path)))
                        matched = True
                        break
                if matched:
                    continue
            # Reduce false positives: generic assignments are allowed only in code-like or config-like files,
            # not in XML value resources or documentation-heavy files.
            if suffix not in CODE_LIKE_SECRET_EXTS or is_values_resource_path(path):
                continue
            for regex in generic_assignment_patterns:
                match = regex.search(line)
                if not match:
                    continue
                name = (match.groupdict().get("name") or "").strip()
                value = (match.groupdict().get("value") or "").strip()
                if not GENERIC_CREDENTIAL_NAME.search(name):
                    continue
                if GOOGLE_API_KEY.fullmatch(value) or is_placeholder_secret_value(value):
                    continue
                if not looks_like_real_secret_value(value):
                    continue
                results.append(Evidence(path=path, line_no=idx, snippet=truncate_text(f"{name}={value}"), source_type=path_source_type(path)))
                break
    native_hits = search_binary_strings(
        native_paths, regexes=_CREDENTIAL_PATTERNS, max_total=60, capture_mode="match",
        ignored_pattern=GOOGLE_API_KEY,
    )
    return dedupe_evidences(results + native_hits)


def find_noncrypto_random_sensitive_hits(paths: Sequence[str]) -> list[Evidence]:
    random_re = re.compile(r"(?i)(?:\bnew\s+Random\s*\(|\bMath\.random\s*\()")
    secure_random_re = re.compile(r"(?i)\bSecureRandom\b")
    sensitive_re = re.compile(r"(?i)(?:token|nonce|iv|salt|otp|challenge|sessionId|resetToken)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if secure_random_re.search(block):
                continue
            if not random_re.search(block):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not random_re.search(line):
                    continue
                fragment = block_text(window_for_line(lines, offset, before=0, after=2))
                if not sensitive_re.search(fragment):
                    continue
                results.append(Evidence(path=path, line_no=offset, snippet=truncate_text(fragment), source_type=path_source_type(path)))
    return dedupe_evidences(results)
