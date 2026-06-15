"""
Storage and privacy detectors (V2).

Moved from RAMO_V5.py:
  - find_sensitive_logging_hits
  - find_sensitive_clipboard_hits
  - find_plaintext_shared_prefs_hits
  - find_external_storage_sensitive_hits
"""

from __future__ import annotations

import re
from typing import Sequence

from ramo.models import Evidence
from ramo.core.layout import path_source_type
from ramo.search.filters import (
    dedupe_evidences,
    is_probably_test_or_sample_path,
)
from ramo.search.text import (
    read_text_lines_cached,
    truncate_text,
)
from ramo.search.correlation import (
    block_text,
    iter_logical_blocks,
    window_for_line,
)


def find_sensitive_logging_hits(paths: Sequence[str]) -> list[Evidence]:
    log_api_re = re.compile(
        r"(?i)(?:\bLog\.(?:v|d|i|w|e|wtf)\s*\(|\bTimber\.(?:v|d|i|w|e|wtf)\s*\(|\blogger\.(?:trace|debug|info|warn|error)\s*\()"
    )
    sensitive_re = re.compile(r"(?i)(?:password|passwd|pwd|token|secret|authorization|bearer|jwt|session(?:id)?|refresh[_-]?token|otp|pin|cookie)")
    debug_guard_re = re.compile(r"(?i)(?:BuildConfig\.DEBUG|if\s*\(\s*DEBUG\b|if\s*\(\s*BuildConfig\.DEBUG\b)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if not log_api_re.search(block):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not log_api_re.search(line):
                    continue
                if debug_guard_re.search(line):
                    continue
                fragment = block_text(window_for_line(lines, offset, before=0, after=1))
                if not sensitive_re.search(fragment):
                    continue
                # Prefer sink-bound matching: the sensitive term must appear in the log arguments,
                # not just elsewhere in the method.
                if "," in fragment:
                    args_part = fragment.split(",", 1)[1]
                else:
                    args_part = fragment
                if not sensitive_re.search(args_part):
                    continue
                results.append(Evidence(path=path, line_no=offset, snippet=truncate_text(fragment), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_sensitive_clipboard_hits(paths: Sequence[str]) -> list[Evidence]:
    clipboard_re = re.compile(r"(?i)(?:ClipboardManager|setPrimaryClip\s*\(|ClipData\.newPlainText\s*\()")
    sensitive_re = re.compile(r"(?i)(?:password|passwd|pwd|token|secret|authorization|bearer|jwt|session(?:id)?|refresh[_-]?token|otp|pin|cookie)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if not clipboard_re.search(block):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not clipboard_re.search(line):
                    continue
                fragment = block_text(window_for_line(lines, offset, before=0, after=2))
                if not sensitive_re.search(fragment):
                    continue
                results.append(Evidence(path=path, line_no=offset, snippet=truncate_text(fragment), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_plaintext_shared_prefs_hits(paths: Sequence[str]) -> list[Evidence]:
    pref_api_re = re.compile(r"(?i)(?:getSharedPreferences\b|PreferenceManager\.getDefaultSharedPreferences|SharedPreferences(?:\.Editor)?)")
    put_re = re.compile(r"(?i)\bput(?:String|StringSet|Int|Long|Float|Boolean)\s*\(")
    commit_re = re.compile(r"(?i)\b(?:apply|commit)\s*\(")
    encrypted_re = re.compile(r"(?i)(?:EncryptedSharedPreferences|MasterKey|EncryptedFile|KeyStore|SecurePreferences|encrypted)")
    sensitive_re = re.compile(r"(?i)(?:password|passwd|pwd|token|secret|authorization|bearer|jwt|session(?:id)?|refresh[_-]?token|otp|pin|cookie)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if encrypted_re.search(block):
                continue
            if not pref_api_re.search(block):
                continue
            if not commit_re.search(block):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not put_re.search(line):
                    continue
                fragment = block_text(window_for_line(lines, offset, before=1, after=1))
                if not sensitive_re.search(fragment):
                    continue
                results.append(Evidence(path=path, line_no=offset, snippet=truncate_text(fragment), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_external_storage_sensitive_hits(paths: Sequence[str]) -> list[Evidence]:
    external_api_re = re.compile(
        r"(?i)(?:\bgetExternalFilesDir\b|\bgetExternalFilesDirs\b|Environment\.getExternalStorage(?:Directory|PublicDirectory)|MediaStore\.(?:Downloads|Files|Images|Video|Audio))"
    )
    write_re = re.compile(r"(?i)(?:FileOutputStream|BufferedWriter|OutputStreamWriter|openOutputStream\s*\(|writeText\s*\()")
    encrypted_re = re.compile(r"(?i)(?:EncryptedFile|CipherOutputStream|SecureStorage|KeyStore)")
    sensitive_re = re.compile(r"(?i)(?:password|passwd|pwd|token|secret|authorization|bearer|jwt|session(?:id)?|refresh[_-]?token|otp|pin|cookie)")
    results: list[Evidence] = []
    for path in paths:
        if is_probably_test_or_sample_path(path):
            continue
        lines = list(read_text_lines_cached(path))
        if not lines:
            continue
        for start, _, block_lines in iter_logical_blocks(path):
            block = block_text(block_lines)
            if encrypted_re.search(block):
                continue
            if not external_api_re.search(block) or not write_re.search(block):
                continue
            for offset, line in enumerate(block_lines, start=start):
                if not write_re.search(line):
                    continue
                fragment = block_text(window_for_line(lines, offset, before=3, after=1))
                if not external_api_re.search(fragment):
                    continue
                if not sensitive_re.search(fragment):
                    continue
                results.append(Evidence(path=path, line_no=offset, snippet=truncate_text(fragment), source_type=path_source_type(path)))
    return dedupe_evidences(results)
