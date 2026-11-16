"""Credential signatures shared by evidence classification and public redaction."""

from __future__ import annotations

import re


# Shape identifies a Google API key candidate. Its context is established separately.
GOOGLE_API_KEY = re.compile(r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])")
PRIVATE_KEY_LABEL = r"(?:(?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)"
GENERIC_CREDENTIAL_NAME = re.compile(
    r"\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?key|bearer|jwt|password|passwd|pwd|pin)\b",
    re.IGNORECASE,
)

STRONG_CREDENTIALS = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"), "token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"), "token"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9_])"), "api-key"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"), "secret"),
    (re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"), "token"),
)
AWS_ACCESS_KEY_ID = re.compile(r"AKIA[0-9A-Z]{16}")
PRIVATE_KEY_HEADER = re.compile(rf"-----BEGIN {PRIVATE_KEY_LABEL}-----")
REVIEW_CREDENTIAL_PATTERNS = (AWS_ACCESS_KEY_ID, PRIVATE_KEY_HEADER)


def has_strong_credential(text: str) -> bool:
    outside_google_keys = GOOGLE_API_KEY.sub(" ", text)
    return any(pattern.search(outside_google_keys) for pattern, _ in STRONG_CREDENTIALS)
