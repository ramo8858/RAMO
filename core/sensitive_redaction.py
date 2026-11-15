"""Deterministic redaction of high-confidence secrets in public text.

This module is a presentation-boundary policy.  It must not be used to alter
source text before rules inspect it, and it deliberately avoids generic
entropy, Base64, hexadecimal, or length-based classification.
"""

from __future__ import annotations

import re
from collections.abc import Sequence


_SECRET_KEY_PATTERN = (
    r"(?:aws[_-]secret[_-]access[_-]key|aws[_-]access[_-]key[_-]id|"
    r"client[_-]?secret|"
    r"x-api-key|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
    r"refresh[_-]?token|bearer[_-]?token|token|password|passwd|pwd|secret)"
)
_KEY_PREFIX = (
    rf"(?P<prefix>(?<![A-Za-z0-9_])(?P<key_quote>[\"']?)"
    rf"(?P<key>{_SECRET_KEY_PATTERN})(?P=key_quote)"
    rf"(?![A-Za-z0-9_])\s*(?:=|:)\s*)"
)
_QUOTED_VALUE_PATTERN = (
    r"(?P<value_quote>[\"'])"
    r"(?P<value>(?:\\[^\r\n]|(?!(?P=value_quote))[^\r\n\\])*)"
    r"(?P=value_quote)"
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?P<label>(?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY)-----"
    r".*?"
    r"-----END (?P=label)-----",
    flags=re.IGNORECASE | re.DOTALL,
)
_PRIVATE_KEY_TAIL_RE = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----.*\Z",
    flags=re.IGNORECASE | re.DOTALL,
)
_HTTP_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+", flags=re.IGNORECASE)
_SENSITIVE_QUERY_RE = re.compile(
    rf"(?P<prefix>(?:^|[&;])(?P<key>{_SECRET_KEY_PATTERN})=)"
    r"(?P<value>[^&#;]*)",
    flags=re.IGNORECASE,
)
_AUTHORIZATION_RE = re.compile(
    r"(?P<prefix>\bAuthorization\s*[:=]\s*[\"']?\s*"
    r"(?P<scheme>Bearer|Basic)\s+)"
    r"(?P<value>[^\s\"'<>;,]+)",
    flags=re.IGNORECASE,
)
_STANDALONE_BEARER_RE = re.compile(
    r"(?P<prefix>\bBearer\s+)"
    r"(?P<value>(?!<redacted:token>)[A-Za-z0-9._~+/=:-]{8,})",
    flags=re.IGNORECASE,
)
_QUOTED_ASSIGNMENT_RE = re.compile(
    _KEY_PREFIX + _QUOTED_VALUE_PATTERN,
    flags=re.IGNORECASE,
)
_UNQUOTED_ASSIGNMENT_RE = re.compile(
    _KEY_PREFIX + r"(?P<value>[^\s\"'&,;}\]\)]+)",
    flags=re.IGNORECASE,
)
_QUOTED_CALL_RE = re.compile(
    (
        rf"(?P<prefix>(?<![A-Za-z0-9_])(?P<key>{_SECRET_KEY_PATTERN})"
        rf"(?![A-Za-z0-9_])\s*\(\s*)"
    )
    + _QUOTED_VALUE_PATTERN
    + r"(?P<suffix>\s*\))",
    flags=re.IGNORECASE,
)
_SECRET_LONG_OPTION_RE = re.compile(
    rf"^--(?P<key>{_SECRET_KEY_PATTERN})$",
    flags=re.IGNORECASE,
)

_STANDALONE_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\."
            r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
            r"(?![A-Za-z0-9_-])"
        ),
        "token",
    ),
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "token"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "api-key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "api-key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "credential"),
)


def _category_for_key(key: str) -> str:
    normalized = re.sub(r"[_-]", "", key).casefold()
    if normalized in {"password", "passwd", "pwd"}:
        return "password"
    if "token" in normalized:
        return "token"
    if normalized in {"apikey", "xapikey"}:
        return "api-key"
    if normalized == "awsaccesskeyid":
        return "credential"
    if "secret" in normalized:
        return "secret"
    return "credential"


def _placeholder(category: str) -> str:
    return f"<redacted:{category}>"


class SensitiveRedactor:
    """Redact explicit high-confidence secrets from a public text value."""

    def redact_text(self, text: str) -> str:
        value = str(text or "")
        if not value:
            return value

        value = _PRIVATE_KEY_BLOCK_RE.sub(self._redact_private_key, value)
        value = _PRIVATE_KEY_TAIL_RE.sub(self._redact_private_key, value)
        value = _AUTHORIZATION_RE.sub(self._redact_authorization, value)
        value = _STANDALONE_BEARER_RE.sub(
            lambda match: match.group("prefix") + _placeholder("token"),
            value,
        )
        value = _HTTP_URL_RE.sub(self._redact_http_url, value)
        value = _QUOTED_CALL_RE.sub(self._redact_quoted_call, value)
        value = _QUOTED_ASSIGNMENT_RE.sub(self._redact_quoted_assignment, value)
        value = _UNQUOTED_ASSIGNMENT_RE.sub(self._redact_unquoted_assignment, value)
        for pattern, category in _STANDALONE_TOKEN_PATTERNS:
            value = pattern.sub(_placeholder(category), value)
        return value

    def redact_argv(self, argv: Sequence[str]) -> list[str]:
        """Redact text and recognized long-option/value pairs in argv."""
        raw_arguments = [str(argument) for argument in argv]
        public_arguments = [
            self.redact_text(argument)
            for argument in raw_arguments
        ]

        index = 0
        while index < len(raw_arguments):
            option = _SECRET_LONG_OPTION_RE.fullmatch(raw_arguments[index])
            if option is None or index + 1 >= len(raw_arguments):
                index += 1
                continue
            next_argument = raw_arguments[index + 1]
            if next_argument.startswith("-") and next_argument != "-":
                index += 1
                continue
            public_arguments[index + 1] = _placeholder(
                _category_for_key(option.group("key"))
            )
            index += 2
        return public_arguments

    @staticmethod
    def _redact_private_key(match: re.Match[str]) -> str:
        del match
        return _placeholder("private-key")

    @staticmethod
    def _redact_authorization(match: re.Match[str]) -> str:
        scheme = match.group("scheme").casefold()
        category = "credential" if scheme == "basic" else "token"
        return match.group("prefix") + _placeholder(category)

    @staticmethod
    def _redact_quoted_assignment(match: re.Match[str]) -> str:
        if not match.group("value"):
            return match.group(0)
        quote = match.group("value_quote")
        return (
            match.group("prefix")
            + quote
            + _placeholder(_category_for_key(match.group("key")))
            + quote
        )

    @staticmethod
    def _redact_unquoted_assignment(match: re.Match[str]) -> str:
        if not match.group("value"):
            return match.group(0)
        return match.group("prefix") + _placeholder(
            _category_for_key(match.group("key"))
        )

    @staticmethod
    def _redact_quoted_call(match: re.Match[str]) -> str:
        if not match.group("value"):
            return match.group(0)
        quote = match.group("value_quote")
        return (
            match.group("prefix")
            + quote
            + _placeholder(_category_for_key(match.group("key")))
            + quote
            + match.group("suffix")
        )

    @staticmethod
    def _redact_http_url(match: re.Match[str]) -> str:
        url = match.group(0)
        scheme_end = url.find("://") + 3
        authority_end = len(url)
        for delimiter in "/?#":
            position = url.find(delimiter, scheme_end)
            if position >= 0:
                authority_end = min(authority_end, position)

        authority = url[scheme_end:authority_end]
        if "@" in authority:
            userinfo, host = authority.rsplit("@", 1)
            if ":" in userinfo:
                username, _secret = userinfo.split(":", 1)
                authority = (
                    username
                    + ":"
                    + _placeholder("credential")
                    + "@"
                    + host
                )
                url = url[:scheme_end] + authority + url[authority_end:]

        query_start = url.find("?", scheme_end)
        if query_start < 0:
            return url
        fragment_start = url.find("#", query_start + 1)
        if fragment_start < 0:
            query = url[query_start + 1 :]
            suffix = ""
        else:
            query = url[query_start + 1 : fragment_start]
            suffix = url[fragment_start:]

        def redact_query_value(query_match: re.Match[str]) -> str:
            if not query_match.group("value"):
                return query_match.group(0)
            return query_match.group("prefix") + _placeholder(
                _category_for_key(query_match.group("key"))
            )

        query = _SENSITIVE_QUERY_RE.sub(redact_query_value, query)
        return url[: query_start + 1] + query + suffix
