"""Public filesystem-path labels for RAMO output boundaries.

RAMO keeps physical paths in its live analysis models so parsers and search
helpers can open files.  This module creates a separate public representation
for logs and reports.  Path parsing is lexical and portable: Windows and POSIX
strings are handled consistently regardless of the host running the tests.
"""

from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass, replace
from typing import Optional

from ramo.models import ReportModel
from ramo.core.check_results import ordered_check_results
from ramo.core.source_health import ordered_source_results
from ramo.core.sensitive_redaction import SensitiveRedactor


PRIVATE_PATH_LABEL = "private-path"
_SAFE_PUBLIC_URI_RE = re.compile(
    r"\b(?:https?://|content://|android\.resource://)[^\s<>\"']+",
    flags=re.IGNORECASE,
)
_LOCAL_FILE_URI_RE = re.compile(
    r"\b(?:jar:)?file:(?://)?[^\s<>\"']+",
    flags=re.IGNORECASE,
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_WINDOWS_ABSOLUTE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-z]:[\\/][^\s<>\"'|]*|\\\\[^\s<>\"'|]+(?:\\[^\s<>\"'|]+)+)"
)
_FORWARD_UNC_RE = re.compile(r"(?<![:A-Za-z0-9])//[^\s<>\"']+/[^\s<>\"']+")
_ANDROID_ABSOLUTE_PATH_RE = re.compile(
    r"(?<![:A-Za-z0-9])/(?:data/(?:data|user(?:_de)?)/|sdcard/|storage/emulated/)[^\s<>\"']*"
)
_HOST_POSIX_RE = re.compile(
    r"(?<![:A-Za-z0-9])/(?:home|tmp|media|mnt|root|Users|private|opt|srv)(?:/[^\s<>\"']*)?"
)
_ANY_POSIX_ABSOLUTE_RE = re.compile(r"(?<![:A-Za-z0-9])/(?:[^\s<>\"']+/)*[^\s<>\"']+")


@dataclass(frozen=True)
class _LexicalPath:
    style: str
    anchor: str
    parts: tuple[str, ...]
    escaped: bool = False

    @property
    def absolute(self) -> bool:
        return self.style != "relative"


def _lexical_path(value: object) -> _LexicalPath:
    text = os.fspath(value) if isinstance(value, os.PathLike) else str(value or "")
    text = text.replace("\\", "/")

    if re.match(r"^[A-Za-z]:/", text):
        style = "windows"
        anchor = text[:2].casefold()
        remainder = text[3:]
    elif text.startswith("//"):
        style = "unc"
        anchor = "//"
        remainder = text[2:]
    elif text.startswith("/"):
        style = "posix"
        anchor = "/"
        remainder = text[1:]
    else:
        style = "relative"
        anchor = ""
        remainder = text

    parts: list[str] = []
    escaped = False
    for part in remainder.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            escaped = True
            continue
        parts.append(part)
    return _LexicalPath(style=style, anchor=anchor, parts=tuple(parts), escaped=escaped)


def _path_equal(left: _LexicalPath, right: _LexicalPath) -> bool:
    if left.style != right.style or left.anchor != right.anchor:
        return False
    if left.style in {"windows", "unc"}:
        return tuple(part.casefold() for part in left.parts) == tuple(
            part.casefold() for part in right.parts
        )
    return left.parts == right.parts


def _relative_to(path: _LexicalPath, root: _LexicalPath) -> Optional[tuple[str, ...]]:
    if path.style != root.style or path.anchor != root.anchor or root.escaped or path.escaped:
        return None
    if len(path.parts) < len(root.parts):
        return None
    candidate = path.parts[: len(root.parts)]
    if path.style in {"windows", "unc"}:
        matches = tuple(part.casefold() for part in candidate) == tuple(
            part.casefold() for part in root.parts
        )
    else:
        matches = candidate == root.parts
    return path.parts[len(root.parts) :] if matches else None


def portable_filename(value: object, fallback: str = "apk") -> str:
    """Return one safe final path component for either path syntax."""
    parsed = _lexical_path(value)
    if parsed.escaped or not parsed.parts:
        return fallback
    name = parsed.parts[-1].strip()
    if not name or name in {".", ".."} or "\x00" in name:
        return fallback
    return name


class PathPrivacy:
    """Map internal physical paths to deterministic public labels."""

    def __init__(
        self,
        *,
        apk_path: object = "",
        output_root: object = "",
        repository_root: object = "",
    ) -> None:
        self._apk_raw = str(apk_path or "")
        self._apk = _lexical_path(apk_path)
        self.apk_label = portable_filename(apk_path, "apk")
        self._output_root = _lexical_path(output_root) if output_root else None
        self._repository_root = _lexical_path(repository_root) if repository_root else None
        self._workspace_root: Optional[_LexicalPath] = None
        self._jadx_root: Optional[_LexicalPath] = None
        self._apktool_root: Optional[_LexicalPath] = None
        self._recovery_root: Optional[_LexicalPath] = None
        self._literal_mappings: list[tuple[str, str]] = []
        self._register_literal(apk_path, self.apk_label)
        self._register_literal(output_root, "reports")
        self._register_literal(repository_root, "repository-artifact")

    def bind_workspace(self, *, workspace_root: object, jadx_root: object, apktool_root: object) -> None:
        self._workspace_root = _lexical_path(workspace_root)
        self._jadx_root = _lexical_path(jadx_root)
        self._apktool_root = _lexical_path(apktool_root)
        self._register_literal(jadx_root, "jadx")
        self._register_literal(apktool_root, "apktool")
        self._register_literal(workspace_root, "workspace-artifact")

    def _register_literal(self, raw: object, label: str) -> None:
        text = str(raw or "")
        if not text:
            return
        variants = {text, text.replace("\\", "/"), text.replace("/", "\\")}
        for variant in variants:
            if variant:
                self._literal_mappings.append((variant, label))
        self._literal_mappings.sort(key=lambda item: len(item[0]), reverse=True)

    def bind_recovered_sources(self, root: object) -> None:
        self._recovery_root = _lexical_path(root)
        self._register_literal(root, "apk-member")

    def public_path(self, value: object) -> str:
        """Return a safe logical label, failing closed for unknown absolutes."""
        raw = str(value or "")
        if not raw:
            return ""
        if _SAFE_PUBLIC_URI_RE.fullmatch(raw):
            return raw
        parsed = _lexical_path(raw)
        if parsed.style == "relative" and _URI_SCHEME_RE.match(raw):
            return PRIVATE_PATH_LABEL
        if parsed.escaped:
            return PRIVATE_PATH_LABEL
        if _path_equal(parsed, self._apk):
            return self.apk_label

        trusted_roots = (
            (self._jadx_root, "jadx", True),
            (self._apktool_root, "apktool", True),
            (self._recovery_root, "apk-member", True),
            (self._output_root, "reports", True),
            (self._workspace_root, "workspace-artifact", False),
            (self._repository_root, "repository-artifact", False),
        )
        for root, label, retain_descendant in trusted_roots:
            if root is None:
                continue
            relative = _relative_to(parsed, root)
            if relative is None:
                continue
            if retain_descendant and relative:
                return "/".join((label, *relative))
            return label

        if parsed.absolute:
            return PRIVATE_PATH_LABEL
        if not parsed.parts:
            return ""
        return "/".join(parsed.parts)

    def sanitize_text(self, value: object, *, external: bool = False) -> str:
        """Remove registered physical roots from ordinary public text.

        URLs and APK evidence such as Android ``/data`` paths are intentionally
        not classified as host paths.  The broader POSIX pass is reserved for
        external-tool/error text where host diagnostics are expected.
        """
        text = str(value or "")

        protected_spans = sorted(
            [
                *(match.span() for match in _SAFE_PUBLIC_URI_RE.finditer(text)),
                *(match.span() for match in _ANDROID_ABSOLUTE_PATH_RE.finditer(text)),
            ]
        )
        merged_spans: list[tuple[int, int]] = []
        for start, end in protected_spans:
            if merged_spans and start < merged_spans[-1][1]:
                previous_start, previous_end = merged_spans[-1]
                merged_spans[-1] = (previous_start, max(previous_end, end))
            else:
                merged_spans.append((start, end))

        parts: list[str] = []
        cursor = 0
        for start, end in merged_spans:
            parts.append(self._sanitize_unprotected_text(text[cursor:start], external=external))
            parts.append(text[start:end])
            cursor = end
        parts.append(self._sanitize_unprotected_text(text[cursor:], external=external))
        return "".join(parts)

    def _sanitize_unprotected_text(self, text: str, *, external: bool) -> str:
        text = _LOCAL_FILE_URI_RE.sub(PRIVATE_PATH_LABEL, text)
        for raw, label in self._literal_mappings:
            text = text.replace(raw, label)
        text = _WINDOWS_ABSOLUTE_RE.sub(PRIVATE_PATH_LABEL, text)
        text = _FORWARD_UNC_RE.sub(PRIVATE_PATH_LABEL, text)
        posix_pattern = _ANY_POSIX_ABSOLUTE_RE if external else _HOST_POSIX_RE
        text = posix_pattern.sub(PRIVATE_PATH_LABEL, text)
        return text

    def public_command(self, command: list[str]) -> list[str]:
        public: list[str] = []
        for argument in command:
            parsed = _lexical_path(argument)
            if parsed.absolute:
                public.append(self.public_path(argument))
            else:
                public.append(self.sanitize_text(argument, external=True))
        return public


def safe_error_message(
    exc: BaseException,
    privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
) -> str:
    """Format an exception without exposing a physical path.

    Stable preflight reason codes remain visible.  Unexpected exceptions still
    propagate to this presentation boundary; only their path-bearing message is
    replaced, not the exception or control flow.
    """
    reason_code = ""
    result = getattr(exc, "result", None)
    if result is not None:
        reason_code = str(getattr(result, "reason_code", "") or "")

    message = str(exc) or exc.__class__.__name__
    if privacy is not None:
        message = privacy.sanitize_text(message, external=True)
    else:
        message = PathPrivacy().sanitize_text(message, external=True)
    message = (sensitive_redactor or SensitiveRedactor()).redact_text(message)

    probe = _SAFE_PUBLIC_URI_RE.sub("", message)
    probe = _ANDROID_ABSOLUTE_PATH_RE.sub("", probe)
    if (
        _WINDOWS_ABSOLUTE_RE.search(probe)
        or _FORWARD_UNC_RE.search(probe)
        or _ANY_POSIX_ABSOLUTE_RE.search(probe)
    ):
        code_text = f" [{reason_code}]" if reason_code else ""
        return f"{exc.__class__.__name__}{code_text}: operation failed at a private filesystem path."
    return message


def public_report_copy(
    report: ReportModel,
    privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
) -> ReportModel:
    """Return a public-safe deep copy without modifying live analysis state."""
    boundary = privacy or PathPrivacy(
        apk_path=report.apk_path,
        output_root=report.output_base,
    )
    redactor = sensitive_redactor or SensitiveRedactor()

    def public_text(value: object, *, external: bool) -> str:
        return redactor.redact_text(
            boundary.sanitize_text(value, external=external)
        )

    def redact_values(values: list[str], *, external: bool = False) -> list[str]:
        return [public_text(item, external=external) for item in values]

    def redact_nested(value: object) -> object:
        if isinstance(value, str):
            return redactor.redact_text(value)
        if isinstance(value, list):
            return [redact_nested(item) for item in value]
        if isinstance(value, tuple):
            return tuple(redact_nested(item) for item in value)
        if isinstance(value, dict):
            return {key: redact_nested(item) for key, item in value.items()}
        return value

    public = copy.deepcopy(report)
    public.apk_path = redactor.redact_text(boundary.public_path(report.apk_path))
    public.apk_name = redactor.redact_text(
        portable_filename(report.apk_name or report.apk_path, "apk")
    )
    public.output_base = redactor.redact_text(
        boundary.public_path(report.output_base)
    )
    public.manifest.path = redactor.redact_text(
        boundary.public_path(report.manifest.path)
    )
    public.manifest.application_label = public_text(
        report.manifest.application_label,
        external=False,
    )
    public.manifest.network_security_config = public_text(
        report.manifest.network_security_config,
        external=False,
    )
    public.manifest.permissions = redact_values(report.manifest.permissions)
    public.manifest.parse_error = public_text(report.manifest.parse_error, external=True)
    for public_component, internal_component in zip(
        public.manifest.components,
        report.manifest.components,
    ):
        public_component.name = public_text(internal_component.name, external=False)
        public_component.permission = public_text(
            internal_component.permission,
            external=False,
        )
        public_component.schemes = redact_values(internal_component.schemes)
        public_component.authorities = redact_values(internal_component.authorities)
        public_component.actions = redact_values(internal_component.actions)
        public_component.categories = redact_values(internal_component.categories)
        public_component.read_permission = public_text(
            internal_component.read_permission,
            external=False,
        )
        public_component.write_permission = public_text(
            internal_component.write_permission,
            external=False,
        )
    public.network_security.path = redactor.redact_text(
        boundary.public_path(report.network_security.path)
    )
    public.network_security.parse_error = public_text(
        report.network_security.parse_error,
        external=True,
    )
    public.network_security.trust_anchors = redact_values(
        report.network_security.trust_anchors
    )
    public.network_security.cleartext_domains = redact_values(
        report.network_security.cleartext_domains
    )
    public.network_security.user_certificate_domains = redact_values(
        report.network_security.user_certificate_domains
    )
    public.network_security.domain_configs = redact_nested(
        report.network_security.domain_configs
    )
    public.warnings = redact_values(report.warnings, external=True)
    public.notes = redact_values(report.notes, external=True)
    public.rule_notes = [
        replace(
            internal_note,
            message=public_text(internal_note.message, external=True),
        )
        for internal_note in report.rule_notes
    ]

    public.check_results = [
        replace(
            internal_result,
            reason_code=public_text(internal_result.reason_code, external=True),
            coverage_notes=tuple(
                public_text(note, external=True)
                for note in internal_result.coverage_notes
            ),
        )
        for internal_result in ordered_check_results(report.check_results)
    ]
    public.source_results = [
        replace(
            internal_result,
            reason_codes=tuple(
                public_text(reason_code, external=True)
                for reason_code in internal_result.reason_codes
            ),
            coverage_notes=tuple(
                public_text(note, external=True)
                for note in internal_result.coverage_notes
            ),
        )
        for internal_result in ordered_source_results(report.source_results)
    ]

    for public_tool, internal_tool in zip(public.tool_runs, report.tool_runs):
        public_tool.command = redactor.redact_argv(
            boundary.public_command(internal_tool.command)
        )
        public_tool.output_tail = [
            public_text(item, external=True)
            for item in internal_tool.output_tail
        ]
        public_tool.note = public_text(internal_tool.note, external=True)

    for public_finding, internal_finding in zip(public.findings, report.findings):
        public_finding.title = public_text(
            internal_finding.title,
            external=False,
        )
        public_finding.description = public_text(
            internal_finding.description,
            external=False,
        )
        public_finding.recommendation = public_text(
            internal_finding.recommendation,
            external=False,
        )
        public_finding.references = [
            public_text(item, external=False)
            for item in internal_finding.references
        ]
        public_finding.tags = redact_values(internal_finding.tags)
        public_finding.decision_reason = public_text(
            internal_finding.decision_reason,
            external=False,
        )
        for public_evidence, internal_evidence in zip(
            public_finding.evidences,
            internal_finding.evidences,
        ):
            public_evidence.path = redactor.redact_text(
                boundary.public_path(internal_evidence.path)
            )
            public_evidence.snippet = public_text(
                internal_evidence.snippet,
                external=False,
            )
    return public
