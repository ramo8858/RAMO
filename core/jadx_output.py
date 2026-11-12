"""Inspect a quiescent JADX tree without publishing filenames or source text."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
from collections import Counter
from dataclasses import InitVar, dataclass
from pathlib import Path

from ramo.core.dex_class_inventory import JadxAssessmentError, PathClaims, is_portable_path, normalized_path
from ramo.core.ingestion import _meaningful_identity_matches, _modification_metadata_matches, _snapshot_open_flags
from ramo.core.java_evidence import _AcceptedFile, _AcceptedLedger
from ramo.core.resource_limits import MIB, _is_link_like


MAX_JAVA_FILE_BYTES = 4 * MIB
_JAVA_SPACE = r"[ \t\f\r\n]"
_IDENT_CHAR = r"""[^ \t\f\r\n.{}()<>,;\[\]=:'"/\\@!?+*%&|^~`-]"""
_IDENT = rf"{_IDENT_CHAR}+"
_PACKAGE = re.compile(
    rf"(?<!{_IDENT_CHAR})package{_JAVA_SPACE}+({_IDENT}(?:{_JAVA_SPACE}*\.{_JAVA_SPACE}*{_IDENT})*){_JAVA_SPACE}*;"
)
_TYPE_OR_BRACE = re.compile(
    rf"(?<!{_IDENT_CHAR})(?<!\.)(?:class|interface|enum|record){_JAVA_SPACE}+({_IDENT})|[{{}}]"
)
_NON_CODE_START = re.compile(r"""//|/\*|""" + '"""' + r"""|["']""")
_LINE_END = re.compile(r"[\r\n]")
_QUOTE_OR_ESCAPE = {
    '"': re.compile(r'["\\\r\n]'),
    "'": re.compile(r"['\\\r\n]"),
    '"""': re.compile(r'"""|\\'),
}
_COMMENT_WARNING = re.compile(r"\bJADX\s+WARN(?:ING)?\b", re.IGNORECASE)
_COMMENT_ERROR = re.compile(r"\bJADX\s+ERROR\b|\bMethod not decompiled\b", re.IGNORECASE)
_FAILED_METHOD = re.compile(r'\bthrow\s+new\s+UnsupportedOperationException\("Method not decompiled:')
_UNICODE_ESCAPE = re.compile(r"\\u+([0-9a-fA-F]{4})")


@dataclass
class JavaBudget:
    remaining_files: int
    remaining_bytes: int

    def reserve(self, size: int) -> None:
        if (
            size > MAX_JAVA_FILE_BYTES
            or self.remaining_files <= 0
            or size > self.remaining_bytes
        ):
            raise JadxAssessmentError("java-output-budget")
        self.remaining_files -= 1
        self.remaining_bytes -= size


@dataclass(frozen=True)
class JavaOutput:
    files: int
    bytes: int
    expected_paths: int
    matching_declarations: int
    unmapped_declarations: int
    missing_paths: int
    unexpected_paths: int
    incomplete_files: int
    warning_files: int
    error_files: int
    actual_path_alias_groups: int
    declaration_alias_groups: int
    mismatched_declarations: int
    quarantined_java_files: int
    source_ambiguous_java_files: int
    accepted_java_files: int
    accepted_java_bytes: int
    excluded_java_files: int
    unaccepted_expected_paths: int
    _raw_fingerprint: InitVar[bytes]

    def __post_init__(self, _raw_fingerprint: bytes) -> None:
        # Keep raw repeatability evidence outside the serialized dataclass fields.
        object.__setattr__(self, "_fingerprint", _raw_fingerprint)

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self.__dict__ == other.__dict__

    def __hash__(self) -> int:
        return hash(tuple(self.__dict__.values()))

    def same_tree(self, other: JavaOutput) -> bool:
        """Compare observed paths and bytes across controlled executions."""
        return self._fingerprint == other._fingerprint


@dataclass(frozen=True)
class _JavaFile:
    parts: tuple[str, ...]
    declared: tuple[str, ...] | None
    size: int
    incomplete: bool
    warning: bool
    error: bool
    digest: bytes
    metadata: os.stat_result

    @property
    def mismatched(self) -> bool:
        return self.declared is not None and self.declared != self.parts


def _translate_unicode_escapes(text: str) -> tuple[str, bool]:
    """Translate Java Unicode escapes before masking comments and literals."""
    if "\\u" not in text:
        return text, False
    cursor = trailing_slashes = 0
    previous_escape = translated = False
    with io.StringIO() as result:
        while (slash := text.find("\\", cursor)) != -1:
            if slash > cursor:
                result.write(text[cursor:slash])
                trailing_slashes = 0
                previous_escape = False
            if (previous_escape or trailing_slashes % 2 == 0) and text.startswith("u", slash + 1):
                match = _UNICODE_ESCAPE.match(text, slash)
                if match is None:
                    raise JadxAssessmentError("java-output-identity-obscured")
                char = chr(int(match[1], 16))
                cursor = match.end()
                previous_escape = translated = True
            else:
                char = "\\"
                cursor = slash + 1
                previous_escape = False
            trailing_slashes = trailing_slashes + 1 if char == "\\" else 0
            result.write(char)
        result.write(text[cursor:])
        if not translated:
            return text, False
        units = result.getvalue().encode("utf-16-le", errors="surrogatepass")
        return units.decode("utf-16-le", errors="surrogatepass"), True


def _java_shape(raw: bytes) -> tuple[tuple[str, ...] | None, bool, bool, bool]:
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return None, True, False, False
    text, incomplete = _translate_unicode_escapes(text)
    warning = error = False

    cursor = 0
    with io.StringIO() as masked:
        while match := _NON_CODE_START.search(text, cursor):
            masked.write(text[cursor : match.start()])
            masked.write(" ")
            token = match[0]
            if token == "//":
                end = _LINE_END.search(text, match.end())
                cursor = end.start() if end else len(text)
            elif token == "/*":
                end_offset = text.find("*/", match.end())
                incomplete |= end_offset < 0
                cursor = len(text) if end_offset < 0 else end_offset + 2
            else:
                cursor, closed = _quoted_end(text, match.end(), token)
                incomplete |= not closed
            if token in ("//", "/*"):
                warning |= bool(_COMMENT_WARNING.search(text, match.end(), cursor))
                error |= bool(_COMMENT_ERROR.search(text, match.end(), cursor))
        masked.write(text[cursor:])
        code = masked.getvalue()
    error |= bool(_FAILED_METHOD.search(text))
    incomplete |= bool(
        not code.rstrip().endswith("}") or "\0" in code or '"' in code or "'" in code
    )
    packages = _PACKAGE.finditer(code)
    package = next(packages, None)
    if next(packages, None) is not None:
        raise JadxAssessmentError("java-ambiguous-declarations")
    parts = tuple(part.strip(" \t\f\r\n") for part in package[1].split(".")) if package else ()
    top_level = None
    depth = 0
    for match in _TYPE_OR_BRACE.finditer(code):
        token = match[0]
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            incomplete |= depth < 0
        elif depth == 0:
            if top_level is not None:
                raise JadxAssessmentError("java-ambiguous-declarations")
            top_level = (*parts, match[1] + ".java")
    incomplete |= depth != 0 or top_level is None
    return top_level, incomplete, warning, error


def _quoted_end(text: str, start: int, quote: str) -> tuple[int, bool]:
    pattern = _QUOTE_OR_ESCAPE[quote]
    while match := pattern.search(text, start):
        if match[0] == quote:
            return match.end(), True
        if match[0] != "\\":
            return match.end(), False
        if quote != '"""' and text[match.end() : match.end() + 1] in ("\r", "\n"):
            return match.end() + 1, False
        start = match.end() + 1
    return len(text), False


def _read_output(path: Path, expected: os.stat_result) -> bytes:
    flags = _snapshot_open_flags(writing=False) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb", closefd=False) as handle:
            opened = os.fstat(fd)
            if (
                not stat.S_ISREG(opened.st_mode) or _is_link_like(opened) or opened.st_nlink != 1
                or opened.st_size != expected.st_size or not _meaningful_identity_matches(expected, opened)
            ):
                raise JadxAssessmentError("java-output-identity-changed")
            data = handle.read(expected.st_size + 1)
            final = os.fstat(fd)
            if len(data) != expected.st_size or not _modification_metadata_matches(opened, final):
                raise JadxAssessmentError("java-output-identity-changed")
            return data
    finally:
        os.close(fd)


def inspect_java_output(
    sources: Path, targets: tuple[tuple[str, ...], ...], budget: JavaBudget, *, max_bytes: int,
    ledger: _AcceptedLedger | None = None,
) -> JavaOutput:
    """Inspect after the process-group check and whole-workspace safety audit."""
    observed: list[_JavaFile] = []
    paths = PathClaims(collect_aliases=True)
    declarations = PathClaims(collect_aliases=True)
    pending = [(sources, ())]
    size = 0
    while pending:
        directory, parent = pending.pop()
        metadata = directory.lstat()
        if _is_link_like(metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise JadxAssessmentError("java-output-directory-invalid")
        if ledger is not None and parent:
            ledger.directories[parent] = metadata
        with os.scandir(directory) as entries:
            has_entries = False
            for entry in entries:
                has_entries = True
                parts = (*parent, entry.name)
                # Windows DirEntry.stat can omit file identity and link count.
                info = Path(entry.path).lstat()
                if _is_link_like(info) or not is_portable_path(parts):
                    raise JadxAssessmentError("java-output-path-unsafe")
                if stat.S_ISDIR(info.st_mode):
                    paths.add(parts, directory=True)
                    pending.append((Path(entry.path), parts))
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not entry.name.endswith(".java"):
                    raise JadxAssessmentError("java-output-file-invalid")
                paths.add(parts)
                if size + info.st_size > max_bytes:
                    raise JadxAssessmentError("java-output-budget")
                budget.reserve(info.st_size)
                data = _read_output(Path(entry.path), info)
                declared, is_incomplete, warn, error = _java_shape(data)
                if declared is not None:
                    if not is_portable_path(declared):
                        raise JadxAssessmentError("java-output-declaration-invalid")
                    declarations.add(declared)
                size += len(data)
                observed.append(_JavaFile(
                    parts, declared, len(data), is_incomplete, warn, error, hashlib.sha256(data).digest(), info,
                ))
            if parent and not has_entries:
                raise JadxAssessmentError("java-output-unexpected-directory")

    return _assess_files(observed, set(targets), paths, declarations, size, ledger)


def _quarantine(
    files: list[_JavaFile], aliases: frozenset[tuple[str, ...]],
) -> set[int]:
    """Exclude entire alias prefixes and follow linked file/declaration identities."""
    endpoints = []
    linked_files: dict[tuple[str, ...], list[int]] = {}
    pending = []
    for index, file in enumerate(files):
        path = normalized_path(file.parts)
        declared = normalized_path(file.declared) if file.declared is not None else path
        keys = (path,) if path == declared else (path, declared)
        endpoints.append(keys)
        for key in keys:
            linked_files.setdefault(key, []).append(index)
        if file.mismatched or any(key[:depth] in aliases for key in keys for depth in range(1, len(key) + 1)):
            pending.append(index)

    quarantined = set(pending)
    while pending:
        for key in endpoints[pending.pop()]:
            for index in linked_files.pop(key, ()):
                if index not in quarantined:
                    quarantined.add(index)
                    pending.append(index)
    return quarantined


def _assess_files(
    files: list[_JavaFile], expected: set[tuple[str, ...]],
    paths: PathClaims, declarations: PathClaims, size: int,
    ledger: _AcceptedLedger | None,
) -> JavaOutput:
    quarantine = _quarantine(files, paths.alias_prefixes() | declarations.alias_prefixes())
    source_counts = Counter(normalized_path(parts) for parts in expected)
    accepted = accepted_bytes = matching = unmapped = source_ambiguous = 0
    for index, file in enumerate(files):
        if file.incomplete or file.declared != file.parts:
            continue
        if file.parts not in expected:
            unmapped += 1
            continue
        matching += 1
        if source_counts[normalized_path(file.parts)] != 1:
            source_ambiguous += 1
            continue
        if index not in quarantine and not (file.warning or file.error):
            accepted += 1
            accepted_bytes += file.size
            if ledger is not None:
                ledger.files.append(_AcceptedFile(file.parts, file.declared, file.metadata, file.digest))

    if ledger is not None:
        ledger.files.sort(key=lambda entry: entry.parts)

    observed_paths = {file.parts for file in files}
    digest = hashlib.sha256()
    for file in sorted(files, key=lambda item: item.parts):
        digest.update("/".join(file.parts).encode("utf-8") + b"\0" + file.digest)
    return JavaOutput(
        files=len(files), bytes=size, expected_paths=len(expected), matching_declarations=matching,
        unmapped_declarations=unmapped, missing_paths=len(expected - observed_paths),
        unexpected_paths=len(observed_paths - expected),
        incomplete_files=sum(file.incomplete for file in files),
        warning_files=sum(file.warning for file in files), error_files=sum(file.error for file in files),
        actual_path_alias_groups=paths.alias_groups().total,
        declaration_alias_groups=declarations.alias_groups().total,
        mismatched_declarations=sum(file.mismatched for file in files),
        quarantined_java_files=len(quarantine), source_ambiguous_java_files=source_ambiguous,
        accepted_java_files=accepted, accepted_java_bytes=accepted_bytes,
        excluded_java_files=len(files) - accepted, unaccepted_expected_paths=len(expected) - accepted,
        _raw_fingerprint=digest.digest(),
    )
