"""Central resource policy and postcondition audit for generated workspaces."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


MIB = 1024 * 1024
GIB = 1024 * MIB

TOOL_OUTPUT_LIMIT = "tool-output-limit"
WORKSPACE_ENTRY_LIMIT = "workspace-entry-limit"
WORKSPACE_BYTE_LIMIT = "workspace-byte-limit"
WORKSPACE_FILE_SIZE_LIMIT = "workspace-file-size-limit"
WORKSPACE_SYMLINK = "workspace-symlink"
WORKSPACE_HARD_LINK = "workspace-hard-link"
WORKSPACE_SPECIAL_FILE = "workspace-special-file"
WORKSPACE_AUDIT_ERROR = "workspace-audit-error"

RESOURCE_LIMIT_REASON_CODES = frozenset(
    {
        TOOL_OUTPUT_LIMIT,
        WORKSPACE_ENTRY_LIMIT,
        WORKSPACE_BYTE_LIMIT,
        WORKSPACE_FILE_SIZE_LIMIT,
        WORKSPACE_SYMLINK,
        WORKSPACE_HARD_LINK,
        WORKSPACE_SPECIAL_FILE,
        WORKSPACE_AUDIT_ERROR,
    }
)


@dataclass(frozen=True)
class ResourceLimits:
    """Trusted, injectable limits for tool output and generated workspaces."""

    max_tool_output_bytes: int = 8 * MIB
    max_tool_output_tail_bytes: int = 64 * 1024
    max_workspace_entries: int = 250_000
    max_workspace_bytes: int = 8 * GIB
    max_single_workspace_file_bytes: int = 2 * GIB

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer.")


DEFAULT_RESOURCE_LIMITS = ResourceLimits()


@dataclass(frozen=True)
class ResourceLimitResult:
    reason_code: str
    message: str


class ResourceLimitError(RuntimeError):
    """Fail-closed resource boundary error with a stable public reason code."""

    def __init__(self, reason_code: str, message: str) -> None:
        self.result = ResourceLimitResult(reason_code=reason_code, message=message)
        super().__init__(f"{reason_code}: {message}")


@dataclass(frozen=True)
class WorkspaceUsage:
    """Observed contained entries and regular-file bytes for one audit."""

    entries: int
    total_file_bytes: int
    largest_file_bytes: int


def _audit_failure(reason_code: str, message: str) -> ResourceLimitError:
    return ResourceLimitError(reason_code, message)


def _is_link_like(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    file_attributes = getattr(metadata, "st_file_attributes", 0) or 0
    return stat.S_ISLNK(metadata.st_mode) or bool(file_attributes & reparse_flag)


def _open_directory(path: Path) -> Iterator[os.DirEntry[str]]:
    try:
        return os.scandir(path)
    except OSError as exc:
        raise _audit_failure(
            WORKSPACE_AUDIT_ERROR,
            "Workspace audit could not safely inspect generated output.",
        ) from exc


def audit_workspace(
    root: Path,
    limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    *,
    reject_hard_links: bool = False,
) -> WorkspaceUsage:
    """Audit generated output iteratively without following symbolic links.

    The trusted workspace root is not counted. Every contained directory and
    regular file is counted. Hard links are double-counted by default and
    rejected in strict audits. Traversal stops on the first failure.
    """

    workspace_root = Path(root)
    try:
        root_stat = os.stat(workspace_root, follow_symlinks=False)
    except OSError as exc:
        raise _audit_failure(
            WORKSPACE_AUDIT_ERROR,
            "Workspace audit could not safely inspect generated output.",
        ) from exc

    if _is_link_like(root_stat):
        raise _audit_failure(
            WORKSPACE_SYMLINK,
            "Generated workspace output contains a symbolic link.",
        )
    if not stat.S_ISDIR(root_stat.st_mode):
        raise _audit_failure(
            WORKSPACE_SPECIAL_FILE,
            "Generated workspace output contains an unsupported filesystem object.",
        )

    entries = 0
    total_file_bytes = 0
    largest_file_bytes = 0
    pending_directories = [workspace_root]

    while pending_directories:
        current_directory = pending_directories.pop()
        iterator = _open_directory(current_directory)
        try:
            while True:
                try:
                    entry = next(iterator)
                except StopIteration:
                    break
                except OSError as exc:
                    raise _audit_failure(
                        WORKSPACE_AUDIT_ERROR,
                        "Workspace audit could not safely inspect generated output.",
                    ) from exc

                entries += 1
                if entries > limits.max_workspace_entries:
                    raise _audit_failure(
                        WORKSPACE_ENTRY_LIMIT,
                        "Generated workspace output exceeds the entry-count limit.",
                    )

                try:
                    # Windows DirEntry.stat may omit the link count.
                    entry_stat = Path(entry.path).lstat() if reject_hard_links else entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise _audit_failure(
                        WORKSPACE_AUDIT_ERROR,
                        "Workspace audit could not safely inspect generated output.",
                    ) from exc

                mode = entry_stat.st_mode
                if _is_link_like(entry_stat):
                    raise _audit_failure(
                        WORKSPACE_SYMLINK,
                        "Generated workspace output contains a symbolic link.",
                    )
                if stat.S_ISDIR(mode):
                    pending_directories.append(Path(entry.path))
                    continue
                if not stat.S_ISREG(mode):
                    raise _audit_failure(
                        WORKSPACE_SPECIAL_FILE,
                        "Generated workspace output contains an unsupported filesystem object.",
                    )
                if reject_hard_links and entry_stat.st_nlink != 1:
                    raise _audit_failure(WORKSPACE_HARD_LINK, "Generated workspace output contains a hard link.")

                file_size = entry_stat.st_size
                if file_size < 0:
                    raise _audit_failure(
                        WORKSPACE_AUDIT_ERROR,
                        "Workspace audit encountered invalid filesystem metadata.",
                    )
                if file_size > limits.max_single_workspace_file_bytes:
                    raise _audit_failure(
                        WORKSPACE_FILE_SIZE_LIMIT,
                        "Generated workspace output contains a file above the size limit.",
                    )
                total_file_bytes += file_size
                if total_file_bytes > limits.max_workspace_bytes:
                    raise _audit_failure(
                        WORKSPACE_BYTE_LIMIT,
                        "Generated workspace output exceeds the total byte limit.",
                    )
                largest_file_bytes = max(largest_file_bytes, file_size)
        finally:
            iterator.close()  # type: ignore[attr-defined]

    return WorkspaceUsage(
        entries=entries,
        total_file_bytes=total_file_bytes,
        largest_file_bytes=largest_file_bytes,
    )
