"""Owned, isolated workspace lifecycle for one RAMO scan."""

from __future__ import annotations

import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_PROJECT_CONTAINER = _PROJECT_ROOT.parent
_WORKSPACE_PREFIX = "ramo-scan-"
_INPUT_CHILD = "input"
_JADX_CHILD = "jadx"
_APKTOOL_CHILD = "apktool"


@dataclass(frozen=True)
class ScanWorkspace:
    """Paths owned by one active scan and removed when its context exits."""

    root: Path
    input_dir: Path
    jadx_dir: Path
    apktool_dir: Path


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _create_owned_child(root: Path, child_name: str) -> Path:
    if not child_name or Path(child_name).name != child_name:
        raise ValueError("Scan workspace child names must be single path components.")
    child = (root / child_name).resolve(strict=False)
    if child.parent != root or not _is_within(child, root):
        raise RuntimeError("Generated scan workspace path escaped its owned root.")
    child.mkdir(exist_ok=False)
    return child


@contextmanager
def temporary_scan_workspace(
    *,
    parent: Optional[Path] = None,
) -> Iterator[ScanWorkspace]:
    """Yield an owned workspace and remove only that generated directory.

    With the production default, ``TemporaryDirectory`` selects the operating
    system temporary location. ``parent`` exists only to make placement
    deterministic in tests; RAMO still creates and owns a unique child beneath
    it and never removes the caller-owned parent itself.
    """

    resolved_parent: Optional[Path] = None
    if parent is not None:
        resolved_parent = Path(parent).expanduser().resolve(strict=True)
        if not resolved_parent.is_dir():
            raise NotADirectoryError("Scan workspace parent must be a directory.")

    with tempfile.TemporaryDirectory(
        prefix=_WORKSPACE_PREFIX,
        dir=str(resolved_parent) if resolved_parent is not None else None,
    ) as raw_root:
        root = Path(raw_root).resolve(strict=True)
        if resolved_parent is None:
            for disallowed_root in (
                Path.cwd().resolve(),
                _PROJECT_ROOT,
                _PROJECT_CONTAINER,
            ):
                if _is_within(root, disallowed_root):
                    raise RuntimeError(
                        "Default scan workspace resolved inside a project-visible path."
                    )

        input_dir = _create_owned_child(root, _INPUT_CHILD)
        jadx_dir = _create_owned_child(root, _JADX_CHILD)
        apktool_dir = _create_owned_child(root, _APKTOOL_CHILD)
        yield ScanWorkspace(
            root=root,
            input_dir=input_dir,
            jadx_dir=jadx_dir,
            apktool_dir=apktool_dir,
        )
