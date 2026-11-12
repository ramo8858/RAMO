"""Private, short-lived reader for Java already accepted by the DEX evaluator."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import time
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterator, NamedTuple

from ramo.core.dex_class_inventory import JadxAssessmentError, is_portable_path
from ramo.core.ingestion import _PhysicalZipRecord, _modification_metadata_matches, _snapshot_open_flags

if TYPE_CHECKING:
    from ramo.core.jadx_output import JavaBudget


class _EvidenceError(Exception):
    """A sanitized symbolic reason from the evidence boundary."""


class _EvidenceId(NamedTuple):
    dex_ordinal: int
    file_number: int


_EvidenceConsumer = Callable[[Iterator[tuple[_EvidenceId, bytes]]], int]


class _AcceptedFile(NamedTuple):
    parts: tuple[str, ...]
    target: tuple[str, ...]
    metadata: os.stat_result
    digest: bytes


class _AcceptedLedger:
    def __init__(self, dex: _PhysicalZipRecord, dex_digest: bytes) -> None:
        self.dex = dex
        self.dex_digest = dex_digest
        self.directories: dict[tuple[str, ...], os.stat_result] = {}
        self.files: list[_AcceptedFile] = []


def _supports_evidence_reading() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and all(getattr(os, flag, 0) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"))
    )


def _verify_metadata(expected: os.stat_result, current: os.stat_result, *, directory: bool) -> None:
    valid_type = stat.S_ISDIR(current.st_mode) if directory else (
        stat.S_ISREG(current.st_mode) and current.st_nlink == 1
    )
    if (
        not valid_type or not expected.st_ino
        or (current.st_dev, current.st_ino) != (expected.st_dev, expected.st_ino)
        or (current.st_mode, current.st_uid, current.st_gid) != (expected.st_mode, expected.st_uid, expected.st_gid)
        or current.st_size != expected.st_size
        or not _modification_metadata_matches(expected, current)
    ):
        raise _EvidenceError("java-evidence-identity-changed")


class _EvidenceReader:
    def __init__(
        self, ledger: _AcceptedLedger, parent_fd: int,
        roots: tuple[tuple[str, os.stat_result], ...],
        budget: JavaBudget, max_bytes: int, deadline: float,
    ) -> None:
        self.ledger = ledger
        self.parent_fd = parent_fd
        self.roots = roots
        self.budget = budget
        self.remaining_bytes = max_bytes
        self.deadline = deadline
        self.delivered = 0
        self.failure: str | None = None

    def _check_deadline(self) -> None:
        if time.monotonic() >= self.deadline:
            raise _EvidenceError("java-evidence-timeout")

    @contextmanager
    def _parent(self, parts: tuple[str, ...]) -> Iterator[int]:
        if not is_portable_path(parts):
            raise _EvidenceError("java-evidence-invalid-ledger")
        directories = (*self.roots, *(
            (name, self.ledger.directories[parts[:index]])
            for index, name in enumerate(parts[:-1], start=1)
        ))
        with ExitStack() as opened:
            links = []
            parent_fd = self.parent_fd
            for name, expected in directories:
                child_fd = os.open(name, _snapshot_open_flags(writing=False) | os.O_DIRECTORY, dir_fd=parent_fd)
                opened.callback(os.close, child_fd)
                _verify_metadata(expected, os.fstat(child_fd), directory=True)
                links.append((parent_fd, name, expected))
                parent_fd = child_fd
            yield parent_fd
            # Also verify the names still identify the opened directory chain.
            for parent_fd, name, expected in reversed(links):
                _verify_metadata(expected, os.stat(name, dir_fd=parent_fd, follow_symlinks=False), directory=True)

    def _read(self, entry: _AcceptedFile) -> bytes:
        self._check_deadline()
        size = entry.metadata.st_size
        if entry.target != entry.parts or len(entry.digest) != 32 or size < 0:
            raise _EvidenceError("java-evidence-invalid-ledger")
        if size > self.remaining_bytes:
            raise _EvidenceError("java-evidence-budget")
        try:
            self.budget.reserve(size)
        except JadxAssessmentError:
            raise _EvidenceError("java-evidence-budget") from None
        self.remaining_bytes -= size
        with self._parent(entry.parts) as parent_fd:
            name = entry.parts[-1]
            _verify_metadata(entry.metadata, os.stat(name, dir_fd=parent_fd, follow_symlinks=False), directory=False)
            flags = _snapshot_open_flags(writing=False) | os.O_NONBLOCK
            fd = os.open(name, flags, dir_fd=parent_fd)
            try:
                _verify_metadata(entry.metadata, os.fstat(fd), directory=False)
                with io.FileIO(fd, "r", closefd=False) as source:
                    data = source.read(size)
                _verify_metadata(entry.metadata, os.fstat(fd), directory=False)
            finally:
                os.close(fd)
            if len(data) != size or hashlib.sha256(data).digest() != entry.digest:
                raise _EvidenceError("java-evidence-digest-mismatch")
            _verify_metadata(entry.metadata, os.stat(name, dir_fd=parent_fd, follow_symlinks=False), directory=False)
        self._check_deadline()
        return data

    def items(self) -> Iterator[tuple[_EvidenceId, bytes]]:
        for number, entry in enumerate(self.ledger.files, start=1):
            try:
                data = self._read(entry)
            except _EvidenceError as error:
                self.failure = str(error)
                raise
            except OSError:
                self.failure = "java-evidence-identity-changed"
                raise _EvidenceError(self.failure) from None
            self.delivered += 1
            yield _EvidenceId(self.ledger.dex.ordinal, number), data
            del data

    def verify_after_callback(self) -> None:
        # Catch replacements that occur after an earlier file was delivered.
        for entry in self.ledger.files:
            self._check_deadline()
            with self._parent(entry.parts) as parent_fd:
                current = os.stat(entry.parts[-1], dir_fd=parent_fd, follow_symlinks=False)
                _verify_metadata(entry.metadata, current, directory=False)
        self._check_deadline()


def _consume_evidence(
    ledger: _AcceptedLedger, workspace: Path, roots: tuple[tuple[str, os.stat_result], ...],
    consumer: _EvidenceConsumer, budget: JavaBudget, *, max_bytes: int, deadline: float,
) -> int:
    if not _supports_evidence_reading():
        raise _EvidenceError("java-evidence-platform-unsupported")
    try:
        with ExitStack() as owned:
            parent_fd = os.open(workspace.parent, _snapshot_open_flags(writing=False) | os.O_DIRECTORY)
            owned.callback(os.close, parent_fd)
            reader = _EvidenceReader(ledger, parent_fd, roots, budget, max_bytes, deadline)
            reader._check_deadline()
            with closing(reader.items()) as items:
                try:
                    value = consumer(items)
                except Exception:
                    raise _EvidenceError(reader.failure or "java-evidence-consumer-failed") from None
            if reader.failure is not None:
                raise _EvidenceError(reader.failure)
            if reader.delivered != len(ledger.files):
                raise _EvidenceError("java-evidence-consumer-incomplete")
            if type(value) is not int or not 0 <= value <= 0x7FFF_FFFF:
                raise _EvidenceError("java-evidence-consumer-result-invalid")
            reader.verify_after_callback()
            return value
    except OSError:
        raise _EvidenceError("java-evidence-identity-changed") from None
