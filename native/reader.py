"""Bounded descriptor-sized random-access reads for untrusted binary files."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import BinaryIO

from ramo.native.models import ElfParseStatus, ElfParserPolicy


class ElfReaderError(Exception):
    """Internal symbolic reader failure without path or OS exception text."""

    def __init__(
        self,
        status: ElfParseStatus,
        reason_code: str,
        *,
        file_size: int = 0,
    ) -> None:
        super().__init__(reason_code)
        self.status = status
        self.reason_code = reason_code
        self.file_size = file_size


class BoundedFileReader:
    """Seek/read exact ranges while enforcing per-read and cumulative limits."""

    def __init__(
        self,
        handle: BinaryIO,
        *,
        file_size: int,
        policy: ElfParserPolicy,
    ) -> None:
        self._handle = handle
        self.file_size = file_size
        self.policy = policy
        self.bytes_read = 0

    @classmethod
    def open(
        cls,
        path: str | Path,
        *,
        policy: ElfParserPolicy,
    ) -> "BoundedFileReader":
        """Open a regular file and establish size from its descriptor."""

        candidate = Path(path)
        try:
            path_stat = os.lstat(candidate)
        except OSError as exc:
            raise ElfReaderError(ElfParseStatus.IO_ERROR, "elf-io-error") from exc
        if not stat.S_ISREG(path_stat.st_mode):
            raise ElfReaderError(
                ElfParseStatus.UNSUPPORTED,
                "elf-non-regular-file",
            )

        try:
            handle = candidate.open("rb", buffering=0)
        except OSError as exc:
            raise ElfReaderError(ElfParseStatus.IO_ERROR, "elf-io-error") from exc

        try:
            descriptor_stat = os.fstat(handle.fileno())
            if not stat.S_ISREG(descriptor_stat.st_mode):
                raise ElfReaderError(
                    ElfParseStatus.UNSUPPORTED,
                    "elf-non-regular-file",
                )
            file_size = descriptor_stat.st_size
            if file_size > policy.max_file_size:
                raise ElfReaderError(
                    ElfParseStatus.OVERSIZED,
                    "elf-file-size-limit",
                    file_size=file_size,
                )
            return cls(handle, file_size=file_size, policy=policy)
        except ElfReaderError:
            handle.close()
            raise
        except OSError as exc:
            handle.close()
            raise ElfReaderError(ElfParseStatus.IO_ERROR, "elf-io-error") from exc

    @property
    def closed(self) -> bool:
        return self._handle.closed

    def close(self) -> None:
        self._handle.close()

    def __enter__(self) -> "BoundedFileReader":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def read_exact(self, offset: int, size: int) -> bytes:
        """Read one exact validated range without retaining prior contents."""

        if (
            isinstance(offset, bool)
            or not isinstance(offset, int)
            or isinstance(size, bool)
            or not isinstance(size, int)
            or offset < 0
            or size < 0
        ):
            raise ElfReaderError(
                ElfParseStatus.MALFORMED,
                "elf-read-range-invalid",
            )
        if size > self.policy.max_single_read:
            raise ElfReaderError(
                ElfParseStatus.BUDGET_EXCEEDED,
                "elf-single-read-limit",
            )
        if offset > self.file_size or size > self.file_size - offset:
            raise ElfReaderError(
                ElfParseStatus.MALFORMED,
                "elf-read-out-of-bounds",
            )
        if size > self.policy.max_total_read_bytes - self.bytes_read:
            raise ElfReaderError(
                ElfParseStatus.BUDGET_EXCEEDED,
                "elf-read-budget",
            )

        try:
            self._handle.seek(offset)
            data = self._handle.read(size)
        except (OSError, ValueError) as exc:
            raise ElfReaderError(ElfParseStatus.IO_ERROR, "elf-io-error") from exc
        self.bytes_read += len(data)
        if len(data) != size:
            raise ElfReaderError(
                ElfParseStatus.MALFORMED,
                "elf-short-read",
            )
        return data
