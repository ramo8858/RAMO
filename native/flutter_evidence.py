"""Internal, metadata-only indicators from verified Flutter AOT candidates."""

from __future__ import annotations

import codecs
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Literal

from ramo.native.elf import PT_LOAD
from ramo.native.models import (
    ElfEndianness,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
    NativeArchiveIdentity,
)
from ramo.native.reader import BoundedFileReader, ElfReaderError


_ANDROID_ELF_ABIS = {
    "armeabi-v7a": (32, 40),
    "arm64-v8a": (64, 183),
    "x86": (32, 3),
    "x86_64": (64, 62),
}
_ET_DYN = 3
_PF_R, _PF_W, _PF_X = 4, 2, 1
_MARKERS = re.compile(
    r"(?P<https_url>\bhttps://[^\s<>\"'`]+)"
    r"|(?P<http_url>\bhttp://[^\s<>\"'`]+)"
    r"|(?P<credential_marker>\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)"
    r" *[:=] *(?=[^\s]))",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class FlutterEvidencePolicy:
    """Internal defaults may be lowered for a more restrictive evaluation."""

    chunk_bytes: int = 64 * 1024
    max_range_bytes: int = 256 * 1024
    max_file_bytes: int = 1024 * 1024
    max_batch_bytes: int = 4 * 1024 * 1024
    max_text_bytes: int = 512
    max_file_indicators: int = 128
    max_batch_indicators: int = 512

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if type(value) is not int or not 0 < value <= getattr(type(self), name):
                raise ValueError(f"Invalid Flutter evidence limit: {name}.")


@dataclass(frozen=True)
class FlutterIndicator:
    category: str
    byte_offset: int
    byte_length: int


@dataclass(frozen=True)
class FlutterBinaryEvidence:
    identity: NativeArchiveIdentity
    abi: str
    coverage: Literal["observed", "partial", "unavailable"]
    reason_codes: tuple[str, ...]
    bytes_read: int = 0
    ranges_eligible: int = 0
    ranges_fully_inspected: int = 0
    oversized_text_runs: int = 0
    indicators: tuple[FlutterIndicator, ...] = ()


@dataclass(frozen=True)
class FlutterEvidenceBatch:
    """Coverage of selected ranges only, with no source or ownership assertion."""

    binaries: tuple[FlutterBinaryEvidence, ...]
    native_inventory_complete: bool
    bytes_read: int

    @property
    def coverage(self) -> Literal["observed", "partial", "unavailable", "absent"]:
        if not self.binaries:
            return "absent" if self.native_inventory_complete else "unavailable"
        if all(item.coverage == "unavailable" for item in self.binaries):
            return "unavailable"
        if self.native_inventory_complete and all(item.coverage == "observed" for item in self.binaries):
            return "observed"
        return "partial"


def _indicator_matches(text: str, offset: int) -> Iterator[FlutterIndicator]:
    for match in _MARKERS.finditer(text):
        category = match.lastgroup
        assert category is not None
        start, end = match.span()
        yield FlutterIndicator(
            category.replace("_", "-"),
            offset + len(text[:start].encode("utf-8")),
            len(text[start:end].encode("utf-8")),
        )


def _inspect_range(
    reader: BoundedFileReader,
    start: int,
    end: int,
    *,
    complete_range: bool,
    max_text_bytes: int,
    indicators: list[FlutterIndicator],
    indicator_limit: int,
) -> tuple[int, bool]:
    """Return oversized run count and whether an indicator was omitted."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="surrogateescape")
    run: list[str] = []
    run_size = 0
    oversized = 0
    offset = start

    def emit_run() -> bool:
        for indicator in _indicator_matches("".join(run), offset - run_size):
            if len(indicators) == indicator_limit:
                return False
            indicators.append(indicator)
        return True

    chunk_size = reader.policy.max_single_read
    for position in range(start, end, chunk_size):
        count = min(chunk_size, end - position)
        data = reader.read_exact(position, count)
        final = complete_range and position + count == end
        for char in decoder.decode(data, final=final):
            char_size = len(char.encode("utf-8", errors="surrogateescape"))
            if char.isprintable():
                previous_size = run_size
                run_size += char_size
                if run_size <= max_text_bytes:
                    run.append(char)
                elif previous_size <= max_text_bytes:
                    oversized += 1
                    run.clear()
            elif run_size:
                if run and not emit_run():
                    return oversized, True
                run.clear()
                run_size = 0
            offset += char_size
    return oversized, bool(complete_range and run and not emit_run())


def descriptor_stamp(file_descriptor: int) -> tuple[int, ...]:
    """Capture metadata across the structural parse and evidence read."""
    info = os.fstat(file_descriptor)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inspect_flutter_binary(
    file_descriptor: int,
    identity: NativeArchiveIdentity,
    abi: str,
    parsed: ElfParseResult,
    *,
    elf_policy: ElfParserPolicy,
    policy: FlutterEvidencePolicy,
    expected_stamp: tuple[int, ...] | None,
    byte_limit: int,
    indicator_limit: int,
) -> FlutterBinaryEvidence:
    """Read only verified file ranges. The caller must verify materialization cleanup."""
    unavailable = FlutterBinaryEvidence(identity, abi, "unavailable", ())
    header = parsed.header
    if parsed.status is not ElfParseStatus.PARSED or header is None:
        return replace(unavailable, reason_codes=(parsed.reason_code,))
    if (
        header.e_type != _ET_DYN
        or header.endianness is not ElfEndianness.LITTLE
        or _ANDROID_ELF_ABIS.get(abi) != (header.class_bits, header.e_machine)
    ):
        return replace(unavailable, reason_codes=("flutter-elf-abi-or-type-unsupported",))

    loads = tuple(item for item in parsed.program_headers if item.p_type == PT_LOAD and item.p_filesz)
    ranges = sorted(
        (item.p_offset, item.p_offset + item.p_filesz)
        for item in loads
        if item.p_flags & (_PF_R | _PF_W | _PF_X) == _PF_R
    )
    if not ranges:
        return replace(unavailable, reason_codes=("flutter-readonly-load-ranges-absent",))
    if (
        parsed.file_size != identity.uncompressed_size
        or any(
            item.p_offset < 0 or not 0 < item.p_filesz <= item.p_memsz
            or item.p_offset + item.p_filesz > parsed.file_size
            for item in loads
        )
        or any(
            sum(item.p_offset < end and start < item.p_offset + item.p_filesz for item in loads) != 1
            for start, end in ranges
        )
    ):
        return replace(unavailable, reason_codes=("flutter-elf-range-unverified",))

    byte_limit = min(byte_limit, policy.max_file_bytes)
    indicator_limit = min(indicator_limit, policy.max_file_indicators)
    unavailable = replace(unavailable, ranges_eligible=len(ranges))
    if byte_limit <= 0 or indicator_limit <= 0:
        return replace(unavailable, reason_codes=("flutter-evidence-budget",))

    read_policy = replace(
        elf_policy,
        max_total_read_bytes=byte_limit,
        max_single_read=min(policy.chunk_bytes, elf_policy.max_single_read, byte_limit),
    )
    reader = None
    indicators: list[FlutterIndicator] = []
    reasons: set[str] = set()
    fully_inspected = 0
    oversized = 0
    try:
        if expected_stamp is None or expected_stamp != descriptor_stamp(file_descriptor):
            return replace(unavailable, reason_codes=("flutter-descriptor-changed",))
        with BoundedFileReader.from_fd(file_descriptor, policy=read_policy) as reader:
            if reader.file_size != identity.uncompressed_size:
                return replace(unavailable, reason_codes=("flutter-descriptor-changed",))
            for start, end in ranges:
                read_end = min(end, start + policy.max_range_bytes, start + byte_limit - reader.bytes_read)
                if read_end != end:
                    reasons.add("flutter-evidence-byte-budget")
                if read_end == start:
                    break
                run_count, omitted = _inspect_range(
                    reader, start, read_end,
                    complete_range=read_end == end,
                    max_text_bytes=policy.max_text_bytes,
                    indicators=indicators,
                    indicator_limit=indicator_limit,
                )
                oversized += run_count
                if omitted:
                    reasons.add("flutter-indicator-limit")
                    break
                fully_inspected += read_end == end
        if expected_stamp != descriptor_stamp(file_descriptor):
            return replace(unavailable, reason_codes=("flutter-descriptor-changed",), bytes_read=reader.bytes_read)
    except (ElfReaderError, OSError):
        return replace(
            unavailable,
            reason_codes=("flutter-descriptor-read-failed",),
            bytes_read=reader.bytes_read if reader is not None else 0,
        )

    if oversized:
        reasons.add("flutter-text-length-limit")
    return FlutterBinaryEvidence(
        identity, abi, "partial" if reasons else "observed", tuple(sorted(reasons)),
        reader.bytes_read, len(ranges), fully_inspected, oversized, tuple(indicators),
    )
