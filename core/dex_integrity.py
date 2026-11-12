"""Bounded header and checksum checks for standalone, little-endian DEX."""

from __future__ import annotations

import hashlib
import struct
import zlib
from typing import BinaryIO


DEX_CHUNK_BYTES = 64 * 1024
_HEADER = struct.Struct("<8sI20s20I")
_SECTION_WIDTHS = (4, 4, 12, 8, 8, 32)
_SUPPORTED_VERSIONS = (b"035", b"037", b"038", b"039", b"040")


class DexError(ValueError):
    """Internal symbolic DEX failure with no filesystem path."""

    def __init__(self, reason_code: str):
        self.reason_code = reason_code
        super().__init__(reason_code)


def _validate_sections(handle: BinaryIO, file_size: int, fields: list[int]) -> None:
    link_size, link_off, map_off, *sections = fields
    data_size, data_off = sections[-2:]
    data_end = data_off + data_size
    if (
        data_off < _HEADER.size or data_off % 4 or data_size % 4
        or data_end > file_size
        or map_off < data_off or map_off % 4 or map_off + 4 > data_end
        or sections[2] > 65535 or sections[4] > 65535
    ):
        raise DexError("dex-invalid-section-bounds")

    spans = [(data_off, data_end)]
    for pair, width in enumerate(_SECTION_WIDTHS):
        count, offset = sections[pair * 2 : pair * 2 + 2]
        if offset % 4:
            raise DexError("dex-invalid-section-bounds")
        if count or offset:
            spans.append(_section_span(count, offset, width, file_size))
    if link_size or link_off:
        spans.append(_section_span(link_size, link_off, 1, file_size))
    spans.sort()
    if any(first[1] > second[0] for first, second in zip(spans, spans[1:])):
        raise DexError("dex-invalid-section-bounds")

    handle.seek(map_off)
    raw_count = handle.read(4)
    if len(raw_count) != 4:
        raise DexError("dex-invalid-section-bounds")
    map_count = int.from_bytes(raw_count, "little")
    if not map_count or map_off + 4 + map_count * 12 > data_end:
        raise DexError("dex-invalid-section-bounds")


def _section_span(count: int, offset: int, width: int, file_size: int) -> tuple[int, int]:
    end = offset + count * width
    if not count or offset < _HEADER.size or end > file_size:
        raise DexError("dex-invalid-section-bounds")
    return offset, end


def validate_dex_integrity(handle: BinaryIO, file_size: int) -> str:
    """Check the written bytes through the same file handle and return the version."""
    handle.seek(0)
    raw_header = handle.read(_HEADER.size)
    magic = raw_header[:8]
    if len(magic) != 8 or magic[:4] != b"dex\n" or magic[7:] != b"\0" or not magic[4:7].isdigit():
        raise DexError("dex-invalid-magic")
    version = magic[4:7]
    if version not in _SUPPORTED_VERSIONS:
        raise DexError("dex-unsupported-version")
    if len(raw_header) != _HEADER.size:
        raise DexError("dex-invalid-header")

    _, expected_adler, expected_sha1, size, header_size, endian, *sections = _HEADER.unpack(raw_header)
    if size != file_size or header_size != _HEADER.size:
        raise DexError("dex-invalid-header")
    if endian == 0x78563412:
        raise DexError("dex-unsupported-endianness")
    if endian != 0x12345678:
        raise DexError("dex-invalid-header")
    _validate_sections(handle, file_size, sections)

    # DEX mandates SHA-1 for integrity checking. It is not an authenticity check.
    sha1 = hashlib.sha1(usedforsecurity=False)
    adler = zlib.adler32(expected_sha1)
    handle.seek(32)
    remaining = file_size - 32
    while remaining:
        chunk = handle.read(min(DEX_CHUNK_BYTES, remaining))
        if not chunk:
            raise DexError("dex-size-mismatch")
        remaining -= len(chunk)
        sha1.update(chunk)
        adler = zlib.adler32(chunk, adler)
    if sha1.digest() != expected_sha1:
        raise DexError("dex-sha1-mismatch")
    if adler != expected_adler:
        raise DexError("dex-adler32-mismatch")
    handle.seek(0)
    return version.decode("ascii")
