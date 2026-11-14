"""Private image-header check for the pinned Dart 3.6 Android ARM64 layout."""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct

from ramo.native.reader import BoundedFileReader


# Dart ae7ca519: Image::HeaderField, ImageWriter and compiler::target.
TARGET_WORD_BYTES = 8
IMAGE_ALIGNMENT = 64
_OBJECT_ALIGNMENT = 2 * TARGET_WORD_BYTES
_IMAGE_WORDS = Struct("<QQ")
# The writer emits five target words and aligns the bare payload to 32 bytes.
_INSTRUCTIONS_PAYLOAD_ALIGNMENT = 32
_INSTRUCTIONS_SECTION_HEADER_BYTES = (
    (5 * TARGET_WORD_BYTES + _INSTRUCTIONS_PAYLOAD_ALIGNMENT - 1) & -_INSTRUCTIONS_PAYLOAD_ALIGNMENT
)


class DartAotImageError(ValueError):
    """A symbolic failure in a bounded snapshot image header."""


@dataclass(frozen=True)
class DartAotImage:
    role: str
    virtual_address: int
    file_offset: int
    size_bytes: int
    instructions_section_offset: int
    target_word_bytes: int = TARGET_WORD_BYTES


def inspect_arm64_image(
    reader: BoundedFileReader,
    *,
    role: str,
    symbol_offset: int,
    symbol_address: int,
    symbol_size: int,
    clustered_size: int | None,
) -> DartAotImage:
    """Inspect a subrange of a symbol already mapped to one file-backed LOAD."""
    if (
        symbol_offset < 0 or symbol_size <= 0 or symbol_offset + symbol_size > reader.file_size
        or symbol_address < 0 or symbol_address + symbol_size > (1 << 64)
        or (clustered_size is not None and not 0 < clustered_size < symbol_size)
    ):
        raise DartAotImageError("aot-image-range-invalid")

    image_delta = 0 if clustered_size is None else (clustered_size + IMAGE_ALIGNMENT - 1) & -IMAGE_ALIGNMENT
    offset = symbol_offset + image_delta
    address = symbol_address + image_delta
    available = symbol_size - image_delta
    if offset % IMAGE_ALIGNMENT or address % IMAGE_ALIGNMENT:
        raise DartAotImageError("aot-image-alignment-invalid")
    if available < IMAGE_ALIGNMENT:
        raise DartAotImageError("aot-image-header-truncated")

    size, instructions = _IMAGE_WORDS.unpack(reader.read_exact(offset, _IMAGE_WORDS.size))
    if size != available or size % _OBJECT_ALIGNMENT:
        raise DartAotImageError("aot-image-size-invalid")
    if clustered_size is None:
        if instructions != IMAGE_ALIGNMENT or instructions + _INSTRUCTIONS_SECTION_HEADER_BYTES > size:
            raise DartAotImageError("aot-image-instructions-offset-invalid")
    elif instructions != 0:
        raise DartAotImageError("aot-image-instructions-offset-invalid")
    return DartAotImage(role, address, offset, size, instructions)
