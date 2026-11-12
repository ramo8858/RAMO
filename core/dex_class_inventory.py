"""Bounded DEX class identities for the DEX-only JADX evaluator."""

from __future__ import annotations

import re
import struct
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import BinaryIO


MAX_CLASS_DEFINITIONS = 32_000
_MAX_DESCRIPTOR_BYTES = 512
_MAX_PATH_DEPTH = 24
_MAX_CLAIMS = 80_000
_DEVICE_NAME = re.compile(r"(?i:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])\Z")
_UINT = struct.Struct("<I")


class JadxAssessmentError(ValueError):
    """A bounded symbolic reason without class names or paths."""


@dataclass
class ClassBudget:
    remaining: int = MAX_CLASS_DEFINITIONS


def is_portable_path(parts: tuple[str, ...]) -> bool:
    if not 0 < len(parts) <= _MAX_PATH_DEPTH:
        return False
    total = len(parts) - 1
    for part in parts:
        if (
            not part or part in (".", "..") or part.endswith((".", " "))
            or any(c in '<>:"/\\|?*' or not c.isprintable() for c in part)
            or _DEVICE_NAME.fullmatch(part.split(".", 1)[0])
        ):
            return False
        length = len(part.encode("utf-8"))
        if length > 255:
            return False
        total += length
    return total <= _MAX_DESCRIPTOR_BYTES


@dataclass(frozen=True)
class DestinationAliases:
    filename_groups: int
    directory_groups: int

    @property
    def total(self) -> int:
        return self.filename_groups + self.directory_groups


def normalized_path(parts: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(unicodedata.normalize("NFC", unicodedata.normalize("NFC", p).casefold()) for p in parts)


@dataclass
class PathClaims:
    """Index destinations, rejecting aliases unless the caller accounts for them."""

    collect_aliases: bool = False
    _claimed: dict[tuple[str, ...], tuple[tuple[str, ...], bool]] = field(default_factory=dict, init=False)
    _exact_files: set[tuple[str, ...]] = field(default_factory=set, init=False)
    _alias_keys: set[tuple[str, ...]] = field(default_factory=set, init=False)

    def add(self, parts: tuple[str, ...], *, directory: bool = False) -> None:
        if not directory:
            if parts in self._exact_files:
                raise JadxAssessmentError("duplicate-class-identity")
            if len(self._exact_files) >= _MAX_CLAIMS:
                raise JadxAssessmentError("identity-budget")
        folded = normalized_path(parts)
        for length in range(1, len(parts) + 1):
            key = folded[:length]
            claim = (parts[:length], directory or length < len(parts))
            existing = self._claimed.get(key)
            if existing is None:
                if len(self._claimed) >= _MAX_CLAIMS:
                    raise JadxAssessmentError("identity-budget")
                self._claimed[key] = claim
            elif existing[1] != claim[1]:
                raise JadxAssessmentError("destination-file-directory-conflict")
            elif existing[0] != claim[0]:
                if not self.collect_aliases:
                    raise JadxAssessmentError("destination-alias")
                self._alias_keys.add(key)
        if not directory:
            self._exact_files.add(parts)

    def alias_groups(self) -> DestinationAliases:
        directories = sum(self._claimed[key][1] for key in self._alias_keys)
        return DestinationAliases(len(self._alias_keys) - directories, directories)

    def alias_prefixes(self) -> frozenset[tuple[str, ...]]:
        return frozenset(self._alias_keys)


def count_source_aliases(targets: Iterable[tuple[str, ...]]) -> DestinationAliases:
    claims = PathClaims(collect_aliases=True)
    for target in targets:
        claims.add(target)
    return claims.alias_groups()


def _read_at(handle: BinaryIO, offset: int, size: int) -> bytes:
    handle.seek(offset)
    data = handle.read(size)
    if len(data) != size:
        raise JadxAssessmentError("dex-class-metadata-invalid")
    return data


def _word(handle: BinaryIO, offset: int) -> int:
    return _UINT.unpack(_read_at(handle, offset, _UINT.size))[0]


def _descriptor(handle: BinaryIO, offset: int, data_start: int, data_end: int) -> tuple[str, ...]:
    if not data_start <= offset < data_end:
        raise JadxAssessmentError("dex-class-metadata-invalid")
    raw = _read_at(handle, offset, min(_MAX_DESCRIPTOR_BYTES + 6, data_end - offset))
    units = 0
    for index, byte in enumerate(raw[:5]):
        if index == 4 and byte > 0x0F:
            raise JadxAssessmentError("dex-class-metadata-invalid")
        units |= (byte & 0x7F) << (index * 7)
        if byte < 0x80:
            break
    else:
        raise JadxAssessmentError("dex-class-metadata-invalid")
    if units > _MAX_DESCRIPTOR_BYTES:
        raise JadxAssessmentError("dex-class-descriptor-budget")
    end = raw.find(b"\0", index + 1)
    if end < 0 or end - index - 1 > _MAX_DESCRIPTOR_BYTES:
        raise JadxAssessmentError("dex-class-descriptor-invalid")
    encoded = raw[index + 1 : end]
    # MUTF-8 encodes supplementary characters as pairs of UTF-16 surrogates.
    # Encoded NUL and unpaired surrogates are invalid in a portable class name.
    try:
        if any(byte >= 0xF0 for byte in encoded):
            raise JadxAssessmentError("dex-class-descriptor-invalid")
        text = encoded.decode("utf-8", errors="surrogatepass")
        if len(text) != units:
            raise JadxAssessmentError("dex-class-descriptor-invalid")
        text = text.encode("utf-16-le", errors="surrogatepass").decode("utf-16-le")
    except UnicodeError:
        raise JadxAssessmentError("dex-class-descriptor-invalid") from None
    if not text.startswith("L") or not text.endswith(";") or any(c in ".;[" for c in text[1:-1]):
        raise JadxAssessmentError("dex-class-descriptor-invalid")
    parts = tuple(text[1:-1].split("/"))
    if not is_portable_path(parts) or not is_portable_path((*parts[:-1], parts[-1] + ".java")):
        raise JadxAssessmentError("dex-class-path-unsafe")
    return (*parts[:-1], parts[-1] + ".java")


def read_class_targets(handle: BinaryIO, budget: ClassBudget) -> tuple[tuple[str, ...], ...]:
    """Resolve class_def → type_id → string_id on a live DEX-1 descriptor."""
    strings, string_start, types, type_start = struct.unpack("<4I", _read_at(handle, 56, 16))
    classes, class_start, data_size, data_start = struct.unpack("<4I", _read_at(handle, 96, 16))
    if classes > budget.remaining:
        raise JadxAssessmentError("dex-class-count-limit")
    budget.remaining -= classes
    targets = []
    for index in range(classes):
        type_index = _word(handle, class_start + index * 32)
        if type_index >= types:
            raise JadxAssessmentError("dex-class-metadata-invalid")
        string_index = _word(handle, type_start + type_index * 4)
        if string_index >= strings:
            raise JadxAssessmentError("dex-class-metadata-invalid")
        offset = _word(handle, string_start + string_index * 4)
        targets.append(_descriptor(handle, offset, data_start, data_start + data_size))
    return tuple(targets)
