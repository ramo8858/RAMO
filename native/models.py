"""Bounded internal models for authoritative Native archive inventory."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass


MIB = 1024 * 1024


@dataclass(frozen=True)
class NativeInventoryPolicy:
    """Trusted, injectable limits for retained Native analysis metadata."""

    max_retained_entries: int = 128
    max_retained_declared_bytes: int = 512 * MIB

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer.")


DEFAULT_NATIVE_INVENTORY_POLICY = NativeInventoryPolicy()


def native_logical_key(logical_path: str) -> str:
    """Return a deterministic comparison key for a safe logical APK path."""

    return "/".join(
        unicodedata.normalize("NFC", part).casefold()
        for part in str(logical_path).replace("\\", "/").split("/")
        if part
    )


def abi_from_logical_path(logical_path: str) -> str:
    """Classify ABI only for exact ``lib/<abi>/<filename>.so`` paths."""

    parts = str(logical_path).split("/")
    if (
        len(parts) == 3
        and parts[0] == "lib"
        and bool(parts[1])
        and parts[2].endswith(".so")
    ):
        return parts[1]
    return "unknown"


@dataclass(frozen=True)
class NativeArchiveEntry:
    """Retained metadata from one validated physical Central Directory entry."""

    logical_path: str
    filename: str
    abi: str
    compressed_size: int
    uncompressed_size: int


@dataclass(frozen=True)
class NativeArchiveInventory:
    """Bounded authoritative summary of every safe Native archive entry."""

    total_native_count: int = 0
    total_declared_native_bytes: int = 0
    retained_entries: tuple[NativeArchiveEntry, ...] = ()
    entry_limit_exceeded: bool = False
    byte_limit_exceeded: bool = False

    @property
    def complete(self) -> bool:
        return not self.entry_limit_exceeded and not self.byte_limit_exceeded


EMPTY_NATIVE_ARCHIVE_INVENTORY = NativeArchiveInventory()
