"""Cluster prefix and descriptor-bound Dart 3.6 snapshot reads."""

from __future__ import annotations

from dataclasses import dataclass, replace

from ramo.native.flutter_aot_compat import DartAotProbeResult, DartAotRegion, _DART_360, _read_data_features
from ramo.native.models import ElfParserPolicy
from ramo.native.reader import BoundedFileReader


_PREFIX_READ_LIMIT = 512
_INT32_MAX = (1 << 31) - 1
_UINT32_MAX = (1 << 32) - 1
_CLASS_ID_SHIFT = 12
_CANONICAL_BIT = 1 << 1
_IMMUTABLE_BIT = 1 << 6
_CLUSTER_TAG_BITS = (_UINT32_MAX << _CLASS_ID_SHIFT) | _CANONICAL_BIT | _IMMUTABLE_BIT


class SnapshotPrefixError(ValueError):
    """Symbolic failure that contains no input text or path."""


@dataclass(frozen=True)
class _ClusterPrefix:
    role: str
    file_offset: int
    prefix_size_bytes: int
    declared_base_objects: int
    declared_objects: int
    declared_clusters: int
    declared_code_table_length: int
    code_table_data_image_offset: int
    first_cluster_cid: int | None
    first_cluster_canonical: bool | None
    first_cluster_immutable: bool | None


class _PrefixCursor:
    def __init__(self, reader: BoundedFileReader, offset: int, end: int) -> None:
        self.reader = reader
        self.offset = offset
        self.end = end

    def read_integer(self, *, signed: bool = False) -> int:
        # Dart datastream.h uses low groups first and a terminal byte >= 128.
        # Raw<uint32_t> uses the signed writer on an int32_t bitcast.
        terminal_bias = 192 if signed else 128
        minimum = -(1 << 31) if signed else 0
        maximum = _INT32_MAX if signed else _UINT32_MAX
        value = 0
        previous = 0
        for shift in range(0, 32, 7):
            if self.offset >= self.end:
                raise SnapshotPrefixError("sa0-cluster-prefix-truncated")
            byte = self.reader.read_exact(self.offset, 1)[0]
            self.offset += 1
            if byte >= 128:
                last = byte - terminal_bias
                value |= last << shift
                redundant = shift and (
                    (last == 0 and (not signed or previous < 64))
                    or (last == -1 and previous >= 64)
                )
                if not minimum <= value <= maximum or redundant:
                    raise SnapshotPrefixError("sa0-cluster-integer-invalid")
                return value
            value |= byte << shift
            previous = byte
        raise SnapshotPrefixError("sa0-cluster-integer-invalid")


def _inspect_prefix(reader: BoundedFileReader, region: DartAotRegion, image_size: int) -> _ClusterPrefix:
    clustered_size = region.clustered_size_bytes
    if clustered_size is None:
        raise SnapshotPrefixError("sa0-cluster-range-unavailable")
    features = _read_data_features(reader, region, _DART_360, clustered_size)
    offset = region.file_offset + _DART_360.data_header.size + len(_DART_360.version) + len(features) + 1
    cursor = _PrefixCursor(reader, offset, region.file_offset + clustered_size)
    base = cursor.read_integer()
    objects = cursor.read_integer()
    clusters = cursor.read_integer()
    table_length = cursor.read_integer()
    table_offset = cursor.read_integer()
    if base > objects or objects > _INT32_MAX or clusters > cursor.end - cursor.offset:
        raise SnapshotPrefixError("sa0-cluster-counts-invalid")
    # A nonzero offset addresses an object in this data image, after its header.
    if table_offset and not _DART_360.alignment <= table_offset < image_size:
        raise SnapshotPrefixError("sa0-code-table-offset-invalid")

    cid = canonical = immutable = None
    if clusters:
        tag = cursor.read_integer(signed=True) & _UINT32_MAX
        # Only CID (bits 12..31), CanonicalBit (1) and ImmutableBit (6) are written.
        cid = tag >> _CLASS_ID_SHIFT
        if cid < 4 or tag & ~_CLUSTER_TAG_BITS:
            raise SnapshotPrefixError("sa0-cluster-tag-invalid")
        canonical = bool(tag & _CANONICAL_BIT)
        immutable = bool(tag & _IMMUTABLE_BIT)
    return _ClusterPrefix(region.role, offset, cursor.offset - offset, base, objects, clusters,
                          table_length, table_offset, cid, canonical, immutable)


def _read_budget(policy: ElfParserPolicy, limit: int, used: int) -> int:
    remaining = min(limit, policy.max_total_read_bytes - used)
    if remaining <= 0:
        raise SnapshotPrefixError("sa0-prefix-read-budget")
    return remaining



def read_prefixes(fd: int, structural: DartAotProbeResult, elf_policy: ElfParserPolicy, used: int):
    limit = _read_budget(elf_policy, _PREFIX_READ_LIMIT, used)
    policy = replace(elf_policy, max_total_read_bytes=limit, max_single_read=min(elf_policy.max_single_read, limit))
    with BoundedFileReader.from_fd(fd, policy=policy) as reader:
        prefixes = tuple(_inspect_prefix(reader, structural.regions[index], structural.images[index].size_bytes)
                         for index in (0, 2))
        return prefixes, reader.bytes_read
