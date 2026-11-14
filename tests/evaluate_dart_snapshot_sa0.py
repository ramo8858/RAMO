"""Private Kali evaluator of the Dart 3.6 ARM64 clustered stream prefix."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError, DEFAULT_APK_PREFLIGHT_LIMITS, capture_apk_snapshot, preflight_apk
from ramo.core.workspace import temporary_scan_workspace
from ramo.native.elf import parse_elf_fd
from ramo.native.flutter_aot_compat import (
    _DART_360,
    _ProbeFailure,
    _read_data_features,
    DartAotProbeResult,
    DartAotRegion,
    DartAotStatus,
    inspect_materialized_dart_aot,
)
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, ElfParserPolicy
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.tests.evaluate_flutter_aot_fl5 import _sha256


_APP = "lib/arm64-v8a/libapp.so"
_PREFIX_READ_LIMIT = 512
_STRUCTURAL_READ_LIMIT = 512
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


def evaluate(apk: Path, *, elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY) -> dict:
    """Return only declared prefix metadata after both private workspaces close."""
    return _evaluate(apk, elf_policy=elf_policy)


def _evaluate(
    apk: Path, *, elf_policy: ElfParserPolicy,
    inspect: Callable[[int, DartAotProbeResult, tuple[_ClusterPrefix, ...], ElfParserPolicy, int], dict] | None = None,
) -> dict:
    """Share the private descriptor transaction with the next experimental reader."""
    extra = {}
    with temporary_scan_workspace() as workspace:
        snapshot = workspace.input_dir / "source.apk"
        capture_apk_snapshot(apk, snapshot)
        with snapshot.open("rb") as handle:
            snapshot_stamp = descriptor_stamp(handle.fileno())
            apk_digest = _sha256(handle, snapshot_stamp[4], DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes)
            preflight = preflight_apk(snapshot)
            if not preflight.ok:
                raise SnapshotPrefixError(preflight.reason_code)
            inventory = preflight.native_inventory
            entries = [entry for entry in inventory.retained_entries if entry.logical_path == _APP]
            if len(entries) != 1 or not inventory.complete:
                raise SnapshotPrefixError("sa0-exact-abi-entry-required")
            entry, = entries
            if entry.uncompressed_size > elf_policy.max_file_size:
                raise SnapshotPrefixError("sa0-elf-size-limit")

            names: list[bool] = []
            with materialize_native_payload(snapshot, entry, workspace.input_dir, observe_exact_name=names.append) as payload:
                fd = payload.file_descriptor
                stamp = descriptor_stamp(fd)
                parsed = parse_elf_fd(fd, policy=elf_policy)
                structural = inspect_materialized_dart_aot(
                    payload, DartAotProbeResult(entry.identity, entry.abi, DartAotStatus.UNKNOWN, "sa0-unavailable"),
                    parsed, exact_zip_name=names == [True], stamp=stamp, elf_policy=elf_policy,
                    remaining=_read_budget(elf_policy, _STRUCTURAL_READ_LIMIT, parsed.bytes_read),
                )
                if structural.status is not DartAotStatus.CANDIDATE_UNVERIFIED:
                    raise SnapshotPrefixError(structural.reason_code)
                if structural.profile != _DART_360.name or structural.compressed_pointers is not True:
                    raise SnapshotPrefixError("sa0-profile-unsupported")
                read_limit = _read_budget(elf_policy, _PREFIX_READ_LIMIT, parsed.bytes_read + structural.bytes_read)
                policy = replace(elf_policy, max_total_read_bytes=read_limit, max_single_read=min(elf_policy.max_single_read, read_limit))
                with BoundedFileReader.from_fd(fd, policy=policy) as reader:
                    prefixes = tuple(
                        _inspect_prefix(reader, structural.regions[index], structural.images[index].size_bytes)
                        for index in (0, 2)
                    )
                if inspect is not None:
                    extra = inspect(fd, structural, prefixes, elf_policy,
                                    parsed.bytes_read + structural.bytes_read + reader.bytes_read)
                if descriptor_stamp(fd) != stamp:
                    raise SnapshotPrefixError("sa0-payload-changed")
            if descriptor_stamp(handle.fileno()) != snapshot_stamp:
                raise SnapshotPrefixError("sa0-snapshot-changed")

    return {
        "apk_sha256": apk_digest,
        "abi": structural.abi,
        "identity": asdict(entry.identity),
        "profile": structural.profile,
        "probe_status": structural.status.value,
        "snapshot_format_id": structural.snapshot_format_id,
        "compressed_pointers": structural.compressed_pointers,
        "regions": [asdict(region) for region in structural.regions],
        "images": [asdict(image) for image in structural.images],
        "coverage": "declared-cluster-prefix-only",
        "elf_bytes_read": parsed.bytes_read,
        "structural_bytes_read": structural.bytes_read,
        "prefix_bytes_read": reader.bytes_read,
        "prefixes": [asdict(prefix) for prefix in prefixes],
        **extra,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="Authorized APK in private Kali storage")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        result = evaluate(args.apk)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
        return 1
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
        return 1
    except SnapshotPrefixError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError:
        print("sa0-io-or-cleanup-failed", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
