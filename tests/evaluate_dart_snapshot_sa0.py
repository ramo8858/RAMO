"""Private Kali evaluator of the Dart 3.6 ARM64 clustered stream prefix."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError, DEFAULT_APK_PREFLIGHT_LIMITS, capture_apk_snapshot, preflight_apk
from ramo.core.workspace import temporary_scan_workspace
from ramo.native.elf import parse_elf_fd
from ramo.native.flutter_aot_compat import (
    _DART_360,
    _ProbeFailure,
    DartAotProbeResult,
    DartAotStatus,
    inspect_materialized_dart_aot,
)
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, ElfParserPolicy
from ramo.native.reader import ElfReaderError
from ramo.native.dart_semantic.prefix import (
    SnapshotPrefixError, _CLASS_ID_SHIFT, _ClusterPrefix, _PrefixCursor, _UINT32_MAX,
    _inspect_prefix, _read_budget, read_prefixes,
)
from ramo.tests.evaluate_flutter_aot_fl5 import _sha256


_APP = "lib/arm64-v8a/libapp.so"
_STRUCTURAL_READ_LIMIT = 512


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
                prefixes, prefix_bytes = read_prefixes(
                    fd, structural, elf_policy, parsed.bytes_read + structural.bytes_read,
                )
                if inspect is not None:
                    extra = inspect(fd, structural, prefixes, elf_policy,
                                    parsed.bytes_read + structural.bytes_read + prefix_bytes)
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
        "prefix_bytes_read": prefix_bytes,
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
