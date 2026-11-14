"""Private Kali evaluation of one operator-authorized APK and one ABI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import asdict, replace
from itertools import islice
from pathlib import Path
from typing import BinaryIO

from ramo.core.ingestion import ApkSnapshotError, DEFAULT_APK_PREFLIGHT_LIMITS, capture_apk_snapshot, preflight_apk
from ramo.core.workspace import temporary_scan_workspace
from ramo.native.elf import PT_LOAD, parse_elf_fd
from ramo.native.flutter_aot_compat import (
    _DART_370,
    _KNOWN_UNSUPPORTED_VERSIONS,
    _NEW_SYMBOLS,
    _PROFILES,
    DartAotStatus,
    probe_authoritative_dart_aot,
)
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import (
    NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    NativeMaterializationError,
    materialize_native_payload,
)
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, DEFAULT_NATIVE_INTEGRATION_POLICY, ElfParseStatus
from ramo.native.reader import BoundedFileReader, ElfReaderError


_ABIS = ("arm64-v8a", "x86_64")
_CHUNK = 1024 * 1024
_FORMAT_ID_SIZE = len(_DART_370.version)
_SNAPSHOT_NAMES = frozenset(_DART_370.symbols) | _NEW_SYMBOLS


class _EvaluationError(ValueError):
    """A path-free failure safe for the CLI diagnostic."""


def _sha256(handle: BinaryIO, size: int, limit: int) -> str:
    if not 0 < size <= limit:
        raise _EvaluationError("evaluation-hash-size-limit")
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = handle.read(min(_CHUNK, remaining))
        if not chunk:
            raise _EvaluationError("evaluation-hash-short-read")
        remaining -= len(chunk)
        digest.update(chunk)
    if handle.read(1):
        raise _EvaluationError("evaluation-hash-size-changed")
    return digest.hexdigest()


def _format_id(fd: int, offset: int) -> str | None:
    with BoundedFileReader.from_fd(fd, policy=DEFAULT_ELF_PARSER_POLICY) as reader:
        value = reader.read_exact(offset + _DART_370.data_header.size, _FORMAT_ID_SIZE)
    # Share recognized source-format identifiers only. Arbitrary header bytes
    # remain private even when an APK puts hex-looking data in this field.
    return value.decode("ascii") if value in _PROFILES or value in _KNOWN_UNSUPPORTED_VERSIONS else None


def evaluate_fixture(apk: Path, abi: str) -> dict:
    """Return private evidence after both Native and scan workspace cleanup."""
    if abi not in _ABIS:
        raise _EvaluationError("evaluation-abi-unsupported")
    logical_path = f"lib/{abi}/libapp.so"
    with temporary_scan_workspace() as workspace:
        snapshot = workspace.input_dir / "source.apk"
        capture_apk_snapshot(apk, snapshot)
        with snapshot.open("rb") as handle:
            snapshot_stamp = descriptor_stamp(handle.fileno())
            apk_digest = _sha256(handle, snapshot_stamp[4], DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes)
            if descriptor_stamp(handle.fileno()) != snapshot_stamp:
                raise _EvaluationError("evaluation-snapshot-changed")
        preflight = preflight_apk(snapshot)
        if not preflight.ok:
            raise _EvaluationError(preflight.reason_code)
        inventory = preflight.native_inventory
        if not inventory.complete:
            raise _EvaluationError("evaluation-native-inventory-incomplete")
        entries = tuple(entry for entry in inventory.retained_entries if entry.logical_path == logical_path)
        if len(entries) != 1:
            raise _EvaluationError("evaluation-exact-abi-entry-required")
        entry, = entries
        batch = probe_authoritative_dart_aot(
            snapshot, replace(inventory, retained_entries=entries), workspace.input_dir,
        )
        binary, = batch.binaries
        if binary.reason_code.startswith("native-materialization-") or binary.reason_code in {
            "aot-descriptor-unverified", "aot-descriptor-read-failed", "elf-io-error", "elf-short-read",
        }:
            raise _EvaluationError(binary.reason_code)

        exact_names: list[bool] = []
        with materialize_native_payload(
            snapshot, entry, workspace.input_dir, observe_exact_name=exact_names.append,
        ) as payload:
            if exact_names != [True]:
                raise _EvaluationError("evaluation-noncanonical-entry")
            fd = payload.file_descriptor
            stamp = descriptor_stamp(fd)
            format_regions = [region for region in binary.regions if region.clustered_size_bytes is not None]
            remaining = (
                DEFAULT_NATIVE_INTEGRATION_POLICY.max_total_elf_read_bytes
                - batch.elf_bytes_read - batch.probe_bytes_read - payload.file_size
                - _FORMAT_ID_SIZE * len(format_regions)
            )
            if remaining <= 0:
                raise _EvaluationError("evaluation-native-read-budget")
            policy = DEFAULT_ELF_PARSER_POLICY
            parse_limit = min(policy.max_total_read_bytes, remaining)
            parsed = parse_elf_fd(fd, policy=replace(
                policy, max_total_read_bytes=parse_limit, max_single_read=min(policy.max_single_read, parse_limit),
            ))
            if parsed.status is ElfParseStatus.IO_ERROR or (
                binary.status is DartAotStatus.CANDIDATE_UNVERIFIED and parsed.status is not ElfParseStatus.PARSED
            ):
                raise _EvaluationError("evaluation-ledger-elf-unavailable")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                handle.seek(0)
                payload_digest = _sha256(handle, payload.file_size, NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES)
            format_ids = {region.role: _format_id(fd, region.file_offset) for region in format_regions}
            if descriptor_stamp(fd) != stamp:
                raise _EvaluationError("evaluation-payload-changed")
        with snapshot.open("rb") as handle:
            if descriptor_stamp(handle.fileno()) != snapshot_stamp:
                raise _EvaluationError("evaluation-snapshot-changed")

    header = parsed.header
    symbols = parsed.dynamic.symbol_metadata.symbols if parsed.dynamic is not None else ()
    snapshot_symbols = [
        {"name": symbol.name, "virtual_address": symbol.value, "size_bytes": symbol.size}
        for symbol in islice((symbol for symbol in symbols if symbol.name in _SNAPSHOT_NAMES), 16)
    ]
    return {
        "apk_sha256": apk_digest,
        "libapp_sha256": payload_digest,
        "abi": abi,
        "identity": asdict(binary.identity),
        "elf": {
            "status": parsed.status.value,
            "reason_code": parsed.reason_code,
            "class_bits": header.class_bits if header else None,
            "machine": header.e_machine if header else None,
            "endianness": header.endianness.value if header else None,
            "type": header.e_type if header else None,
        },
        "probe_status": binary.status.value,
        "probe_reason_code": binary.reason_code,
        "profile": binary.profile,
        "probe_bytes_read": batch.probe_bytes_read,
        "probe_elf_bytes_read": batch.elf_bytes_read,
        "ledger_elf_bytes_read": parsed.bytes_read,
        "format_ids": format_ids,
        "snapshot_symbols": snapshot_symbols,
        "snapshot_symbols_omitted": sum(symbol.name in _SNAPSHOT_NAMES for symbol in symbols) - len(snapshot_symbols),
        "regions": [asdict(region) for region in binary.regions],
        "images": [asdict(image) for image in binary.images],
        "compressed_pointers": binary.compressed_pointers,
        "load_segments": [asdict(segment) for segment in parsed.program_headers if segment.p_type == PT_LOAD],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="Explicitly authorized fixture in Kali-only storage")
    parser.add_argument("--abi", choices=_ABIS, required=True)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        report = evaluate_fixture(args.apk, args.abi)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
        return 1
    except _EvaluationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError:
        print("evaluation-io-or-cleanup-failed", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
