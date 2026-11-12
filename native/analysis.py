"""Bounded coordination of authoritative and reconciled Native analysis."""

from __future__ import annotations

from pathlib import Path

from ramo.native.elf import parse_elf, parse_elf_fd
from ramo.native.flutter import (
    LIBAPP_BASENAME,
    _standard_flutter_location,
    identify_flutter_packaging,
)
from ramo.native.flutter_evidence import (
    FlutterBinaryEvidence,
    FlutterEvidenceBatch,
    FlutterEvidencePolicy,
    descriptor_stamp,
    inspect_flutter_binary,
)
from ramo.native.hardening import evaluate_elf_hardening
from ramo.native.inventory import NativeReconciliation, ReconciledNativeEntry
from ramo.native.materialization import (
    NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    NativeMaterializationError,
    materialize_native_payload,
)
from ramo.native.models import (
    AuthoritativeNativeBinaryAnalysis,
    AuthoritativeNativeScanAnalysis,
    DEFAULT_ELF_PARSER_POLICY,
    DEFAULT_NATIVE_INTEGRATION_POLICY,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
    NativeArchiveEntry,
    NativeArchiveInventory,
    NativeBinaryAnalysis,
    NativeIntegrationPolicy,
    NativeScanAnalysis,
)


def _lightweight_result(
    match: ReconciledNativeEntry,
    reason_code: str,
) -> NativeBinaryAnalysis:
    return NativeBinaryAnalysis(
        logical_path=match.archive_entry.logical_path,
        abi=match.archive_entry.abi,
        parse_result=None,
        hardening=None,
        integration_reason_code=reason_code,
    )


def _validate_parser_result(
    parse_result: ElfParseResult,
    entry: NativeArchiveEntry,
    elf_policy: ElfParserPolicy,
    *,
    allow_unknown_io_size: bool = False,
) -> None:
    if not isinstance(parse_result, ElfParseResult):
        raise TypeError("parse_elf returned an unexpected result type.")
    if (
        isinstance(parse_result.bytes_read, bool)
        or not isinstance(parse_result.bytes_read, int)
        or parse_result.bytes_read < 0
        or parse_result.bytes_read > elf_policy.max_total_read_bytes
    ):
        raise RuntimeError("ELF parser byte accounting violated its policy.")
    unknown_io_size = (
        allow_unknown_io_size
        and parse_result.status is ElfParseStatus.IO_ERROR
        and parse_result.file_size == parse_result.bytes_read == 0
    )
    if (
        isinstance(parse_result.file_size, bool)
        or not isinstance(parse_result.file_size, int)
        or parse_result.file_size < 0
        or (parse_result.file_size != entry.uncompressed_size and not unknown_io_size)
    ):
        raise RuntimeError("ELF parser file size disagrees with the archive entry.")


def _ordered_matches(
    reconciliation: NativeReconciliation,
) -> tuple[ReconciledNativeEntry, ...]:
    matches = tuple(sorted(
        reconciliation.matches,
        key=lambda match: match.archive_entry.logical_path,
    ))
    logical_paths = tuple(match.archive_entry.logical_path for match in matches)
    if len(set(logical_paths)) != len(logical_paths):
        raise RuntimeError("Native reconciliation contains duplicate logical identities.")
    return matches


def analyze_reconciled_native(
    inventory: NativeArchiveInventory,
    reconciliation: NativeReconciliation,
    *,
    policy: NativeIntegrationPolicy | None = None,
    elf_policy: ElfParserPolicy | None = None,
) -> NativeScanAnalysis:
    """Analyze selected extracted candidates without asserting byte identity."""

    integration_policy = (
        DEFAULT_NATIVE_INTEGRATION_POLICY if policy is None else policy
    )
    parser_policy = DEFAULT_ELF_PARSER_POLICY if elf_policy is None else elf_policy
    flutter_packaging = identify_flutter_packaging(inventory)
    matches = _ordered_matches(reconciliation)

    binaries: list[NativeBinaryAnalysis] = []
    parser_invocations = 0
    total_elf_bytes_read = 0
    for match in matches:
        if parser_invocations >= integration_policy.max_full_parse_results:
            binaries.append(_lightweight_result(match, "native-elf-result-limit"))
            continue

        remaining_read_bytes = (
            integration_policy.max_total_elf_read_bytes - total_elf_bytes_read
        )
        if remaining_read_bytes < parser_policy.max_total_read_bytes:
            binaries.append(_lightweight_result(match, "native-elf-read-budget"))
            continue

        parse_result = parse_elf(match.extracted_path, policy=parser_policy)
        parser_invocations += 1
        _validate_parser_result(parse_result, match.archive_entry, parser_policy)
        total_elf_bytes_read += parse_result.bytes_read
        if total_elf_bytes_read > integration_policy.max_total_elf_read_bytes:
            raise RuntimeError("Native ELF read accounting exceeded its integration policy.")

        hardening = (
            evaluate_elf_hardening(parse_result)
            if parse_result.status is ElfParseStatus.PARSED
            else None
        )
        binaries.append(NativeBinaryAnalysis(
            logical_path=match.archive_entry.logical_path,
            abi=match.archive_entry.abi,
            parse_result=parse_result,
            hardening=hardening,
            integration_reason_code=None,
        ))

    return NativeScanAnalysis(
        binaries=tuple(binaries),
        flutter_packaging=flutter_packaging,
        total_elf_bytes_read=total_elf_bytes_read,
    )


def analyze_authoritative_native(
    authoritative_apk: Path,
    inventory: NativeArchiveInventory,
    destination_directory: Path,
    *,
    policy: NativeIntegrationPolicy = DEFAULT_NATIVE_INTEGRATION_POLICY,
    elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
    flutter_evidence_policy: FlutterEvidencePolicy | None = None,
) -> AuthoritativeNativeScanAnalysis:
    """Analyze an accepted inventory against the private preflight snapshot."""

    entries = sorted(inventory.retained_entries, key=lambda entry: entry.identity.physical_index)
    if len({entry.identity.physical_index for entry in entries}) != len(entries):
        raise RuntimeError("Authoritative Native inventory repeats a physical ordinal.")

    binaries: list[AuthoritativeNativeBinaryAnalysis] = []
    flutter_binaries: list[FlutterBinaryEvidence] = []
    flutter_bytes_read = 0
    flutter_indicator_count = 0
    parser_invocations = 0
    total_elf_bytes_read = 0
    size_limit = min(NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES, elf_policy.max_file_size)
    eligible_left = (
        sum(entry.uncompressed_size <= size_limit for entry in entries)
        if flutter_evidence_policy is not None else 0
    )
    for entry in entries:
        remaining = policy.max_total_elf_read_bytes - total_elf_bytes_read - flutter_bytes_read
        if flutter_evidence_policy is not None:
            eligible_left -= entry.uncompressed_size <= size_limit
            location = _standard_flutter_location(entry.logical_path)
            flutter_abi = location[0] if location and location[1] == LIBAPP_BASENAME else None
        else:
            flutter_abi = None
        if entry.uncompressed_size > NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES:
            reason = "native-materialization-oversized"
        elif entry.uncompressed_size > elf_policy.max_file_size:
            reason = "elf-file-size-limit"
        elif parser_invocations >= policy.max_full_parse_results:
            reason = "native-elf-result-limit"
        elif remaining < elf_policy.max_total_read_bytes:
            reason = "native-elf-read-budget"
        else:
            reason = None

        parse_result = None
        flutter_result = None
        if reason is None:
            try:
                with materialize_native_payload(authoritative_apk, entry, destination_directory) as payload:
                    stamp = None
                    if flutter_abi is not None:
                        try:
                            stamp = descriptor_stamp(payload.file_descriptor)
                        except OSError:
                            pass  # Preserve the independent Native parser outcome.
                    parser_invocations += 1
                    parse_result = parse_elf_fd(payload.file_descriptor, policy=elf_policy)
                    _validate_parser_result(parse_result, entry, elf_policy, allow_unknown_io_size=True)
                    if parse_result.bytes_read > remaining:
                        raise RuntimeError("Native ELF read accounting exceeded its integration policy.")
                    total_elf_bytes_read += parse_result.bytes_read
                    if flutter_abi is not None and flutter_evidence_policy is not None:
                        # Reserve worst-case reads for every later Native candidate
                        # that could still use a parser slot. Flutter uses only slack.
                        later_slots = min(eligible_left, policy.max_full_parse_results - parser_invocations)
                        reserved_bytes = later_slots * elf_policy.max_total_read_bytes
                        native_slack = remaining - parse_result.bytes_read - reserved_bytes
                        flutter_result = inspect_flutter_binary(
                            payload.file_descriptor,
                            entry.identity,
                            flutter_abi,
                            parse_result,
                            elf_policy=elf_policy,
                            policy=flutter_evidence_policy,
                            expected_stamp=stamp,
                            byte_limit=min(
                                native_slack, flutter_evidence_policy.max_batch_bytes - flutter_bytes_read,
                            ),
                            indicator_limit=flutter_evidence_policy.max_batch_indicators - flutter_indicator_count,
                        )
                        flutter_bytes_read += flutter_result.bytes_read
            except NativeMaterializationError as exc:
                # Exit can fail after a valid parser result. Keep its bytes charged.
                reason = exc.reason_code

        if flutter_abi is not None:
            if reason is not None:
                flutter_result = FlutterBinaryEvidence(
                    entry.identity, flutter_abi, "unavailable", (reason,),
                    bytes_read=flutter_result.bytes_read if flutter_result is not None else 0,
                )
            if flutter_result is not None:
                flutter_binaries.append(flutter_result)
                flutter_indicator_count += len(flutter_result.indicators)

        hardening = (
            evaluate_elf_hardening(parse_result)
            if parse_result is not None and parse_result.status is ElfParseStatus.PARSED
            else None
        )
        binaries.append(AuthoritativeNativeBinaryAnalysis(entry, parse_result, hardening, reason))

    return AuthoritativeNativeScanAnalysis(
        binaries=tuple(binaries),
        flutter_packaging=identify_flutter_packaging(inventory),
        total_elf_bytes_read=total_elf_bytes_read,
        flutter_evidence=(
            FlutterEvidenceBatch(tuple(flutter_binaries), inventory.complete, flutter_bytes_read)
            if flutter_evidence_policy is not None else None
        ),
    )
