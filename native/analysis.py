"""Bounded internal coordination of reconciled Native analysis components."""

from __future__ import annotations

from ramo.native.elf import parse_elf
from ramo.native.flutter import identify_flutter_packaging
from ramo.native.hardening import evaluate_elf_hardening
from ramo.native.inventory import NativeReconciliation, ReconciledNativeEntry
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    DEFAULT_NATIVE_INTEGRATION_POLICY,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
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
    match: ReconciledNativeEntry,
    elf_policy: ElfParserPolicy,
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
    if (
        isinstance(parse_result.file_size, bool)
        or not isinstance(parse_result.file_size, int)
        or parse_result.file_size < 0
        or parse_result.file_size != match.archive_entry.uncompressed_size
    ):
        raise RuntimeError("ELF parser file size changed after reconciliation.")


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
        _validate_parser_result(parse_result, match, parser_policy)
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
