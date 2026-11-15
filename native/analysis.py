"""Bounded coordination of authoritative and reconciled Native analysis."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from ramo.native.dart_semantic import analysis as dart_semantic
from ramo.native.elf import parse_elf, parse_elf_fd
from ramo.native.flutter import (
    LIBAPP_BASENAME,
    LIBFLUTTER_BASENAME,
    _standard_flutter_location,
    identify_flutter_packaging,
)
from ramo.native.flutter_aot_compat import (
    _MAX_ARTIFACT_READ_BYTES,
    _MAX_BATCH_READ_BYTES,
    DartAotProbeBatch,
    DartAotProbeResult,
    DartAotStatus,
    inspect_materialized_dart_aot,
)
from ramo.native.flutter_identity import (
    FlutterEngineIdentity,
    FlutterEngineIdentityBatch,
    FlutterEngineIdentityOptions,
    match_flutter_engine,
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
    flutter_engine_options: FlutterEngineIdentityOptions | None = None,
    flutter_aot: bool = False,
    flutter_semantic: bool = False,
) -> AuthoritativeNativeScanAnalysis:
    """Analyze an accepted inventory against the private preflight snapshot."""

    entries = sorted(inventory.retained_entries, key=lambda entry: entry.identity.physical_index)
    if len({entry.identity.physical_index for entry in entries}) != len(entries):
        raise RuntimeError("Authoritative Native inventory repeats a physical ordinal.")

    binaries: list[AuthoritativeNativeBinaryAnalysis] = []
    flutter_binaries: list[FlutterBinaryEvidence] = []
    flutter_bytes_read = 0
    flutter_indicator_count = 0
    engines: list[FlutterEngineIdentity] = []
    engine_bytes_read = 0
    aot_binaries: list[DartAotProbeResult] = []
    aot_bytes_read = 0
    semantic_result = None
    semantic_read_reservation = 0
    flutter_aot = flutter_aot or flutter_semantic
    parser_invocations = 0
    total_elf_bytes_read = 0
    size_limit = min(NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES, elf_policy.max_file_size)
    flutter_enabled = flutter_aot or flutter_evidence_policy is not None or flutter_engine_options is not None
    locations = tuple(
        _standard_flutter_location(entry.logical_path) if flutter_enabled else None for entry in entries
    )
    eligible_left = sum(entry.uncompressed_size <= size_limit for entry in entries) if flutter_enabled else 0
    apps_left = (
        sum(
            entry.uncompressed_size <= size_limit and location is not None and location[1] == LIBAPP_BASENAME
            for entry, location in zip(entries, locations, strict=True)
        )
        if flutter_evidence_policy is not None else 0
    )
    engine_hashing = (
        flutter_aot and flutter_engine_options is not None
        and flutter_engine_options.references is not None and bool(flutter_engine_options.references.records)
    )
    engines_left = sum(
        entry.uncompressed_size <= size_limit and location is not None and location[1] == LIBFLUTTER_BASENAME
        for entry, location in zip(entries, locations, strict=True)
    ) if engine_hashing else 0
    for entry, location in zip(entries, locations, strict=True):
        remaining = (policy.max_total_elf_read_bytes - total_elf_bytes_read - flutter_bytes_read
                     - engine_bytes_read - aot_bytes_read - semantic_read_reservation)
        semantic_candidate = (
            flutter_semantic and inventory.complete and entry.logical_path == dart_semantic.SUPPORTED_PATH
        )
        flutter_abi = None
        engine_abi = None
        aot_unavailable = None
        if flutter_enabled:
            eligible = entry.uncompressed_size <= size_limit
            eligible_left -= eligible
            if location is not None:
                abi, basename = location
                if basename == LIBAPP_BASENAME:
                    if flutter_evidence_policy is not None:
                        flutter_abi = abi
                        apps_left -= eligible
                    if flutter_aot:
                        aot_unavailable = DartAotProbeResult(entry.identity, abi, DartAotStatus.UNKNOWN, "aot-unavailable")
                elif basename == LIBFLUTTER_BASENAME and flutter_engine_options is not None:
                    engine_abi = abi
                    if engine_hashing:
                        engines_left -= eligible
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
        engine_result = None
        aot_result = None
        if reason is None:
            try:
                exact_names: list[bool] = []
                materialization_options = (
                    {"observe_exact_name": exact_names.append}
                    if engine_abi is not None or aot_unavailable is not None else {}
                )
                with materialize_native_payload(
                    authoritative_apk, entry, destination_directory, **materialization_options,
                ) as payload:
                    stamp = None
                    if flutter_abi is not None or engine_abi is not None or aot_unavailable is not None:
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
                    # Optional Flutter reads use capacity left after every possible later Native parse.
                    later_slots = min(eligible_left, policy.max_full_parse_results - parser_invocations)
                    native_slack = remaining - parse_result.bytes_read - later_slots * elf_policy.max_total_read_bytes
                    current_app_bytes = 0
                    if flutter_abi is not None and flutter_evidence_policy is not None:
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
                        current_app_bytes = flutter_result.bytes_read
                        flutter_bytes_read += current_app_bytes
                    reserved_app_bytes = 0
                    if flutter_evidence_policy is not None and (engine_abi is not None or aot_unavailable is not None):
                        reserved_app_bytes = min(
                            min(apps_left, later_slots) * flutter_evidence_policy.max_file_bytes,
                            flutter_evidence_policy.max_batch_bytes - flutter_bytes_read,
                        )
                    if engine_abi is not None and flutter_engine_options is not None:
                        engine_result = match_flutter_engine(
                            payload, entry.identity, engine_abi, parse_result,
                            exact_zip_name=exact_names == [True],
                            expected_stamp=stamp,
                            elf_policy=elf_policy,
                            options=flutter_engine_options,
                            byte_limit=min(
                                native_slack - reserved_app_bytes,
                                flutter_engine_options.max_batch_bytes - engine_bytes_read,
                            ),
                        )
                        engine_bytes_read += engine_result.bytes_read
                    if aot_unavailable is not None:
                        reserved_engine_bytes = 0
                        if engine_hashing and flutter_engine_options is not None:
                            reserved_engine_bytes = min(
                                min(engines_left, later_slots) * flutter_engine_options.max_file_bytes,
                                flutter_engine_options.max_batch_bytes - engine_bytes_read,
                            )
                        aot_result = inspect_materialized_dart_aot(
                            payload, aot_unavailable, parse_result,
                            exact_zip_name=exact_names == [True], stamp=stamp, elf_policy=elf_policy,
                            remaining=min(
                                native_slack - current_app_bytes - reserved_app_bytes - reserved_engine_bytes,
                                elf_policy.max_total_read_bytes - parse_result.bytes_read,
                                _MAX_ARTIFACT_READ_BYTES, _MAX_BATCH_READ_BYTES - aot_bytes_read,
                            ),
                        )
                        aot_bytes_read += aot_result.bytes_read
                        if semantic_candidate:
                            # Retain the full existing structural batch allowance for later binaries.
                            room = min(
                                native_slack - current_app_bytes - reserved_app_bytes - reserved_engine_bytes
                                - aot_result.bytes_read - (_MAX_BATCH_READ_BYTES - aot_bytes_read),
                                elf_policy.max_total_read_bytes - parse_result.bytes_read
                                - current_app_bytes - aot_result.bytes_read,
                            )
                            semantic_result = dart_semantic.inspect_semantics(
                                payload, aot_result, stamp=stamp, elf_policy=elf_policy, remaining=room,
                            )
                            # Failed attempts can have unreported reads. Charge their full grant.
                            semantic_read_reservation = (
                                semantic_result.bytes_read if semantic_result.bytes_read is not None
                                else semantic_result.read_budget_bytes
                            )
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
        if engine_abi is not None:
            if reason is not None:
                engine_result = FlutterEngineIdentity(
                    entry.identity, engine_abi, "unknown", reason,
                    bytes_read=engine_result.bytes_read if engine_result is not None else 0,
                )
            if engine_result is not None:
                engines.append(engine_result)
        if aot_unavailable is not None:
            if reason is not None:
                aot_result = replace(
                    aot_unavailable, reason_code=reason,
                    bytes_read=aot_result.bytes_read if aot_result is not None else 0,
                )
            if aot_result is not None:
                aot_binaries.append(aot_result)
        if semantic_candidate and reason is not None:
            budget_limited = reason.endswith(("-budget", "-limit", "-oversized"))
            semantic_reason = "semantic-native-budget" if budget_limited else "semantic-materialization-failed"
            if reason == "native-materialization-cleanup-failed":
                semantic_reason = "semantic-materialization-cleanup-failed"
            prior = semantic_result
            semantic_result = dart_semantic.SemanticAnalysis(
                dart_semantic.SemanticStatus.INCOMPLETE if budget_limited else dart_semantic.SemanticStatus.FAILED,
                semantic_reason,
                physical_ordinal=entry.identity.physical_index, budget_status="limited" if budget_limited else "not-assessed",
                read_budget_bytes=prior.read_budget_bytes if prior is not None else 0,
                bytes_read=prior.bytes_read if prior is not None else None,
            )

        hardening = (
            evaluate_elf_hardening(parse_result)
            if parse_result is not None and parse_result.status is ElfParseStatus.PARSED
            else None
        )
        binaries.append(AuthoritativeNativeBinaryAnalysis(entry, parse_result, hardening, reason))

    if flutter_semantic and semantic_result is None:
        semantic_result = (
            dart_semantic.SemanticAnalysis(dart_semantic.SemanticStatus.INCOMPLETE, "semantic-native-inventory-incomplete")
            if not inventory.complete else
            dart_semantic.SemanticAnalysis(dart_semantic.SemanticStatus.UNSUPPORTED, "semantic-no-arm64-libapp")
        )
    return AuthoritativeNativeScanAnalysis(
        binaries=tuple(binaries),
        flutter_packaging=identify_flutter_packaging(inventory),
        total_elf_bytes_read=total_elf_bytes_read,
        flutter_evidence=(
            FlutterEvidenceBatch(tuple(flutter_binaries), inventory.complete, flutter_bytes_read)
            if flutter_evidence_policy is not None else None
        ),
        flutter_engine_identity=(
            FlutterEngineIdentityBatch(tuple(engines), inventory.complete, engine_bytes_read)
            if flutter_engine_options is not None else None
        ),
        flutter_aot=(DartAotProbeBatch(tuple(aot_binaries), inventory.complete, total_elf_bytes_read, aot_bytes_read)
                     if flutter_aot else None),
        flutter_semantic=semantic_result,
    )
