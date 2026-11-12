from __future__ import annotations

import dataclasses
import inspect
import unittest
from pathlib import Path
from unittest.mock import patch

import ramo.core.context as context_module
import ramo.native.analysis as analysis_module
import ramo.orchestration as orchestration_module
import ramo.reporting.html_reporter as html_reporter_module
import ramo.reporting.json_reporter as json_reporter_module
import ramo.scanner as scanner_module
from ramo.models import ReportModel
from ramo.native.analysis import analyze_reconciled_native
from ramo.native.hardening import evaluate_elf_hardening
from ramo.native.inventory import NativeReconciliation, ReconciledNativeEntry
from ramo.native.models import (
    ElfBuildIdMetadata,
    ElfBuildIdStatus,
    ElfDynamicMetadata,
    ElfDynamicSymbol,
    ElfDynamicSymbolMetadata,
    ElfHardeningMetadata,
    ElfParseResult,
    ElfParserPolicy,
    ElfParseStatus,
    ElfSymbolStatus,
    FlutterPackagingMetadata,
    NativeArchiveEntry,
    NativeArchiveIdentity,
    NativeArchiveInventory,
    NativeBinaryAnalysis,
    NativeIntegrationPolicy,
    NATIVE_INTEGRATION_REASON_CODES,
    NativeScanAnalysis,
    abi_from_logical_path,
)
from ramo.rules.registry import RULES_BY_ID
from ramo.search.filters import DEFAULT_EXCLUDED_NATIVE_NAMES


def archive_entry(logical_path: str, *, size: int = 10, abi: str | None = None) -> NativeArchiveEntry:
    return NativeArchiveEntry(
        logical_path=logical_path,
        filename=logical_path.rsplit("/", 1)[-1],
        abi=abi_from_logical_path(logical_path) if abi is None else abi,
        compressed_size=size,
        uncompressed_size=size,
        identity=NativeArchiveIdentity(
            physical_index=0,
            central_directory_offset=0,
            local_header_offset=0,
            compression_method=0,
            general_purpose_flags=0,
            crc32=0,
            compressed_size=size,
            uncompressed_size=size,
            logical_path=logical_path,
        ),
    )


def reconciled(
    logical_path: str,
    *,
    physical_path: str | None = None,
    size: int = 10,
    source: str = "apktool",
    abi: str | None = None,
) -> ReconciledNativeEntry:
    return ReconciledNativeEntry(
        archive_entry=archive_entry(logical_path, size=size, abi=abi),
        extracted_path=physical_path or f"C:/private/ramo-scan-test/{logical_path}",
        extraction_source=source,
    )


def inventory_for(*matches: ReconciledNativeEntry) -> NativeArchiveInventory:
    entries = tuple(match.archive_entry for match in matches)
    return NativeArchiveInventory(
        total_native_count=len(entries),
        total_declared_native_bytes=sum(entry.uncompressed_size for entry in entries),
        retained_entries=entries,
    )


def parser_result(
    status: ElfParseStatus = ElfParseStatus.PARSED,
    *,
    size: int = 10,
    bytes_read: int = 0,
    dynamic: ElfDynamicMetadata | None = None,
    build_id: ElfBuildIdMetadata | None = None,
) -> ElfParseResult:
    kwargs: dict[str, object] = {}
    if build_id is not None:
        kwargs["build_id_metadata"] = build_id
    return ElfParseResult(
        status=status,
        reason_code="elf-parsed" if status is ElfParseStatus.PARSED else f"elf-test-{status.value}",
        file_size=size,
        bytes_read=bytes_read,
        dynamic=dynamic,
        **kwargs,
    )


def hardening_for(result: ElfParseResult | None = None) -> ElfHardeningMetadata:
    return evaluate_elf_hardening(result or parser_result())


def reconciliation_for(*matches: ReconciledNativeEntry, **kwargs: object) -> NativeReconciliation:
    return NativeReconciliation(matches=tuple(matches), **kwargs)


def run_mocked(
    *matches: ReconciledNativeEntry,
    results: list[ElfParseResult] | None = None,
    policy: NativeIntegrationPolicy | None = None,
    elf_policy: ElfParserPolicy | None = None,
) -> tuple[NativeScanAnalysis, object, object]:
    supplied = results or [parser_result(size=match.archive_entry.uncompressed_size) for match in matches]
    with (
        patch.object(analysis_module, "parse_elf", side_effect=supplied) as parser,
        patch.object(analysis_module, "evaluate_elf_hardening", side_effect=evaluate_elf_hardening) as hardening,
    ):
        result = analyze_reconciled_native(
            inventory_for(*matches),
            reconciliation_for(*matches),
            policy=policy,
            elf_policy=elf_policy,
        )
    return result, parser, hardening


def assert_path_neutral(test: unittest.TestCase, value: object) -> None:
    if isinstance(value, Path):
        test.fail("returned state contains pathlib.Path")
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            assert_path_neutral(test, getattr(value, field.name))
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            assert_path_neutral(test, item)
    elif isinstance(value, dict):
        for item in value.values():
            assert_path_neutral(test, item)


class NativeIntegrationPolicyAndModelTests(unittest.TestCase):
    def test_001_policy_defaults_are_exact(self) -> None:
        self.assertEqual(NativeIntegrationPolicy(), NativeIntegrationPolicy(8, 268435456))

    def test_002_policy_rejects_bool_values(self) -> None:
        for values in ((True, 1), (1, False)):
            with self.assertRaises(ValueError):
                NativeIntegrationPolicy(*values)

    def test_003_policy_rejects_zero_values(self) -> None:
        for values in ((0, 1), (1, 0)):
            with self.assertRaises(ValueError):
                NativeIntegrationPolicy(*values)

    def test_004_policy_rejects_negative_values(self) -> None:
        for values in ((-1, 1), (1, -1)):
            with self.assertRaises(ValueError):
                NativeIntegrationPolicy(*values)

    def test_005_binary_analysis_is_frozen(self) -> None:
        value = NativeBinaryAnalysis("lib/a/x.so", "a", parser_result(), hardening_for(), None)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            value.abi = "b"  # type: ignore[misc]

    def test_006_binary_analysis_fields_are_exact(self) -> None:
        self.assertEqual(
            [field.name for field in dataclasses.fields(NativeBinaryAnalysis)],
            ["logical_path", "abi", "parse_result", "hardening", "integration_reason_code"],
        )

    def test_007_scan_analysis_is_frozen(self) -> None:
        value = NativeScanAnalysis((), analysis_module.identify_flutter_packaging(NativeArchiveInventory()), 0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            value.total_elf_bytes_read = 1  # type: ignore[misc]

    def test_008_scan_analysis_fields_are_exact(self) -> None:
        self.assertEqual(
            [field.name for field in dataclasses.fields(NativeScanAnalysis)],
            ["binaries", "flutter_packaging", "total_elf_bytes_read"],
        )

    def test_009_scan_analysis_rejects_negative_total(self) -> None:
        with self.assertRaises(ValueError):
            NativeScanAnalysis((), analysis_module.identify_flutter_packaging(NativeArchiveInventory()), -1)

    def test_010_scan_analysis_rejects_bool_total(self) -> None:
        with self.assertRaises(ValueError):
            NativeScanAnalysis((), analysis_module.identify_flutter_packaging(NativeArchiveInventory()), True)

    def test_011_none_parse_requires_valid_reason(self) -> None:
        for reason in (None, "other"):
            with self.assertRaises(ValueError):
                NativeBinaryAnalysis("lib/a/x.so", "a", None, None, reason)

    def test_012_none_parse_requires_no_hardening(self) -> None:
        with self.assertRaises(ValueError):
            NativeBinaryAnalysis("lib/a/x.so", "a", None, hardening_for(), "native-elf-result-limit")

    def test_013_invoked_parse_requires_no_integration_reason(self) -> None:
        with self.assertRaises(ValueError):
            NativeBinaryAnalysis("lib/a/x.so", "a", parser_result(), hardening_for(), "native-elf-result-limit")

    def test_014_parsed_requires_hardening(self) -> None:
        with self.assertRaises(ValueError):
            NativeBinaryAnalysis("lib/a/x.so", "a", parser_result(), None, None)

    def test_015_nonparsed_forbids_hardening(self) -> None:
        with self.assertRaises(ValueError):
            NativeBinaryAnalysis("lib/a/x.so", "a", parser_result(ElfParseStatus.MALFORMED), hardening_for(), None)


class NativeIntegrationEligibilityTests(unittest.TestCase):
    def test_016_no_matches_invokes_parser_zero_times(self) -> None:
        with patch.object(analysis_module, "parse_elf") as parser:
            result = analyze_reconciled_native(NativeArchiveInventory(), NativeReconciliation())
        parser.assert_not_called(); self.assertEqual(result.binaries, ())

    def test_017_one_match_invokes_parser_once(self) -> None:
        _, parser, _ = run_mocked(reconciled("lib/a/one.so"))
        self.assertEqual(parser.call_count, 1)

    def test_018_two_matches_invoke_parser_once_each(self) -> None:
        _, parser, _ = run_mocked(reconciled("lib/a/one.so"), reconciled("lib/a/two.so"))
        self.assertEqual(parser.call_count, 2)

    def test_019_missing_entries_are_never_parsed(self) -> None:
        missing = archive_entry("lib/a/missing.so")
        with patch.object(analysis_module, "parse_elf") as parser:
            analyze_reconciled_native(NativeArchiveInventory(1, 10, (missing,)), NativeReconciliation(missing_entries=(missing,)))
        parser.assert_not_called()

    def test_020_extracted_only_candidates_are_never_parsed(self) -> None:
        with patch.object(analysis_module, "parse_elf") as parser:
            analyze_reconciled_native(NativeArchiveInventory(), NativeReconciliation(extracted_only_count=3))
        parser.assert_not_called()

    def test_021_conflicting_only_entries_are_never_parsed(self) -> None:
        conflict = archive_entry("lib/a/conflict.so")
        with patch.object(analysis_module, "parse_elf") as parser:
            analyze_reconciled_native(NativeArchiveInventory(1, 10, (conflict,)), NativeReconciliation(conflicting_entries=(conflict,)))
        parser.assert_not_called()

    def test_022_valid_match_also_in_conflicts_is_parsed_once(self) -> None:
        match = reconciled("lib/a/conflict.so")
        reconciliation = NativeReconciliation(matches=(match,), conflicting_entries=(match.archive_entry,))
        with patch.object(analysis_module, "parse_elf", return_value=parser_result()) as parser:
            analyze_reconciled_native(inventory_for(match), reconciliation)
        parser.assert_called_once()

    def test_023_nonstandard_so_match_is_eligible(self) -> None:
        result, parser, _ = run_mocked(reconciled("assets/native/custom.so", abi="unknown"))
        self.assertEqual((parser.call_count, result.binaries[0].abi), (1, "unknown"))

    def test_024_libapp_match_is_eligible(self) -> None:
        _, parser, _ = run_mocked(reconciled("lib/arm64-v8a/libapp.so"))
        parser.assert_called_once()

    def test_025_libflutter_match_is_eligible(self) -> None:
        _, parser, _ = run_mocked(reconciled("lib/arm64-v8a/libflutter.so"))
        parser.assert_called_once()

    def test_026_legacy_string_filter_does_not_affect_eligibility(self) -> None:
        with patch("ramo.search.filters.filter_developer_owned_paths", side_effect=AssertionError):
            _, parser, _ = run_mocked(reconciled("lib/arm64-v8a/libapp.so"))
        parser.assert_called_once()


class NativeIntegrationDeterminismTests(unittest.TestCase):
    def test_027_output_is_sorted_by_logical_path(self) -> None:
        result, _, _ = run_mocked(reconciled("lib/a/z.so"), reconciled("lib/a/a.so"))
        self.assertEqual([item.logical_path for item in result.binaries], ["lib/a/a.so", "lib/a/z.so"])

    def test_028_physical_order_does_not_change_output(self) -> None:
        a = reconciled("lib/a/a.so", physical_path="Z:/last.so")
        z = reconciled("lib/a/z.so", physical_path="A:/first.so")
        result, _, _ = run_mocked(z, a)
        self.assertEqual([item.logical_path for item in result.binaries], ["lib/a/a.so", "lib/a/z.so"])

    def test_029_extraction_source_does_not_change_order(self) -> None:
        result, _, _ = run_mocked(reconciled("lib/a/z.so", source="apktool"), reconciled("lib/a/a.so", source="jadx"))
        self.assertEqual(result.binaries[0].logical_path, "lib/a/a.so")

    def test_030_duplicate_logical_paths_fail_closed(self) -> None:
        one = reconciled("lib/a/x.so", physical_path="A:/one")
        two = reconciled("lib/a/x.so", physical_path="A:/two")
        with self.assertRaises(RuntimeError):
            analyze_reconciled_native(inventory_for(one, two), reconciliation_for(one, two))

    def test_031_repeated_inputs_produce_identical_metadata(self) -> None:
        match = reconciled("lib/a/x.so")
        first, _, _ = run_mocked(match)
        second, _, _ = run_mocked(match)
        self.assertEqual(first, second)


class NativeIntegrationInvocationTests(unittest.TestCase):
    def _status_run(self, status: ElfParseStatus) -> tuple[NativeScanAnalysis, object, object]:
        match = reconciled("lib/a/x.so")
        return run_mocked(match, results=[parser_result(status)])

    def test_032_parsed_invokes_parser_exactly_once(self) -> None:
        _, parser, _ = self._status_run(ElfParseStatus.PARSED); parser.assert_called_once()

    def test_033_parsed_invokes_hardening_exactly_once(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.PARSED); hardening.assert_called_once()

    def test_034_malformed_does_not_invoke_hardening(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.MALFORMED); hardening.assert_not_called()

    def test_035_unsupported_does_not_invoke_hardening(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.UNSUPPORTED); hardening.assert_not_called()

    def test_036_oversized_does_not_invoke_hardening(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.OVERSIZED); hardening.assert_not_called()

    def test_037_parser_budget_result_does_not_invoke_hardening(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.BUDGET_EXCEEDED); hardening.assert_not_called()

    def test_038_io_error_does_not_invoke_hardening(self) -> None:
        _, _, hardening = self._status_run(ElfParseStatus.IO_ERROR); hardening.assert_not_called()

    def test_039_build_id_does_not_trigger_second_parse(self) -> None:
        build_id = ElfBuildIdMetadata(ElfBuildIdStatus.PARSED, "elf-build-id-parsed", "aa")
        _, parser, _ = run_mocked(reconciled("lib/a/x.so"), results=[parser_result(build_id=build_id)])
        parser.assert_called_once()

    def test_040_symbol_metadata_does_not_trigger_second_parse(self) -> None:
        symbol = ElfDynamicSymbol(0, 1, "name", 0, 0, 0, 0, 0)
        symbols = ElfDynamicSymbolMetadata(ElfSymbolStatus.PARSED, "elf-symbols-parsed", "sysv", (symbol,), (), ("name",))
        dynamic = ElfDynamicMetadata((), (), None, None, None, symbols)
        _, parser, _ = run_mocked(reconciled("lib/a/x.so"), results=[parser_result(dynamic=dynamic)])
        parser.assert_called_once()

    def test_041_flutter_does_not_trigger_second_parse(self) -> None:
        _, parser, _ = run_mocked(reconciled("lib/a/libflutter.so")); parser.assert_called_once()


class NativeIntegrationFailureIsolationTests(unittest.TestCase):
    def _mixed(self, first: ElfParseStatus) -> NativeScanAnalysis:
        matches = (reconciled("lib/a/a.so"), reconciled("lib/a/b.so"))
        result, _, _ = run_mocked(*matches, results=[parser_result(first), parser_result()])
        return result

    def test_042_malformed_does_not_prevent_second_parsed(self) -> None:
        self.assertIs(self._mixed(ElfParseStatus.MALFORMED).binaries[1].parse_result.status, ElfParseStatus.PARSED)

    def test_043_unsupported_does_not_prevent_second_parsed(self) -> None:
        self.assertIs(self._mixed(ElfParseStatus.UNSUPPORTED).binaries[1].parse_result.status, ElfParseStatus.PARSED)

    def test_044_oversized_does_not_prevent_second_parsed(self) -> None:
        self.assertIs(self._mixed(ElfParseStatus.OVERSIZED).binaries[1].parse_result.status, ElfParseStatus.PARSED)

    def test_045_parser_budget_failure_does_not_consume_aggregate_reservation(self) -> None:
        result = self._mixed(ElfParseStatus.BUDGET_EXCEEDED)
        self.assertIsNotNone(result.binaries[1].parse_result)

    def test_046_io_error_does_not_prevent_second_parsed(self) -> None:
        self.assertIs(self._mixed(ElfParseStatus.IO_ERROR).binaries[1].parse_result.status, ElfParseStatus.PARSED)

    def test_047_previous_success_is_retained_after_later_failure(self) -> None:
        matches = (reconciled("lib/a/a.so"), reconciled("lib/a/b.so"))
        result, _, _ = run_mocked(*matches, results=[parser_result(), parser_result(ElfParseStatus.MALFORMED)])
        self.assertIs(result.binaries[0].parse_result.status, ElfParseStatus.PARSED)

    def test_048_unexpected_parser_exception_propagates(self) -> None:
        match = reconciled("lib/a/x.so")
        with patch.object(analysis_module, "parse_elf", side_effect=AssertionError("bug")):
            with self.assertRaises(AssertionError):
                analyze_reconciled_native(inventory_for(match), reconciliation_for(match))

    def test_049_unexpected_hardening_exception_propagates(self) -> None:
        match = reconciled("lib/a/x.so")
        with (
            patch.object(analysis_module, "parse_elf", return_value=parser_result()),
            patch.object(analysis_module, "evaluate_elf_hardening", side_effect=AssertionError("bug")),
        ):
            with self.assertRaises(AssertionError):
                analyze_reconciled_native(inventory_for(match), reconciliation_for(match))

    def test_050_unexpected_flutter_exception_propagates(self) -> None:
        with patch.object(analysis_module, "identify_flutter_packaging", side_effect=AssertionError("bug")):
            with self.assertRaises(AssertionError):
                analyze_reconciled_native(NativeArchiveInventory(), NativeReconciliation())


class NativeIntegrationResultLimitTests(unittest.TestCase):
    def _nine(self, limit: int = 8) -> tuple[NativeScanAnalysis, object]:
        matches = tuple(reconciled(f"lib/a/{index:02}.so") for index in range(9))
        result, parser, _ = run_mocked(*matches, policy=NativeIntegrationPolicy(limit, 268435456))
        return result, parser

    def test_051_default_allows_exactly_eight_invocations(self) -> None:
        _, parser = self._nine(); self.assertEqual(parser.call_count, 8)

    def test_052_ninth_entry_is_not_parsed(self) -> None:
        result, _ = self._nine(); self.assertIsNone(result.binaries[8].parse_result)

    def test_053_ninth_entry_has_lightweight_result_limit(self) -> None:
        skipped = self._nine()[0].binaries[8]
        self.assertEqual((skipped.parse_result, skipped.hardening, skipped.integration_reason_code), (None, None, "native-elf-result-limit"))

    def test_054_all_later_entries_are_represented(self) -> None:
        matches = tuple(reconciled(f"lib/a/{index:02}.so") for index in range(12))
        result, _, _ = run_mocked(*matches)
        self.assertEqual(len(result.binaries), 12)

    def test_055_skipped_entry_preserves_logical_path_and_abi(self) -> None:
        skipped = self._nine()[0].binaries[8]
        self.assertEqual((skipped.logical_path, skipped.abi), ("lib/a/08.so", "a"))

    def test_056_skipped_entry_contains_no_physical_path(self) -> None:
        skipped = self._nine()[0].binaries[8]
        self.assertNotIn("ramo-scan", repr(skipped))

    def test_057_custom_smaller_result_limit_is_exact(self) -> None:
        _, parser = self._nine(limit=2); self.assertEqual(parser.call_count, 2)


class NativeIntegrationReadBudgetTests(unittest.TestCase):
    def _policies(self, total: int = 100) -> tuple[NativeIntegrationPolicy, ElfParserPolicy]:
        return NativeIntegrationPolicy(8, total), ElfParserPolicy(max_single_read=64, max_total_read_bytes=64)

    def test_058_total_bytes_is_sum_of_invoked_results(self) -> None:
        policy, elf = self._policies(200)
        matches = (reconciled("lib/a/a.so"), reconciled("lib/a/b.so"))
        result, _, _ = run_mocked(*matches, results=[parser_result(bytes_read=10), parser_result(bytes_read=20)], policy=policy, elf_policy=elf)
        self.assertEqual(result.total_elf_bytes_read, 30)

    def test_059_total_never_exceeds_policy(self) -> None:
        policy, elf = self._policies(100)
        matches = (reconciled("lib/a/a.so"), reconciled("lib/a/b.so"))
        result, _, _ = run_mocked(*matches, results=[parser_result(bytes_read=64)], policy=policy, elf_policy=elf)
        self.assertLessEqual(result.total_elf_bytes_read, 100)

    def test_060_parser_not_invoked_without_full_reservation(self) -> None:
        policy, elf = self._policies(63)
        _, parser, _ = run_mocked(reconciled("lib/a/x.so"), policy=policy, elf_policy=elf)
        parser.assert_not_called()

    def test_061_insufficient_budget_has_fixed_reason(self) -> None:
        policy, elf = self._policies(63)
        result, _, _ = run_mocked(reconciled("lib/a/x.so"), policy=policy, elf_policy=elf)
        self.assertEqual(result.binaries[0].integration_reason_code, "native-elf-read-budget")

    def test_062_read_budget_skip_has_no_parse_result(self) -> None:
        policy, elf = self._policies(63)
        result, _, _ = run_mocked(reconciled("lib/a/x.so"), policy=policy, elf_policy=elf)
        self.assertIsNone(result.binaries[0].parse_result)

    def test_063_read_budget_skip_has_no_hardening(self) -> None:
        policy, elf = self._policies(63)
        result, _, _ = run_mocked(reconciled("lib/a/x.so"), policy=policy, elf_policy=elf)
        self.assertIsNone(result.binaries[0].hardening)

    def test_064_read_budget_skip_retains_later_entries(self) -> None:
        policy, elf = self._policies(63)
        matches = (reconciled("lib/a/a.so"), reconciled("lib/a/b.so"))
        result, _, _ = run_mocked(*matches, policy=policy, elf_policy=elf)
        self.assertEqual(len(result.binaries), 2)

    def test_065_custom_aggregate_budget_is_honored(self) -> None:
        policy, elf = self._policies(128)
        matches = tuple(reconciled(f"lib/a/{i}.so") for i in range(3))
        result, parser, _ = run_mocked(*matches, results=[parser_result(bytes_read=64), parser_result(bytes_read=64)], policy=policy, elf_policy=elf)
        self.assertEqual((parser.call_count, result.binaries[2].integration_reason_code), (2, "native-elf-read-budget"))
        self.assertTrue(all(call.kwargs["policy"] is elf for call in parser.call_args_list))

    def test_066_low_actual_reads_preserve_unused_budget(self) -> None:
        policy, elf = self._policies(128)
        matches = tuple(reconciled(f"lib/a/{i}.so") for i in range(3))
        result, parser, _ = run_mocked(*matches, results=[parser_result(bytes_read=1) for _ in matches], policy=policy, elf_policy=elf)
        self.assertEqual((parser.call_count, result.total_elf_bytes_read), (3, 3))

    def test_067_bytes_above_per_file_policy_fail_closed(self) -> None:
        policy, elf = self._policies(128)
        with self.assertRaises(RuntimeError):
            run_mocked(reconciled("lib/a/x.so"), results=[parser_result(bytes_read=65)], policy=policy, elf_policy=elf)

    def test_068_negative_parser_accounting_fails_closed(self) -> None:
        policy, elf = self._policies(128)
        with self.assertRaises(RuntimeError):
            run_mocked(reconciled("lib/a/x.so"), results=[parser_result(bytes_read=-1)], policy=policy, elf_policy=elf)


class NativeIntegrationSizeConsistencyTests(unittest.TestCase):
    def test_069_equal_parser_and_authoritative_size_succeeds(self) -> None:
        result, _, _ = run_mocked(reconciled("lib/a/x.so", size=44), results=[parser_result(size=44)])
        self.assertIsNotNone(result.binaries[0].parse_result)

    def test_070_different_parser_size_fails_closed(self) -> None:
        with self.assertRaises(RuntimeError):
            run_mocked(reconciled("lib/a/x.so", size=44), results=[parser_result(size=45)])

    def test_071_size_failure_is_not_converted_to_malformed(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "file size"):
            run_mocked(reconciled("lib/a/x.so", size=44), results=[parser_result(ElfParseStatus.MALFORMED, size=45)])

    def test_072_size_guard_does_not_claim_byte_identity(self) -> None:
        source = inspect.getsource(analysis_module)
        self.assertNotIn("hashlib", source); self.assertIn("without asserting byte identity", source)


class NativeIntegrationFlutterTests(unittest.TestCase):
    def test_073_flutter_called_exactly_once(self) -> None:
        with patch.object(analysis_module, "identify_flutter_packaging", wraps=analysis_module.identify_flutter_packaging) as flutter:
            analyze_reconciled_native(NativeArchiveInventory(), NativeReconciliation())
        flutter.assert_called_once()

    def test_074_flutter_receives_authoritative_inventory(self) -> None:
        inventory = NativeArchiveInventory()
        with patch.object(analysis_module, "identify_flutter_packaging", wraps=analysis_module.identify_flutter_packaging) as flutter:
            analyze_reconciled_native(inventory, NativeReconciliation(extracted_only_count=1))
        flutter.assert_called_once_with(inventory)

    def test_075_zero_matches_still_computes_flutter(self) -> None:
        inventory = NativeArchiveInventory()
        result = analyze_reconciled_native(inventory, NativeReconciliation())
        self.assertIsInstance(result.flutter_packaging, FlutterPackagingMetadata)

    def test_076_all_parser_failures_preserve_flutter(self) -> None:
        match = reconciled("lib/a/libflutter.so")
        expected = analysis_module.identify_flutter_packaging(inventory_for(match))
        result, _, _ = run_mocked(match, results=[parser_result(ElfParseStatus.MALFORMED)])
        self.assertEqual(result.flutter_packaging, expected)

    def test_077_result_limit_does_not_alter_flutter(self) -> None:
        matches = tuple(reconciled(f"lib/a/{i}.so") for i in range(9))
        expected = analysis_module.identify_flutter_packaging(inventory_for(*matches))
        self.assertEqual(run_mocked(*matches)[0].flutter_packaging, expected)

    def test_078_read_budget_does_not_alter_flutter(self) -> None:
        match = reconciled("lib/a/libapp.so")
        expected = analysis_module.identify_flutter_packaging(inventory_for(match))
        policy = NativeIntegrationPolicy(8, 1)
        self.assertEqual(run_mocked(match, policy=policy)[0].flutter_packaging, expected)


class NativeIntegrationPrivacyTests(unittest.TestCase):
    def _with_path(self, physical: str) -> NativeScanAnalysis:
        return run_mocked(reconciled("lib/arm64-v8a/libfoo.so", physical_path=physical))[0]

    def test_079_binary_analysis_contains_no_path_object(self) -> None:
        value = self._with_path("C:/private/ramo-scan-x/libfoo.so").binaries[0]
        assert_path_neutral(self, value)

    def test_080_scan_analysis_recursively_contains_no_path_object(self) -> None:
        assert_path_neutral(self, self._with_path("C:/private/ramo-scan-x/libfoo.so"))

    def test_081_windows_path_absent_from_returned_state(self) -> None:
        physical = "C:/Users/secret/ramo-scan-x/libfoo.so"
        self.assertNotIn(physical, repr(dataclasses.asdict(self._with_path(physical))))

    def test_082_tmp_path_absent_from_returned_state(self) -> None:
        physical = "/tmp/ramo-scan-x/libfoo.so"
        self.assertNotIn(physical, repr(dataclasses.asdict(self._with_path(physical))))

    def test_083_media_path_absent_from_returned_state(self) -> None:
        physical = "/media/share/ramo-scan-x/libfoo.so"
        self.assertNotIn(physical, repr(dataclasses.asdict(self._with_path(physical))))

    def test_084_workspace_name_absent_from_returned_state(self) -> None:
        self.assertNotIn("ramo-scan-secret", repr(self._with_path("/tmp/ramo-scan-secret/libfoo.so")))

    def test_085_parser_reason_is_symbolic_and_path_neutral(self) -> None:
        physical = "/tmp/ramo-scan-secret/libfoo.so"
        result = self._with_path(physical)
        self.assertEqual(result.binaries[0].parse_result.reason_code, "elf-parsed")

    def test_086_integration_reasons_are_exactly_approved(self) -> None:
        self.assertEqual(
            NATIVE_INTEGRATION_REASON_CODES,
            frozenset(("native-elf-result-limit", "native-elf-read-budget")),
        )


class NativeIntegrationScopeTests(unittest.TestCase):
    @staticmethod
    def _source(module: object) -> str:
        return Path(module.__file__).read_text(encoding="utf-8")

    def test_087_scanner_does_not_import_coordinator(self) -> None:
        self.assertNotIn("analyze_reconciled_native", self._source(scanner_module))

    def test_088_orchestration_does_not_import_coordinator(self) -> None:
        self.assertNotIn("analyze_reconciled_native", self._source(orchestration_module))

    def test_089_analysis_context_accepts_authoritative_state_optionally(self) -> None:
        parameters = inspect.signature(context_module.AnalysisContext).parameters
        self.assertIsNone(parameters["native_scan_analysis"].default)

    def test_090_legacy_coordinator_does_not_record_source_health(self) -> None:
        source = inspect.getsource(analyze_reconciled_native)
        self.assertNotIn("source_health", source)

    def test_091_native_strings_production_path_is_unchanged(self) -> None:
        self.assertNotIn("native_strings", inspect.getsource(analysis_module))

    def test_092_legacy_flutter_string_exclusions_remain(self) -> None:
        self.assertIn("libapp.so", DEFAULT_EXCLUDED_NATIVE_NAMES)
        self.assertIn("libflutter.so", DEFAULT_EXCLUDED_NATIVE_NAMES)

    def test_093_no_public_report_field_was_added(self) -> None:
        self.assertNotIn("native_scan_analysis", [field.name for field in dataclasses.fields(ReportModel)])

    def test_094_reporters_do_not_render_native_scan_analysis(self) -> None:
        self.assertNotIn("NativeScanAnalysis", self._source(json_reporter_module) + self._source(html_reporter_module))

    def test_095_no_rule_requires_native_binary(self) -> None:
        contracts = self._source(__import__("ramo.core.rule_finalization", fromlist=["x"]))
        self.assertNotIn('required_sources=("native_binary"', contracts)

    def test_096_all_existing_rule_contracts_are_unchanged(self) -> None:
        self.assertEqual(len(RULES_BY_ID), 43)
        self.assertNotIn("native_binary", self._source(__import__("ramo.core.rule_finalization", fromlist=["x"])))

    def test_097_no_new_finding_or_rule_id_exists(self) -> None:
        self.assertEqual(len(RULES_BY_ID), 43)
        self.assertNotIn("Finding", inspect.getsource(analysis_module))

    def test_098_no_content_hash_or_payload_verification(self) -> None:
        source = inspect.getsource(analysis_module)
        self.assertNotIn("hashlib", source); self.assertNotIn("ZipFile", source); self.assertNotIn(".read_bytes(", source)

    def test_099_no_abi_machine_correlation(self) -> None:
        source = inspect.getsource(analysis_module)
        for token in ("EM_ARM", "EM_AARCH64", "EM_386", "EM_X86_64"):
            self.assertNotIn(token, source)

    def test_100_no_public_flutter_elf_or_hardening_output(self) -> None:
        source = inspect.getsource(analysis_module)
        for token in ("ReportModel", "CheckResult", "RuleNote", "severity", "recommendation"):
            self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
