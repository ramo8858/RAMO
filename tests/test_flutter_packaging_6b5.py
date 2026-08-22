from __future__ import annotations

import copy
import dataclasses
import inspect
import subprocess
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

import ramo.cli as cli_module
import ramo.native.flutter as flutter_module
import ramo.native.hardening as hardening_module
import ramo.orchestration as orchestration_module
import ramo.reporting.html_helpers as html_helpers_module
import ramo.reporting.html_reporter as html_reporter_module
import ramo.reporting.json_reporter as json_reporter_module
import ramo.scanner as scanner_module
from ramo.core.check_results import CHECK_SOURCE_IDS
from ramo.core.ingestion import preflight_apk
from ramo.models import DecompiledLayout, ManifestModel, ReportModel
from ramo.native.flutter import (
    FLUTTER_NATIVE_BASENAMES,
    LIBAPP_BASENAME,
    LIBFLUTTER_BASENAME,
    identify_flutter_packaging,
)
from ramo.native.hardening import evaluate_elf_hardening
from ramo.native.inventory import NativeReconciliation, reconcile_native_inventory
from ramo.native.models import (
    ElfBuildIdMetadata,
    ElfBuildIdStatus,
    ElfFeatureState,
    ElfParseResult,
    ElfParseStatus,
    FlutterAbiPackaging,
    FlutterPackagingMetadata,
    FlutterPackagingState,
    NativeArchiveEntry,
    NativeArchiveIdentity,
    NativeArchiveInventory,
    abi_from_logical_path,
)
from ramo.orchestration import populate_coverage
from ramo.rules.registry import RULES_BY_ID
from ramo.search.filters import DEFAULT_EXCLUDED_NATIVE_NAMES


def archive_entry(logical_path: str, size: int = 1) -> NativeArchiveEntry:
    return NativeArchiveEntry(
        logical_path=logical_path,
        filename=logical_path.rsplit("/", 1)[-1],
        abi=abi_from_logical_path(logical_path),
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


def inventory_for(
    *logical_paths: str,
    entry_limit: bool = False,
    byte_limit: bool = False,
) -> NativeArchiveInventory:
    entries = tuple(archive_entry(path) for path in logical_paths)
    return NativeArchiveInventory(
        total_native_count=len(entries) + int(entry_limit or byte_limit),
        total_declared_native_bytes=len(entries) + int(entry_limit or byte_limit),
        retained_entries=entries,
        entry_limit_exceeded=entry_limit,
        byte_limit_exceeded=byte_limit,
    )


def complete_pair(abi: str = "arm64-v8a") -> NativeArchiveInventory:
    return inventory_for(
        f"lib/{abi}/{LIBFLUTTER_BASENAME}",
        f"lib/{abi}/{LIBAPP_BASENAME}",
    )


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-23T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml"),
    )


class FlutterPackagingModelTests(unittest.TestCase):
    def test_01_state_members_are_exact(self) -> None:
        self.assertEqual(
            [(item.name, item.value) for item in FlutterPackagingState],
            [
                ("ABSENT", "absent"),
                ("DETECTED", "detected"),
                ("PARTIAL", "partial"),
                ("UNKNOWN", "unknown"),
            ],
        )

    def test_02_abi_packaging_is_frozen(self) -> None:
        abi = FlutterAbiPackaging("arm64-v8a", True, True)
        self.assertTrue(abi.has_complete_pair)
        self.assertEqual(
            [field.name for field in dataclasses.fields(FlutterAbiPackaging)],
            ["abi", "has_libflutter", "has_libapp"],
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            abi.abi = "x86_64"  # type: ignore[misc]

    def test_03_packaging_metadata_is_frozen(self) -> None:
        metadata = identify_flutter_packaging(NativeArchiveInventory())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            metadata.state = FlutterPackagingState.UNKNOWN  # type: ignore[misc]

    def test_04_metadata_fields_are_exact(self) -> None:
        self.assertEqual(
            [field.name for field in dataclasses.fields(FlutterPackagingMetadata)],
            ["state", "reason_code", "abis"],
        )

    def test_05_evaluator_does_not_mutate_inventory(self) -> None:
        inventory = complete_pair()
        original = copy.deepcopy(inventory)
        identify_flutter_packaging(inventory)
        self.assertEqual(inventory, original)

    def test_06_evaluator_performs_no_filesystem_or_zip_io(self) -> None:
        with (
            patch("builtins.open", side_effect=AssertionError("unexpected I/O")),
            patch.object(Path, "open", side_effect=AssertionError("unexpected I/O")),
            patch.object(Path, "read_bytes", side_effect=AssertionError("unexpected I/O")),
            patch.object(zipfile, "ZipFile", side_effect=AssertionError("unexpected ZIP read")),
        ):
            metadata = identify_flutter_packaging(complete_pair())
        self.assertIs(metadata.state, FlutterPackagingState.DETECTED)

    def test_07_evaluator_performs_no_subprocess_or_network_access(self) -> None:
        with (
            patch.object(subprocess, "run", side_effect=AssertionError("unexpected command")),
            patch.object(urllib.request, "urlopen", side_effect=AssertionError("unexpected network")),
        ):
            metadata = identify_flutter_packaging(complete_pair())
        self.assertEqual(list(inspect.signature(identify_flutter_packaging).parameters), ["inventory"])
        self.assertIs(metadata.state, FlutterPackagingState.DETECTED)


class FlutterPackagingAbsenceTests(unittest.TestCase):
    def test_08_complete_empty_inventory_is_absent(self) -> None:
        self.assertEqual(
            identify_flutter_packaging(NativeArchiveInventory()),
            FlutterPackagingMetadata(
                FlutterPackagingState.ABSENT,
                "flutter-packaging-absent",
                (),
            ),
        )

    def test_09_complete_unrelated_inventory_is_absent(self) -> None:
        metadata = identify_flutter_packaging(inventory_for("lib/a/libother.so"))
        self.assertIs(metadata.state, FlutterPackagingState.ABSENT)

    def test_10_incomplete_empty_inventory_is_unknown(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(entry_limit=True))
        self.assertEqual(
            (metadata.state, metadata.reason_code),
            (
                FlutterPackagingState.UNKNOWN,
                "flutter-packaging-inventory-incomplete",
            ),
        )

    def test_11_incomplete_unrelated_inventory_is_unknown(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/a/libother.so",
            byte_limit=True,
        ))
        self.assertIs(metadata.state, FlutterPackagingState.UNKNOWN)


class FlutterPackagingExactNamingTests(unittest.TestCase):
    def test_12_standard_libflutter_only_is_partial(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(metadata.abis, (FlutterAbiPackaging("arm64-v8a", True, False),))

    def test_13_standard_libapp_only_is_partial(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(metadata.abis, (FlutterAbiPackaging("arm64-v8a", False, True),))

    def test_14_wrong_case_libflutter_does_not_count(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libFlutter.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.ABSENT)
        self.assertEqual(metadata.abis, ())

    def test_15_uppercase_libapp_does_not_count(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/LIBAPP.SO",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.ABSENT)

    def test_16_nested_libapp_is_not_standard(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/foo/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(metadata.abis, ())

    def test_17_asset_libflutter_is_not_a_standard_pair(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "assets/libflutter.so",
            "lib/arm64-v8a/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertFalse(any(abi.has_complete_pair for abi in metadata.abis))


class FlutterPackagingPairingTests(unittest.TestCase):
    def test_18_same_abi_pair_is_detected(self) -> None:
        metadata = identify_flutter_packaging(complete_pair())
        self.assertEqual(
            (metadata.state, metadata.reason_code),
            (FlutterPackagingState.DETECTED, "flutter-packaging-detected"),
        )

    def test_19_split_abi_names_are_partial(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            "lib/armeabi-v7a/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertFalse(any(abi.has_complete_pair for abi in metadata.abis))

    def test_20_two_complete_abis_are_detected(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/x86_64/libapp.so",
            "lib/arm64-v8a/libflutter.so",
            "lib/x86_64/libflutter.so",
            "lib/arm64-v8a/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.DETECTED)
        self.assertTrue(all(abi.has_complete_pair for abi in metadata.abis))

    def test_21_complete_abi_and_flutter_only_abi_is_detected(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "lib/x86_64/libflutter.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.DETECTED)

    def test_22_complete_abi_and_app_only_abi_is_detected(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "lib/x86_64/libapp.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.DETECTED)

    def test_23_inventory_order_does_not_change_state(self) -> None:
        paths = (
            "lib/x86_64/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "lib/arm64-v8a/libflutter.so",
        )
        first = identify_flutter_packaging(inventory_for(*paths))
        second = identify_flutter_packaging(inventory_for(*reversed(paths)))
        self.assertEqual(first.state, second.state)

    def test_24_abi_output_is_lexically_sorted(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/x86_64/libapp.so",
            "lib/armeabi-v7a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
        ))
        self.assertEqual(
            tuple(abi.abi for abi in metadata.abis),
            ("arm64-v8a", "armeabi-v7a", "x86_64"),
        )

    def test_25_duplicate_logical_evidence_does_not_duplicate_abi_rows(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "lib/arm64-v8a/libapp.so",
        ))
        self.assertEqual(metadata.abis, (FlutterAbiPackaging("arm64-v8a", True, True),))


class FlutterPackagingNonstandardTests(unittest.TestCase):
    def test_26_nonstandard_libflutter_cannot_be_detected(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "foo/libflutter.so",
        ))
        self.assertIs(metadata.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(metadata.abis, ())

    def test_27_nonstandard_exact_names_cannot_form_pair(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "assets/libflutter.so",
            "foo/libapp.so",
        ))
        self.assertIsNot(metadata.state, FlutterPackagingState.DETECTED)
        self.assertEqual(metadata.abis, ())

    def test_28_nonstandard_exact_names_use_documented_partial_policy(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/libapp.so",
            "assets/native/libflutter.so",
        ))
        self.assertEqual(
            (metadata.state, metadata.reason_code),
            (FlutterPackagingState.PARTIAL, "flutter-packaging-partial"),
        )


class FlutterPackagingDegradationTests(unittest.TestCase):
    def test_29_byte_truncated_inventory_without_signal_is_unknown(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(byte_limit=True))
        self.assertIs(metadata.state, FlutterPackagingState.UNKNOWN)

    def test_30_truncated_half_pair_uses_partial_policy(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            entry_limit=True,
        ))
        self.assertEqual(
            (metadata.state, metadata.reason_code),
            (FlutterPackagingState.PARTIAL, "flutter-packaging-partial"),
        )

    def test_31_truncated_retained_pair_remains_detected(self) -> None:
        metadata = identify_flutter_packaging(inventory_for(
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            entry_limit=True,
        ))
        self.assertEqual(
            (metadata.state, metadata.reason_code),
            (
                FlutterPackagingState.DETECTED,
                "flutter-packaging-detected-partial-inventory",
            ),
        )

    def test_32_incomplete_inventory_never_makes_negative_absent_claim(self) -> None:
        for inventory in (
            inventory_for(entry_limit=True),
            inventory_for("lib/a/libother.so", byte_limit=True),
        ):
            with self.subTest(inventory=inventory):
                self.assertIsNot(
                    identify_flutter_packaging(inventory).state,
                    FlutterPackagingState.ABSENT,
                )


class FlutterPackagingIsolationTests(unittest.TestCase):
    def test_33_reconciliation_is_not_required_for_archive_presence(self) -> None:
        self.assertEqual(list(inspect.signature(identify_flutter_packaging).parameters), ["inventory"])
        reconciliation = NativeReconciliation()
        self.assertEqual(reconciliation.matches, ())
        self.assertIs(
            identify_flutter_packaging(complete_pair()).state,
            FlutterPackagingState.DETECTED,
        )

    def test_34_missing_extracted_files_do_not_erase_archive_presence(self) -> None:
        inventory = complete_pair()
        reconciliation = NativeReconciliation(missing_entries=inventory.retained_entries)
        self.assertEqual(reconciliation.missing_entries, inventory.retained_entries)
        self.assertIs(identify_flutter_packaging(inventory).state, FlutterPackagingState.DETECTED)

    def test_35_extracted_size_mismatch_does_not_rewrite_archive_truth(self) -> None:
        inventory = complete_pair()
        reconciliation = NativeReconciliation(
            missing_entries=inventory.retained_entries,
            conflicting_entries=inventory.retained_entries,
        )
        self.assertTrue(reconciliation.conflicting_entries)
        self.assertIs(identify_flutter_packaging(inventory).state, FlutterPackagingState.DETECTED)

    def test_36_elf_parse_failure_does_not_affect_packaging(self) -> None:
        failure = ElfParseResult(
            status=ElfParseStatus.MALFORMED,
            reason_code="elf-invalid-magic",
            file_size=0,
            bytes_read=0,
        )
        self.assertIs(failure.status, ElfParseStatus.MALFORMED)
        self.assertNotIn("parse_elf", vars(flutter_module))
        self.assertIs(identify_flutter_packaging(complete_pair()).state, FlutterPackagingState.DETECTED)

    def test_37_hardening_status_does_not_affect_packaging(self) -> None:
        failed = ElfParseResult(
            status=ElfParseStatus.UNSUPPORTED,
            reason_code="elf-unsupported",
            file_size=0,
            bytes_read=0,
        )
        self.assertIs(
            evaluate_elf_hardening(failed).pie.state,
            ElfFeatureState.UNKNOWN,
        )
        self.assertNotIn("evaluate_elf_hardening", vars(flutter_module))
        self.assertIs(identify_flutter_packaging(complete_pair()).state, FlutterPackagingState.DETECTED)

    def test_38_build_id_status_does_not_affect_packaging(self) -> None:
        build_id = ElfBuildIdMetadata(
            ElfBuildIdStatus.UNSUPPORTED,
            "elf-build-id-conflict",
            None,
        )
        self.assertIs(build_id.status, ElfBuildIdStatus.UNSUPPORTED)
        self.assertNotIn("ElfBuildIdMetadata", vars(flutter_module))
        self.assertIs(identify_flutter_packaging(complete_pair()).state, FlutterPackagingState.DETECTED)


class FlutterPackagingScopeTests(unittest.TestCase):
    def model_fields(self) -> set[str]:
        return {
            field.name
            for model in (FlutterAbiPackaging, FlutterPackagingMetadata)
            for field in dataclasses.fields(model)
        }

    def test_39_no_dart_parser_exists(self) -> None:
        names = {name.lower() for name in vars(flutter_module)}
        self.assertFalse(any("dart" in name for name in names))
        self.assertFalse(any(name.startswith("parse") for name in names))

    def test_40_no_libapp_semantic_parser_was_added(self) -> None:
        callables = {
            name.lower()
            for name, value in vars(flutter_module).items()
            if callable(value)
        }
        self.assertFalse(any("libapp" in name and "basename" not in name for name in callables))

    def test_41_no_libflutter_semantic_parser_was_added(self) -> None:
        callables = {
            name.lower()
            for name, value in vars(flutter_module).items()
            if callable(value)
        }
        self.assertFalse(any("libflutter" in name and "basename" not in name for name in callables))

    def test_42_no_flutter_version_field_exists(self) -> None:
        self.assertNotIn("flutter_version", self.model_fields())

    def test_43_no_dart_version_field_exists(self) -> None:
        self.assertNotIn("dart_version", self.model_fields())

    def test_44_no_build_mode_field_exists(self) -> None:
        self.assertNotIn("build_mode", self.model_fields())

    def test_45_no_cve_field_exists(self) -> None:
        self.assertFalse(any("cve" in field for field in self.model_fields()))

    def test_46_no_flutter_finding_or_rule_id_exists(self) -> None:
        self.assertFalse(any("FLUTTER" in rule_id for rule_id in RULES_BY_ID))

    def test_47_no_report_or_reporter_flutter_packaging_field_exists(self) -> None:
        report_fields = {field.name for field in dataclasses.fields(ReportModel)}
        self.assertNotIn("flutter_packaging", report_fields)
        for module in (html_helpers_module, html_reporter_module, json_reporter_module):
            with self.subTest(module=module.__name__):
                self.assertNotIn("FlutterPackaging", inspect.getsource(module))

    def test_48_no_flutter_packaging_source_result_exists(self) -> None:
        self.assertNotIn("flutter_packaging", CHECK_SOURCE_IDS)
        self.assertFalse(any("flutter" in source_id for source_id in CHECK_SOURCE_IDS))

    def test_49_no_scanner_orchestration_or_cli_integration_exists(self) -> None:
        for module in (scanner_module, orchestration_module, cli_module):
            with self.subTest(module=module.__name__):
                source = inspect.getsource(module)
                self.assertNotIn("identify_flutter_packaging", source)
                self.assertNotIn("FlutterPackaging", source)

    def test_50_production_native_binary_behavior_is_unchanged(self) -> None:
        source = inspect.getsource(orchestration_module.record_file_source_health)
        self.assertIn("native-structured-analysis-unsupported", source)
        self.assertIn("Structured Native binary analysis is not implemented", source)

    def test_51_production_native_strings_behavior_is_unchanged(self) -> None:
        self.assertIn(LIBFLUTTER_BASENAME, DEFAULT_EXCLUDED_NATIVE_NAMES)
        self.assertIn(LIBAPP_BASENAME, DEFAULT_EXCLUDED_NATIVE_NAMES)
        source = inspect.getsource(orchestration_module.record_file_source_health)
        self.assertIn("inspect_binary_sources", source)
        self.assertNotIn("identify_flutter_packaging", source)


class FlutterPackagingRegressionTests(unittest.TestCase):
    def test_52_flutter_names_remain_visible_in_authoritative_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            apk = Path(temp_dir) / "synthetic.apk"
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("AndroidManifest.xml", b"manifest")
                archive.writestr("lib/arm64-v8a/libflutter.so", b"engine")
                archive.writestr("lib/arm64-v8a/libapp.so", b"app")
            result = preflight_apk(apk)
        self.assertTrue(result.ok)
        self.assertEqual(
            tuple(entry.filename for entry in result.native_inventory.retained_entries),
            (LIBFLUTTER_BASENAME, LIBAPP_BASENAME),
        )
        self.assertIs(
            identify_flutter_packaging(result.native_inventory).state,
            FlutterPackagingState.DETECTED,
        )

    def test_53_authoritative_native_coverage_count_is_unchanged(self) -> None:
        report = make_report()
        inventory = NativeArchiveInventory(
            total_native_count=7,
            total_declared_native_bytes=70,
            retained_entries=(),
            entry_limit_exceeded=True,
        )
        populate_coverage(report, DecompiledLayout(native_libs=["one.so"]), inventory)
        self.assertEqual(report.coverage.native_libs, 7)

    def test_54_native_reconciliation_behavior_is_unchanged(self) -> None:
        inventory = complete_pair()
        reconciliation = reconcile_native_inventory(inventory, DecompiledLayout())
        self.assertEqual(reconciliation.matches, ())
        self.assertEqual(reconciliation.missing_entries, inventory.retained_entries)
        self.assertEqual(reconciliation.conflicting_entries, ())

    def test_55_elf_hardening_evaluator_is_unchanged(self) -> None:
        failure = ElfParseResult(
            status=ElfParseStatus.MALFORMED,
            reason_code="elf-invalid-magic",
            file_size=0,
            bytes_read=0,
        )
        metadata = evaluate_elf_hardening(failure)
        self.assertIs(metadata.pie.state, ElfFeatureState.UNKNOWN)
        self.assertNotIn("identify_flutter_packaging", vars(hardening_module))


if __name__ == "__main__":
    unittest.main()
