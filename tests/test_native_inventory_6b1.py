from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ramo.core.check_results import CHECK_SOURCE_IDS
from ramo.core.context import AnalysisContext
from ramo.core.ingestion import preflight_apk
from ramo.core.rule_finalization import (
    MIGRATED_RULE_IDS,
    finalize_migrated_rule_results,
)
from ramo.models import (
    CheckOutcome,
    DecompiledLayout,
    ManifestModel,
    ReportModel,
    SourceState,
)
from ramo.native.inventory import reconcile_native_inventory
from ramo.native.flutter import identify_flutter_packaging
from ramo.native.models import (
    AuthoritativeNativeScanAnalysis,
    DEFAULT_NATIVE_INVENTORY_POLICY,
    MIB,
    NativeArchiveEntry,
    NativeArchiveIdentity,
    NativeArchiveInventory,
    NativeInventoryPolicy,
)
from ramo.orchestration import populate_coverage, record_file_source_health
from ramo.output import Output
from ramo.rules.detectors_crypto import find_hardcoded_secret_hits
from ramo.rules.registry import RULE_REGISTRY
from ramo.rules.v8_resilience import run_v8_resilience_rules
from ramo.search.binary import _extract_ascii_strings_result_cached


def make_report() -> ReportModel:
    return ReportModel(
        tool_name="RAMO",
        tool_tagline="Static review",
        tool_version="test",
        apk_path="Synthetic.apk",
        apk_name="Synthetic.apk",
        output_base="reports",
        started_at="2026-08-23T00:00:00Z",
        manifest=ManifestModel(path="AndroidManifest.xml", package="com.acme.prod"),
    )


def make_context(layout: DecompiledLayout | None = None) -> AnalysisContext:
    return AnalysisContext(
        make_report(),
        layout or DecompiledLayout(),
        Output(enable_color=False),
        max_evidence=20,
    )


def archive_entry(
    logical_path: str,
    size: int,
    *,
    compressed_size: int | None = None,
) -> NativeArchiveEntry:
    parts = logical_path.split("/")
    abi = parts[1] if len(parts) == 3 and parts[0] == "lib" else "unknown"
    return NativeArchiveEntry(
        logical_path=logical_path,
        filename=parts[-1],
        abi=abi,
        compressed_size=size if compressed_size is None else compressed_size,
        uncompressed_size=size,
        identity=NativeArchiveIdentity(
            physical_index=0,
            central_directory_offset=0,
            local_header_offset=0,
            compression_method=0,
            general_purpose_flags=0,
            crc32=0,
            compressed_size=size if compressed_size is None else compressed_size,
            uncompressed_size=size,
            logical_path=logical_path,
        ),
    )


def inventory_for(
    entries: tuple[NativeArchiveEntry, ...],
    *,
    total_count: int | None = None,
    total_bytes: int | None = None,
    entry_limit: bool = False,
    byte_limit: bool = False,
) -> NativeArchiveInventory:
    return NativeArchiveInventory(
        total_native_count=len(entries) if total_count is None else total_count,
        total_declared_native_bytes=(
            sum(entry.uncompressed_size for entry in entries)
            if total_bytes is None
            else total_bytes
        ),
        retained_entries=entries,
        entry_limit_exceeded=entry_limit,
        byte_limit_exceeded=byte_limit,
    )


def result_for(ctx: AnalysisContext, rule_id: str):
    return next(result for result in ctx.report.check_results if result.rule_id == rule_id)


class NativePreflightInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_apk(
        self,
        name: str,
        entries: tuple[tuple[str, bytes], ...],
    ) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            for logical_path, payload in entries:
                archive.writestr(logical_path, payload)
        return path

    def test_empty_inventory_is_complete_and_policy_defaults_are_exact(self) -> None:
        apk = self.write_apk("empty.apk", (("AndroidManifest.xml", b"manifest"),))
        result = preflight_apk(apk)
        inventory = result.native_inventory
        self.assertTrue(result.ok)
        self.assertTrue(inventory.complete)
        self.assertEqual(
            (inventory.total_native_count, inventory.total_declared_native_bytes, inventory.retained_entries),
            (0, 0, ()),
        )
        self.assertEqual(DEFAULT_NATIVE_INVENTORY_POLICY.max_retained_entries, 128)
        self.assertEqual(DEFAULT_NATIVE_INVENTORY_POLICY.max_retained_declared_bytes, 512 * MIB)

    def test_standard_nonstandard_nested_and_case_sensitive_classification(self) -> None:
        entries = (
            ("lib/arm64-v8a/libfoo.so", b"arm64"),
            ("lib/x86_64/libfoo.so", b"x86"),
            ("assets/native/libbar.so", b"asset"),
            ("lib/arm64-v8a/subdir/libnested.so", b"nested"),
            ("lib/arm64-v8a/not-native.SO", b"upper"),
            ("notes.txt", b"text"),
        )
        result = preflight_apk(self.write_apk("paths.apk", entries))
        retained = result.native_inventory.retained_entries
        self.assertTrue(result.ok)
        self.assertEqual(result.native_inventory.total_native_count, 4)
        self.assertEqual(
            [(entry.logical_path, entry.filename, entry.abi) for entry in retained],
            [
                ("lib/arm64-v8a/libfoo.so", "libfoo.so", "arm64-v8a"),
                ("lib/x86_64/libfoo.so", "libfoo.so", "x86_64"),
                ("assets/native/libbar.so", "libbar.so", "unknown"),
                ("lib/arm64-v8a/subdir/libnested.so", "libnested.so", "unknown"),
            ],
        )
        self.assertEqual(
            [(entry.compressed_size, entry.uncompressed_size) for entry in retained],
            [(5, 5), (3, 3), (5, 5), (6, 6)],
        )

    def test_directory_named_so_is_not_a_native_library(self) -> None:
        apk = self.root / "directory.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("assets/folder.so/", b"")
        result = preflight_apk(apk)
        self.assertTrue(result.ok)
        self.assertEqual(result.native_inventory.total_native_count, 0)

    def test_entry_and_byte_limits_truncate_analysis_without_rejecting_apk(self) -> None:
        apk = self.write_apk(
            "limits.apk",
            (
                ("lib/a/libone.so", b"1234"),
                ("lib/b/libtwo.so", b"5678"),
                ("lib/c/libthree.so", b"90"),
            ),
        )
        count_result = preflight_apk(
            apk,
            native_policy=NativeInventoryPolicy(1, 100),
        )
        self.assertTrue(count_result.ok)
        self.assertEqual(count_result.native_inventory.total_native_count, 3)
        self.assertEqual(len(count_result.native_inventory.retained_entries), 1)
        self.assertTrue(count_result.native_inventory.entry_limit_exceeded)

        byte_result = preflight_apk(
            apk,
            native_policy=NativeInventoryPolicy(10, 5),
        )
        self.assertTrue(byte_result.ok)
        self.assertEqual(byte_result.native_inventory.total_declared_native_bytes, 10)
        self.assertLessEqual(
            sum(entry.uncompressed_size for entry in byte_result.native_inventory.retained_entries),
            5,
        )
        self.assertTrue(byte_result.native_inventory.byte_limit_exceeded)

    def test_later_unsafe_entry_is_validated_after_native_retention_truncates(self) -> None:
        apk = self.write_apk(
            "late-unsafe.apk",
            (("lib/a/libone.so", b"1"), ("../escape.so", b"2")),
        )
        result = preflight_apk(
            apk,
            native_policy=NativeInventoryPolicy(1, 10),
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "unsafe-entry-path")

    def test_collision_security_gate_remains_authoritative(self) -> None:
        apk = self.write_apk(
            "collision.apk",
            (("Lib/A/libfoo.so", b"1"), ("lib/a/LIBFOO.SO", b"2")),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_two_native_colliding_entries_with_different_sizes_remain_duplicate(self) -> None:
        apk = self.write_apk(
            "native-collision-different-sizes.apk",
            (
                ("Lib/arm64-v8a/libfoo.so", b"1234"),
                ("lib/arm64-v8a/LIBFOO.so", b"12345678"),
            ),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_two_native_colliding_entries_with_same_size_remain_duplicate(self) -> None:
        apk = self.write_apk(
            "native-collision-same-size.apk",
            (
                ("Lib/arm64-v8a/libfoo.so", b"1234"),
                ("lib/arm64-v8a/LIBFOO.so", b"5678"),
            ),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_native_collision_under_byte_retention_limit_remains_duplicate(self) -> None:
        apk = self.write_apk(
            "native-collision-byte-limit.apk",
            (
                ("Lib/arm64-v8a/libfoo.so", b"12345678"),
                ("lib/arm64-v8a/LIBFOO.so", b"1234"),
            ),
        )
        result = preflight_apk(
            apk,
            native_policy=NativeInventoryPolicy(
                max_retained_entries=128,
                max_retained_declared_bytes=4,
            ),
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")


class NativeReconciliationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.apktool = self.root / "apktool"
        self.jadx = self.root / "jadx"
        self.apktool.mkdir()
        (self.jadx / "resources").mkdir(parents=True)

    def write_candidate(self, root: Path, logical_path: str, payload: bytes) -> str:
        path = root / Path(logical_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return str(path)

    def layout(self, paths: list[str]) -> DecompiledLayout:
        return DecompiledLayout(
            jadx_dir=str(self.jadx),
            apktool_dir=str(self.apktool),
            native_libs=paths,
        )

    def test_exact_apktool_match_and_jadx_duplicate_choose_one_apktool_candidate(self) -> None:
        entry = archive_entry("lib/arm64-v8a/libfoo.so", 4)
        apktool_path = self.write_candidate(self.apktool, entry.logical_path, b"same")
        jadx_path = self.write_candidate(self.jadx / "resources", entry.logical_path, b"same")
        inventory = inventory_for((entry,))
        first = reconcile_native_inventory(inventory, self.layout([jadx_path, apktool_path]))
        second = reconcile_native_inventory(inventory, self.layout([apktool_path, jadx_path]))
        self.assertEqual(first, second)
        self.assertEqual(len(first.matches), 1)
        self.assertEqual(first.matches[0].extracted_path, apktool_path)
        self.assertEqual(first.matches[0].extraction_source, "apktool")
        self.assertEqual(first.conflicting_entries, ())

    def test_duplicate_size_conflict_degrades_but_keeps_valid_canonical_match(self) -> None:
        entry = archive_entry("lib/arm64-v8a/libfoo.so", 4)
        apktool_path = self.write_candidate(self.apktool, entry.logical_path, b"good")
        jadx_path = self.write_candidate(self.jadx / "resources", entry.logical_path, b"wrong")
        result = reconcile_native_inventory(
            inventory_for((entry,)),
            self.layout([jadx_path, apktool_path]),
        )
        self.assertEqual(result.matches[0].extracted_path, apktool_path)
        self.assertEqual(result.conflicting_entries, (entry,))

    def test_missing_size_mismatch_and_extracted_only_are_not_authoritative_matches(self) -> None:
        missing = archive_entry("lib/a/libmissing.so", 4)
        mismatch = archive_entry("lib/a/libmismatch.so", 4)
        mismatch_path = self.write_candidate(self.apktool, mismatch.logical_path, b"bad-size")
        extra_path = self.write_candidate(self.apktool, "lib/a/libextra.so", b"extra")
        result = reconcile_native_inventory(
            inventory_for((missing, mismatch)),
            self.layout([extra_path, mismatch_path]),
        )
        self.assertEqual(result.matches, ())
        self.assertEqual(result.missing_entries, (missing, mismatch))
        self.assertEqual(result.conflicting_entries, (mismatch,))
        self.assertEqual(result.extracted_only_count, 1)


class NativeSourceHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.apktool = self.root / "apktool"
        self.apktool.mkdir()
        _extract_ascii_strings_result_cached.cache_clear()
        self.addCleanup(_extract_ascii_strings_result_cached.cache_clear)

    def matched_layout(self, entries: tuple[NativeArchiveEntry, ...]) -> DecompiledLayout:
        paths: list[str] = []
        for entry in entries:
            path = self.apktool / Path(entry.logical_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"x" * entry.uncompressed_size)
            paths.append(str(path))
        return DecompiledLayout(apktool_dir=str(self.apktool), native_libs=paths)

    def test_conclusively_empty_inventory_completes_both_native_sources(self) -> None:
        ctx = make_context()
        inventory = NativeArchiveInventory()
        ctx.native_scan_analysis = AuthoritativeNativeScanAnalysis((), identify_flutter_packaging(inventory), 0)
        record_file_source_health(ctx, inventory)
        for source_id in ("native_binary", "native_strings"):
            result = ctx.source_health.result(source_id)
            self.assertEqual(result.state, SourceState.COMPLETE)
            self.assertIn("no Native libraries", result.coverage_notes[0])
            self.assertNotIn("structured", result.coverage_notes[0].lower())
        self.assertEqual(ctx.native_app_files, [])

    def test_extracted_only_artifact_degrades_strings_but_not_authoritative_binary_coverage(self) -> None:
        extra = self.apktool / "lib" / "a" / "libextra.so"
        extra.parent.mkdir(parents=True)
        extra.write_bytes(b"extra")
        ctx = make_context(DecompiledLayout(
            apktool_dir=str(self.apktool),
            native_libs=[str(extra)],
        ))
        inventory = NativeArchiveInventory()
        ctx.native_scan_analysis = AuthoritativeNativeScanAnalysis((), identify_flutter_packaging(inventory), 0)
        record_file_source_health(ctx, inventory)
        self.assertEqual(ctx.source_state("native_binary"), SourceState.COMPLETE)
        self.assertEqual(ctx.source_state("native_strings"), SourceState.PARTIAL)
        self.assertEqual(ctx.native_app_files, [])

    def test_missing_binary_analysis_does_not_degrade_an_exact_string_match(self) -> None:
        entry = archive_entry("lib/a/libowned.so", 8)
        layout = self.matched_layout((entry,))
        ctx = make_context(layout)
        record_file_source_health(ctx, inventory_for((entry,)))
        self.assertEqual(ctx.source_state("native_binary"), SourceState.MISSING)
        self.assertEqual(ctx.source_state("native_strings"), SourceState.COMPLETE)
        self.assertEqual(ctx.native_app_files, layout.native_libs)

    def test_all_filtered_native_entries_are_partial(self) -> None:
        entries = (
            archive_entry("lib/a/libapp.so", 8),
            archive_entry("lib/a/libflutter.so", 8),
        )
        ctx = make_context(self.matched_layout(entries))
        record_file_source_health(ctx, inventory_for(entries))
        result = ctx.source_health.result("native_strings")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertIn("native-item-filtered", result.reason_codes)
        self.assertEqual(ctx.native_app_files, [])

    def test_all_missing_is_missing_and_one_good_plus_missing_is_partial(self) -> None:
        good = archive_entry("lib/a/libgood.so", 8)
        missing = archive_entry("lib/a/libmissing.so", 8)

        all_missing = make_context(DecompiledLayout(apktool_dir=str(self.apktool)))
        record_file_source_health(all_missing, inventory_for((good, missing)))
        self.assertEqual(all_missing.source_state("native_strings"), SourceState.MISSING)

        layout = self.matched_layout((good,))
        mixed = make_context(layout)
        record_file_source_health(mixed, inventory_for((good, missing)))
        self.assertEqual(mixed.source_state("native_strings"), SourceState.PARTIAL)
        self.assertEqual(mixed.source_health.result("native_strings").observed_items, 1)

    def test_size_mismatch_is_missing_with_symbolic_reason(self) -> None:
        entry = archive_entry("lib/a/libwrong.so", 4)
        path = self.apktool / Path(entry.logical_path)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"wrong-size")
        ctx = make_context(DecompiledLayout(
            apktool_dir=str(self.apktool), native_libs=[str(path)],
        ))
        record_file_source_health(ctx, inventory_for((entry,)))
        result = ctx.source_health.result("native_strings")
        self.assertEqual(result.state, SourceState.MISSING)
        self.assertIn("native-extraction-mismatch", result.reason_codes)

    def test_one_good_plus_oversized_is_partial(self) -> None:
        good = archive_entry("lib/a/libgood.so", 8)
        large = archive_entry("lib/a/liblarge.so", 20 * MIB + 1)
        layout = self.matched_layout((good, large))
        ctx = make_context(layout)
        record_file_source_health(ctx, inventory_for((good, large)))
        result = ctx.source_health.result("native_strings")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertIn("source-item-size-skipped", result.reason_codes)

    def test_read_failures_are_error_alone_and_partial_beside_good_input(self) -> None:
        good = archive_entry("lib/a/libgood.so", 8)
        unreadable = archive_entry("lib/a/libunreadable.so", 8)
        layout = self.matched_layout((good, unreadable))
        original_read_bytes = Path.read_bytes

        def controlled_read(path: Path) -> bytes:
            if path.name == "libunreadable.so":
                raise OSError("synthetic unreadable fixture")
            return original_read_bytes(path)

        with patch.object(Path, "read_bytes", controlled_read):
            mixed = make_context(layout)
            record_file_source_health(mixed, inventory_for((good, unreadable)))
        self.assertEqual(mixed.source_state("native_strings"), SourceState.PARTIAL)

        _extract_ascii_strings_result_cached.cache_clear()
        only_layout = DecompiledLayout(
            apktool_dir=str(self.apktool),
            native_libs=[path for path in layout.native_libs if path.endswith("libunreadable.so")],
        )
        with patch.object(Path, "read_bytes", controlled_read):
            only = make_context(only_layout)
            record_file_source_health(only, inventory_for((unreadable,)))
        self.assertEqual(only.source_state("native_strings"), SourceState.ERROR)

    def test_inventory_truncation_forces_partial_and_bounds_eligible_scanning(self) -> None:
        retained = archive_entry("lib/a/libretained.so", 8)
        layout = self.matched_layout((retained,))
        inventory = inventory_for(
            (retained,), total_count=2, total_bytes=16, entry_limit=True,
        )
        ctx = make_context(layout)
        record_file_source_health(ctx, inventory)
        result = ctx.source_health.result("native_strings")
        self.assertEqual(result.state, SourceState.PARTIAL)
        self.assertIn("native-inventory-entry-limit", result.reason_codes)
        self.assertEqual(ctx.native_app_files, layout.native_libs)

        byte_limited = make_context(layout)
        record_file_source_health(
            byte_limited,
            inventory_for(
                (retained,), total_count=2, total_bytes=600 * MIB, byte_limit=True,
            ),
        )
        byte_result = byte_limited.source_health.result("native_strings")
        self.assertEqual(byte_result.state, SourceState.PARTIAL)
        self.assertIn("native-inventory-byte-limit", byte_result.reason_codes)

    def test_authoritative_count_drives_coverage_without_public_inventory_schema(self) -> None:
        report = make_report()
        inventory = inventory_for((), total_count=7, total_bytes=70, entry_limit=True)
        populate_coverage(report, DecompiledLayout(native_libs=["one.so"]), inventory)
        self.assertEqual(report.coverage.native_libs, 7)
        self.assertFalse(hasattr(report, "native_inventory"))


class NativeCheckResultRegressionTests(unittest.TestCase):
    def test_no_native_inventory_restores_complete_zero_hit_contract_semantics(self) -> None:
        ctx = make_context()
        record_file_source_health(ctx, NativeArchiveInventory())
        for source_id in CHECK_SOURCE_IDS:
            if source_id in {"native_binary", "native_strings"}:
                continue
            ctx.source_health.record_item(
                source_id,
                SourceState.COMPLETE,
                item_key=f"{source_id}-complete",
            )
        finalize_migrated_rule_results(ctx)
        for rule_id in (
            "V2-HARDCODED-SECRETS",
            "V8-ROOT-DETECTION",
            "V8-EMULATOR-DETECTION",
        ):
            result = result_for(ctx, rule_id)
            self.assertEqual(
                (result.outcome, result.confidence, result.reason_code),
                (CheckOutcome.UNKNOWN, "Medium", "semantic-negative-not-provable"),
            )
            self.assertIn("native_strings", result.available_sources)
        self.assertEqual(
            tuple(result.rule_id for result in ctx.report.check_results),
            tuple(entry.rule_id for entry in RULE_REGISTRY),
        )
        self.assertEqual(MIGRATED_RULE_IDS, tuple(entry.rule_id for entry in RULE_REGISTRY))

    def test_existing_text_and_code_positives_win_over_missing_native_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "Signals.java"
            source.write_text(
                "class Signals {\n"
                '  String token = "ghp_Q9Aa2V4mc5Vr7Dp3yWuT8g5Z";\n'
                "  Object root = new RootBeer();\n"
                '  String emulator() { return Build.MODEL + " generic"; }\n'
                "}\n",
                encoding="utf-8",
            )
            layout = DecompiledLayout(java_files=[str(source)], apktool_dir=str(root / "apktool"))
            ctx = make_context(layout)
            missing_native = archive_entry("lib/a/libmissing.so", 8)
            record_file_source_health(ctx, inventory_for((missing_native,)))
            for source_id in ("apktool_tree", "resource_text"):
                ctx.source_health.record_item(
                    source_id, SourceState.COMPLETE, item_key=f"{source_id}-complete",
                )
            secret_hits = find_hardcoded_secret_hits(ctx.all_text_app_files, ctx.native_app_files)
            self.assertTrue(secret_hits)
            ctx.add_finding(
                rule_id="V2-HARDCODED-SECRETS",
                category="V2",
                title="Synthetic positive",
                description="Synthetic text-source regression.",
                severity="High",
                confidence="High",
                status="Confirmed",
                recommendation="Review.",
                references=[],
                evidences=secret_hits,
            )
            with redirect_stdout(io.StringIO()):
                run_v8_resilience_rules(ctx)
            finalize_migrated_rule_results(ctx)

        self.assertEqual(result_for(ctx, "V2-HARDCODED-SECRETS").outcome, CheckOutcome.FAIL)
        self.assertEqual(result_for(ctx, "V8-ROOT-DETECTION").outcome, CheckOutcome.REVIEW)
        self.assertEqual(result_for(ctx, "V8-EMULATOR-DETECTION").outcome, CheckOutcome.REVIEW)
        for rule_id in (
            "V2-HARDCODED-SECRETS",
            "V8-ROOT-DETECTION",
            "V8-EMULATOR-DETECTION",
        ):
            self.assertIn(
                "Required source native_strings is MISSING.",
                result_for(ctx, rule_id).coverage_notes,
            )


if __name__ == "__main__":
    unittest.main()
