from __future__ import annotations

import inspect
import struct
import tempfile
import unittest
import zipfile
from dataclasses import FrozenInstanceError, asdict, fields, replace
from pathlib import Path

import ramo.core.ingestion as ingestion_module
import ramo.native.elf as elf_module
import ramo.native.models as native_models
import ramo.orchestration as orchestration_module
import ramo.scanner as scanner_module
from ramo.core.ingestion import preflight_apk
from ramo.models import DecompiledLayout, ReportModel
from ramo.native.flutter import identify_flutter_packaging
from ramo.native.inventory import reconcile_native_inventory
from ramo.native.models import (
    DEFAULT_NATIVE_INVENTORY_POLICY,
    MIB,
    FlutterPackagingState,
    NativeArchiveEntry,
    NativeArchiveIdentity,
    NativeInventoryPolicy,
)


_CENTRAL_HEADER = struct.Struct("<4s6H3L5H2L")
_CENTRAL_SIGNATURE = b"PK\x01\x02"
_EOCD = struct.Struct("<4s4H2LH")
_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP64_SENTINEL = 0xFFFFFFFF


def identity(**overrides: object) -> NativeArchiveIdentity:
    values: dict[str, object] = {
        "physical_index": 2,
        "central_directory_offset": 400,
        "local_header_offset": 100,
        "compression_method": 8,
        "general_purpose_flags": 0x0800,
        "crc32": 0x89ABCDEF,
        "compressed_size": 20,
        "uncompressed_size": 40,
        "logical_path": "lib/arm64-v8a/libsample.so",
    }
    values.update(overrides)
    return NativeArchiveIdentity(**values)


def archive_entry(
    logical_path: str,
    size: int,
    *,
    physical_index: int = 0,
) -> NativeArchiveEntry:
    archive_identity = NativeArchiveIdentity(
        physical_index=physical_index,
        central_directory_offset=physical_index * 100,
        local_header_offset=physical_index * 50,
        compression_method=0,
        general_purpose_flags=0,
        crc32=0,
        compressed_size=size,
        uncompressed_size=size,
        logical_path=logical_path,
    )
    return NativeArchiveEntry(
        logical_path=logical_path,
        filename=logical_path.rsplit("/", 1)[-1],
        abi=(
            logical_path.split("/")[1]
            if logical_path.startswith("lib/") and len(logical_path.split("/")) == 3
            else "unknown"
        ),
        compressed_size=size,
        uncompressed_size=size,
        identity=archive_identity,
    )


def _classic_directory_bounds(data: bytes) -> tuple[int, int, int]:
    eocd_position = data.rfind(_EOCD_SIGNATURE)
    if eocd_position < 0:
        raise AssertionError("Synthetic ZIP EOCD missing")
    eocd = _EOCD.unpack_from(data, eocd_position)
    return eocd[6], eocd[5], eocd_position


def physical_records(path: Path) -> list[dict[str, object]]:
    data = path.read_bytes()
    central_offset, central_size, _ = _classic_directory_bounds(data)
    position = central_offset
    end = central_offset + central_size
    records: list[dict[str, object]] = []
    while position < end:
        values = _CENTRAL_HEADER.unpack_from(data, position)
        if values[0] != _CENTRAL_SIGNATURE:
            raise AssertionError("Synthetic Central Directory header missing")
        name_length, extra_length, comment_length = values[10:13]
        variable_start = position + _CENTRAL_HEADER.size
        name = data[variable_start : variable_start + name_length].decode(
            "utf-8" if values[3] & 0x0800 else "cp437"
        )
        next_position = variable_start + name_length + extra_length + comment_length
        records.append(
            {
                "physical_index": len(records),
                "central_directory_offset": position,
                "local_header_offset": values[16],
                "compression_method": values[4],
                "general_purpose_flags": values[3],
                "crc32": values[7],
                "compressed_size": values[8],
                "uncompressed_size": values[9],
                "logical_path": name,
            }
        )
        position = next_position
    if position != end:
        raise AssertionError("Synthetic Central Directory range mismatch")
    return records


def promote_native_record_to_zip64(path: Path, logical_path: str) -> dict[str, int]:
    data = bytearray(path.read_bytes())
    records = physical_records(path)
    record = next(item for item in records if item["logical_path"] == logical_path)
    position = int(record["central_directory_offset"])
    values = list(_CENTRAL_HEADER.unpack_from(data, position))
    name_length, extra_length, comment_length = values[10:13]
    variable_start = position + _CENTRAL_HEADER.size
    extra_start = variable_start + name_length
    extra_end = extra_start + extra_length
    payload = struct.pack(
        "<QQQ",
        int(record["uncompressed_size"]),
        int(record["compressed_size"]),
        int(record["local_header_offset"]),
    )
    zip64_extra = struct.pack("<HH", 0x0001, len(payload)) + payload
    values[2] = max(values[2], 45)
    values[8] = _ZIP64_SENTINEL
    values[9] = _ZIP64_SENTINEL
    values[11] = extra_length + len(zip64_extra)
    values[16] = _ZIP64_SENTINEL
    data[position : position + _CENTRAL_HEADER.size] = _CENTRAL_HEADER.pack(*values)
    data[extra_start:extra_end] = data[extra_start:extra_end] + zip64_extra

    new_eocd_position = data.rfind(_EOCD_SIGNATURE)
    eocd_values = list(_EOCD.unpack_from(data, new_eocd_position))
    eocd_values[5] += len(zip64_extra)
    data[new_eocd_position : new_eocd_position + _EOCD.size] = _EOCD.pack(
        *eocd_values
    )
    path.write_bytes(data)
    return {
        "compressed_size": int(record["compressed_size"]),
        "uncompressed_size": int(record["uncompressed_size"]),
        "local_header_offset": int(record["local_header_offset"]),
    }


class NativeArchiveIdentityModelTests(unittest.TestCase):
    def test_identity_model_is_frozen(self) -> None:
        value = identity()
        with self.assertRaises(FrozenInstanceError):
            value.physical_index = 3  # type: ignore[misc]

    def test_identity_fields_are_exact(self) -> None:
        self.assertEqual(
            [field.name for field in fields(NativeArchiveIdentity)],
            [
                "physical_index",
                "central_directory_offset",
                "local_header_offset",
                "compression_method",
                "general_purpose_flags",
                "crc32",
                "compressed_size",
                "uncompressed_size",
                "logical_path",
            ],
        )

    def test_negative_physical_index_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            identity(physical_index=-1)

    def test_negative_central_directory_offset_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            identity(central_directory_offset=-1)

    def test_negative_local_header_offset_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            identity(local_header_offset=-1)

    def test_negative_sizes_are_rejected(self) -> None:
        for field_name in ("compressed_size", "uncompressed_size"):
            with self.subTest(field_name=field_name), self.assertRaises(ValueError):
                identity(**{field_name: -1})

    def test_bool_is_rejected_for_every_integer_field(self) -> None:
        integer_fields = [
            field.name
            for field in fields(NativeArchiveIdentity)
            if field.name != "logical_path"
        ]
        for field_name in integer_fields:
            with self.subTest(field_name=field_name), self.assertRaises(ValueError):
                identity(**{field_name: True})

    def test_crc32_bounds_are_enforced(self) -> None:
        for value in (-1, 0x1_0000_0000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity(crc32=value)

    def test_compression_method_is_unsigned_16_bit(self) -> None:
        for value in (-1, 0x1_0000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity(compression_method=value)

    def test_general_purpose_flags_are_unsigned_16_bit(self) -> None:
        for value in (-1, 0x1_0000):
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity(general_purpose_flags=value)

    def test_offsets_sizes_and_index_are_unsigned_64_bit(self) -> None:
        for field_name in (
            "physical_index",
            "central_directory_offset",
            "local_header_offset",
            "compressed_size",
            "uncompressed_size",
        ):
            with self.subTest(field_name=field_name), self.assertRaises(ValueError):
                identity(**{field_name: 1 << 64})

    def test_logical_path_must_be_normalized_string_not_path(self) -> None:
        invalid = (
            Path("lib/a/lib.so"),
            "lib\\a\\lib.so",
            "/lib/a/lib.so",
            "C:/private/lib.so",
            "lib//a/lib.so",
            "lib/../a/lib.so",
            "lib/e\u0301/lib.so",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                identity(logical_path=value)

    def test_entry_requires_exact_logical_path_binding(self) -> None:
        with self.assertRaises(ValueError):
            NativeArchiveEntry(
                "lib/a/other.so",
                "other.so",
                "a",
                20,
                40,
                identity(),
            )

    def test_entry_requires_exact_size_binding(self) -> None:
        for compressed_size, uncompressed_size in ((21, 40), (20, 41)):
            with self.subTest(
                compressed_size=compressed_size,
                uncompressed_size=uncompressed_size,
            ), self.assertRaises(ValueError):
                NativeArchiveEntry(
                    identity().logical_path,
                    "libsample.so",
                    "arm64-v8a",
                    compressed_size,
                    uncompressed_size,
                    identity(),
                )

    def test_identity_has_no_filesystem_or_raw_filename_field(self) -> None:
        names = {field.name for field in fields(NativeArchiveIdentity)}
        self.assertFalse(
            names
            & {
                "path",
                "physical_path",
                "filesystem_path",
                "snapshot_path",
                "raw_filename",
                "raw_filename_bytes",
            }
        )


class NativePhysicalIdentityPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_apk(
        self,
        name: str,
        entries: tuple[tuple[str, bytes], ...],
        *,
        compression: int = zipfile.ZIP_STORED,
    ) -> Path:
        path = self.root / name
        with zipfile.ZipFile(
            path,
            "w",
            compression=compression,
            allowZip64=True,
        ) as archive:
            for logical_path, payload in entries:
                archive.writestr(logical_path, payload)
        return path

    def native_identity(self, apk: Path, logical_path: str) -> NativeArchiveIdentity:
        result = preflight_apk(apk)
        self.assertTrue(result.ok, result)
        return next(
            entry.identity
            for entry in result.native_inventory.retained_entries
            if entry.logical_path == logical_path
        )

    def test_one_native_entry_retains_exact_physical_record(self) -> None:
        logical_path = "lib/arm64-v8a/libexact-\u00e9.so"
        apk = self.write_apk(
            "exact.apk",
            (("AndroidManifest.xml", b"manifest"), (logical_path, b"native-payload")),
            compression=zipfile.ZIP_DEFLATED,
        )
        expected = physical_records(apk)[1]
        retained = self.native_identity(apk, logical_path)
        self.assertEqual(asdict(retained), expected)

    def test_physical_index_is_zero_based_central_directory_order(self) -> None:
        apk = self.write_apk(
            "order.apk",
            (
                ("notes.txt", b"0"),
                ("lib/z/libz.so", b"1"),
                ("assets/data.bin", b"2"),
                ("lib/a/liba.so", b"3"),
            ),
        )
        result = preflight_apk(apk)
        entries = result.native_inventory.retained_entries
        self.assertTrue(result.ok)
        self.assertEqual(
            [(entry.logical_path, entry.identity.physical_index) for entry in entries],
            [("lib/z/libz.so", 1), ("lib/a/liba.so", 3)],
        )

    def test_lexical_native_sorting_does_not_rewrite_identity(self) -> None:
        apk = self.write_apk(
            "lexical.apk",
            (("lib/z/libz.so", b"z"), ("lib/a/liba.so", b"a")),
        )
        entries = preflight_apk(apk).native_inventory.retained_entries
        sorted_entries = sorted(entries, key=lambda entry: entry.logical_path)
        self.assertEqual(
            [(entry.logical_path, entry.identity.physical_index) for entry in sorted_entries],
            [("lib/a/liba.so", 1), ("lib/z/libz.so", 0)],
        )

    def test_multiple_abis_retain_distinct_physical_identities(self) -> None:
        apk = self.write_apk(
            "abis.apk",
            (
                ("lib/arm64-v8a/libsame.so", b"arm64"),
                ("lib/x86_64/libsame.so", b"x86"),
            ),
        )
        entries = preflight_apk(apk).native_inventory.retained_entries
        self.assertEqual([entry.abi for entry in entries], ["arm64-v8a", "x86_64"])
        self.assertEqual([entry.identity.physical_index for entry in entries], [0, 1])
        self.assertNotEqual(
            entries[0].identity.central_directory_offset,
            entries[1].identity.central_directory_offset,
        )

    def test_non_native_entries_before_native_affect_physical_index(self) -> None:
        apk = self.write_apk(
            "prefix.apk",
            (("one.txt", b"1"), ("two.txt", b"2"), ("lib/a/lib.so", b"3")),
        )
        retained = preflight_apk(apk).native_inventory.retained_entries[0]
        self.assertEqual(retained.identity.physical_index, 2)

    def test_zip64_expanded_uncompressed_size_is_retained(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-u.apk", ((logical_path, b"zip64"),))
        expected = promote_native_record_to_zip64(apk, logical_path)
        retained = self.native_identity(apk, logical_path)
        self.assertEqual(retained.uncompressed_size, expected["uncompressed_size"])

    def test_zip64_expanded_compressed_size_is_retained(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-c.apk", ((logical_path, b"zip64"),))
        expected = promote_native_record_to_zip64(apk, logical_path)
        retained = self.native_identity(apk, logical_path)
        self.assertEqual(retained.compressed_size, expected["compressed_size"])

    def test_zip64_expanded_local_header_offset_is_retained(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-o.apk", ((logical_path, b"zip64"),))
        expected = promote_native_record_to_zip64(apk, logical_path)
        retained = self.native_identity(apk, logical_path)
        self.assertEqual(retained.local_header_offset, expected["local_header_offset"])

    def test_zip64_placeholders_are_never_retained_as_identity(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-all.apk", ((logical_path, b"zip64"),))
        promote_native_record_to_zip64(apk, logical_path)
        retained = self.native_identity(apk, logical_path)
        self.assertNotIn(
            _ZIP64_SENTINEL,
            (
                retained.compressed_size,
                retained.uncompressed_size,
                retained.local_header_offset,
            ),
        )

    def test_unsafe_native_path_still_rejected_without_inventory(self) -> None:
        apk = self.write_apk("unsafe.apk", (("../lib/a/lib.so", b"bad"),))
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "unsafe-entry-path")
        self.assertEqual(result.native_inventory.retained_entries, ())

    def test_duplicate_normalized_destination_still_rejected(self) -> None:
        apk = self.write_apk(
            "duplicate.apk",
            (("lib/a/./lib.so", b"one"), ("lib/a/lib.so", b"two")),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")
        self.assertEqual(result.native_inventory.retained_entries, ())

    def test_casefold_collision_still_rejected(self) -> None:
        apk = self.write_apk(
            "casefold.apk",
            (("lib/a/Lib.so", b"one"), ("lib/a/lib.so", b"two")),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_identity_retention_cannot_bypass_collision_checks(self) -> None:
        apk = self.write_apk(
            "collision.apk",
            (("lib/a/lib.so", b"one"), ("lib/a/./lib.so", b"two")),
        )
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertEqual(result.native_inventory.total_native_count, 0)
        self.assertEqual(result.native_inventory.retained_entries, ())

    def test_entry_limit_keeps_first_identity_and_completeness_semantics(self) -> None:
        apk = self.write_apk(
            "entry-limit.apk",
            (("lib/a/one.so", b"1"), ("lib/a/two.so", b"2")),
        )
        result = preflight_apk(apk, native_policy=NativeInventoryPolicy(1, 100))
        inventory = result.native_inventory
        self.assertTrue(result.ok)
        self.assertEqual(inventory.total_native_count, 2)
        self.assertEqual(len(inventory.retained_entries), 1)
        self.assertEqual(inventory.retained_entries[0].identity.physical_index, 0)
        self.assertTrue(inventory.entry_limit_exceeded)
        self.assertFalse(inventory.complete)

    def test_byte_limit_keeps_bounded_identity_and_skips_later_entry(self) -> None:
        apk = self.write_apk(
            "byte-limit.apk",
            (("lib/a/one.so", b"1234"), ("lib/a/two.so", b"5678")),
        )
        result = preflight_apk(apk, native_policy=NativeInventoryPolicy(10, 4))
        inventory = result.native_inventory
        self.assertTrue(result.ok)
        self.assertEqual(inventory.total_native_count, 2)
        self.assertEqual(
            [entry.logical_path for entry in inventory.retained_entries],
            ["lib/a/one.so"],
        )
        self.assertTrue(inventory.byte_limit_exceeded)
        self.assertFalse(inventory.complete)

    def test_default_native_retention_limits_are_unchanged(self) -> None:
        self.assertEqual(DEFAULT_NATIVE_INVENTORY_POLICY.max_retained_entries, 128)
        self.assertEqual(
            DEFAULT_NATIVE_INVENTORY_POLICY.max_retained_declared_bytes,
            512 * MIB,
        )


class NativePhysicalIdentityCompatibilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_apk(self, name: str, entries: tuple[tuple[str, bytes], ...]) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w") as archive:
            for logical_path, payload in entries:
                archive.writestr(logical_path, payload)
        return path

    def test_same_abi_flutter_pair_remains_detected(self) -> None:
        apk = self.write_apk(
            "flutter.apk",
            (
                ("lib/arm64-v8a/libflutter.so", b"engine"),
                ("lib/arm64-v8a/libapp.so", b"app"),
            ),
        )
        metadata = identify_flutter_packaging(preflight_apk(apk).native_inventory)
        self.assertEqual(metadata.state, FlutterPackagingState.DETECTED)

    def test_split_abi_flutter_pair_remains_partial(self) -> None:
        apk = self.write_apk(
            "split.apk",
            (
                ("lib/arm64-v8a/libflutter.so", b"engine"),
                ("lib/x86_64/libapp.so", b"app"),
            ),
        )
        metadata = identify_flutter_packaging(preflight_apk(apk).native_inventory)
        self.assertEqual(metadata.state, FlutterPackagingState.PARTIAL)

    def test_identity_does_not_affect_flutter_classification(self) -> None:
        entries = (
            archive_entry("lib/a/libflutter.so", 1, physical_index=9),
            archive_entry("lib/a/libapp.so", 1, physical_index=4),
        )
        inventory = native_models.NativeArchiveInventory(2, 2, entries)
        changed = native_models.NativeArchiveInventory(
            2,
            2,
            tuple(
                replace(
                    entry,
                    identity=replace(entry.identity, physical_index=index),
                )
                for index, entry in enumerate(entries)
            ),
        )
        self.assertEqual(
            identify_flutter_packaging(inventory),
            identify_flutter_packaging(changed),
        )

    def test_same_size_reconciliation_preserves_authoritative_identity(self) -> None:
        entry = archive_entry("lib/a/libsame.so", 4, physical_index=7)
        extracted = self.root / "apktool" / "lib" / "a" / "libsame.so"
        extracted.parent.mkdir(parents=True)
        extracted.write_bytes(b"same")
        layout = DecompiledLayout(
            apktool_dir=str(self.root / "apktool"),
            native_libs=[str(extracted)],
        )
        inventory = native_models.NativeArchiveInventory(1, 4, (entry,))
        reconciliation = reconcile_native_inventory(inventory, layout)
        self.assertEqual(len(reconciliation.matches), 1)
        self.assertIs(reconciliation.matches[0].archive_entry.identity, entry.identity)

    def test_reconciliation_does_not_infer_identity_from_extracted_path(self) -> None:
        entry = archive_entry("lib/a/libsame.so", 4, physical_index=7)
        extracted = self.root / "private" / "lib" / "a" / "libsame.so"
        extracted.parent.mkdir(parents=True)
        extracted.write_bytes(b"same")
        layout = DecompiledLayout(
            apktool_dir=str(self.root / "private"),
            native_libs=[str(extracted)],
        )
        reconciliation = reconcile_native_inventory(
            native_models.NativeArchiveInventory(1, 4, (entry,)),
            layout,
        )
        retained_state = repr(asdict(reconciliation.matches[0].archive_entry.identity))
        self.assertNotIn(str(extracted), retained_state)
        self.assertEqual(reconciliation.matches[0].archive_entry.identity, entry.identity)

    def test_recursive_inventory_state_contains_no_path_object_or_snapshot_path(self) -> None:
        entry = archive_entry("lib/a/libprivate.so", 4, physical_index=3)
        state = asdict(native_models.NativeArchiveInventory(1, 4, (entry,)))

        def walk(value: object):
            if isinstance(value, dict):
                for nested in value.values():
                    yield from walk(nested)
            elif isinstance(value, (list, tuple)):
                for nested in value:
                    yield from walk(nested)
            else:
                yield value

        leaves = tuple(walk(state))
        self.assertFalse(any(isinstance(value, Path) for value in leaves))
        self.assertFalse(any("source.apk" in value for value in leaves if isinstance(value, str)))

    def test_preflight_reason_strings_remain_path_neutral(self) -> None:
        apk = self.write_apk("unsafe.apk", (("../lib/a/lib.so", b"bad"),))
        result = preflight_apk(apk)
        self.assertFalse(result.ok)
        self.assertNotIn(str(self.root), result.message)
        self.assertNotIn(apk.name, result.message)

    def test_scanner_delegates_without_calling_materializer_or_legacy_coordinator(self) -> None:
        source = inspect.getsource(scanner_module)
        self.assertNotIn("materialize_native", source)
        self.assertNotIn("analyze_reconciled_native", source)
        self.assertIn("analyze_authoritative_native", source)

    def test_orchestration_does_not_reinvoke_native_coordinators(self) -> None:
        source = inspect.getsource(orchestration_module)
        self.assertNotIn("analyze_reconciled_native", source)
        self.assertNotIn("analyze_authoritative_native", source)

    def test_extracted_inventory_reconciliation_does_not_set_binary_health(self) -> None:
        inventory_source = inspect.getsource(
            __import__("ramo.native.inventory", fromlist=["apply_native_inventory_health"]).apply_native_inventory_health
        )
        self.assertNotIn('"native_binary"', inventory_source)
        self.assertIn('"native_strings"', inventory_source)

    def test_elf_parser_has_no_identity_api_change(self) -> None:
        source = inspect.getsource(elf_module)
        self.assertNotIn("NativeArchiveIdentity", source)
        self.assertNotIn("central_directory_offset", source)

    def test_report_schema_has_no_physical_identity_field(self) -> None:
        report_fields = {field.name for field in fields(ReportModel)}
        self.assertFalse(
            report_fields
            & {
                "native_archive_identity",
                "physical_index",
                "central_directory_offset",
                "local_header_offset",
                "crc32",
            }
        )

    def test_identity_is_built_only_in_existing_physical_walker(self) -> None:
        walker_source = inspect.getsource(
            ingestion_module._count_central_directory_records
        )
        preflight_source = inspect.getsource(ingestion_module.preflight_apk)
        self.assertIn("NativeArchiveIdentity(", walker_source)
        self.assertNotIn("NativeArchiveIdentity(", preflight_source)
        self.assertNotIn("infolist", walker_source)
        self.assertNotIn("ZipInfo", walker_source)

    def test_no_native_payload_extraction_helper_or_per_entry_hash_exists(self) -> None:
        ingestion_source = inspect.getsource(ingestion_module)
        identity_fields = {field.name for field in fields(NativeArchiveIdentity)}
        self.assertNotIn("materialize_native", ingestion_source)
        self.assertNotIn(".extract(", ingestion_source)
        self.assertFalse(identity_fields & {"md5", "sha256", "digest", "hash"})


if __name__ == "__main__":
    unittest.main()
