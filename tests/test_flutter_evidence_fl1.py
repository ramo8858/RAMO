"""Synthetic ZIP and ELF coverage for the internal FL-1 evidence paths."""

from __future__ import annotations

import hashlib
import struct
import warnings
import zipfile
from contextlib import contextmanager
from dataclasses import asdict, replace
from unittest.mock import patch

import ramo.native.analysis as native
from ramo.core import ingestion
from ramo.core.ingestion import ApkPreflightLimits, FlutterAssetPolicy, capture_apk_snapshot, preflight_apk
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    ElfParseStatus,
    FlutterPackagingState,
    NativeIntegrationPolicy,
    NativeInventoryPolicy,
)
from ramo.tests import test_native_authoritative_6b6b as native_fixture
from ramo.tests.test_elf_parser_6b2 import build_elf, pack_program_header


ROOT = "assets/flutter_assets"
APP = "lib/arm64-v8a/libapp.so"
ENGINE = "lib/arm64-v8a/libflutter.so"
DATA_OFFSET = 256
URL = "https://example.invalid/café".encode()
SECRET = b"synthetic-private-value"
TEXT = b"\0" + "é ".encode() + URL + b"\0api_key=" + SECRET + b"\0"


def load_header(*, start=DATA_OFFSET, size=len(TEXT), flags=4, memory_size=None):
    return pack_program_header(
        64, "little", p_flags=flags, p_offset=start, p_vaddr=start,
        p_filesz=size, p_memsz=size if memory_size is None else memory_size,
    )


def app_elf(data=TEXT, *, machine=183, headers=None):
    if headers is None:
        headers = (load_header(size=len(data)),)
    return build_elf(
        header_overrides={"e_type": 3, "e_machine": machine},
        program_headers=headers,
        suffix=bytes(DATA_OFFSET - 64 - 56 * len(headers)) + data,
    )


class FlutterAssetTests(native_fixture.NativeProductionFixture):
    def inventory_for(self, *entries, policy=FlutterAssetPolicy(), **options):
        return preflight_apk(self.apk(*entries), flutter_asset_policy=policy, **options)

    def test_verified_identity_physical_order_and_manifest_presence_without_payload_read(self):
        apk = self.apk(
            (f"{ROOT}/z.png", b"png"),
            (f"{ROOT}/AssetManifest.bin", b"deliberately not a valid manifest"),
            (f"{ROOT}/AssetManifest.json", b"deliberately not JSON"),
            (f"{ROOT}/cafe\u0301.txt", b"text"),
        )
        with zipfile.ZipFile(apk) as archive:
            infos = archive.infolist()[1:]
            central_start = archive.start_dir
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload read")):
            result = preflight_apk(apk, flutter_asset_policy=FlutterAssetPolicy())
        self.assertTrue(result.ok, result)
        inventory = result.flutter_assets
        self.assertEqual(inventory.coverage, "observed")
        self.assertEqual(inventory.manifests_present, ("AssetManifest.bin", "AssetManifest.json"))
        self.assertEqual([item.category for item in inventory.entries], ["image", "manifest", "manifest", "text"])
        self.assertEqual(inventory.entries[-1].logical_path, f"{ROOT}/café.txt")
        previous_central = central_start
        for ordinal, (item, info) in enumerate(zip(inventory.entries, infos, strict=True), 1):
            self.assertEqual(item.identity.name, info.orig_filename)
            self.assertEqual(item.identity.ordinal, ordinal)
            self.assertEqual(item.identity.local_offset, info.header_offset)
            self.assertGreater(item.identity.central_offset, previous_central)
            self.assertEqual((item.identity.crc32, item.identity.uncompressed_size), (info.CRC, info.file_size))
            previous_central = item.identity.central_offset
        self.assertEqual(inventory, preflight_apk(apk, flutter_asset_policy=FlutterAssetPolicy()).flutter_assets)
        self.assertIsNone(preflight_apk(apk).flutter_assets)

    def test_empty_missing_and_wrong_case_root(self):
        for entries, coverage in (
            ((), "absent"),
            (((f"{ROOT}/", b""),), "observed"),
            (((f"{ROOT.upper()}/other.txt", b"data"),), "absent"),
        ):
            with self.subTest(coverage=coverage):
                inventory = self.inventory_for(*entries).flutter_assets
                self.assertEqual((inventory.coverage, inventory.entries), (coverage, ()))

        result = self.inventory_for((f"{ROOT}/", b"unexpected directory payload"))
        self.assertTrue(result.ok)
        self.assertEqual(result.flutter_assets.coverage, "unavailable")
        self.assertEqual(result.flutter_assets.reason_codes, ("flutter-asset-entry-type-mismatch",))

    def test_caps_report_omitted_rows_but_still_observe_manifest_names(self):
        entries = [(f"{ROOT}/d{i}/a.txt", b"x") for i in range(300)]
        entries += [(f"{ROOT}/{'ü' * 40}.txt", b"x"), (f"{ROOT}/a/b/c/d.txt", b"x"), (f"{ROOT}/AssetManifest.bin", b"?")]
        inventory = self.inventory_for(
            *entries, policy=FlutterAssetPolicy(
                max_retained_files=2, max_path_bytes=64, max_path_components=5, max_directory_prefixes=3,
            ),
        ).flutter_assets
        self.assertEqual(inventory.coverage, "partial")
        self.assertEqual([row.identity.ordinal for row in inventory.entries], [1, 2])
        self.assertEqual(inventory.omitted_files, 301)
        self.assertEqual(inventory.manifests_present, ("AssetManifest.bin",))
        self.assertEqual(inventory.reason_codes, (
            "flutter-asset-depth-limit", "flutter-asset-file-limit", "flutter-asset-path-limit", "flutter-asset-prefix-limit",
        ))

    def test_existing_preflight_rejections_publish_no_inventory(self):
        for names, reason in (
            (("same", "same"), "duplicate-entry-destination"),
            (("Café", "Cafe\u0301"), "duplicate-entry-destination"),
            (("A.txt", "a.txt"), "duplicate-entry-destination"),
            (("../escape",), "unsafe-entry-path"),
            (("d", "d/file"), "file-directory-destination-conflict"),
        ):
            with self.subTest(names=names), warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name", category=UserWarning)
                result = self.inventory_for(*((f"{ROOT}/{name}", b"x") for name in names))
                self.assertEqual((result.ok, result.reason_code, result.flutter_assets), (False, reason, None))
        result = self.inventory_for((f"{ROOT}/large", b"1234"), limits=ApkPreflightLimits(max_entry_count=1))
        self.assertEqual((result.reason_code, result.flutter_assets), ("entry-count-limit", None))

    def test_ambiguous_implicit_directories_withhold_asset_metadata_only(self):
        for names in (("Dir/a", "dir/b"), ("Café/a", "Cafe\u0301/b")):
            with self.subTest(names=names):
                result = self.inventory_for(*((f"{ROOT}/{name}", b"x") for name in names))
                self.assertTrue(result.ok)
                inventory = result.flutter_assets
                self.assertEqual((inventory.coverage, inventory.entries), ("unavailable", ()))
                self.assertEqual(inventory.reason_codes, ("flutter-asset-directory-alias",))

    def test_malformed_local_record_and_physical_reconciliation(self):
        apk = self.apk((f"{ROOT}/good.txt", b"data"))
        with zipfile.ZipFile(apk) as archive:
            offset = archive.infolist()[1].header_offset
        with apk.open("r+b") as handle:
            handle.seek(offset + 30)
            handle.write(b"!")
        result = preflight_apk(apk, flutter_asset_policy=FlutterAssetPolicy())
        self.assertEqual((result.reason_code, result.flutter_assets), ("invalid-zip", None))

        apk = self.apk((f"{ROOT}/good.txt", b"data"))
        with patch("ramo.core.ingestion._PhysicalZipRecord.matches", return_value=False):
            result = preflight_apk(apk, flutter_asset_policy=FlutterAssetPolicy())
        self.assertTrue(result.ok)
        self.assertEqual(result.flutter_assets.coverage, "unavailable")
        self.assertEqual(result.flutter_assets.reason_codes, ("flutter-asset-physical-mismatch",))

    def test_archive_changed_during_validation_publishes_no_inventory(self):
        apk = self.apk((f"{ROOT}/good.txt", b"data"))
        validate = ingestion._preflight_open_apk

        def validate_then_modify(*args, **kwargs):
            result = validate(*args, **kwargs)
            self.assertTrue(result.ok)
            with apk.open("ab") as handle:
                handle.write(b"synthetic change")
            return result

        with patch.object(ingestion, "_preflight_open_apk", side_effect=validate_then_modify):
            result = preflight_apk(apk, flutter_asset_policy=FlutterAssetPolicy())
        self.assertEqual((result.ok, result.reason_code, result.flutter_assets), (False, "apk-changed-during-preflight", None))


class FlutterBinaryTests(native_fixture.NativeProductionFixture):
    def analyze(self, *entries, evidence=FlutterEvidencePolicy(), native_policy=None, **options):
        apk = self.apk(*entries)
        digest = hashlib.sha256(apk.read_bytes()).digest()
        snapshot = self.root / "private snapshot.apk"
        snapshot.unlink(missing_ok=True)
        capture_apk_snapshot(apk, snapshot)
        preflight = preflight_apk(snapshot, **({"native_policy": native_policy} if native_policy else {}))
        self.assertTrue(preflight.ok, preflight)
        result = native.analyze_authoritative_native(
            snapshot, preflight.native_inventory, self.workspace_parent, flutter_evidence_policy=evidence, **options,
        )
        self.assertEqual(hashlib.sha256(apk.read_bytes()).digest(), digest)
        self.assertEqual(hashlib.sha256(snapshot.read_bytes()).digest(), digest)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return result

    def test_sectionless_offsets_utf8_chunk_boundaries_and_privacy(self):
        for chunk_bytes in (1, 3, 7, 65536):
            with self.subTest(chunk_bytes=chunk_bytes):
                result = self.analyze((APP, app_elf()), (ENGINE, app_elf()), evidence=FlutterEvidencePolicy(chunk_bytes=chunk_bytes))
                binary, = result.flutter_evidence.binaries
                self.assertEqual((binary.identity.logical_path, binary.identity.physical_index, binary.abi), (APP, 1, "arm64-v8a"))
                self.assertEqual(binary.coverage, "observed")
                self.assertEqual(binary.bytes_read, len(TEXT))
                self.assertEqual(binary.ranges_fully_inspected, 1)
                self.assertEqual([(row.category, row.byte_offset, row.byte_length) for row in binary.indicators], [
                    ("https-url", DATA_OFFSET + TEXT.index(URL), len(URL)),
                    ("credential-marker", DATA_OFFSET + TEXT.index(b"api_key="), len(b"api_key=")),
                ])
                self.assertFalse(result.binaries[0].parse_result.section_headers)
                self.assertIs(result.flutter_packaging.state, FlutterPackagingState.DETECTED)
                self.assertIsNotNone(result.binaries[1].hardening)
                for private in (str(self.root), SECRET.decode(), URL.decode()):
                    self.assertNotIn(private, str(asdict(result.flutter_evidence)))

    def test_malformed_unsupported_ambiguous_and_non_readonly_ranges(self):
        for data, reason in (
            (b"not ELF", "elf-truncated-ident"),
            (app_elf(machine=62), "flutter-elf-abi-or-type-unsupported"),
            (app_elf(headers=(load_header(size=9999),)), "elf-segment-out-of-bounds"),
            (app_elf(headers=(load_header(memory_size=2),)), "flutter-elf-range-unverified"),
            (app_elf(headers=(load_header(), load_header(flags=5))), "flutter-elf-range-unverified"),
            (app_elf(headers=(load_header(flags=6),)), "flutter-readonly-load-ranges-absent"),
        ):
            with self.subTest(reason=reason):
                result = self.analyze((APP, data))
                binary, = result.flutter_evidence.binaries
                self.assertEqual((binary.coverage, binary.bytes_read, binary.indicators), ("unavailable", 0, ()))
                self.assertEqual(binary.reason_codes, (reason,))

    def test_cross_abi_and_missing_pairs_preserve_packaging_uncertainty(self):
        result = self.analyze((APP, app_elf()), ("lib/x86_64/libflutter.so", app_elf(machine=62)))
        self.assertIs(result.flutter_packaging.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(result.flutter_evidence.binaries[0].abi, "arm64-v8a")
        result = self.analyze((ENGINE, app_elf()), ("other/libapp.so", app_elf()))
        self.assertIs(result.flutter_packaging.state, FlutterPackagingState.PARTIAL)
        self.assertEqual(result.flutter_evidence.coverage, "absent")
        result = self.analyze((ENGINE, app_elf()), (APP, app_elf()), native_policy=NativeInventoryPolicy(max_retained_entries=1))
        self.assertEqual(result.flutter_evidence.coverage, "unavailable")
        self.assertFalse(result.flutter_evidence.native_inventory_complete)

    def test_file_range_and_batch_budgets_never_emit_a_truncated_run(self):
        x86 = "lib/x86_64/libapp.so"
        for policy in (
            FlutterEvidencePolicy(max_range_bytes=14),
            FlutterEvidencePolicy(max_file_bytes=14),
            FlutterEvidencePolicy(max_batch_bytes=14),
        ):
            with self.subTest(policy=policy):
                result = self.analyze((APP, app_elf()), (x86, app_elf(machine=62)), evidence=policy)
                first, second = result.flutter_evidence.binaries
                self.assertEqual((first.coverage, first.bytes_read, first.indicators), ("partial", 14, ()))
                self.assertEqual(first.reason_codes, ("flutter-evidence-byte-budget",))
                if policy.max_batch_bytes == 14:
                    self.assertEqual((second.coverage, second.bytes_read), ("unavailable", 0))
                    self.assertEqual(result.flutter_evidence.bytes_read, 14)
                else:
                    self.assertEqual((second.coverage, second.bytes_read), ("partial", 14))

    def test_long_and_numerous_runs_are_bounded_and_deterministic(self):
        data = b"\0" + b"https://" + b"z" * 20_000 + b"\0" + (b"http://example.invalid\0" * 1000)
        evidence = FlutterEvidencePolicy(chunk_bytes=23, max_file_indicators=3, max_batch_indicators=4)
        entries = (("lib/x86_64/libapp.so", app_elf(data, machine=62)), (APP, app_elf(data)))
        result = self.analyze(*entries, evidence=evidence).flutter_evidence
        self.assertEqual(result, self.analyze(*entries, evidence=evidence).flutter_evidence)
        self.assertEqual([len(item.indicators) for item in result.binaries], [3, 1])
        self.assertEqual([item.identity.physical_index for item in result.binaries], [1, 2])
        for item in result.binaries:
            self.assertEqual(item.oversized_text_runs, 1)
            self.assertEqual(item.reason_codes, ("flutter-indicator-limit", "flutter-text-length-limit"))

    def test_non_overlapping_ranges_follow_file_order_and_exclude_executable_data(self):
        data = b"\0" + URL + b"\0"
        first, executable, second = (DATA_OFFSET + index * len(data) for index in range(3))
        elf = app_elf(data * 3, headers=(
            load_header(start=second, size=len(data)),
            load_header(start=executable, size=len(data), flags=5),
            load_header(start=first, size=len(data)),
        ))
        binary = self.analyze((APP, elf)).flutter_evidence.binaries[0]
        self.assertEqual((binary.ranges_eligible, binary.ranges_fully_inspected, binary.bytes_read), (2, 2, len(data) * 2))
        self.assertEqual([item.byte_offset for item in binary.indicators], [first + 1, second + 1])
        binary = self.analyze(
            (APP, elf), evidence=FlutterEvidencePolicy(max_file_bytes=len(data) + 4),
        ).flutter_evidence.binaries[0]
        self.assertEqual((binary.coverage, binary.ranges_fully_inspected), ("partial", 1))
        self.assertEqual([item.byte_offset for item in binary.indicators], [first + 1])

    def test_verified_absence_of_markers_is_observed_and_optional(self):
        entries = ((APP, app_elf(b"\xff\0benign\0")),)
        plain = self.analyze(*entries, evidence=None)
        result = self.analyze(*entries)
        self.assertIsNone(plain.flutter_evidence)
        self.assertEqual(result.binaries, plain.binaries)
        self.assertEqual(result.total_elf_bytes_read, plain.total_elf_bytes_read)
        self.assertEqual(result.flutter_evidence.coverage, "observed")
        self.assertEqual(result.flutter_evidence.binaries[0].indicators, ())

    def test_earlier_native_libraries_exhaust_budget_before_flutter(self):
        entries = tuple((f"lib/arm64-v8a/libother{i}.so", app_elf()) for i in range(8)) + ((APP, app_elf()), (ENGINE, app_elf()))
        result = self.analyze(*entries)
        self.assertEqual(result.binaries, self.analyze(*entries, evidence=None).binaries)
        self.assertEqual(result.flutter_evidence.binaries[0].reason_codes, ("native-elf-result-limit",))
        self.assertEqual(result.flutter_evidence.bytes_read, 0)

    def test_flutter_uses_only_native_read_slack_and_never_displaces_next_candidate(self):
        entries = ((APP, app_elf()), (ENGINE, app_elf()))
        elf_policy = replace(DEFAULT_ELF_PARSER_POLICY, max_single_read=256, max_total_read_bytes=256)
        options = dict(policy=NativeIntegrationPolicy(max_total_elf_read_bytes=380), elf_policy=elf_policy)
        result = self.analyze(*entries, **options)
        self.assertEqual(result.binaries, self.analyze(*entries, evidence=None, **options).binaries)
        self.assertIsNotNone(result.binaries[-1].hardening)
        self.assertEqual(result.flutter_evidence.bytes_read, 4)
        self.assertEqual(result.flutter_evidence.coverage, "partial")

    def test_materialization_failure_cleanup_failure_and_descriptor_change_discard_evidence(self):
        @contextmanager
        def fail_on_exit(*args):
            with materialize_native_payload(*args) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        with patch.object(native, "materialize_native_payload", side_effect=fail_on_exit):
            cleanup = self.analyze((APP, app_elf()))
        self.assertIs(cleanup.binaries[0].parse_result.status, ElfParseStatus.PARSED)
        self.assertEqual(cleanup.flutter_evidence.bytes_read, len(TEXT))
        self.assertEqual(cleanup.flutter_evidence.binaries[0].reason_codes, ("native-materialization-cleanup-failed",))
        self.assertEqual(cleanup.flutter_evidence.binaries[0].indicators, ())
        self.assertNotIn(str(self.root), repr(cleanup.flutter_evidence))

        with patch.object(native, "materialize_native_payload", side_effect=NativeMaterializationError(
            "native-materialization-crc-mismatch", str(self.root),
        )):
            failure = self.analyze((APP, app_elf())).flutter_evidence.binaries[0]
        self.assertEqual((failure.coverage, failure.bytes_read, failure.indicators), ("unavailable", 0, ()))
        self.assertEqual(failure.reason_codes, ("native-materialization-crc-mismatch",))

        with patch("ramo.native.flutter_evidence.descriptor_stamp", return_value=()):
            changed = self.analyze((APP, app_elf())).flutter_evidence.binaries[0]
        self.assertEqual(changed.reason_codes, ("flutter-descriptor-changed",))
        self.assertEqual(changed.indicators, ())

    def test_staged_payload_crc_mismatch_withholds_evidence(self):
        apk = self.apk((APP, app_elf()))
        snapshot = self.root / "private snapshot.apk"
        capture_apk_snapshot(apk, snapshot)
        original_bytes = apk.read_bytes()
        inventory = preflight_apk(snapshot).native_inventory
        entry, = inventory.retained_entries
        with snapshot.open("r+b") as handle:
            handle.seek(entry.identity.local_header_offset + 26)
            name_size, extra_size = struct.unpack("<HH", handle.read(4))
            handle.seek(name_size + extra_size + DATA_OFFSET, 1)
            handle.write(b"!")
        result = native.analyze_authoritative_native(
            snapshot, inventory, self.workspace_parent, flutter_evidence_policy=FlutterEvidencePolicy(),
        )
        binary, = result.flutter_evidence.binaries
        self.assertEqual((binary.coverage, binary.indicators), ("unavailable", ()))
        self.assertEqual(binary.reason_codes, ("native-materialization-crc-mismatch",))
        self.assertEqual(apk.read_bytes(), original_bytes)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
