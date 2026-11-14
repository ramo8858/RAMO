"""Source-shaped synthetic APKs for the private FL-4 descriptor probe."""

from __future__ import annotations

import os
import struct
from contextlib import contextmanager
from dataclasses import asdict, replace
from unittest.mock import patch

from ramo.native import flutter_aot_compat as aot
from ramo.native.analysis import analyze_authoritative_native
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, NativeIntegrationPolicy, NativeInventoryPolicy
from ramo.tests import test_elf_symbols_6b3b as elf
from ramo.tests.test_flutter_evidence_fl1 import APP, ENGINE, app_elf
from ramo.tests.test_flutter_fl2 import _FlutterFixture, engine_options, reference_for


VERSION = b"d91c0e6f35f0eb2e44124e8f42aa44a7"
LEGACY = (
    b"_kDartVmSnapshotData", b"_kDartVmSnapshotInstructions",
    b"_kDartIsolateSnapshotData", b"_kDartIsolateSnapshotInstructions",
)
OFFSETS = (0x1000, 0x2000, 0x1200, 0x2200)
FILE_SIZE = 0x3400
MACHINES = {32: 40, 64: 183}
APP_ARM32 = "lib/armeabi-v7a/libapp.so"
APP_X64 = "lib/x86_64/libapp.so"
SECRET = b"synthetic-sensitive-object-payload"


def _features(architecture=b"arm64 compressed", *, mode=b"product"):
    cpu, pointers = architecture.split()
    return (mode + b" no-code_comments no-dwarf_stack_traces_mode dedup_instructions no-tsan no-msan "
            + cpu + b" android " + pointers + b"-pointers")


def _data(features, *, version=VERSION, magic=0xDCDCF5F5, length=None, kind=3, terminated=True):
    body = version + features + (b"\0" if terminated else b"Z" * 204) + SECRET
    clustered_size = 20 + len(body)
    encoded = clustered_size - 4 if length is None else length
    image_start = (clustered_size + 63) // 64 * 64
    return (struct.pack("<Iqq", magic, encoded, kind) + body
            + bytes(image_start - clustered_size) + bytes(64)).ljust(0x140, b"\0")


def _load(offset, size, flags):
    return dict(p_type=1, p_offset=offset, p_vaddr=elf.BASE_VADDR + offset, p_paddr=0,
                p_filesz=size, p_memsz=size, p_flags=flags, p_align=0x1000)


def _fixture(*, bits=64, machine=None, features=None, vm=None, isolate=None, names=LEGACY,
             overrides=None, loads=None, count_source="sysv", instructions=(bytes(128), bytes(128))):
    if features is None:
        features = _features(b"arm no-compressed" if bits == 32 else b"arm64 compressed")
    data = (_data(features) if vm is None else vm, instructions[0],
            _data(features) if isolate is None else isolate, instructions[1])
    table = bytearray(b"\0")
    symbols = [elf.pack_symbol(bits)]
    for index, name in enumerate(names):
        source_index = index % len(OFFSETS)
        fields = dict(name_offset=len(table), info=0x11, section_index=1,
                      value=elf.BASE_VADDR + OFFSETS[source_index], size=len(data[source_index]))
        fields.update((overrides or {}).get(index, {}))
        symbols.append(elf.pack_symbol(bits, **fields))
        table.extend(name + b"\0")
    active_loads = loads if loads is not None else (_load(0, 0x1800, 4), _load(0x2000, 0x1000, 5))
    result = bytearray(elf.symbol_fixture(tuple(symbols), class_bits=bits, string_table=bytes(table),
                                         loads=active_loads, file_size=FILE_SIZE, count_source=count_source))
    struct.pack_into("<HH", result, 16, 3, MACHINES[bits] if machine is None else machine)
    for offset, contents in zip(OFFSETS, data, strict=True):
        result[offset:offset + len(contents)] = contents
    return bytes(result)


class FlutterAotCompatTests(_FlutterFixture):
    def probe(self, data, *, path=APP, **options):
        snapshot, inventory = self.snapshot((path, data))
        before = snapshot.read_bytes()
        batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent, **options)
        self.assertEqual(snapshot.read_bytes(), before)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        result, = batch.binaries
        self.assertEqual(result.physical_ordinal, 1)
        self.assertEqual(batch.probe_bytes_read, result.bytes_read)
        return result, batch

    def test_profile_matches_synthetic_elf64_with_exact_provenance(self):
        for path, data in ((APP, _fixture()),
                           (APP_X64, _fixture(machine=62, features=_features(b"x64 compressed")))):
            with self.subTest(path=path):
                result, batch = self.probe(data, path=path)
                self.assertIs(result.status, aot.DartAotStatus.CANDIDATE_UNVERIFIED)
                self.assertEqual((result.profile, result.reason_code), ("dart-3.7.0-android-product", "aot-source-profile-matched"))
                self.assertEqual(result.identity.logical_path, path)
                self.assertEqual(result.identity.physical_index, result.physical_ordinal)
                self.assertEqual(result.abi, path.split("/")[1])
                self.assertEqual([row.file_offset for row in result.regions], list(OFFSETS))
                self.assertEqual([row.virtual_address for row in result.regions], [elf.BASE_VADDR + offset for offset in OFFSETS])
                self.assertEqual([row.role for row in result.regions], ["vm-data", "vm-instructions", "isolate-data", "isolate-instructions"])
                self.assertIsNone(result.regions[3].clustered_size_bytes)
                self.assertGreater(result.regions[2].clustered_size_bytes, 52)
                self.assertLessEqual(batch.probe_bytes_read, 512)
                self.assertEqual((result, batch), self.probe(data, path=path))
                self.assertEqual(result.snapshot_format_id, VERSION.decode())
                for private in (str(self.root), SECRET.decode()):
                    self.assertNotIn(private, str(asdict(batch)))

    def test_unknown_magic_hash_truncated_header_and_malformed_lengths(self):
        features = _features()
        for data, reason in (
            (_fixture(vm=_data(features, magic=0x12345678)), "aot-snapshot-signature-unknown"),
            (_fixture(vm=_data(features, version=b"?" * 32), isolate=_data(features, version=b"?" * 32)), "aot-snapshot-version-unknown"),
            (_fixture(overrides={0: {"size": 51}}), "aot-snapshot-header-truncated"),
            (_fixture(vm=_data(features, length=-1)), "aot-snapshot-length-invalid"),
            (_fixture(vm=_data(features, length=0x1000)), "aot-snapshot-length-invalid"),
            (_fixture(vm=_data(features, length=310)), "aot-snapshot-length-invalid"),
            (_fixture(vm=_data(features, terminated=False), overrides={0: {"size": 0x200}}), "aot-snapshot-features-unavailable"),
        ):
            with self.subTest(reason=reason):
                result, _ = self.probe(data)
                self.assertEqual((result.status, result.reason_code, result.regions), (aot.DartAotStatus.UNKNOWN, reason, ()))

    def test_mapping_rejects_unmapped_spans_wrong_permissions_and_conflicts(self):
        regular_loads = (_load(0, 0x1800, 4), _load(0x2000, 0x1000, 5))
        ambiguous = dict(_load(0x3000, 0x200, 4), p_vaddr=elf.BASE_VADDR + 0x1000)
        for data, reason in (
            (_fixture(overrides={0: {"value": elf.BASE_VADDR + 0x1800}}), "aot-snapshot-range-unverified"),
            (_fixture(overrides={0: {"size": 0x900}}), "aot-snapshot-range-unverified"),
            (_fixture(loads=regular_loads + (ambiguous,)), "aot-snapshot-range-unverified"),
            (_fixture(loads=(regular_loads[0], _load(0x2000, 0x1000, 7))), "aot-snapshot-range-unverified"),
            (_fixture(overrides={0: {"value": elf.BASE_VADDR + OFFSETS[0] + 1}}), "aot-snapshot-symbol-invalid"),
            (_fixture(overrides={0: {"section_index": 0}}), "aot-snapshot-symbol-invalid"),
            (_fixture(overrides={0: {"info": 0x12}}), "aot-snapshot-symbol-invalid"),
            (_fixture(overrides={2: {"value": elf.BASE_VADDR + OFFSETS[0] + 64}}), "aot-snapshot-range-overlap"),
        ):
            with self.subTest(reason=reason):
                result, _ = self.probe(data)
                self.assertEqual((result.status, result.reason_code, result.bytes_read, result.regions),
                                 (aot.DartAotStatus.UNKNOWN, reason, 0, ()))

    def test_probe_never_reads_instruction_ranges(self):
        reads = []
        read_exact = aot.BoundedFileReader.read_exact

        def track_probe_reads(reader, offset, size):
            if reader.policy.max_total_read_bytes == 512:
                reads.append((offset, size))
            return read_exact(reader, offset, size)

        with patch.object(aot.BoundedFileReader, "read_exact", new=track_probe_reads):
            result, _ = self.probe(_fixture())
        self.assertIs(result.status, aot.DartAotStatus.CANDIDATE_UNVERIFIED)
        self.assertEqual(sum(size for _, size in reads), result.bytes_read)
        self.assertTrue(all(OFFSETS[0] <= offset < offset + size <= OFFSETS[1] for offset, size in reads))

    def test_missing_stripped_unsupported_and_ambiguous_symbol_sets(self):
        newer = (b"_kDartSnapshotData", b"_kDartSnapshotText")
        for data, status, reason in (
            (_fixture(names=()), aot.DartAotStatus.UNKNOWN, "aot-snapshot-symbols-missing"),
            (_fixture(count_source=None), aot.DartAotStatus.UNKNOWN, "aot-dynamic-symbols-unavailable"),
            (app_elf(), aot.DartAotStatus.UNKNOWN, "aot-dynamic-symbols-unavailable"),
            (_fixture(names=LEGACY[:-1]), aot.DartAotStatus.UNKNOWN, "aot-snapshot-symbols-missing"),
            (_fixture(names=LEGACY + LEGACY[:1]), aot.DartAotStatus.UNKNOWN, "aot-snapshot-symbol-conflict"),
            (_fixture(names=LEGACY + newer), aot.DartAotStatus.UNKNOWN, "aot-snapshot-symbol-conflict"),
            (_fixture(names=newer), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-symbol-layout-unsupported"),
        ):
            with self.subTest(reason=reason):
                result, _ = self.probe(data)
                self.assertEqual((result.status, result.reason_code, result.bytes_read, result.regions), (status, reason, 0, ()))

    def test_conflicting_metadata_and_unsupported_profile_combinations(self):
        old = _data(_features(), version=b"adb4292f3ec25074ca70abcd2d5c7251")
        for data, status, reason in (
            (_fixture(isolate=old), aot.DartAotStatus.UNKNOWN, "aot-snapshot-metadata-conflict"),
            (_fixture(isolate=_data(_features(mode=b"release"))), aot.DartAotStatus.UNKNOWN, "aot-snapshot-metadata-conflict"),
            (_fixture(vm=old, isolate=old), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-version-unsupported"),
            (_fixture(vm=_data(_features(), kind=2)), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-kind-unsupported"),
            (_fixture(features=_features(mode=b"release")), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-features-unsupported"),
            (_fixture(features=_features(b"arm64 no-compressed")), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-features-unsupported"),
            (_fixture(features=_features(b"x64 compressed")), aot.DartAotStatus.UNSUPPORTED, "aot-snapshot-features-unsupported"),
        ):
            with self.subTest(reason=reason):
                result, _ = self.probe(data)
                self.assertEqual((result.status, result.reason_code, result.regions), (status, reason, ()))

    def test_incompatible_abi_and_noncanonical_physical_zip_name(self):
        for path, data, status, reason in (
            (APP, _fixture(bits=32), aot.DartAotStatus.UNSUPPORTED, "aot-elf-abi-unsupported"),
            (APP, _fixture(machine=62), aot.DartAotStatus.UNSUPPORTED, "aot-elf-abi-unsupported"),
            (APP_ARM32, _fixture(bits=32), aot.DartAotStatus.UNSUPPORTED, "aot-elf-abi-unsupported"),
            ("lib/x86/libapp.so", _fixture(bits=32), aot.DartAotStatus.UNSUPPORTED, "aot-elf-abi-unsupported"),
            ("lib//arm64-v8a/libapp.so", _fixture(), aot.DartAotStatus.UNKNOWN, "aot-descriptor-unverified"),
        ):
            with self.subTest(path=path):
                result, _ = self.probe(data, path=path)
                self.assertEqual((result.status, result.reason_code, result.bytes_read), (status, reason, 0))
        secret_abi = "private-synthetic-abi"
        result, _ = self.probe(_fixture(), path=f"lib/{secret_abi}/libapp.so")
        self.assertNotIn(secret_abi, repr(result))

    def test_probe_and_native_budget_accounting_never_yield_partial_metadata(self):
        data = _fixture()
        _, baseline = self.probe(data)
        elf_budget = baseline.elf_bytes_read + 21
        reduced = replace(DEFAULT_ELF_PARSER_POLICY, max_total_read_bytes=elf_budget, max_single_read=elf_budget)
        result, batch = self.probe(data, elf_policy=reduced, policy=NativeIntegrationPolicy(max_total_elf_read_bytes=elf_budget))
        self.assertEqual((result.status, result.reason_code, result.bytes_read, result.regions),
                         (aot.DartAotStatus.UNKNOWN, "aot-probe-read-budget", 20, ()))
        self.assertLessEqual(batch.elf_bytes_read + batch.probe_bytes_read, elf_budget)
        result, _ = self.probe(data, policy=NativeIntegrationPolicy(max_total_elf_read_bytes=1))
        self.assertEqual((result.reason_code, result.bytes_read), ("native-elf-read-budget", 0))
        snapshot, inventory = self.snapshot((APP, data), (APP_X64, _fixture(machine=62, features=_features(b"x64 compressed"))))
        with patch.object(aot, "_MAX_BATCH_READ_BYTES", baseline.probe_bytes_read):
            batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent)
        self.assertEqual([row.reason_code for row in batch.binaries], ["aot-source-profile-matched", "aot-probe-read-budget"])
        self.assertEqual(batch.probe_bytes_read, baseline.probe_bytes_read)

    def test_cleanup_and_materialization_failures_never_publish_regions(self):
        @contextmanager
        def fail_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        with patch.object(aot, "materialize_native_payload", side_effect=fail_cleanup):
            result, _ = self.probe(_fixture())
        self.assertEqual((result.reason_code, result.regions, result.profile), ("native-materialization-cleanup-failed", (), None))
        self.assertGreater(result.bytes_read, 0)

        snapshot, inventory = self.snapshot((APP, _fixture()))
        entry, = inventory.retained_entries
        with snapshot.open("r+b") as handle:
            handle.seek(entry.identity.local_header_offset + 26)
            name_length, extra_length = struct.unpack("<HH", handle.read(4))
            handle.seek(name_length + extra_length + OFFSETS[0], 1)
            handle.write(b"!")
        batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent)
        result, = batch.binaries
        self.assertEqual((result.reason_code, result.regions, result.bytes_read), ("native-materialization-crc-mismatch", (), 0))
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        self.assertNotIn(str(self.root), repr(batch))

    def test_descriptor_change_after_elf_parse_suppresses_evidence(self):
        parse = aot.parse_elf_fd

        def parse_then_modify(fd, *, policy):
            parsed = parse(fd, policy=policy)
            os.ftruncate(fd, parsed.file_size - 1)
            return parsed

        with patch.object(aot, "parse_elf_fd", side_effect=parse_then_modify):
            result, _ = self.probe(_fixture())
        self.assertEqual((result.status, result.reason_code, result.regions),
                         (aot.DartAotStatus.UNKNOWN, "aot-descriptor-unverified", ()))

    def test_private_probe_preserves_fl1_and_fl2_and_respects_retained_inventory(self):
        data, engine = _fixture(), app_elf()
        snapshot, inventory = self.snapshot((APP, data), (ENGINE, engine))
        options = dict(flutter_evidence_policy=FlutterEvidencePolicy(), flutter_engine_options=engine_options(reference_for(engine)))
        before = analyze_authoritative_native(snapshot, inventory, self.workspace_parent, **options)
        batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent)
        after = analyze_authoritative_native(snapshot, inventory, self.workspace_parent, **options)
        self.assertEqual(before, after)
        self.assertEqual(before.flutter_engine_identity.binaries[0].status, "matched")
        self.assertEqual([row.identity.logical_path for row in batch.binaries], [APP])
        snapshot, inventory = self.snapshot((ENGINE, engine), (APP, data), native_policy=NativeInventoryPolicy(max_retained_entries=1))
        batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent)
        self.assertFalse(batch.native_inventory_complete)
        self.assertEqual(batch.binaries, ())
