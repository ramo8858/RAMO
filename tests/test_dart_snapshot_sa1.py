"""Synthetic source-derived layouts for the private SA-1 evaluator."""

from __future__ import annotations

import io
import struct
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.materialization import materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.tests import compare_dart_snapshot_sa1 as independent
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_flutter_aot_fl5 as fl5b
from ramo.tests.test_dart_snapshot_sa0 import _snapshot_data
from ramo.tests.test_flutter_aot_compat_fl4 import _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID, candidate
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


def _unsigned(value):
    groups = bytearray()
    while value >= 128:
        groups.append(value % 128)
        value //= 128
    return bytes(groups + bytes((value + 128,)))


def _stream(*values):
    return b"".join(map(_unsigned, values))


_STRING_TAG = bytes.fromhex("42 20 d7")  # 93 * 4096 + 0x42, signed stream.
_VM_ALLOCATION = _stream(2, 4, 7)
_ISOLATE_ALLOCATION = _stream(2, 9, 2, 66, 0, 0, 1)


def _table(*, pcs=(128, 132, 156), retained=1, maps=(40, 40, 45),
           frames=b"\x04\0\0\0A\x04\0\0\0B", canonical=0, padding=0, cid=94,
           count=None, smi=None):
    payload = (struct.pack("<IIII", canonical, len(pcs) if count is None else count, retained, padding)
               + b"".join(struct.pack("<II", *row) for row in zip(pcs, maps, strict=True)) + frames)
    object_size = (16 + len(payload) + 15) & -16
    tag = (17 << 32) | (cid << 12) | (object_size // 16 << 8) | 0x30
    return (struct.pack("<QQ", tag, len(payload) * 2 if smi is None else smi) + payload).ljust(object_size, b"\0")


def _elf(*, vm_allocation=_VM_ALLOCATION, isolate_allocation=_ISOLATE_ALLOCATION,
         isolate_tag=_STRING_TAG, isolate_table=None, text_size=32, isolate_base=8,
         vm_table_length=2, isolate_table_length=2, vm_table=None, table_offset=64, reserve_fill=True):
    def data(base, objects, table_length, tag, allocation, table):
        prefix = _stream(base, objects, 1, table_length, table_offset) + tag
        snapshot = _snapshot_data(prefix + allocation + (bytes(16) if reserve_fill else b""),
                                  features=_features(), version=FORMAT_ID)[:-128]
        return snapshot + struct.pack("<QQ", 64 + len(table), 0) + bytes(48) + table

    text = struct.pack("<QQ", 160, 64) + bytes(48)
    tag = (21 << 12) | (6 << 8) | 0x30
    text += struct.pack("<QQ", tag, text_size) + bytes(80)
    return _fixture(vm=data(4, 8, vm_table_length, _STRING_TAG, vm_allocation, _table() if vm_table is None else vm_table),
                    isolate=data(isolate_base, 16, isolate_table_length, isolate_tag, isolate_allocation,
                                 _table() if isolate_table is None else isolate_table), instructions=(text, text))


class DartSnapshotSa1Tests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def evaluate(self, data, **kwargs):
        apk = self.apk((APP, data))
        before = apk.read_bytes()
        try:
            with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                return sa1.evaluate(apk, **kwargs)
        finally:
            self.assertEqual(apk.read_bytes(), before)
            self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_same_descriptor_and_pinned_rows_and_allocations(self):
        with patch.object(sa0, "materialize_native_payload", wraps=materialize_native_payload) as materialize:
            report = self.evaluate(_elf())
        self.assertEqual(materialize.call_count, 1)
        self.assertEqual(report["probe_status"], "CANDIDATE_UNVERIFIED")
        result = report["sa1"]
        self.assertEqual(result["bytes_read"], 174)
        for table in result["instruction_tables"]:
            self.assertEqual([table[key] for key in ("row_count", "declared_code_table_length", "first_retained_row",
                                                     "first_pc_image_offset", "last_pc_image_offset")], [3, 2, 1, 128, 156])
            self.assertEqual((table["container_size_bytes"], table["payload_size_bytes"], table["stack_map_frames"]), (80, 50, 2))
        vm, isolate = result["first_allocations"]
        self.assertEqual((vm["first_reference_index"], vm["last_reference_index"], vm["canonical_table_slots"]), (5, 6, None))
        self.assertEqual((isolate["first_reference_index"], isolate["last_reference_index"], isolate["canonical_table_slots"]), (9, 10, 66))
        self.assertEqual((vm["one_byte_string_allocations"], vm["two_byte_string_allocations"], vm["declared_string_storage_bytes"]), (1, 1, 8))
        self.assertNotIn(str(self.root), repr(report))

    def test_unsupported_cluster_and_profile(self):
        report = self.evaluate(_elf(isolate_tag=bytes.fromhex("02 00 c1")))["sa1"]
        self.assertEqual(report["first_allocations"][1], {"role": "isolate-data", "cid": 4, "status": "unsupported-first-cluster"})
        with self.assertRaisesRegex(sa0.SnapshotPrefixError, "sa0-profile-unsupported"):
            self.evaluate(candidate(features=_features(b"arm64 no-compressed")))

    def test_canonical_map_and_table_with_no_retained_code(self):
        table = _table(retained=0, canonical=50, frames=b"\x04\0\0\0A\x04\0\0\0B\x01\0\0\0")
        result = self.evaluate(_elf(isolate_table=table, vm_table_length=0, isolate_table_length=0,
                                    vm_table=table))["sa1"]
        for row in result["instruction_tables"]:
            self.assertEqual((row["row_count"], row["first_retained_row"], row["stack_map_frames"]), (3, None, 3))

    def test_independent_reader_matches_and_rejects_changed_evidence(self):
        apk = self.apk((APP, _elf()))
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace),
              patch.object(fl5b, "temporary_scan_workspace", side_effect=self.workspace)):
            previous = sa0.evaluate(apk)
            structural = fl5b.evaluate_fixture(apk, "arm64-v8a")
            evaluated = sa1.evaluate(apk)
        independent.compare(apk, evaluated, previous, structural)
        evaluated["sa1"]["instruction_tables"][1]["last_pc_image_offset"] += 4
        with self.assertRaisesRegex(ValueError, "sa1-independent-comparison-mismatch"):
            independent.compare(apk, evaluated, previous, structural)

    def test_malformed_oversized_and_inconsistent_tables(self):
        for data, reason in (
            (_elf(text_size=64), "sa1-instructions-payload-invalid"),
            (_elf(vm_table_length=3), "sa1-table-header-inconsistent"),
            (_elf(table_offset=65), "sa1-table-container-offset-invalid"),
            (_elf(isolate_table=_table(cid=93)), "sa1-image-object-tag-invalid"),
            (_elf(isolate_table=_table(smi=101)), "sa1-table-smi-length-invalid"),
            (_elf(isolate_table=_table(smi=200)), "sa1-table-container-truncated"),
            (_elf(isolate_table=_table(smi=1 << 22)), "sa1-table-payload-limit"),
            (_elf(isolate_table=_table(count=65_537)), "sa1-table-row-limit"),
            (_elf(isolate_table=_table(pcs=(128, 128, 156))), "sa1-table-pc-invalid"),
            (_elf(isolate_table=_table(pcs=(128, 134, 156))), "sa1-table-pc-invalid"),
            (_elf(isolate_table=_table(pcs=(128, 132, 160))), "sa1-table-pc-invalid"),
            (_elf(isolate_table=_table(maps=(41, 40, 45))), "sa1-stack-map-reference-invalid"),
            (_elf(isolate_table=_table(frames=b"\xfc\0\0\0" + bytes(6))), "sa1-stack-map-frame-invalid"),
            (_elf(isolate_table=_table(canonical=45)), "sa1-stack-map-reference-invalid"),
            (_elf(isolate_base=9), "sa1-base-reference-count-mismatch"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(sa1.SnapshotMetadataError, f"^{reason}$"):
                self.evaluate(data)

    def test_malformed_and_truncated_allocations(self):
        for allocation, reason in (
            (_stream(65_537), "sa1-allocation-count-limit"),
            (_stream(5), "sa1-allocation-count-invalid"),
            (_stream(1, 1 << 31), "sa1-string-length-invalid"),
            (_stream(1, 40), "sa1-string-fill-extent-invalid"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(sa1.SnapshotMetadataError, f"^{reason}$"):
                self.evaluate(_elf(vm_allocation=allocation))
        for allocation, reason in (
            (_stream(1, 4, 65, 0, 0), "sa1-canonical-layout-invalid"),
            (_stream(1, 4, 66, 1), "sa1-canonical-layout-invalid"),
            (_stream(2, 4, 6, 66, 0, 63, 0), "sa1-canonical-gap-invalid"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(sa1.SnapshotMetadataError, f"^{reason}$"):
                self.evaluate(_elf(isolate_allocation=allocation))
        with self.assertRaisesRegex(sa0.SnapshotPrefixError, "sa0-cluster-prefix-truncated"):
            self.evaluate(_elf(vm_allocation=b"\x01", reserve_fill=False))

    def test_budget_and_cleanup_discard_pending_evidence(self):
        result = self.evaluate(_elf())
        limit = sum(result[key] for key in ("elf_bytes_read", "prefix_bytes_read", "structural_bytes_read")) + 16
        with self.assertRaisesRegex(ElfReaderError, "elf-read-budget"):
            self.evaluate(_elf(), elf_policy=replace(DEFAULT_ELF_PARSER_POLICY,
                                                     max_total_read_bytes=limit, max_single_read=limit))

        @contextmanager
        def fail_cleanup():
            with self.workspace() as workspace:
                yield workspace
            raise OSError(str(self.root))

        apk = self.apk((APP, _elf()))
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sa0, "temporary_scan_workspace", side_effect=fail_cleanup),
              patch.object(sa1.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr)):
            self.assertEqual(sa1.main([str(apk)]), 1)
        self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", "sa1-io-or-cleanup-failed"))
