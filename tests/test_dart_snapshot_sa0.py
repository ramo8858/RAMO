"""Synthetic tests for the private Dart 3.6 clustered stream prefix."""

from __future__ import annotations

import io
import os
import struct
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.dart_semantic import prefix
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0
from ramo.tests.test_flutter_aot_compat_fl4 import OFFSETS, _features, _fixture
from ramo.tests.test_flutter_aot_fl5b import FORMAT_ID, candidate
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_native_authoritative_6b6b import NativeProductionFixture


# Source writer vectors. 128 -> 00 81, 129 -> 01 81, CID 4 with canonical
# and immutable bits -> 42 00 c1 (signed writer terminator has bias 192).
_VM = bytes.fromhex("82 00 81 81 80 80 42 00 c1")
_ISOLATE = bytes.fromhex("00 81 01 81 81 81 c0 00 40 c1")
_TEXT = struct.pack("<QQ", 160, 64) + bytes(144)


def _snapshot_data(prefix: bytes, *, features: bytes, version: bytes) -> bytes:
    body = version + features + b"\0" + prefix
    clustered = struct.pack("<Iqq", 0xDCDCF5F5, 16 + len(body), 3) + body
    # Keep the table data offset 64 inside a data image. This image deliberately
    # contains no table object because the prototype does not validate its body.
    return clustered.ljust((len(clustered) + 63) & -64, b"\0") + struct.pack("<QQ", 128, 0) + bytes(112)


def _elf(vm=_VM, isolate=_ISOLATE, *, features=None, version=FORMAT_ID):
    options = {"features": _features() if features is None else features, "version": version}
    return _fixture(vm=_snapshot_data(vm, **options), isolate=_snapshot_data(isolate, **options),
                    instructions=(_TEXT, _TEXT))


class DartSnapshotPrefixTests(NativeProductionFixture):
    def workspace(self):
        return temporary_scan_workspace(parent=self.workspace_parent)

    def evaluate(self, data, *, path=APP, **options):
        return self._evaluate_apk(self.apk((path, data)), **options)

    def _evaluate_apk(self, apk, **options):
        before = apk.read_bytes()
        try:
            with patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                return sa0.evaluate(apk, **options)
        finally:
            self.assertEqual(apk.read_bytes(), before)
            self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_both_prefixes_retain_declared_metadata_and_precise_provenance(self):
        apk = self.apk((APP, _elf()))
        result = self._evaluate_apk(apk)
        self.assertEqual(result, self._evaluate_apk(apk))
        self.assertEqual(result["coverage"], "declared-cluster-prefix-only")
        self.assertEqual(result["probe_status"], "CANDIDATE_UNVERIFIED")
        self.assertEqual(result["identity"]["physical_index"], 1)
        self.assertEqual(len(result["images"]), 4)
        vm, isolate = result["prefixes"]
        self.assertEqual(vm["file_offset"], OFFSETS[0] + 53 + len(_features()))
        self.assertEqual(isolate["file_offset"], OFFSETS[2] + 53 + len(_features()))
        self.assertEqual((vm["declared_base_objects"], vm["declared_objects"], vm["declared_clusters"]), (2, 128, 1))
        self.assertEqual((vm["first_cluster_cid"], vm["first_cluster_canonical"], vm["first_cluster_immutable"]), (4, True, True))
        self.assertEqual((isolate["declared_code_table_length"], isolate["code_table_data_image_offset"]), (1, 64))
        self.assertEqual((isolate["first_cluster_cid"], isolate["first_cluster_canonical"], isolate["first_cluster_immutable"]), (6, False, False))
        self.assertEqual((vm["prefix_size_bytes"], isolate["prefix_size_bytes"]), (len(_VM), len(_ISOLATE)))
        self.assertLessEqual(result["prefix_bytes_read"], 512)
        self.assertNotIn(str(self.root), str(result))

    def test_empty_cluster_prefix_and_signed_tag_high_bit(self):
        empty = bytes.fromhex("82 82 80 80 80")
        # The signed writer emits INT32_MIN as 00 00 00 00 b8.
        high_tag = _VM[:6] + bytes.fromhex("00 00 00 00 b8")
        vm, isolate = self.evaluate(_elf(vm=empty, isolate=high_tag))["prefixes"]
        self.assertEqual((vm["declared_clusters"], vm["first_cluster_cid"]), (0, None))
        self.assertEqual(isolate["first_cluster_cid"], 1 << 19)

    def test_rejects_truncation_overflow_redundancy_and_invalid_claims(self):
        cases = (
            (b"\x00", "sa0-cluster-prefix-truncated"),
            (b"\x00" * 5, "sa0-cluster-integer-invalid"),
            (bytes.fromhex("00 00 00 00 90"), "sa0-cluster-integer-invalid"),
            (bytes.fromhex("01 80"), "sa0-cluster-integer-invalid"),
            (bytes.fromhex("83 82 80 80 80"), "sa0-cluster-counts-invalid"),
            (bytes.fromhex("82 83 83 80 80 00"), "sa0-cluster-counts-invalid"),
            (bytes.fromhex("82 83 80 81 81"), "sa0-code-table-offset-invalid"),
            (bytes.fromhex("82 83 80 81 00 81"), "sa0-code-table-offset-invalid"),
            (_VM[:6] + bytes.fromhex("01 00 c1"), "sa0-cluster-tag-invalid"),
            (_VM[:6] + b"\xc0", "sa0-cluster-tag-invalid"),
            (_VM[:6] + b"\x41\xbf", "sa0-cluster-integer-invalid"),
            (_VM[:6] + b"\x00\xc0", "sa0-cluster-integer-invalid"),
        )
        for prefix, reason in cases:
            with self.subTest(reason=reason, prefix=prefix.hex()):
                with self.assertRaisesRegex(sa0.SnapshotPrefixError, f"^{reason}$"):
                    self.evaluate(_elf(isolate=prefix))

    def test_profile_gate_and_bounded_reads(self):
        for data, reason in (
            (candidate(features=_features(b"arm64 no-compressed")), "sa0-profile-unsupported"),
            (_fixture(), "sa0-profile-unsupported"),
            (_elf(version=b"X" * 32), "aot-snapshot-version-unknown"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(sa0.SnapshotPrefixError, f"^{reason}$"):
                self.evaluate(data)
        with self.assertRaisesRegex(sa0.SnapshotPrefixError, "sa0-exact-abi-entry-required"):
            self.evaluate(_elf(), path="lib/arm64-v8a/libother.so")
        with self.assertRaisesRegex(ElfReaderError, "elf-single-read-limit"):
            # One extra byte of allowed total reads cannot fund the feature read.
            result = self.evaluate(_elf())
            limit = sum(result[key] for key in ("elf_bytes_read", "structural_bytes_read")) + 1
            self.evaluate(_elf(), elf_policy=replace(DEFAULT_ELF_PARSER_POLICY,
                                                    max_total_read_bytes=limit, max_single_read=limit))

    def test_uses_single_materialization_and_bounds_cluster_reads(self):
        original_read = BoundedFileReader.read_exact
        reads = []

        def record(reader, offset, length):
            if reader.policy.max_total_read_bytes == 512:
                reads.append((offset, length))
            return original_read(reader, offset, length)

        with (patch.object(sa0, "materialize_native_payload", wraps=materialize_native_payload) as materialize,
              patch.object(sa0, "parse_elf_fd", wraps=sa0.parse_elf_fd) as parse,
              patch.object(BoundedFileReader, "read_exact", new=record)):
            result = self.evaluate(_elf())
        self.assertEqual((materialize.call_count, parse.call_count), (1, 1))
        self.assertEqual(sum(size for _, size in reads), result["structural_bytes_read"] + result["prefix_bytes_read"])
        for prefix in result["prefixes"]:
            start = prefix["file_offset"]
            stop = start + prefix["prefix_size_bytes"]
            self.assertEqual([offset for offset, size in reads if start <= offset < stop and size == 1],
                             list(range(start, stop)))

    def test_descriptor_mutation_and_cleanup_fail_closed(self):
        inspect = sa0._inspect_prefix

        def mutate(reader, region, image_size):
            result = inspect(reader, region, image_size)
            if region.role == "isolate-data":
                os.ftruncate(reader._handle.fileno(), reader.file_size - 1)
            return result

        @contextmanager
        def fail_payload(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        @contextmanager
        def fail_workspace():
            with self.workspace() as work:
                yield work
            raise OSError(str(self.root))

        apk = self.apk((APP, _elf()))
        for name, substitute, reason in (
            ("_inspect_prefix", mutate, "sa0-payload-changed"),
            ("materialize_native_payload", fail_payload, "native-materialization-cleanup-failed"),
            ("temporary_scan_workspace", fail_workspace, "sa0-io-or-cleanup-failed"),
        ):
            with self.subTest(name=name), patch.object(sa0, "temporary_scan_workspace", side_effect=self.workspace):
                target = patch.object(prefix if name == "_inspect_prefix" else sa0, name, side_effect=substitute)
                stdout, stderr = io.StringIO(), io.StringIO()
                with target, patch.object(sa0.sys, "platform", "linux"), redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(sa0.main([str(apk)]), 1)
                self.assertEqual((stdout.getvalue(), stderr.getvalue().strip()), ("", reason))
                self.assertEqual(list(self.workspace_parent.iterdir()), [])
