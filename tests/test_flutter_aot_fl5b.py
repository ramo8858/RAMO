"""Synthetic coverage of the private Dart 3.6 Android ARM64 image checks."""

from __future__ import annotations

import os
import struct
from contextlib import contextmanager
from dataclasses import asdict, replace
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native import flutter_aot_compat as aot
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.tests import evaluate_flutter_aot_fl5 as evaluation
from ramo.tests.test_elf_symbols_6b3b import BASE_VADDR
from ramo.tests.test_flutter_aot_compat_fl4 import APP_X64, OFFSETS, SECRET, _data, _features, _fixture, _load
from ramo.tests.test_flutter_evidence_fl1 import APP
from ramo.tests.test_flutter_fl2 import _FlutterFixture


FORMAT_ID = b"f956f595844a2f845a55707faaaa51e4"
DATA_DELTA = 256
DATA_IMAGE_SIZE = 64
TEXT_IMAGE_SIZE = 160


def candidate(*, features=None, isolate_features=None, **options):
    features = _features() if features is None else features
    isolate_features = features if isolate_features is None else isolate_features
    data = [bytearray(_data(flags, version=FORMAT_ID)) for flags in (features, isolate_features)]
    for stream in data:
        struct.pack_into("<QQ", stream, DATA_DELTA, DATA_IMAGE_SIZE, 0)
    text = struct.pack("<QQ", TEXT_IMAGE_SIZE, 64) + bytes(TEXT_IMAGE_SIZE - 16)
    return _fixture(vm=bytes(data[0]), isolate=bytes(data[1]), instructions=(text, text), **options)


class Dart36ImageTests(_FlutterFixture):
    def probe(self, data, *, path=APP, **options):
        apk, inventory = self.snapshot((path, data))
        result, = aot.probe_authoritative_dart_aot(apk, inventory, self.workspace_parent, **options).binaries
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return result

    def test_arm64_candidate_validates_all_four_images_and_actual_pointer_token(self):
        for token, compressed in ((b"arm64 compressed", True), (b"arm64 no-compressed", False)):
            with self.subTest(token=token):
                data = candidate(features=_features(token))
                result = self.probe(data)
                self.assertEqual(result.status, aot.DartAotStatus.CANDIDATE_UNVERIFIED)
                self.assertEqual(result.profile, "dart-3.6-arm64-android-product")
                self.assertEqual((result.identity.logical_path, result.physical_ordinal, result.abi), (APP, 1, "arm64-v8a"))
                self.assertIs(result.compressed_pointers, compressed)
                self.assertEqual([(row.file_offset, row.size_bytes, row.instructions_section_offset) for row in result.images], [
                    (OFFSETS[0] + DATA_DELTA, DATA_IMAGE_SIZE, 0), (OFFSETS[1], TEXT_IMAGE_SIZE, 64),
                    (OFFSETS[2] + DATA_DELTA, DATA_IMAGE_SIZE, 0), (OFFSETS[3], TEXT_IMAGE_SIZE, 64),
                ])
                for image, region in zip(result.images, result.regions, strict=True):
                    self.assertEqual((image.role, image.virtual_address, image.target_word_bytes),
                                     (region.role, BASE_VADDR + image.file_offset, 8))
                self.assertLessEqual(result.bytes_read, 512)
                self.assertEqual(result, self.probe(data))
                self.assertNotIn(SECRET.decode(), str(asdict(result)))
                self.assertNotIn(str(self.root), str(asdict(result)))

    def test_only_two_words_of_each_image_are_read(self):
        requests = []
        original = aot.BoundedFileReader.read_exact

        def record(reader, offset, length):
            if reader.policy.max_total_read_bytes == 512:
                requests.append((offset, length))
            return original(reader, offset, length)

        with patch.object(aot.BoundedFileReader, "read_exact", new=record):
            result = self.probe(candidate())
        self.assertEqual(requests[-4:], [(row.file_offset, 16) for row in result.images])
        self.assertEqual(sum(length for _, length in requests), result.bytes_read)

    def test_unsupported_and_conflicting_metadata_have_no_images(self):
        for data, path, reason in (
            (candidate(machine=62, features=_features(b"x64 compressed")), APP_X64, "aot-snapshot-profile-abi-unsupported"),
            (candidate(features=_features(b"x64 compressed")), APP, "aot-snapshot-features-unsupported"),
            (candidate(features=_features(mode=b"release")), APP, "aot-snapshot-features-unsupported"),
            (candidate(features=_features().replace(b"no-msan", b"msan")), APP, "aot-snapshot-features-unsupported"),
            (candidate(isolate_features=_features(b"arm64 no-compressed")), APP, "aot-snapshot-metadata-conflict"),
            (candidate().replace(FORMAT_ID, b"0" * 32, 1), APP, "aot-snapshot-metadata-conflict"),
            (candidate().replace(FORMAT_ID, b"0" * 32), APP, "aot-snapshot-version-unknown"),
        ):
            with self.subTest(reason=reason):
                result = self.probe(data, path=path)
                self.assertEqual((result.status, result.reason_code, result.regions, result.images),
                                 (aot.DartAotStatus.UNKNOWN, reason, (), ()))
                self.assertIsNone(result.compressed_pointers)

    def test_bad_image_size_offset_overflow_or_truncation_discards_whole_result(self):
        for offset, size, instructions, reason in (
            (OFFSETS[0] + DATA_DELTA, 0, 0, "aot-image-size-invalid"),
            (OFFSETS[2] + DATA_DELTA, 1 << 63, 0, "aot-image-size-invalid"),
            (OFFSETS[3], TEXT_IMAGE_SIZE + 16, 64, "aot-image-size-invalid"),
            (OFFSETS[0] + DATA_DELTA, DATA_IMAGE_SIZE, 64, "aot-image-instructions-offset-invalid"),
            (OFFSETS[1], TEXT_IMAGE_SIZE, (1 << 64) - 1, "aot-image-instructions-offset-invalid"),
            (OFFSETS[3], TEXT_IMAGE_SIZE, 0, "aot-image-instructions-offset-invalid"),
        ):
            with self.subTest(reason=reason):
                data = bytearray(candidate())
                struct.pack_into("<QQ", data, offset, size, instructions)
                result = self.probe(bytes(data))
                self.assertEqual((result.reason_code, result.profile, result.images, result.regions), (reason, None, (), ()))
        data = bytearray(candidate(overrides={3: {"size": 80}}))
        struct.pack_into("<QQ", data, OFFSETS[3], 80, 64)
        self.assertEqual(self.probe(bytes(data)).reason_code, "aot-image-instructions-offset-invalid")
        self.assertEqual(self.probe(candidate(overrides={2: {"size": DATA_DELTA + 16}})).reason_code,
                         "aot-snapshot-length-invalid")

    def test_symbol_misalignment_overlap_and_wrong_permissions_keep_no_images(self):
        cases = (
            (candidate(overrides={3: {"value": BASE_VADDR + OFFSETS[3] + 8}}), "aot-snapshot-symbol-invalid"),
            (candidate(overrides={3: {"value": BASE_VADDR + OFFSETS[1] + 64}}), "aot-snapshot-range-overlap"),
            (candidate(loads=(_load(0, 0x1800, 4), _load(0x2000, 0x1000, 6))), "aot-snapshot-range-unverified"),
            (candidate(overrides={3: {"value": (1 << 64) - 64}}), "aot-snapshot-symbol-invalid"),
        )
        for data, reason in cases:
            with self.subTest(reason=reason):
                result = self.probe(data)
                self.assertEqual((result.reason_code, result.images, result.bytes_read), (reason, (), 0))

    def test_budget_mutation_and_cleanup_keep_pending_images_private(self):
        data = candidate()
        successful = self.probe(data)
        snapshot, inventory = self.snapshot((APP, data))
        batch = aot.probe_authoritative_dart_aot(snapshot, inventory, self.workspace_parent)
        limit = batch.elf_bytes_read + successful.bytes_read - 1
        policy = replace(DEFAULT_ELF_PARSER_POLICY, max_total_read_bytes=limit, max_single_read=limit)
        limited = self.probe(data, elf_policy=policy)
        self.assertEqual((limited.reason_code, limited.images), ("aot-probe-read-budget", ()))

        original = aot.inspect_arm64_image

        def mutate(reader, **kwargs):
            image = original(reader, **kwargs)
            if image.role == "isolate-instructions":
                # Mutate after the final successful read through the owned descriptor.
                os.ftruncate(reader._handle.fileno(), reader.file_size - 1)
            return image

        @contextmanager
        def fail_after_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        for target, effect, reason in (
            ("inspect_arm64_image", mutate, "aot-descriptor-unverified"),
            ("materialize_native_payload", fail_after_cleanup, "native-materialization-cleanup-failed"),
        ):
            with self.subTest(reason=reason), patch.object(aot, target, side_effect=effect):
                result = self.probe(data)
                self.assertEqual((result.reason_code, result.images, result.regions), (reason, (), ()))
                self.assertEqual(result.bytes_read, successful.bytes_read)
                self.assertNotIn(str(self.root), str(asdict(result)))

    def test_private_ledger_distinguishes_36_images_from_37_outer_compatibility(self):
        def workspace():
            return temporary_scan_workspace(parent=self.workspace_parent)

        with patch.object(evaluation, "temporary_scan_workspace", side_effect=workspace):
            newer = evaluation.evaluate_fixture(self.apk((APP, _fixture())), "arm64-v8a")
            older = evaluation.evaluate_fixture(self.apk((APP, candidate())), "arm64-v8a")
        self.assertEqual((newer["profile"], newer["images"], newer["compressed_pointers"]),
                         ("dart-3.7.0-android-product", [], None))
        self.assertEqual(len(older["images"]), 4)
        self.assertEqual(older["format_ids"], {"vm-data": FORMAT_ID.decode(), "isolate-data": FORMAT_ID.decode()})
        self.assertEqual([row["p_flags"] for row in older["load_segments"]], [4, 5])
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
