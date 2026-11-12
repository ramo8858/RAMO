"""Synthetic DEX-1 tests. No Android tooling or application code is executed."""

from __future__ import annotations

import hashlib
import io
import os
import random
import stat
import struct
import tempfile
import unittest
import warnings
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ramo.core import dex_materialization as dex
from ramo.core.dex_integrity import DEX_CHUNK_BYTES, DexError
from ramo.core.ingestion import capture_apk_snapshot, preflight_apk
from ramo.tests.test_native_physical_identity_6b6i2 import physical_records


def _seal(data: bytearray) -> bytes:
    data[12:32] = hashlib.sha1(data[32:], usedforsecurity=False).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return bytes(data)


def _dex(version: bytes = b"037", extra: bytes = b"") -> bytes:
    header_size = 112
    map_data = struct.pack("<IHHIIHHII", 2, 0, 0, 1, 0, 0x1000, 0, 1, header_size)
    data = bytearray(header_size) + map_data + extra
    data.extend(b"\0" * (-len(data) % 4))
    data[:8] = b"dex\n" + version + b"\0"
    struct.pack_into("<III", data, 32, len(data), header_size, 0x12345678)
    struct.pack_into("<I", data, 52, header_size)
    struct.pack_into("<II", data, 104, len(data) - header_size, header_size)
    return _seal(data)


def _replace_word(data: bytes, offset: int, value: int) -> bytes:
    changed = bytearray(data)
    struct.pack_into("<I", changed, offset, value)
    return _seal(changed)


def _deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


class DexFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.apk = self.root / "private-original.apk"
        self.payload = _dex()

    def write_apk(self, *entries, compression=zipfile.ZIP_STORED, compresslevel=None):
        with zipfile.ZipFile(self.apk, "w", compression=compression, compresslevel=compresslevel) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        return self.apk

    def raw_member(self, compressed, *, size=None, crc=None, method=zipfile.ZIP_DEFLATED):
        self.write_apk(("classes.dex", b""))
        archive = bytearray(self.apk.read_bytes())
        central = archive.index(b"PK\x01\x02")
        size = len(self.payload) if size is None else size
        crc = zlib.crc32(self.payload) if crc is None else crc
        struct.pack_into("<H", archive, 8, method)
        struct.pack_into("<III", archive, 14, crc, len(compressed), size)
        struct.pack_into("<H", archive, central + 10, method)
        struct.pack_into("<III", archive, central + 16, crc, len(compressed), size)
        struct.pack_into("<I", archive, len(archive) - 6, central + len(compressed))
        archive[central:central] = compressed
        self.apk.write_bytes(archive)
        return self.apk

    def assert_entry_reason(self, reason, status="rejected", **kwargs):
        with dex.materialize_apk_dex(self.apk, **kwargs) as batch:
            entry, = batch.entries
            self.assertEqual((entry.status, entry.reason_code), (status, reason))
            self.assertIsNone(entry.file_descriptor)
            self.assertIsNone(entry.version)


class DexInventoryTests(DexFixture):
    def test_single_captured_snapshot_and_physical_identity(self):
        self.write_apk(("asset.txt", b"x"), ("classes.dex", self.payload))
        snapshot = self.root / "source.apk"
        capture_apk_snapshot(self.apk, snapshot)
        self.apk.unlink()
        _, expected = physical_records(snapshot)
        with (
            patch.object(zipfile.ZipFile, "getinfo", side_effect=AssertionError("name lookup")),
            patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("ZIP decoder")),
            dex.materialize_apk_dex(snapshot) as batch,
        ):
            entry, = batch.entries
            identity = entry.identity
            self.assertEqual(batch.canonical_count, 1)
            self.assertEqual(batch.reason_codes, ())
            self.assertEqual(entry.status, "materialized")
            self.assertEqual(entry.version, "037")
            self.assertEqual(os.read(entry.file_descriptor, 4096), self.payload)
            with self.assertRaises(OSError):
                os.write(entry.file_descriptor, b"read-only")
            self.assertEqual(asdict(identity), {
                "ordinal": expected["physical_index"],
                "central_offset": expected["central_directory_offset"],
                "local_offset": expected["local_header_offset"],
                "name": expected["logical_path"],
                "flags": expected["general_purpose_flags"],
                "compression": expected["compression_method"],
                "crc32": expected["crc32"],
                "compressed_size": expected["compressed_size"],
                "uncompressed_size": expected["uncompressed_size"],
            })
        with self.assertRaises(OSError):
            os.fstat(entry.file_descriptor)

    def test_multidex_orders_numerically_and_preserves_ordinals(self):
        for indices in (range(11, 0, -1), range(1, 12)):
            with self.subTest(indices=indices):
                names = ["classes.dex" if index == 1 else f"classes{index}.dex" for index in indices]
                self.write_apk(*((name, self.payload) for name in names))
                with dex.materialize_apk_dex(self.apk) as batch:
                    ordered = ["classes.dex", *(f"classes{index}.dex" for index in range(2, 12))]
                    self.assertEqual(batch.reason_codes, ())
                    self.assertEqual([entry.identity.name for entry in batch.entries], ordered)
                    self.assertEqual(
                        [entry.identity.ordinal for entry in batch.entries],
                        [names.index(name) for name in ordered],
                    )

    def test_gap_and_very_large_canonical_index_are_bounded(self):
        large_index = "classes" + "9" * 5000 + ".dex"
        self.write_apk((large_index, self.payload), ("classes3.dex", self.payload))
        with dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual(batch.reason_codes, ("dex-numbering-gap",))
            self.assertEqual([entry.identity.name for entry in batch.entries], ["classes3.dex", large_index])
            self.assertTrue(all(entry.status == "materialized" for entry in batch.entries))

    def test_noncanonical_names_counted_without_retention(self):
        names = ("assets/private.dex", "classes1.dex", "classes02.dex", "classes0.dex", "code.dex")
        self.write_apk(*((name, self.payload) for name in names), ("classes.dex", self.payload))
        with dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual(batch.reason_codes, ("dex-noncanonical-skipped",))
            self.assertEqual(batch.noncanonical_count, len(names))
            self.assertEqual([entry.identity.name for entry in batch.entries], ["classes.dex"])
            self.assertTrue(all(name not in repr(batch) for name in names))

    def test_empty_dex_inventory(self):
        self.write_apk(("AndroidManifest.xml", b"manifest"))
        with dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual((batch.canonical_count, batch.reason_codes, batch.entries), (0, (), ()))

    def test_duplicate_and_case_alias_records_are_archive_rejections(self):
        for alias in ("classes.dex", "CLASSES.DEX", "./classes.dex"):
            with self.subTest(alias=alias), warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:")
                self.write_apk(("classes.dex", self.payload), (alias, self.payload))
                with self.assertRaisesRegex(DexError, "^duplicate-entry-destination$"):
                    with dex.materialize_apk_dex(self.apk):
                        self.fail("Ambiguous archive was accepted.")

    def test_standalone_alias_or_directory_rejects_dex_batch(self):
        directory = zipfile.ZipInfo("classes.dex")
        directory.create_system = 3
        directory.external_attr = (stat.S_IFDIR | 0o700) << 16
        for alias in ("Classes.dex", "./classes.dex", "classes.dex/", directory):
            with self.subTest(alias=alias):
                self.write_apk((alias, b""), ("classes2.dex", self.payload))
                self.assertTrue(preflight_apk(self.apk).ok)
                with dex.materialize_apk_dex(self.apk) as batch:
                    self.assertEqual(batch.alias_count, 1)
                    self.assertEqual(batch.reason_codes, ("dex-ambiguous-name",))
                    self.assertEqual(batch.entries, ())

    def test_count_budget_rejects_entire_batch_before_creation(self):
        self.write_apk(*((f"classes{index}.dex", self.payload) for index in range(2, 35)))
        with (
            patch.object(dex, "temporary_scan_workspace", side_effect=AssertionError("created workspace")),
            dex.materialize_apk_dex(self.apk) as batch,
        ):
            self.assertEqual(batch.canonical_count, 33)
            self.assertEqual(batch.reason_codes, ("dex-entry-count-limit",))
            self.assertEqual(batch.entries, ())
            self.assertEqual(batch.attempted_uncompressed_bytes, 0)

    def test_zip_preflight_keeps_resource_exception_and_native_collision_rejection(self):
        resources = (("res/X.xml", b"X"), ("res/x.xml", b"x"))
        native = ("lib/arm64-v8a/libsample.so", b"native metadata only")
        self.write_apk(*resources, native, ("classes.dex", self.payload))
        preflight = preflight_apk(self.apk)
        self.assertTrue(preflight.ok and preflight.has_case_distinct_resources)
        self.assertEqual(preflight.native_inventory.total_native_count, 1)
        with dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual(batch.entries[0].identity.ordinal, 3)
            self.assertEqual(batch.entries[0].status, "materialized")
        self.write_apk(native, ("lib/arm64-v8a/LIBSAMPLE.SO", b"x"), ("classes.dex", self.payload))
        with self.assertRaisesRegex(DexError, "^duplicate-entry-destination$"):
            with dex.materialize_apk_dex(self.apk):
                self.fail("Native collision bypassed APK preflight.")

    def test_traversal_and_zip_symlink_rejected_before_payload_creation(self):
        symlink = zipfile.ZipInfo("classes.dex")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        for name, reason in (("../classes.dex", "unsafe-entry-path"), (symlink, "zip-symlink")):
            with self.subTest(reason=reason):
                self.write_apk((name, b"outside"))
                with self.assertRaisesRegex(DexError, f"^{reason}$"):
                    with dex.materialize_apk_dex(self.apk):
                        self.fail("Unsafe member was accepted.")

    def test_zip_metadata_budget_applies_only_to_opt_in_api(self):
        info = zipfile.ZipInfo("classes.dex")
        asset = zipfile.ZipInfo("asset.txt")
        info.comment = asset.comment = b"x" * 60_000
        self.write_apk((info, self.payload), (asset, b"asset"))
        with (
            patch.object(dex, "_MAX_DIRECTORY_BYTES", 96_000),
            patch.object(zipfile, "ZipFile", side_effect=AssertionError("decoder allocated")),
            self.assertRaisesRegex(DexError, "^central-directory-size-limit$"),
        ):
            with dex.materialize_apk_dex(self.apk):
                self.fail("Excess metadata was accepted.")
        self.assertTrue(preflight_apk(self.apk).ok)

    def test_zip_decoder_ordinal_disagreement_rejected(self):
        self.write_apk(("classes.dex", self.payload), ("classes2.dex", self.payload))
        original = zipfile.ZipFile.infolist

        def reversed_records(archive):
            return list(reversed(original(archive)))

        with (
            patch.object(zipfile.ZipFile, "infolist", reversed_records),
            self.assertRaisesRegex(DexError, "^dex-physical-identity-mismatch$"),
        ):
            with dex.materialize_apk_dex(self.apk):
                self.fail("Decoder ordinal disagreement was accepted.")


class DexMaterializationTests(DexFixture):
    def write_zip64(self):
        with patch.object(zipfile, "ZIP64_LIMIT", 64):
            self.write_apk(("classes.dex", self.payload))
        archive = bytearray(self.apk.read_bytes())
        self.assertIn(b"PK\x06\x06", archive)
        # The artificially lowered threshold writes the ZIP64 end records,
        # but these small classic values still fit and are not sentinels.
        struct.pack_into("<II", archive, len(archive) - 10, 0xFFFFFFFF, 0xFFFFFFFF)
        self.apk.write_bytes(archive)

    def test_bounded_deflate_and_all_supported_versions(self):
        extra = random.Random(7).randbytes(DEX_CHUNK_BYTES * 3) + b"\0" * (DEX_CHUNK_BYTES * 2)
        for version in (b"035", b"037", b"038", b"039", b"040"):
            with self.subTest(version=version):
                payload = _dex(version, extra)
                self.write_apk(("classes.dex", payload), compression=zipfile.ZIP_DEFLATED)
                with dex.materialize_apk_dex(self.apk) as batch:
                    entry, = batch.entries
                    self.assertEqual(entry.version, version.decode("ascii"))
                    with io.FileIO(entry.file_descriptor, "r", closefd=False) as verified:
                        self.assertEqual(verified.read(), payload)

    def test_crc_corruption(self):
        self.raw_member(self.payload, crc=0, method=zipfile.ZIP_STORED)
        self.assert_entry_reason("dex-crc-mismatch")

    def test_stored_size_mismatch(self):
        self.raw_member(self.payload, size=len(self.payload) - 1, method=zipfile.ZIP_STORED)
        self.assert_entry_reason("dex-size-mismatch")

    def test_inflated_size_mismatch_in_both_directions(self):
        for adjustment in (-1, 1):
            with self.subTest(adjustment=adjustment):
                self.raw_member(_deflate(self.payload), size=len(self.payload) + adjustment)
                self.assert_entry_reason("dex-size-mismatch")

    def test_truncated_deflate_even_when_all_declared_output_was_produced(self):
        # A non-final stored DEFLATE block contains every output byte, but has
        # no final block marker. A decoder that checks only size/CRC can pass it.
        length = len(self.payload)
        nonfinal = b"\0" + struct.pack("<HH", length, length ^ 0xFFFF) + self.payload
        for compressed in (nonfinal, _deflate(self.payload)[:-1]):
            with self.subTest(length=len(compressed)):
                self.raw_member(compressed)
                self.assert_entry_reason("dex-compressed-truncated")

    def test_invalid_and_trailing_deflate(self):
        self.raw_member(b"\x07" + b"x" * 16)
        self.assert_entry_reason("dex-deflate-invalid")
        for suffix in (b"padding", _deflate(b"second stream")):
            with self.subTest(suffix_length=len(suffix)):
                self.raw_member(_deflate(self.payload) + suffix)
                self.assert_entry_reason("dex-compressed-boundary-mismatch")

    def test_final_deflate_block_before_next_input_chunk_is_rejected(self):
        compressed = _deflate(self.payload)
        self.raw_member(compressed + b"extra")
        with patch.object(dex, "DEX_CHUNK_BYTES", len(compressed)):
            self.assert_entry_reason("dex-compressed-boundary-mismatch")

    def test_compressed_span_cannot_overlap_next_local_header(self):
        self.write_apk(("classes.dex", self.payload), ("classes2.dex", self.payload))
        archive = bytearray(self.apk.read_bytes())
        central = physical_records(self.apk)[0]["central_directory_offset"]
        for offset in (18, central + 20):
            struct.pack_into("<I", archive, offset, len(self.payload) + 1)
        self.apk.write_bytes(archive)
        with self.assertRaisesRegex(DexError, "^invalid-zip$"):
            with dex.materialize_apk_dex(self.apk):
                self.fail("An overlapping compressed span was accepted.")

    def test_zip64_sizes_and_eocd(self):
        self.write_zip64()
        with dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual(batch.entries[0].status, "materialized")
        # The physical Central Directory still resolves to the original size.
        # Mutate only the first local ZIP64 size, which preflight treats as a sentinel.
        archive = bytearray(self.apk.read_bytes())
        struct.pack_into("<Q", archive, 30 + len("classes.dex") + 4, len(self.payload) + 4)
        self.apk.write_bytes(archive)
        self.assert_entry_reason("dex-local-metadata-mismatch")

    def test_zip64_rejects_bad_directory_value_and_locator(self):
        self.write_zip64()
        original = self.apk.read_bytes()
        for marker, field, value in ((b"PK\x01\x02", 61, 2**63), (b"PK\x06\x07", 8, 2**63)):
            with self.subTest(marker=marker):
                archive = bytearray(original)
                struct.pack_into("<Q", archive, archive.index(marker) + field, value)
                self.apk.write_bytes(archive)
                with self.assertRaisesRegex(DexError, "^(entry-size-limit|invalid-zip)$"):
                    with dex.materialize_apk_dex(self.apk):
                        self.fail("Invalid ZIP64 was accepted.")

    def test_zip_data_descriptor_is_outside_compressed_span(self):
        class Unseekable(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation

        stream = Unseekable()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("classes.dex", self.payload)
        self.apk.write_bytes(stream.getvalue())
        with dex.materialize_apk_dex(self.apk) as batch:
            entry, = batch.entries
            self.assertEqual(entry.status, "materialized")
            self.assertEqual(entry.identity.flags & 8, 8)

    def test_per_entry_limits_apply_to_both_directions(self):
        self.raw_member(_deflate(self.payload))
        self.assert_entry_reason("dex-entry-budget", "skipped", limits=dex.DexLimits(max_entry_bytes=90))
        self.raw_member(_deflate(self.payload) + b"x" * 300)
        self.assert_entry_reason("dex-entry-budget", "skipped", limits=dex.DexLimits(max_entry_bytes=150))

    def test_aggregate_budget_counts_failed_attempts_and_follows_numeric_order(self):
        corrupted = b"x" + self.payload[1:]
        self.write_apk(("classes2.dex", self.payload), ("classes.dex", corrupted))
        with dex.materialize_apk_dex(self.apk, limits=dex.DexLimits(max_total_bytes=len(self.payload))) as batch:
            self.assertEqual([entry.reason_code for entry in batch.entries], ["dex-invalid-magic", "dex-aggregate-budget"])
            self.assertEqual(batch.attempted_uncompressed_bytes, len(corrupted))
            self.assertEqual(batch.attempted_compressed_bytes, len(corrupted))

    def test_aggregate_compressed_budget_is_independent(self):
        # DEFLATE framing adds overhead at level zero, so only the
        # compressed total crosses the aggregate threshold.
        payload = _dex(extra=random.Random(9).randbytes(4096))
        self.write_apk(
            ("classes.dex", payload), ("classes2.dex", payload),
            compression=zipfile.ZIP_DEFLATED, compresslevel=0,
        )
        with dex.materialize_apk_dex(self.apk, limits=dex.DexLimits(max_total_bytes=2 * len(payload))) as batch:
            self.assertEqual([entry.reason_code for entry in batch.entries], ["ok", "dex-aggregate-budget"])
            self.assertGreater(batch.attempted_compressed_bytes, batch.attempted_uncompressed_bytes)

    def test_unsupported_compression_and_flags(self):
        self.raw_member(self.payload, method=99)
        self.assert_entry_reason("dex-unsupported-compression", "skipped")
        self.write_apk(("classes.dex", self.payload))
        archive = bytearray(self.apk.read_bytes())
        for flag_offset in (6, archive.index(b"PK\x01\x02") + 8):
            struct.pack_into("<H", archive, flag_offset, 0x20)
        self.apk.write_bytes(archive)
        self.assert_entry_reason("dex-unsupported-zip-flags", "skipped")

    def test_invalid_magic_header_version_endian_and_sections(self):
        for payload, reason, status in (
            (b"invalid", "dex-invalid-magic", "rejected"),
            (b"dex\n037\0", "dex-invalid-header", "rejected"),
            (_replace_word(self.payload, 32, 112), "dex-invalid-header", "rejected"),
            (_replace_word(self.payload, 36, 120), "dex-invalid-header", "rejected"),
            (_replace_word(self.payload, 40, 0), "dex-invalid-header", "rejected"),
            (_replace_word(self.payload, 40, 0x78563412), "dex-unsupported-endianness", "skipped"),
            (_replace_word(self.payload, 52, 108), "dex-invalid-section-bounds", "rejected"),
            (_replace_word(self.payload, 56, 2**31), "dex-invalid-section-bounds", "rejected"),
            (_replace_word(self.payload, 104, 2**31), "dex-invalid-section-bounds", "rejected"),
            (_replace_word(self.payload, 112, 2**31), "dex-invalid-section-bounds", "rejected"),
            (_dex(b"041"), "dex-unsupported-version", "skipped"),
            (_dex(b"036"), "dex-unsupported-version", "skipped"),
        ):
            with self.subTest(reason=reason):
                self.write_apk(("classes.dex", payload))
                self.assert_entry_reason(reason, status)

    def test_internal_checksums_independently(self):
        bad_sha1 = bytearray(self.payload)
        bad_sha1[12] ^= 1
        struct.pack_into("<I", bad_sha1, 8, zlib.adler32(bad_sha1[12:]))
        bad_adler = bytearray(self.payload)
        bad_adler[8] ^= 1
        for payload, reason in ((bad_sha1, "dex-sha1-mismatch"), (bad_adler, "dex-adler32-mismatch")):
            with self.subTest(reason=reason):
                self.write_apk(("classes.dex", payload))
                self.assert_entry_reason(reason)

    @contextmanager
    def destination(self, path):
        yield SimpleNamespace(root=path)

    def test_exclusive_output_preserves_existing_file(self):
        self.write_apk(("classes.dex", self.payload))
        target = self.root / "dex-000000.dex"
        target.write_bytes(b"existing")
        with patch.object(dex, "temporary_scan_workspace", lambda: self.destination(self.root)):
            self.assert_entry_reason("dex-output-create-failed")
        self.assertEqual(target.read_bytes(), b"existing")

    def test_reparse_metadata_rejected_even_when_symlinks_are_unavailable(self):
        self.write_apk(("classes.dex", self.payload))
        metadata = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o700,
            st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
        )
        lstat = Path.lstat

        def reparse_directory(path):
            return metadata if path == self.root else lstat(path)

        with (
            patch.object(dex, "temporary_scan_workspace", lambda: self.destination(self.root)),
            patch.object(Path, "lstat", reparse_directory),
            self.assertRaisesRegex(DexError, "^dex-invalid-destination$"),
        ):
            with dex.materialize_apk_dex(self.apk):
                self.fail("A reparse-point workspace was accepted.")

    def test_symlink_destination_and_symlink_output_are_never_followed(self):
        self.write_apk(("classes.dex", self.payload))
        link_dir = self.root / "linked"
        target = self.root / "dex-000000.dex"
        outside = self.root / "outside"
        outside.write_bytes(b"outside")
        try:
            link_dir.symlink_to(self.root, target_is_directory=True)
            target.symlink_to(outside)
        except OSError:
            self.skipTest("Symbolic links are unavailable on this host.")
        with (
            patch.object(dex, "temporary_scan_workspace", lambda: self.destination(link_dir)),
            self.assertRaisesRegex(DexError, "^dex-invalid-destination$"),
        ):
            with dex.materialize_apk_dex(self.apk):
                self.fail("Symlink workspace accepted.")
        with patch.object(dex, "temporary_scan_workspace", lambda: self.destination(self.root)):
            self.assert_entry_reason("dex-output-create-failed")
        self.assertTrue(target.is_symlink())
        self.assertEqual(outside.read_bytes(), b"outside")

    def test_short_writes_and_failure_cleanup(self):
        self.write_apk(("classes.dex", self.payload))
        write = os.write
        fds = []

        def short_write(fd, data):
            fds.append(fd)
            return write(fd, data[:7])

        with patch.object(dex.os, "write", short_write), dex.materialize_apk_dex(self.apk) as batch:
            self.assertEqual(os.read(batch.entries[0].file_descriptor, 4096), self.payload)
            self.assertGreater(len(fds), 1)
        for fd in set(fds):
            with self.assertRaises(OSError):
                os.fstat(fd)

        def failed_write(fd, data):
            fds.append(fd)
            if len(fds) == 1:
                return write(fd, data[:7])
            raise OSError("private path in write error")

        fds.clear()
        with (
            patch.object(dex, "temporary_scan_workspace", lambda: self.destination(self.root)),
            patch.object(dex.os, "write", failed_write),
        ):
            self.assert_entry_reason("dex-payload-io-error")
        self.assertFalse((self.root / "dex-000000.dex").exists())
        with self.assertRaises(OSError):
            os.fstat(fds[0])

    def test_payload_cleanup_after_consumer_raises(self):
        self.write_apk(("classes.dex", self.payload))
        with (
            patch.object(dex, "temporary_scan_workspace", lambda: self.destination(self.root)),
            self.assertRaisesRegex(RuntimeError, "^consumer$"),
        ):
            with dex.materialize_apk_dex(self.apk) as batch:
                fd = batch.entries[0].file_descriptor
                self.assertTrue((self.root / "dex-000000.dex").exists())
                raise RuntimeError("consumer")
        self.assertFalse((self.root / "dex-000000.dex").exists())
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_mutated_snapshot_never_yields_and_closes_source(self):
        self.write_apk(("classes.dex", self.payload))
        preflight = dex._preflight_open_apk
        fds = []

        def mutate_after_preflight(handle, **kwargs):
            result = preflight(handle, **kwargs)
            fds.append(handle.fileno())
            with self.apk.open("ab") as writer:
                writer.write(b"x")
            return result

        with (
            patch.object(dex, "_preflight_open_apk", mutate_after_preflight),
            self.assertRaisesRegex(DexError, "^dex-snapshot-changed$"),
        ):
            with dex.materialize_apk_dex(self.apk):
                self.fail("Modified snapshot was accepted.")
        with self.assertRaises(OSError):
            os.fstat(fds[0])

    def test_private_paths_absent_from_results_and_failures(self):
        self.write_apk(("classes.dex", self.payload))
        with dex.materialize_apk_dex(self.apk) as batch:
            for output in (repr(batch), str(asdict(batch))):
                self.assertNotIn(str(self.root), output)
                self.assertNotIn(self.apk.name, output)
                self.assertNotIn("dex-000000.dex", output)
        self.apk.unlink()
        with self.assertRaisesRegex(DexError, "^dex-io-error$") as caught:
            with dex.materialize_apk_dex(self.apk):
                self.fail("Missing snapshot was accepted.")
        self.assertNotIn(str(self.apk), str(caught.exception))
        self.assertTrue(caught.exception.__suppress_context__)


if __name__ == "__main__":
    unittest.main()
