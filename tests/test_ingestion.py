from __future__ import annotations

import io
import stat
import struct
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ramo.core.ingestion import (
    DEFAULT_APK_PREFLIGHT_LIMITS,
    GIB,
    UnsafeArchivePath,
    _read_declared_zip_entry_count,
    normalize_archive_entry_path,
    preflight_apk,
)


class ApkPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_zip(
        self,
        name: str,
        entries: list[tuple[str | zipfile.ZipInfo, bytes]],
        *,
        compression: int = zipfile.ZIP_STORED,
    ) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=compression, allowZip64=True) as archive:
            for entry_name, content in entries:
                archive.writestr(entry_name, content)
        return path

    @staticmethod
    def set_zip_flag(path: Path, flag: int) -> None:
        data = bytearray(path.read_bytes())
        for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            position = data.find(signature)
            if position < 0:
                raise AssertionError(f"ZIP signature missing: {signature!r}")
            start = position + flag_offset
            current = int.from_bytes(data[start : start + 2], "little")
            data[start : start + 2] = (current | flag).to_bytes(2, "little")
        path.write_bytes(data)

    @staticmethod
    def set_central_compressed_size(path: Path, size: int) -> None:
        data = bytearray(path.read_bytes())
        position = data.find(b"PK\x01\x02")
        if position < 0:
            raise AssertionError("ZIP central-directory signature missing")
        data[position + 20 : position + 24] = size.to_bytes(4, "little")
        path.write_bytes(data)

    @staticmethod
    def set_classic_eocd_counts(
        path: Path,
        *,
        entries_on_disk: int,
        total_entries: int,
    ) -> None:
        data = bytearray(path.read_bytes())
        position = data.rfind(b"PK\x05\x06")
        if position < 0:
            raise AssertionError("ZIP EOCD signature missing")
        data[position + 8 : position + 10] = entries_on_disk.to_bytes(2, "little")
        data[position + 10 : position + 12] = total_entries.to_bytes(2, "little")
        path.write_bytes(data)

    @staticmethod
    def promote_to_zip64(path: Path) -> None:
        data = path.read_bytes()
        eocd_position = data.rfind(b"PK\x05\x06")
        if eocd_position < 0:
            raise AssertionError("ZIP EOCD signature missing")
        (
            _signature,
            _disk_number,
            _central_directory_disk,
            entries_on_disk,
            total_entries,
            central_directory_size,
            central_directory_offset,
            _comment_length,
        ) = struct.unpack("<4s4H2LH", data[eocd_position : eocd_position + 22])
        if entries_on_disk != total_entries:
            raise AssertionError("Synthetic ZIP entry counts disagree")

        zip64_eocd = struct.pack(
            "<4sQ2H2L4Q",
            b"PK\x06\x06",
            44,
            45,
            45,
            0,
            0,
            total_entries,
            total_entries,
            central_directory_size,
            central_directory_offset,
        )
        locator = struct.pack(
            "<4sLQL",
            b"PK\x06\x07",
            0,
            eocd_position,
            1,
        )
        classic_eocd = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            0xFFFF,
            0xFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
        )
        path.write_bytes(data[:eocd_position] + zip64_eocd + locator + classic_eocd)

    @staticmethod
    def zip64_end_metadata(entry_count: int) -> bytes:
        zip64_eocd = struct.pack(
            "<4sQ2H2L4Q",
            b"PK\x06\x06",
            44,
            45,
            45,
            0,
            0,
            entry_count,
            entry_count,
            0,
            0,
        )
        locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, 0, 1)
        classic_eocd = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            0xFFFF,
            0xFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
        )
        return zip64_eocd + locator + classic_eocd

    def test_production_limits_match_approved_defaults(self) -> None:
        limits = DEFAULT_APK_PREFLIGHT_LIMITS
        self.assertEqual(limits.max_apk_size_bytes, 1 * GIB)
        self.assertEqual(limits.max_entry_count, 100_000)
        self.assertEqual(limits.max_total_uncompressed_bytes, 4 * GIB)
        self.assertEqual(limits.max_entry_uncompressed_bytes, 1 * GIB)
        self.assertEqual(limits.max_compression_ratio, 200)

    def test_valid_minimal_synthetic_apk_passes(self) -> None:
        apk = self.write_zip(
            "valid.apk",
            [("AndroidManifest.xml", b"<manifest package='synthetic' />")],
        )

        result = preflight_apk(apk)

        self.assertTrue(result.ok)
        self.assertEqual(result.reason_code, "ok")
        self.assertEqual(result.entry_count, 1)

    def test_non_zip_input_is_rejected(self) -> None:
        apk = self.root / "not-a-zip.apk"
        apk.write_bytes(b"synthetic non-ZIP input")

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")

    def test_truncated_zip_is_rejected(self) -> None:
        apk = self.write_zip("truncated.apk", [("entry.txt", b"content")])
        apk.write_bytes(apk.read_bytes()[:-12])

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")

    def test_corrupt_local_header_is_rejected(self) -> None:
        apk = self.write_zip("bad-header.apk", [("entry.txt", b"content")])
        data = bytearray(apk.read_bytes())
        data[0:4] = b"BAD!"
        apk.write_bytes(data)

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")

    def test_non_regular_apk_inputs_are_rejected(self) -> None:
        directory = self.root / "directory.apk"
        directory.mkdir()
        wrong_suffix = self.root / "archive.zip"
        wrong_suffix.write_bytes(b"PK")

        self.assertEqual(preflight_apk(directory).reason_code, "not-regular-apk")
        self.assertEqual(preflight_apk(wrong_suffix).reason_code, "not-regular-apk")

    def test_input_symlink_is_rejected_from_lstat_metadata(self) -> None:
        fake_symlink_stat = SimpleNamespace(
            st_mode=stat.S_IFLNK | 0o777,
            st_size=0,
        )
        with patch("ramo.core.ingestion.os.lstat", return_value=fake_symlink_stat):
            result = preflight_apk(self.root / "link.apk")

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "input-symlink")

    def test_unsafe_archive_paths_are_rejected(self) -> None:
        unsafe_names = (
            "/absolute/file.txt",
            "C:\\absolute\\file.txt",
            "C:/absolute/file.txt",
            "\\\\server\\share\\file.txt",
            "safe/../escape.txt",
            "safe\\..\\escape.txt",
        )
        for index, entry_name in enumerate(unsafe_names):
            with self.subTest(entry_name=entry_name):
                apk = self.write_zip(
                    f"unsafe-{index}.apk",
                    [(entry_name, b"content")],
                )
                result = preflight_apk(apk)
                self.assertFalse(result.ok)
                self.assertEqual(result.reason_code, "unsafe-entry-path")

    def test_nul_entry_name_is_rejected_at_normalization_boundary(self) -> None:
        with self.assertRaises(UnsafeArchivePath):
            normalize_archive_entry_path("safe.txt\x00hidden.txt")

    def test_backslash_normalization_is_platform_independent(self) -> None:
        self.assertEqual(
            normalize_archive_entry_path("Folder\\.\\Item.txt"),
            "folder/item.txt",
        )
        with self.assertRaises(UnsafeArchivePath):
            normalize_archive_entry_path("safe\\..\\escape.txt")

    def test_zip_symbolic_link_entry_is_rejected(self) -> None:
        link_info = zipfile.ZipInfo("link-to-file")
        link_info.create_system = 3
        link_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        apk = self.write_zip("zip-symlink.apk", [(link_info, b"target")])

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "zip-symlink")

    def test_duplicate_normalized_destination_is_rejected(self) -> None:
        apk = self.write_zip(
            "duplicate.apk",
            [("folder//item.txt", b"one"), ("folder/item.txt", b"two")],
        )

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_casefold_destination_collision_is_rejected(self) -> None:
        apk = self.write_zip(
            "case-collision.apk",
            [("Folder/Item.txt", b"one"), ("folder/item.TXT", b"two")],
        )

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "duplicate-entry-destination")

    def test_encrypted_entry_metadata_is_rejected(self) -> None:
        apk = self.write_zip("encrypted.apk", [("entry.txt", b"content")])
        self.set_zip_flag(apk, 0x0001)

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "encrypted-entry")

    def test_apk_file_size_limit_is_overridable(self) -> None:
        apk = self.write_zip("file-limit.apk", [("entry.txt", b"content")])
        limits = replace(
            DEFAULT_APK_PREFLIGHT_LIMITS,
            max_apk_size_bytes=apk.stat().st_size - 1,
        )

        result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "apk-size-limit")

    def test_entry_count_limit_is_overridable(self) -> None:
        apk = self.write_zip(
            "entry-count.apk",
            [("one.txt", b"1"), ("two.txt", b"2")],
        )
        limits = replace(DEFAULT_APK_PREFLIGHT_LIMITS, max_entry_count=1)

        with (
            patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor,
            patch("ramo.core.ingestion.zipfile.is_zipfile") as is_zipfile,
        ):
            result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "entry-count-limit")
        zipfile_constructor.assert_not_called()
        is_zipfile.assert_not_called()

    def test_entry_count_within_limit_reaches_zipfile_validation(self) -> None:
        apk = self.write_zip("entry-count-ok.apk", [("one.txt", b"1")])
        limits = replace(DEFAULT_APK_PREFLIGHT_LIMITS, max_entry_count=1)
        real_zipfile = zipfile.ZipFile

        with patch(
            "ramo.core.ingestion.zipfile.ZipFile",
            wraps=real_zipfile,
        ) as zipfile_constructor:
            result = preflight_apk(apk, limits=limits)

        self.assertTrue(result.ok)
        zipfile_constructor.assert_called_once()

    def test_underdeclared_eocd_count_fails_before_zipfile(self) -> None:
        apk = self.write_zip(
            "underdeclared-count.apk",
            [("one.txt", b"1"), ("two.txt", b"2")],
        )
        self.set_classic_eocd_counts(
            apk,
            entries_on_disk=1,
            total_entries=1,
        )
        limits = replace(DEFAULT_APK_PREFLIGHT_LIMITS, max_entry_count=1)

        with (
            patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor,
            patch("ramo.core.ingestion.zipfile.is_zipfile") as is_zipfile,
        ):
            result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")
        zipfile_constructor.assert_not_called()
        is_zipfile.assert_not_called()

    def test_small_zip64_archive_passes_physical_directory_walk(self) -> None:
        apk = self.write_zip("valid-zip64.apk", [("one.txt", b"1")])
        self.promote_to_zip64(apk)
        self.set_classic_eocd_counts(
            apk,
            entries_on_disk=1,
            total_entries=1,
        )

        result = preflight_apk(apk)

        self.assertTrue(result.ok)
        self.assertEqual(result.entry_count, 1)

    def test_malformed_central_header_fails_before_zipfile(self) -> None:
        apk = self.write_zip("bad-central-header.apk", [("one.txt", b"1")])
        data = bytearray(apk.read_bytes())
        position = data.find(b"PK\x01\x02")
        data[position : position + 4] = b"BAD!"
        apk.write_bytes(data)

        with (
            patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor,
            patch("ramo.core.ingestion.zipfile.is_zipfile") as is_zipfile,
        ):
            result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")
        zipfile_constructor.assert_not_called()
        is_zipfile.assert_not_called()

    def test_central_variable_fields_cannot_cross_directory_boundary(self) -> None:
        apk = self.write_zip("bad-central-length.apk", [("one.txt", b"1")])
        data = bytearray(apk.read_bytes())
        position = data.find(b"PK\x01\x02")
        data[position + 28 : position + 30] = (0xFFFF).to_bytes(2, "little")
        apk.write_bytes(data)

        with patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor:
            result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")
        zipfile_constructor.assert_not_called()

    def test_central_directory_range_cannot_overlap_end_metadata(self) -> None:
        apk = self.write_zip("bad-central-range.apk", [("one.txt", b"1")])
        data = bytearray(apk.read_bytes())
        eocd_position = data.rfind(b"PK\x05\x06")
        central_directory_size = int.from_bytes(
            data[eocd_position + 12 : eocd_position + 16],
            "little",
        )
        data[eocd_position + 12 : eocd_position + 16] = (
            central_directory_size + 1
        ).to_bytes(4, "little")
        apk.write_bytes(data)

        with patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor:
            result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "invalid-zip")
        zipfile_constructor.assert_not_called()

    def test_zip64_declared_entry_count_is_read_from_end_metadata(self) -> None:
        metadata = self.zip64_end_metadata(123_456)

        count, failure = _read_declared_zip_entry_count(
            io.BytesIO(metadata),
            archive_size=len(metadata),
        )

        self.assertIsNone(failure)
        self.assertEqual(count, 123_456)

    def test_zip64_excessive_count_blocks_zipfile_construction(self) -> None:
        apk = self.root / "zip64-count-limit.apk"
        apk.write_bytes(self.zip64_end_metadata(100_001))

        with (
            patch("ramo.core.ingestion.zipfile.ZipFile") as zipfile_constructor,
            patch("ramo.core.ingestion.zipfile.is_zipfile") as is_zipfile,
        ):
            result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "entry-count-limit")
        zipfile_constructor.assert_not_called()
        is_zipfile.assert_not_called()

    def test_malformed_or_truncated_end_count_metadata_fails_closed(self) -> None:
        bad_comment_length = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            0,
            0,
            0,
            0,
            5,
        ) + b"x"
        missing_zip64_record = (
            struct.pack("<4sLQL", b"PK\x06\x07", 0, 0, 1)
            + struct.pack(
                "<4s4H2LH",
                b"PK\x05\x06",
                0,
                0,
                0xFFFF,
                0xFFFF,
                0xFFFFFFFF,
                0xFFFFFFFF,
                0,
            )
        )
        multi_disk_eocd = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            1,
            0,
            1,
            1,
            0,
            0,
            0,
        )

        for metadata in (
            b"truncated",
            bad_comment_length,
            missing_zip64_record,
            multi_disk_eocd,
        ):
            with self.subTest(metadata_size=len(metadata)):
                count, failure = _read_declared_zip_entry_count(
                    io.BytesIO(metadata),
                    archive_size=len(metadata),
                )
                self.assertIsNone(count)
                self.assertIsNotNone(failure)
                self.assertEqual(failure.reason_code, "invalid-zip")

    def test_total_uncompressed_size_limit_is_overridable(self) -> None:
        apk = self.write_zip(
            "total-size.apk",
            [("one.txt", b"1234"), ("two.txt", b"5678")],
        )
        limits = replace(
            DEFAULT_APK_PREFLIGHT_LIMITS,
            max_total_uncompressed_bytes=7,
        )

        result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "total-size-limit")

    def test_single_entry_uncompressed_size_limit_is_overridable(self) -> None:
        apk = self.write_zip("entry-size.apk", [("entry.txt", b"12345678")])
        limits = replace(
            DEFAULT_APK_PREFLIGHT_LIMITS,
            max_entry_uncompressed_bytes=7,
        )

        result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "entry-size-limit")

    def test_compression_ratio_limit_is_overridable(self) -> None:
        apk = self.write_zip(
            "ratio.apk",
            [("entry.txt", b"A" * 4096)],
            compression=zipfile.ZIP_DEFLATED,
        )
        limits = replace(DEFAULT_APK_PREFLIGHT_LIMITS, max_compression_ratio=2)

        result = preflight_apk(apk, limits=limits)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "compression-ratio-limit")

    def test_zero_length_entries_do_not_divide_by_zero(self) -> None:
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                apk = self.write_zip(
                    f"empty-{compression}.apk",
                    [("empty.txt", b"")],
                    compression=compression,
                )
                result = preflight_apk(apk)
                self.assertTrue(result.ok)

    def test_positive_output_with_zero_compressed_size_is_rejected(self) -> None:
        apk = self.write_zip("zero-compressed.apk", [("entry.txt", b"content")])
        self.set_central_compressed_size(apk, 0)

        result = preflight_apk(apk)

        self.assertFalse(result.ok)
        self.assertEqual(result.reason_code, "compression-ratio-limit")


if __name__ == "__main__":
    unittest.main()
