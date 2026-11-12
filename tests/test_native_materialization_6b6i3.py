from __future__ import annotations

import copy
import inspect
import io
import os
import stat
import tempfile
import unittest
import zipfile
import zlib
from dataclasses import asdict, fields, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import ramo.core.context as context_module
import ramo.native.elf as elf_module
import ramo.native.flutter as flutter_module
import ramo.native.inventory as inventory_module
import ramo.native.materialization as materialization
import ramo.orchestration as orchestration_module
import ramo.reporting.html_reporter as html_reporter_module
import ramo.reporting.json_reporter as json_reporter_module
import ramo.scanner as scanner_module
from ramo.core.ingestion import preflight_apk
from ramo.models import ReportModel
from ramo.native.materialization import (
    NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    NATIVE_MATERIALIZATION_READ_CHUNK_BYTES,
    NativeMaterializationError,
    NativeMaterializedPayload,
    materialize_native_payload,
)
from ramo.native.models import NativeArchiveEntry, NativeArchiveIdentity
from ramo.tests.test_native_physical_identity_6b6i2 import (
    promote_native_record_to_zip64,
)


_REAL_OPEN = os.open
_REAL_CLOSE = os.close
_REAL_WRITE = os.write
_REAL_UNLINK = os.unlink


class FakeArchive:
    def __init__(self, infos: list[object]):
        self.infos = infos
        self.infolist_calls = 0

    def infolist(self):
        self.infolist_calls += 1
        return self.infos


class RecordingStream(io.BytesIO):
    def __init__(self, payload: bytes):
        super().__init__(payload)
        self.requests: list[int] = []

    def read(self, size: int = -1) -> bytes:
        self.requests.append(size)
        return super().read(size)


def info_for(entry: NativeArchiveEntry) -> SimpleNamespace:
    identity = entry.identity
    return SimpleNamespace(
        orig_filename=identity.logical_path,
        header_offset=identity.local_header_offset,
        compress_type=identity.compression_method,
        flag_bits=identity.general_purpose_flags,
        CRC=identity.crc32,
        compress_size=identity.compressed_size,
        file_size=identity.uncompressed_size,
    )


def changed_entry(entry: NativeArchiveEntry, **identity_changes: object) -> NativeArchiveEntry:
    changed_identity = replace(entry.identity, **identity_changes)
    entry_changes: dict[str, object] = {"identity": changed_identity}
    if "logical_path" in identity_changes:
        logical_path = str(identity_changes["logical_path"])
        entry_changes["logical_path"] = logical_path
        entry_changes["filename"] = logical_path.rsplit("/", 1)[-1]
    if "compressed_size" in identity_changes:
        entry_changes["compressed_size"] = identity_changes["compressed_size"]
    if "uncompressed_size" in identity_changes:
        entry_changes["uncompressed_size"] = identity_changes["uncompressed_size"]
    return replace(entry, **entry_changes)


def stream_identity(payload: bytes, *, crc32: int | None = None) -> NativeArchiveIdentity:
    return NativeArchiveIdentity(
        physical_index=0,
        central_directory_offset=0,
        local_header_offset=0,
        compression_method=zipfile.ZIP_STORED,
        general_purpose_flags=0,
        crc32=(zlib.crc32(payload) & 0xFFFFFFFF) if crc32 is None else crc32,
        compressed_size=len(payload),
        uncompressed_size=len(payload),
        logical_path="lib/a/libstream.so",
    )


class NativeMaterializationFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.destination = self.root / "private-destination"
        self.destination.mkdir()
        self.payload = b"synthetic-native-payload" * 16
        self.apk = self.write_apk(
            "source.apk",
            (
                ("AndroidManifest.xml", b"manifest"),
                ("lib/arm64-v8a/libsample.so", self.payload),
            ),
        )
        self.entry = self.native_entry(self.apk)

    def write_apk(
        self,
        name: str,
        entries: tuple[tuple[str, bytes], ...],
        *,
        compression: int = zipfile.ZIP_STORED,
    ) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", compression=compression, allowZip64=True) as archive:
            for logical_path, payload in entries:
                archive.writestr(logical_path, payload)
        return path

    def native_entry(self, apk: Path, index: int = 0) -> NativeArchiveEntry:
        result = preflight_apk(apk)
        self.assertTrue(result.ok, result)
        return result.native_inventory.retained_entries[index]

    def assert_reason(self, reason_code: str, callback) -> NativeMaterializationError:
        with self.assertRaises(NativeMaterializationError) as raised:
            callback()
        self.assertEqual(raised.exception.reason_code, reason_code)
        return raised.exception

    def materialize_bytes(
        self,
        *,
        apk: Path | None = None,
        entry: NativeArchiveEntry | None = None,
        destination: Path | None = None,
        **kwargs,
    ) -> tuple[bytes, NativeMaterializedPayload, int, Path]:
        selected_entry = entry or self.entry
        selected_destination = destination or self.destination
        with materialize_native_payload(
            apk or self.apk,
            selected_entry,
            selected_destination,
            **kwargs,
        ) as result:
            descriptor = result.file_descriptor
            targets = list(selected_destination.iterdir())
            self.assertEqual(len(targets), 1)
            payload_path = targets[0]
            data = os.read(descriptor, result.file_size + 1)
            returned = result
        return data, returned, descriptor, payload_path


class NativeMaterializationSelectionTests(NativeMaterializationFixture):
    def test_physical_index_selects_exact_zipinfo_ordinal(self) -> None:
        exact = info_for(self.entry)
        archive = FakeArchive([SimpleNamespace(), exact])
        selected = materialization._select_decoder_entry(archive, self.entry)
        self.assertIs(selected, exact)
        self.assertEqual(self.entry.identity.physical_index, 1)
        self.assertEqual(archive.infolist_calls, 1)

    def test_non_native_record_before_native_affects_real_selection(self) -> None:
        data, result, _, _ = self.materialize_bytes()
        self.assertEqual(self.entry.identity.physical_index, 1)
        self.assertEqual(data, self.payload)
        self.assertEqual(result.logical_path, self.entry.logical_path)

    def test_no_getinfo_name_lookup_occurs(self) -> None:
        with patch.object(
            zipfile.ZipFile,
            "getinfo",
            side_effect=AssertionError("name lookup forbidden"),
        ):
            data, _, _, _ = self.materialize_bytes()
        self.assertEqual(data, self.payload)

    def test_no_filename_search_fallback_occurs(self) -> None:
        wrong = copy.copy(info_for(self.entry))
        wrong.header_offset += 1
        later_match = info_for(self.entry)
        archive = FakeArchive([SimpleNamespace(), wrong, later_match])
        self.assert_reason(
            "native-materialization-identity-mismatch",
            lambda: materialization._select_decoder_entry(archive, self.entry),
        )
        self.assertEqual(archive.infolist_calls, 1)

    def test_out_of_range_physical_index_fails_closed(self) -> None:
        entry = changed_entry(self.entry, physical_index=99)
        self.assert_reason(
            "native-materialization-identity-mismatch",
            lambda: materialization._select_decoder_entry(FakeArchive([]), entry),
        )

    def test_exact_zipinfo_metadata_succeeds(self) -> None:
        archive = FakeArchive([SimpleNamespace(), info_for(self.entry)])
        self.assertIs(
            materialization._select_decoder_entry(archive, self.entry),
            archive.infos[1],
        )

    def test_each_zipinfo_metadata_mismatch_fails(self) -> None:
        changes = {
            "header_offset": self.entry.identity.local_header_offset + 1,
            "compress_type": self.entry.identity.compression_method + 1,
            "flag_bits": self.entry.identity.general_purpose_flags ^ 0x0800,
            "CRC": self.entry.identity.crc32 ^ 1,
            "compress_size": self.entry.identity.compressed_size + 1,
            "file_size": self.entry.identity.uncompressed_size + 1,
            "orig_filename": "lib/arm64-v8a/other.so",
        }
        for field_name, value in changes.items():
            candidate = copy.copy(info_for(self.entry))
            setattr(candidate, field_name, value)
            with self.subTest(field_name=field_name):
                self.assert_reason(
                    "native-materialization-identity-mismatch",
                    lambda candidate=candidate: materialization._select_decoder_entry(
                        FakeArchive([SimpleNamespace(), candidate]),
                        self.entry,
                    ),
                )

    def test_same_logical_path_and_size_are_insufficient(self) -> None:
        candidate = info_for(self.entry)
        candidate.header_offset += 1
        self.assertEqual(candidate.orig_filename, self.entry.logical_path)
        self.assertEqual(candidate.file_size, self.entry.uncompressed_size)
        self.assert_reason(
            "native-materialization-identity-mismatch",
            lambda: materialization._select_decoder_entry(
                FakeArchive([SimpleNamespace(), candidate]),
                self.entry,
            ),
        )

    def test_selection_source_has_no_filename_lookup_or_fallback_loop(self) -> None:
        source = inspect.getsource(materialization._select_decoder_entry)
        self.assertNotIn("getinfo", source)
        self.assertNotIn("for ", source)
        self.assertIn("infos[physical_index]", source)


class NativeMaterializationCentralRecordTests(NativeMaterializationFixture):
    def test_exact_retained_central_directory_offset_succeeds(self) -> None:
        data, _, _, _ = self.materialize_bytes()
        self.assertEqual(data, self.payload)

    def test_wrong_central_directory_offset_fails(self) -> None:
        entry = changed_entry(
            self.entry,
            central_directory_offset=self.entry.identity.central_directory_offset + 1,
        )
        self.assert_reason(
            "native-materialization-central-record-mismatch",
            lambda: self.materialize_bytes(entry=entry),
        )
        self.assertFalse(list(self.destination.iterdir()))

    def test_offset_pointing_to_local_header_fails(self) -> None:
        entry = changed_entry(
            self.entry,
            central_directory_offset=self.entry.identity.local_header_offset,
        )
        self.assert_reason(
            "native-materialization-central-record-mismatch",
            lambda: self.materialize_bytes(entry=entry),
        )

    def test_truncated_central_directory_fixed_header_fails(self) -> None:
        entry = changed_entry(
            self.entry,
            central_directory_offset=self.apk.stat().st_size - 10,
        )
        self.assert_reason(
            "native-materialization-central-record-mismatch",
            lambda: self.materialize_bytes(entry=entry),
        )

    def test_variable_fields_exceeding_snapshot_bounds_fail(self) -> None:
        data = bytearray(self.apk.read_bytes())
        offset = self.entry.identity.central_directory_offset
        data[offset + 32 : offset + 34] = (0xFFFF).to_bytes(2, "little")
        self.apk.write_bytes(data)
        self.assert_reason(
            "native-materialization-central-record-mismatch",
            lambda: self.materialize_bytes(),
        )

    def test_each_retained_central_field_mismatch_fails(self) -> None:
        changes = {
            "logical_path": "lib/arm64-v8a/other.so",
            "crc32": self.entry.identity.crc32 ^ 1,
            "general_purpose_flags": self.entry.identity.general_purpose_flags ^ 0x0800,
            "compression_method": self.entry.identity.compression_method + 1,
            "local_header_offset": self.entry.identity.local_header_offset + 1,
            "compressed_size": self.entry.identity.compressed_size + 1,
            "uncompressed_size": self.entry.identity.uncompressed_size + 1,
        }
        for field_name, value in changes.items():
            with self.subTest(field_name=field_name):
                entry = changed_entry(self.entry, **{field_name: value})
                self.assert_reason(
                    "native-materialization-central-record-mismatch",
                    lambda entry=entry: self.materialize_bytes(entry=entry),
                )

    def test_zip64_expanded_values_materialize_successfully(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64.apk", ((logical_path, self.payload),))
        promote_native_record_to_zip64(apk, logical_path)
        entry = self.native_entry(apk)
        data, _, _, _ = self.materialize_bytes(apk=apk, entry=entry)
        self.assertEqual(data, self.payload)
        self.assertEqual(entry.identity.uncompressed_size, len(self.payload))
        self.assertEqual(entry.identity.compressed_size, len(self.payload))
        self.assertEqual(entry.identity.local_header_offset, 0)

    def test_zip64_sentinel_placeholders_are_not_compared_as_final_values(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-sentinel.apk", ((logical_path, self.payload),))
        promote_native_record_to_zip64(apk, logical_path)
        entry = self.native_entry(apk)
        self.assertNotIn(
            0xFFFFFFFF,
            (
                entry.identity.uncompressed_size,
                entry.identity.compressed_size,
                entry.identity.local_header_offset,
            ),
        )
        self.assertEqual(self.materialize_bytes(apk=apk, entry=entry)[0], self.payload)

    def test_malformed_zip64_extra_fails_closed(self) -> None:
        logical_path = "lib/a/libzip64.so"
        apk = self.write_apk("zip64-malformed.apk", ((logical_path, self.payload),))
        promote_native_record_to_zip64(apk, logical_path)
        entry = self.native_entry(apk)
        data = bytearray(apk.read_bytes())
        filename_length = int.from_bytes(
            data[
                entry.identity.central_directory_offset
                + 28 : entry.identity.central_directory_offset
                + 30
            ],
            "little",
        )
        extra_start = (
            entry.identity.central_directory_offset + 46 + filename_length
        )
        data[extra_start + 2 : extra_start + 4] = (2).to_bytes(2, "little")
        apk.write_bytes(data)
        self.assert_reason(
            "native-materialization-central-record-mismatch",
            lambda: self.materialize_bytes(apk=apk, entry=entry),
        )


class NativeMaterializationDecodingAndLimitTests(NativeMaterializationFixture):
    def test_zip_stored_materializes_exact_bytes(self) -> None:
        self.assertEqual(self.materialize_bytes()[0], self.payload)

    def test_zip_deflated_materializes_exact_bytes(self) -> None:
        apk = self.write_apk(
            "deflated.apk",
            (("lib/a/libdeflated.so", self.payload),),
            compression=zipfile.ZIP_DEFLATED,
        )
        entry = self.native_entry(apk)
        self.assertEqual(self.materialize_bytes(apk=apk, entry=entry)[0], self.payload)

    def test_real_corrupt_deflate_is_safe_integrity_failure(self) -> None:
        apk = self.write_apk(
            "corrupt-deflated.apk",
            (("lib/a/libcorrupt.so", self.payload),),
            compression=zipfile.ZIP_DEFLATED,
        )
        entry = self.native_entry(apk)
        data = bytearray(apk.read_bytes())
        local_offset = entry.identity.local_header_offset
        filename_length = int.from_bytes(
            data[local_offset + 26 : local_offset + 28],
            "little",
        )
        extra_length = int.from_bytes(
            data[local_offset + 28 : local_offset + 30],
            "little",
        )
        compressed_offset = local_offset + 30 + filename_length + extra_length
        self.assertGreater(entry.identity.compressed_size, 0)
        data[compressed_offset] = 0x07  # Final block with reserved DEFLATE BTYPE=3.
        apk.write_bytes(data)
        before = apk.read_bytes()
        before_stat = apk.stat()

        with zipfile.ZipFile(apk, "r") as archive:
            info = archive.infolist()[entry.identity.physical_index]
            with archive.open(info, "r") as decoded:
                with self.assertRaises(zlib.error):
                    decoded.read()

        error = self.assert_reason(
            "native-materialization-crc-mismatch",
            lambda: self.materialize_bytes(apk=apk, entry=entry),
        )
        after_stat = apk.stat()
        self.assertNotIn(str(apk), str(error))
        self.assertNotIn(str(self.destination), str(error))
        self.assertFalse(list(self.destination.iterdir()))
        self.assertEqual(apk.read_bytes(), before)
        self.assertEqual(after_stat.st_size, before_stat.st_size)
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)

    def test_unsupported_decoder_method_fails_symbolically(self) -> None:
        data = bytearray(self.apk.read_bytes())
        identity = self.entry.identity
        data[identity.central_directory_offset + 10 : identity.central_directory_offset + 12] = (99).to_bytes(2, "little")
        data[identity.local_header_offset + 8 : identity.local_header_offset + 10] = (99).to_bytes(2, "little")
        self.apk.write_bytes(data)
        entry = changed_entry(self.entry, compression_method=99)
        self.assert_reason(
            "native-materialization-unsupported-compression",
            lambda: self.materialize_bytes(entry=entry),
        )

    def test_encrypted_entry_cannot_be_materialized(self) -> None:
        data = bytearray(self.apk.read_bytes())
        identity = self.entry.identity
        central_flags = int.from_bytes(
            data[identity.central_directory_offset + 8 : identity.central_directory_offset + 10],
            "little",
        ) | 1
        local_flags = int.from_bytes(
            data[identity.local_header_offset + 6 : identity.local_header_offset + 8],
            "little",
        ) | 1
        data[identity.central_directory_offset + 8 : identity.central_directory_offset + 10] = central_flags.to_bytes(2, "little")
        data[identity.local_header_offset + 6 : identity.local_header_offset + 8] = local_flags.to_bytes(2, "little")
        self.apk.write_bytes(data)
        entry = changed_entry(self.entry, general_purpose_flags=central_flags)
        self.assert_reason(
            "native-materialization-encrypted-entry",
            lambda: self.materialize_bytes(entry=entry),
        )

    def test_no_external_decompressor_or_subprocess_exists(self) -> None:
        source = inspect.getsource(materialization)
        self.assertNotIn("subprocess", source)
        self.assertNotIn("shell", source)
        self.assertNotIn("7z", source)

    def test_default_limits_are_exact(self) -> None:
        self.assertEqual(NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES, 128 * 1024 * 1024)
        self.assertEqual(NATIVE_MATERIALIZATION_READ_CHUNK_BYTES, 1 * 1024 * 1024)

    def test_bool_zero_and_negative_limits_are_rejected(self) -> None:
        for value in (True, False, 0, -1):
            with self.subTest(value=value):
                self.assert_reason(
                    "native-materialization-invalid-limit",
                    lambda value=value: self.materialize_bytes(
                        max_uncompressed_bytes=value
                    ),
                )

    def test_invalid_chunk_limits_are_rejected(self) -> None:
        for value in (True, 0, -1, NATIVE_MATERIALIZATION_READ_CHUNK_BYTES + 1):
            with self.subTest(value=value):
                self.assert_reason(
                    "native-materialization-invalid-limit",
                    lambda value=value: self.materialize_bytes(read_chunk_bytes=value),
                )

    def test_exact_custom_limit_is_allowed(self) -> None:
        self.assertEqual(
            self.materialize_bytes(max_uncompressed_bytes=len(self.payload))[0],
            self.payload,
        )

    def test_limit_plus_one_is_rejected_before_decoder_stream_opens(self) -> None:
        with patch.object(
            zipfile.ZipFile,
            "open",
            side_effect=AssertionError("decoder stream must remain closed"),
        ) as decoder_open:
            self.assert_reason(
                "native-materialization-oversized",
                lambda: self.materialize_bytes(
                    max_uncompressed_bytes=len(self.payload) - 1
                ),
            )
        decoder_open.assert_not_called()

    def test_decoded_reads_never_request_more_than_one_mib(self) -> None:
        payload = b"x" * (2 * NATIVE_MATERIALIZATION_READ_CHUNK_BYTES + 17)
        stream = RecordingStream(payload)
        with tempfile.TemporaryFile() as destination:
            materialization._stream_decoded_payload(
                stream,
                destination.fileno(),
                stream_identity(payload),
                read_chunk_bytes=NATIVE_MATERIALIZATION_READ_CHUNK_BYTES,
            )
        self.assertTrue(stream.requests)
        self.assertLessEqual(max(stream.requests), NATIVE_MATERIALIZATION_READ_CHUNK_BYTES)
        self.assertEqual(stream.requests[-1], 1)

    def test_production_source_has_no_unbounded_buffering_primitive(self) -> None:
        source = inspect.getsource(materialization)
        self.assertNotIn("read_bytes", source)
        self.assertNotIn("mmap", source)
        self.assertNotIn("copyfileobj", source)


class NativeMaterializationStreamingTests(NativeMaterializationFixture):
    def run_stream(
        self,
        stream: io.BytesIO,
        identity: NativeArchiveIdentity,
        *,
        chunk_size: int = 3,
    ) -> bytes:
        with tempfile.TemporaryFile() as destination:
            materialization._stream_decoded_payload(
                stream,
                destination.fileno(),
                identity,
                read_chunk_bytes=chunk_size,
            )
            destination.seek(0)
            return destination.read()

    def test_exact_declared_size_and_crc_succeed(self) -> None:
        payload = b"exact-stream"
        self.assertEqual(
            self.run_stream(io.BytesIO(payload), stream_identity(payload)),
            payload,
        )

    def test_premature_eof_fails(self) -> None:
        payload = b"short"
        identity = replace(stream_identity(payload), uncompressed_size=len(payload) + 1)
        self.assert_reason(
            "native-materialization-size-mismatch",
            lambda: self.run_stream(io.BytesIO(payload), identity),
        )

    def test_decompressed_overflow_probe_rejects_extra_byte(self) -> None:
        payload = b"declared"
        identity = stream_identity(payload)
        self.assert_reason(
            "native-materialization-size-mismatch",
            lambda: self.run_stream(io.BytesIO(payload + b"x"), identity),
        )

    def test_wrong_retained_crc_fails(self) -> None:
        payload = b"crc-stream"
        wrong = (zlib.crc32(payload) + 1) & 0xFFFFFFFF
        self.assert_reason(
            "native-materialization-crc-mismatch",
            lambda: self.run_stream(
                io.BytesIO(payload),
                stream_identity(payload, crc32=wrong),
            ),
        )

    def test_streaming_crc_covers_every_chunk(self) -> None:
        payload = b"0123456789abcdef"
        stream = RecordingStream(payload)
        self.assertEqual(self.run_stream(stream, stream_identity(payload), chunk_size=2), payload)
        self.assertGreater(len(stream.requests), 2)

    def test_partial_writes_are_retried_until_complete(self) -> None:
        payload = b"partial-write-regression"
        with tempfile.TemporaryFile() as destination:
            first = True

            def partial_write(fd: int, data: bytes) -> int:
                nonlocal first
                if first and len(data) > 1:
                    first = False
                    return _REAL_WRITE(fd, data[: len(data) // 2])
                return _REAL_WRITE(fd, data)

            with patch("ramo.native.materialization.os.write", side_effect=partial_write):
                materialization._stream_decoded_payload(
                    io.BytesIO(payload),
                    destination.fileno(),
                    stream_identity(payload),
                    read_chunk_bytes=len(payload),
                )
            destination.seek(0)
            self.assertEqual(destination.read(), payload)

    def test_read_failure_is_safe(self) -> None:
        class BrokenStream:
            def read(self, size: int):
                raise OSError("private read path")

        self.assert_reason(
            "native-materialization-io-error",
            lambda: self.run_stream(BrokenStream(), stream_identity(b"x")),
        )

    def test_write_failure_is_safe(self) -> None:
        payload = b"write"
        with tempfile.TemporaryFile() as destination:
            with patch(
                "ramo.native.materialization.os.write",
                side_effect=OSError("private write path"),
            ):
                self.assert_reason(
                    "native-materialization-io-error",
                    lambda: materialization._stream_decoded_payload(
                        io.BytesIO(payload),
                        destination.fileno(),
                        stream_identity(payload),
                        read_chunk_bytes=2,
                    ),
                )

    def test_crc_failure_removes_partial_destination(self) -> None:
        with patch(
            "ramo.native.materialization._stream_decoded_payload",
            side_effect=NativeMaterializationError(
                "native-materialization-crc-mismatch",
                "Synthetic CRC failure.",
            ),
        ):
            self.assert_reason(
                "native-materialization-crc-mismatch",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_final_destination_size_must_equal_identity(self) -> None:
        with patch("ramo.native.materialization._decode_to_destination", return_value=None):
            self.assert_reason(
                "native-materialization-size-mismatch",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_no_per_entry_sha256_exists(self) -> None:
        source = inspect.getsource(materialization)
        self.assertNotIn("sha256", source.lower())
        self.assertNotIn("hashlib", source)


class NativeMaterializationDestinationAndLifetimeTests(NativeMaterializationFixture):
    def test_destination_directory_must_exist(self) -> None:
        missing = self.root / "missing"
        error = self.assert_reason(
            "native-materialization-destination-invalid",
            lambda: self.materialize_bytes(destination=missing),
        )
        self.assertNotIn(str(missing), str(error))

    def test_destination_is_created_exclusively_without_overwrite(self) -> None:
        target = self.destination / materialization._materialized_filename(
            self.entry.identity
        )
        target.write_bytes(b"existing")
        self.assert_reason(
            "native-materialization-destination-invalid",
            lambda: self.materialize_bytes(),
        )
        self.assertEqual(target.read_bytes(), b"existing")

    def test_destination_filename_is_independent_of_logical_path(self) -> None:
        first = materialization._materialized_filename(self.entry.identity)
        other = replace(self.entry.identity, logical_path="assets/other/libmalicious.so")
        second = materialization._materialized_filename(other)
        self.assertEqual(first, second)
        self.assertNotIn("libsample", first)
        self.assertNotIn("arm64", first)

    def test_malicious_archive_components_cannot_control_target(self) -> None:
        target_name = materialization._materialized_filename(self.entry.identity)
        self.assertEqual(Path(target_name).name, target_name)
        self.assertNotIn("/", target_name)
        self.assertNotIn("\\", target_name)
        self.assertNotIn("..", target_name)

    def test_destination_mode_is_0600_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX mode semantics are unavailable on Windows")
        with materialize_native_payload(self.apk, self.entry, self.destination):
            target = next(self.destination.iterdir())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_symlink_destination_directory_is_rejected_when_supported(self) -> None:
        target_dir = self.root / "real-destination"
        target_dir.mkdir()
        link = self.root / "destination-link"
        try:
            link.symlink_to(target_dir, target_is_directory=True)
        except OSError:
            self.skipTest("Directory symlinks are unavailable")
        self.assert_reason(
            "native-materialization-destination-invalid",
            lambda: self.materialize_bytes(destination=link),
        )

    def test_success_yields_same_still_open_descriptor_positioned_at_zero(self) -> None:
        opened_targets: dict[Path, int] = {}

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            candidate = Path(path)
            if candidate.parent == self.destination:
                opened_targets[candidate] = fd
            return fd

        with patch("ramo.native.materialization.os.open", side_effect=recording_open):
            with materialize_native_payload(self.apk, self.entry, self.destination) as result:
                self.assertEqual(result.file_descriptor, next(iter(opened_targets.values())))
                self.assertEqual(os.lseek(result.file_descriptor, 0, os.SEEK_CUR), 0)
                self.assertEqual(os.read(result.file_descriptor, len(self.payload)), self.payload)

    def test_descriptor_remains_valid_during_context_and_closes_after(self) -> None:
        with materialize_native_payload(self.apk, self.entry, self.destination) as result:
            descriptor = result.file_descriptor
            self.assertTrue(stat.S_ISREG(os.fstat(descriptor).st_mode))
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_payload_descriptor_closes_exactly_once(self) -> None:
        close_attempts: list[int] = []
        payload_descriptor: int | None = None

        def recording_open(path, flags, mode=0o777):
            nonlocal payload_descriptor
            fd = _REAL_OPEN(path, flags, mode)
            if Path(path).parent == self.destination:
                payload_descriptor = fd
            return fd

        def recording_close(fd: int):
            close_attempts.append(fd)
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.native.materialization.os.open", side_effect=recording_open),
            patch("ramo.native.materialization.os.close", side_effect=recording_close),
        ):
            with materialize_native_payload(self.apk, self.entry, self.destination):
                pass
        self.assertIsNotNone(payload_descriptor)
        self.assertEqual(close_attempts.count(payload_descriptor), 1)

    def test_materialized_file_exists_during_context_and_is_removed_after(self) -> None:
        with materialize_native_payload(self.apk, self.entry, self.destination):
            targets = list(self.destination.iterdir())
            self.assertEqual(len(targets), 1)
            target = targets[0]
            self.assertTrue(target.is_file())
        self.assertFalse(target.exists())

    def test_payload_target_is_opened_once_and_never_reopened_before_yield(self) -> None:
        opened_paths: list[Path] = []

        def recording_open(path, flags, mode=0o777):
            opened_paths.append(Path(path))
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.native.materialization.os.open", side_effect=recording_open):
            with materialize_native_payload(self.apk, self.entry, self.destination):
                target = next(self.destination.iterdir())
        self.assertEqual(opened_paths.count(target), 1)

    def test_result_model_contains_no_path(self) -> None:
        with materialize_native_payload(self.apk, self.entry, self.destination) as result:
            state = asdict(result)
            self.assertFalse(any(isinstance(value, Path) for value in state.values()))
            self.assertFalse(any("source.apk" in str(value) for value in state.values()))
            self.assertEqual(
                {field.name for field in fields(NativeMaterializedPayload)},
                {"logical_path", "abi", "file_size", "crc32", "file_descriptor"},
            )

    def test_snapshot_is_opened_once_read_only_with_safety_flags(self) -> None:
        snapshot_calls: list[int] = []

        def recording_open(path, flags, mode=0o777):
            if Path(path) == self.apk:
                snapshot_calls.append(flags)
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.native.materialization.os.open", side_effect=recording_open):
            self.materialize_bytes()
        self.assertEqual(len(snapshot_calls), 1)
        flags = snapshot_calls[0]
        self.assertFalse(flags & os.O_WRONLY)
        self.assertFalse(flags & os.O_RDWR)
        for optional in ("O_CLOEXEC", "O_NOFOLLOW", "O_BINARY"):
            value = getattr(os, optional, 0)
            if value:
                self.assertTrue(flags & value)


class NativeMaterializationFailureAtomicityTests(NativeMaterializationFixture):
    def test_read_failure_removes_partial_file(self) -> None:
        with patch(
            "ramo.native.materialization._stream_decoded_payload",
            side_effect=NativeMaterializationError(
                "native-materialization-io-error",
                "Synthetic read failure.",
            ),
        ):
            self.assert_reason(
                "native-materialization-io-error",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_write_failure_removes_partial_file(self) -> None:
        with patch(
            "ramo.native.materialization.os.write",
            side_effect=OSError("private output path"),
        ):
            self.assert_reason(
                "native-materialization-io-error",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_fsync_failure_removes_materialized_file(self) -> None:
        with patch(
            "ramo.native.materialization.os.fsync",
            side_effect=OSError("private output path"),
        ):
            self.assert_reason(
                "native-materialization-io-error",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_destination_close_failure_is_safe_and_file_is_removed(self) -> None:
        payload_descriptor: int | None = None

        def recording_open(path, flags, mode=0o777):
            nonlocal payload_descriptor
            fd = _REAL_OPEN(path, flags, mode)
            if Path(path).parent == self.destination:
                payload_descriptor = fd
            return fd

        def close_then_fail(fd: int):
            _REAL_CLOSE(fd)
            if fd == payload_descriptor:
                raise OSError("private close path")

        with (
            patch("ramo.native.materialization.os.open", side_effect=recording_open),
            patch("ramo.native.materialization.os.close", side_effect=close_then_fail),
        ):
            self.assert_reason(
                "native-materialization-io-error",
                lambda: self.materialize_bytes(),
            )
        self.assertFalse(list(self.destination.iterdir()))

    def test_authoritative_snapshot_content_and_metadata_are_unchanged(self) -> None:
        before = self.apk.read_bytes()
        before_stat = self.apk.stat()
        self.materialize_bytes()
        after_stat = self.apk.stat()
        self.assertEqual(self.apk.read_bytes(), before)
        self.assertEqual(after_stat.st_size, before_stat.st_size)
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)

    def test_unexpected_runtime_error_from_decoder_open_propagates_unchanged(self) -> None:
        primary = RuntimeError("programming failure")
        with patch.object(zipfile.ZipFile, "open", side_effect=primary) as decoder_open:
            with self.assertRaises(RuntimeError) as raised:
                self.materialize_bytes()
        self.assertIs(raised.exception, primary)
        self.assertNotIsInstance(raised.exception, NativeMaterializationError)
        decoder_open.assert_called_once()
        diagnostic = "\n".join(
            [str(primary), *getattr(primary, "__notes__", ())]
        )
        self.assertNotIn(str(self.apk), diagnostic)
        self.assertNotIn(str(self.destination), diagnostic)
        self.assertFalse(list(self.destination.iterdir()))

    def test_unexpected_primary_exception_survives_unlink_failure(self) -> None:
        primary = RuntimeError("programming failure")
        with (
            patch(
                "ramo.native.materialization._decode_to_destination",
                side_effect=primary,
            ),
            patch(
                "ramo.native.materialization.os.unlink",
                side_effect=OSError(str(self.destination)),
            ),
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.materialize_bytes()
        self.assertIs(raised.exception, primary)
        diagnostic = "\n".join(
            [str(primary), *getattr(primary, "__notes__", ())]
        )
        self.assertIn("cleanup also failed", diagnostic)
        self.assertNotIn(str(self.destination), diagnostic)
        for target in self.destination.iterdir():
            _REAL_UNLINK(target)

    def test_expected_failure_plus_unlink_failure_uses_safe_cleanup_reason(self) -> None:
        with (
            patch(
                "ramo.native.materialization._decode_to_destination",
                side_effect=NativeMaterializationError(
                    "native-materialization-io-error",
                    "Synthetic expected failure.",
                ),
            ),
            patch(
                "ramo.native.materialization.os.unlink",
                side_effect=OSError(str(self.destination)),
            ),
        ):
            error = self.assert_reason(
                "native-materialization-cleanup-failed",
                lambda: self.materialize_bytes(),
            )
        self.assertIsInstance(error.__cause__, NativeMaterializationError)
        self.assertNotIn(str(self.destination), str(error))
        for target in self.destination.iterdir():
            _REAL_UNLINK(target)

    def test_symbolic_error_messages_are_path_neutral(self) -> None:
        private_path = str(self.root / "private" / "source.apk")
        error = self.assert_reason(
            "native-materialization-destination-invalid",
            lambda: self.materialize_bytes(destination=Path(private_path).parent),
        )
        self.assertNotIn(private_path, str(error))
        self.assertNotIn(str(self.root), str(error))


class NativeMaterializationScopeTests(unittest.TestCase):
    def test_scanner_and_orchestration_have_no_materializer_call(self) -> None:
        self.assertNotIn("materialize_native_payload", inspect.getsource(scanner_module))
        self.assertNotIn(
            "materialize_native_payload",
            inspect.getsource(orchestration_module),
        )

    def test_analysis_context_has_no_materialized_payload_state(self) -> None:
        source = inspect.getsource(context_module.AnalysisContext)
        self.assertNotIn("NativeMaterializedPayload", source)
        self.assertNotIn("materialized_payload", source)

    def test_native_binary_remains_unsupported(self) -> None:
        source = inspect.getsource(inventory_module.apply_native_inventory_health)
        self.assertIn("SourceState.UNSUPPORTED", source)
        self.assertIn("native-structured-analysis-unsupported", source)

    def test_descriptor_parser_remains_outside_materializer(self) -> None:
        materializer_source = inspect.getsource(materialization)
        self.assertNotIn("parse_elf_fd", materializer_source)
        self.assertNotIn("ramo.native.elf", materializer_source)
        self.assertNotIn("NativeMaterializedPayload", inspect.getsource(elf_module))
        self.assertNotIn("materialize_native_payload", inspect.getsource(elf_module))

    def test_report_schema_has_no_materialization_field(self) -> None:
        report_fields = {field.name for field in fields(ReportModel)}
        self.assertFalse(
            report_fields
            & {
                "native_materialized_payload",
                "materialized_path",
                "native_payload_descriptor",
            }
        )

    def test_reporters_have_no_materialization_change(self) -> None:
        self.assertNotIn(
            "NativeMaterializedPayload",
            inspect.getsource(html_reporter_module),
        )
        self.assertNotIn(
            "NativeMaterializedPayload",
            inspect.getsource(json_reporter_module),
        )

    def test_flutter_and_reconciliation_do_not_consume_materializer(self) -> None:
        self.assertNotIn("materialize_native_payload", inspect.getsource(flutter_module))
        self.assertNotIn("materialize_native_payload", inspect.getsource(inventory_module))

    def test_no_cve_version_or_build_mode_inference_exists(self) -> None:
        source = inspect.getsource(materialization).lower()
        for forbidden in ("cve", "dart version", "flutter version", "build mode"):
            self.assertNotIn(forbidden, source)

    def test_materializer_has_no_reconciliation_or_external_tool_authority(self) -> None:
        source = inspect.getsource(materialization)
        self.assertNotIn("NativeReconciliation", source)
        self.assertNotIn("apktool", source.lower())
        self.assertNotIn("jadx", source.lower())


if __name__ == "__main__":
    unittest.main()
