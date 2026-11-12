from __future__ import annotations

import dataclasses
import inspect
import io
import os
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from dataclasses import fields
from pathlib import Path
from unittest.mock import patch

import ramo.native.analysis as analysis_module
import ramo.native.elf as elf_module
import ramo.native.inventory as inventory_module
import ramo.native.materialization as materialization_module
import ramo.orchestration as orchestration_module
import ramo.scanner as scanner_module
from ramo.core.ingestion import capture_apk_snapshot, preflight_apk
from ramo.native.elf import PN_XNUM, parse_elf, parse_elf_fd
from ramo.native.materialization import materialize_native_payload
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    ElfParseResult,
    ElfParseStatus,
    ElfParserPolicy,
)
from ramo.native.reader import BoundedFileReader
from ramo.tests.test_elf_build_id_6b3c import note_fixture, note_record
from ramo.tests.test_elf_dynamic_6b3a import (
    DT_NEEDED,
    DT_SONAME,
    dynamic_elf,
    string_entries,
)
from ramo.tests.test_elf_parser_6b2 import (
    build_elf,
    pack_program_header,
    pack_section_header,
)
from ramo.tests.test_elf_symbols_6b3b import (
    pack_symbol,
    symbol_fixture,
)


def parser_policy(**overrides: int) -> ElfParserPolicy:
    return dataclasses.replace(DEFAULT_ELF_PARSER_POLICY, **overrides)


class ElfDescriptorFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self._fixture_index = 0

    def write_file(self, data: bytes, *, name: str = "fixture.so") -> Path:
        self._fixture_index += 1
        path = self.root / f"{self._fixture_index:03d}-{name}"
        path.write_bytes(data)
        return path

    @contextmanager
    def open_fd(self, data: bytes, *, name: str = "fixture.so"):
        path = self.write_file(data, name=name)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        try:
            yield path, descriptor
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass

    def assert_fd_open(self, file_descriptor: int) -> None:
        os.fstat(file_descriptor)

    def assert_parity(
        self,
        data: bytes,
        *,
        policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
        name: str = "parity.so",
    ) -> tuple[ElfParseResult, ElfParseResult]:
        path = self.write_file(data, name=name)
        path_result = parse_elf(path, policy=policy)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        file_descriptor = os.open(path, flags)
        try:
            fd_result = parse_elf_fd(file_descriptor, policy=policy)
            self.assert_fd_open(file_descriptor)
        finally:
            os.close(file_descriptor)
        self.assertEqual(fd_result, path_result)
        self.assertEqual(fd_result.bytes_read, path_result.bytes_read)
        return path_result, fd_result


class ElfDescriptorApiTests(ElfDescriptorFixture):
    def test_from_fd_exact_api(self) -> None:
        parameters = inspect.signature(BoundedFileReader.from_fd).parameters
        self.assertEqual(tuple(parameters), ("file_descriptor", "policy"))
        self.assertEqual(
            parameters["file_descriptor"].kind,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
        self.assertEqual(parameters["policy"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertIs(parameters["policy"].default, inspect.Parameter.empty)

    def test_parse_elf_fd_exact_api(self) -> None:
        parameters = inspect.signature(parse_elf_fd).parameters
        self.assertEqual(tuple(parameters), ("file_descriptor", "policy"))
        self.assertEqual(
            parameters["file_descriptor"].kind,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
        self.assertEqual(parameters["policy"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertIs(parameters["policy"].default, DEFAULT_ELF_PARSER_POLICY)

    def test_invalid_descriptor_arguments_are_programmer_misuse(self) -> None:
        for value in (True, False, None, "3", 3.0):
            with self.subTest(value=value), self.assertRaises(TypeError):
                parse_elf_fd(value)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            parse_elf_fd(-1)

    def test_from_fd_wrapper_close_does_not_close_caller_descriptor(self) -> None:
        data = build_elf()
        with self.open_fd(data) as (_, file_descriptor):
            reader = BoundedFileReader.from_fd(
                file_descriptor,
                policy=DEFAULT_ELF_PARSER_POLICY,
            )
            self.assertFalse(reader.closed)
            reader.close()
            self.assertTrue(reader.closed)
            self.assert_fd_open(file_descriptor)

    def test_from_fd_uses_fstat_size_authority(self) -> None:
        data = build_elf() + b"size-authority"
        with self.open_fd(data) as (_, file_descriptor):
            with patch(
                "ramo.native.reader.os.fstat",
                wraps=os.fstat,
            ) as descriptor_stat:
                result = parse_elf_fd(file_descriptor)
            descriptor_stat.assert_called_once_with(file_descriptor)
            self.assertEqual(result.file_size, len(data))
            self.assert_fd_open(file_descriptor)

    def test_runtime_proves_same_fd_without_dup_or_path_reopen(self) -> None:
        data = build_elf()
        with self.open_fd(data) as (_, file_descriptor):
            wrapped_descriptors: list[int] = []
            real_file_io = io.FileIO

            def recording_file_io(fd: int, *args, **kwargs):
                wrapped_descriptors.append(fd)
                return real_file_io(fd, *args, **kwargs)

            forbidden = AssertionError("parse_elf_fd attempted a forbidden reopen")
            with (
                patch("ramo.native.reader.io.FileIO", side_effect=recording_file_io),
                patch("ramo.native.reader.os.open", side_effect=forbidden),
                patch("ramo.native.reader.os.dup", side_effect=forbidden),
                patch("ramo.native.reader.os.dup2", side_effect=forbidden),
                patch("pathlib.Path.open", side_effect=forbidden),
                patch("builtins.open", side_effect=forbidden),
            ):
                result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.PARSED)
            self.assertEqual(wrapped_descriptors, [file_descriptor])
            self.assert_fd_open(file_descriptor)

    def test_source_has_no_descriptor_duplication_or_proc_path(self) -> None:
        reader_source = inspect.getsource(BoundedFileReader.from_fd)
        parser_source = inspect.getsource(parse_elf_fd)
        for forbidden in (
            "os.dup(",
            "os.dup2(",
            "/proc/self/fd",
            "Path(",
            "os.open(",
        ):
            self.assertNotIn(forbidden, reader_source)
            self.assertNotIn(forbidden, parser_source)


class ElfDescriptorOutcomeTests(ElfDescriptorFixture):
    def test_unusable_descriptor_is_path_neutral_io_error(self) -> None:
        path = self.write_file(build_elf())
        file_descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        os.close(file_descriptor)
        for unusable_fd in (file_descriptor, 1 << 100):
            with self.subTest(unusable_fd=unusable_fd):
                result = parse_elf_fd(unusable_fd)
                self.assertEqual(
                    (result.status, result.reason_code, result.file_size, result.bytes_read),
                    (ElfParseStatus.IO_ERROR, "elf-io-error", 0, 0),
                )

    def test_regular_descriptor_parses_and_remains_open(self) -> None:
        with self.open_fd(build_elf()) as (_, file_descriptor):
            result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.PARSED)
            self.assert_fd_open(file_descriptor)

    def test_malformed_descriptor_remains_open(self) -> None:
        with self.open_fd(b"not-elf") as (_, file_descriptor):
            result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.MALFORMED)
            self.assert_fd_open(file_descriptor)

    def test_unsupported_descriptor_remains_open(self) -> None:
        data = build_elf(header_overrides={"e_phnum": PN_XNUM})
        with self.open_fd(data) as (_, file_descriptor):
            result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.UNSUPPORTED)
            self.assert_fd_open(file_descriptor)

    def test_oversized_descriptor_fails_before_reads_and_remains_open(self) -> None:
        data = build_elf()
        policy = parser_policy(max_file_size=len(data) - 1)
        with self.open_fd(data) as (_, file_descriptor):
            with patch.object(
                BoundedFileReader,
                "read_exact",
                side_effect=AssertionError("oversized descriptor must not be read"),
            ) as reader_read:
                result = parse_elf_fd(file_descriptor, policy=policy)
            reader_read.assert_not_called()
            self.assertEqual(
                (result.status, result.reason_code, result.file_size, result.bytes_read),
                (
                    ElfParseStatus.OVERSIZED,
                    "elf-file-size-limit",
                    len(data),
                    0,
                ),
            )
            self.assert_fd_open(file_descriptor)

    def test_valid_fd_io_wrapper_failure_is_io_error_and_fd_remains_open(self) -> None:
        with self.open_fd(build_elf()) as (_, file_descriptor):
            with patch(
                "ramo.native.reader.io.FileIO",
                side_effect=OSError("private runtime failure"),
            ):
                result = parse_elf_fd(file_descriptor)
            self.assertEqual(
                (result.status, result.reason_code),
                (ElfParseStatus.IO_ERROR, "elf-io-error"),
            )
            self.assert_fd_open(file_descriptor)

    def test_pipe_descriptor_is_unsupported_and_remains_open(self) -> None:
        read_descriptor, write_descriptor = os.pipe()
        try:
            result = parse_elf_fd(read_descriptor)
            self.assertEqual(
                (result.status, result.reason_code),
                (ElfParseStatus.UNSUPPORTED, "elf-non-regular-file"),
            )
            self.assert_fd_open(read_descriptor)
        finally:
            os.close(read_descriptor)
            os.close(write_descriptor)

    def test_directory_descriptor_is_unsupported_where_available(self) -> None:
        try:
            file_descriptor = os.open(
                self.root,
                os.O_RDONLY | getattr(os, "O_BINARY", 0),
            )
        except OSError:
            self.skipTest("Directory descriptors are unavailable on this platform")
        try:
            result = parse_elf_fd(file_descriptor)
            self.assertEqual(
                (result.status, result.reason_code),
                (ElfParseStatus.UNSUPPORTED, "elf-non-regular-file"),
            )
            self.assert_fd_open(file_descriptor)
        finally:
            os.close(file_descriptor)

    def test_arbitrary_initial_descriptor_offset_parses(self) -> None:
        data = build_elf()
        with self.open_fd(data) as (_, file_descriptor):
            os.lseek(file_descriptor, len(data) - 1, os.SEEK_SET)
            result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.PARSED)
            self.assert_fd_open(file_descriptor)


class ElfDescriptorParityTests(ElfDescriptorFixture):
    def test_parsed_and_bytes_read_parity(self) -> None:
        data = build_elf(suffix=b"unread trailing bytes")
        path_result, _ = self.assert_parity(data)
        self.assertEqual(path_result.status, ElfParseStatus.PARSED)
        self.assertEqual(path_result.bytes_read, 64)

    def test_malformed_parity(self) -> None:
        for data, reason, bytes_read in (
            (b"not-an-elf".ljust(64, b"\x00"), "elf-invalid-magic", 16),
            (build_elf()[:32], "elf-truncated-header", 16),
        ):
            with self.subTest(reason=reason):
                path_result, _ = self.assert_parity(data)
                self.assertEqual(path_result.status, ElfParseStatus.MALFORMED)
                self.assertEqual(path_result.reason_code, reason)
                self.assertEqual(path_result.bytes_read, bytes_read)

    def test_unsupported_parity(self) -> None:
        data = build_elf(header_overrides={"e_phnum": PN_XNUM})
        path_result, _ = self.assert_parity(data)
        self.assertEqual(path_result.status, ElfParseStatus.UNSUPPORTED)

    def test_budget_exceeded_parity(self) -> None:
        for single, total, reason in (
            (16, 64, "elf-single-read-limit"),
            (48, 63, "elf-read-budget"),
        ):
            with self.subTest(reason=reason):
                policy = parser_policy(max_single_read=single, max_total_read_bytes=total)
                path_result, _ = self.assert_parity(build_elf(), policy=policy)
                self.assertEqual(path_result.status, ElfParseStatus.BUDGET_EXCEEDED)
                self.assertEqual(path_result.reason_code, reason)
                self.assertEqual(path_result.bytes_read, 16)

    def test_elf32_elf64_little_big_endian_parity(self) -> None:
        for class_bits in (32, 64):
            for endianness in ("little", "big"):
                with self.subTest(class_bits=class_bits, endianness=endianness):
                    path_result, _ = self.assert_parity(
                        build_elf(class_bits, endianness),
                        name=f"elf-{class_bits}-{endianness}.so",
                    )
                    self.assertEqual(path_result.status, ElfParseStatus.PARSED)
                    self.assertEqual(path_result.header.class_bits, class_bits)
                    self.assertEqual(path_result.header.endianness.value, endianness)

    def test_program_and_section_header_parity(self) -> None:
        program_header = pack_program_header(64, "little", p_type=7, p_flags=6)
        section_header = pack_section_header(64, "little", sh_type=3, sh_flags=4)
        path_result, _ = self.assert_parity(build_elf(
            program_headers=(program_header,),
            section_headers=(section_header,),
        ))
        self.assertEqual(len(path_result.program_headers), 1)
        self.assertEqual(len(path_result.section_headers), 1)

    def test_dynamic_needed_and_soname_parity(self) -> None:
        table = b"\x00libneeded.so\x00libidentity.so\x00"
        needed_offset = 1
        soname_offset = table.index(b"libidentity.so")
        entries = string_entries(
            (DT_NEEDED, needed_offset),
            (DT_SONAME, soname_offset),
            strsz=len(table),
        )
        path_result, _ = self.assert_parity(dynamic_elf(
            entries=entries,
            string_table=table,
        ))
        self.assertEqual(path_result.dynamic.needed_libraries, ("libneeded.so",))
        self.assertEqual(path_result.dynamic.soname, "libidentity.so")

    def test_dynamic_symbol_import_export_parity(self) -> None:
        table = b"\x00imported\x00exported\x00"
        imported_offset = 1
        exported_offset = table.index(b"exported")
        symbols = (
            pack_symbol(
                name_offset=imported_offset,
                info=0x10,
                section_index=0,
            ),
            pack_symbol(
                name_offset=exported_offset,
                info=0x10,
                section_index=1,
            ),
        )
        path_result, _ = self.assert_parity(symbol_fixture(
            symbols,
            string_table=table,
        ))
        metadata = path_result.dynamic.symbol_metadata
        self.assertEqual(metadata.imports, ("imported",))
        self.assertEqual(metadata.exports, ("exported",))
        self.assertEqual(len(metadata.symbols), 2)

    def test_gnu_build_id_parity(self) -> None:
        descriptor = b"\x01\x23\x45\x67"
        path_result, _ = self.assert_parity(note_fixture((
            note_record(descriptor=descriptor),
        )))
        self.assertEqual(path_result.build_id_metadata.value, "01234567")


class ElfDescriptorLifetimeAndScopeTests(ElfDescriptorFixture):
    def test_unexpected_runtime_error_identity_and_wrapper_cleanup(self) -> None:
        primary = RuntimeError("programming failure")
        with self.open_fd(build_elf()) as (_, file_descriptor):
            reader = BoundedFileReader.from_fd(
                file_descriptor,
                policy=DEFAULT_ELF_PARSER_POLICY,
            )
            with (
                patch.object(BoundedFileReader, "from_fd", return_value=reader),
                patch("ramo.native.elf._parse_header", side_effect=primary),
            ):
                with self.assertRaises(RuntimeError) as raised:
                    parse_elf_fd(file_descriptor)
            self.assertIs(raised.exception, primary)
            self.assertTrue(reader.closed)
            self.assert_fd_open(file_descriptor)
            self.assertNotIn(str(self.root), str(primary))

    def test_path_parser_remains_owning_and_uses_shared_core(self) -> None:
        path = self.write_file(build_elf())
        readers: list[BoundedFileReader] = []
        real_open = BoundedFileReader.open

        def recording_open(candidate, *, policy):
            reader = real_open(candidate, policy=policy)
            readers.append(reader)
            return reader

        with (
            patch.object(BoundedFileReader, "open", side_effect=recording_open),
            patch("ramo.native.elf._parse_elf_reader", wraps=elf_module._parse_elf_reader) as core,
        ):
            result = parse_elf(path)
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(len(readers), 1)
        self.assertTrue(readers[0].closed)
        core.assert_called_once_with(readers[0])

    def test_fd_parser_uses_shared_core(self) -> None:
        with self.open_fd(build_elf()) as (_, file_descriptor):
            with patch(
                "ramo.native.elf._parse_elf_reader",
                wraps=elf_module._parse_elf_reader,
            ) as core:
                result = parse_elf_fd(file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.PARSED)
            core.assert_called_once()
            self.assert_fd_open(file_descriptor)

    def test_materializer_to_parser_same_descriptor_chain(self) -> None:
        elf_bytes = build_elf(
            64,
            "little",
            header_overrides={"e_type": 3, "e_machine": 183},
            program_headers=(pack_program_header(64, "little"),),
        )
        apk = self.root / "source.apk"
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("lib/arm64-v8a/libidentity.so", elf_bytes)
        snapshot = self.root / "snapshot.apk"
        capture_apk_snapshot(apk, snapshot)
        preflight = preflight_apk(snapshot)
        self.assertTrue(preflight.ok, preflight)
        entry, = preflight.native_inventory.retained_entries
        destination = self.root / "private-native"
        destination.mkdir()

        with materialize_native_payload(snapshot, entry, destination) as payload:
            descriptor_number = payload.file_descriptor
            materialized_path, = destination.iterdir()
            forbidden = AssertionError("descriptor parsing attempted a path reopen")
            wrapped_descriptors: list[int] = []
            real_file_io = io.FileIO

            def recording_file_io(fd: int, *args, **kwargs):
                wrapped_descriptors.append(fd)
                return real_file_io(fd, *args, **kwargs)

            with (
                patch("ramo.native.reader.io.FileIO", side_effect=recording_file_io),
                patch("ramo.native.reader.os.open", side_effect=forbidden),
                patch("ramo.native.reader.os.dup", side_effect=forbidden),
                patch("ramo.native.reader.os.dup2", side_effect=forbidden),
                patch("pathlib.Path.open", side_effect=forbidden),
                patch("builtins.open", side_effect=forbidden),
            ):
                result = parse_elf_fd(payload.file_descriptor)
            self.assertEqual(result.status, ElfParseStatus.PARSED)
            self.assertEqual(result.file_size, payload.file_size)
            self.assertEqual(result.header.e_machine, 183)
            self.assertEqual(len(result.program_headers), 1)
            self.assertEqual(wrapped_descriptors, [descriptor_number])
            self.assert_fd_open(descriptor_number)
            self.assertTrue(materialized_path.exists())

        with self.assertRaises(OSError):
            os.fstat(descriptor_number)
        self.assertFalse(materialized_path.exists())
        self.assertFalse(list(destination.iterdir()))

    def test_result_model_remains_path_and_descriptor_free(self) -> None:
        result_fields = {field.name for field in fields(ElfParseResult)}
        self.assertFalse(result_fields & {
            "path",
            "physical_path",
            "materialized_path",
            "file_descriptor",
        })
        with self.open_fd(build_elf()) as (_, file_descriptor):
            result = parse_elf_fd(file_descriptor)
        self.assertNotIn(str(self.root), repr(result))
        self.assertNotIn("C:\\", result.reason_code)
        self.assertNotIn("/tmp", result.reason_code)
        self.assertNotIn("/media", result.reason_code)

    def test_production_integration_remains_deferred(self) -> None:
        self.assertNotIn("parse_elf_fd", inspect.getsource(scanner_module))
        self.assertNotIn("parse_elf_fd", inspect.getsource(orchestration_module))
        self.assertNotIn("parse_elf_fd", inspect.getsource(analysis_module))
        self.assertNotIn(
            "parse_elf_fd",
            inspect.getsource(materialization_module),
        )
        analysis_source = inspect.getsource(analysis_module)
        self.assertIn("parse_elf(match.extracted_path", analysis_source)
        health_source = inspect.getsource(
            inventory_module.apply_native_inventory_health
        )
        self.assertIn("SourceState.UNSUPPORTED", health_source)
        self.assertIn("native-structured-analysis-unsupported", health_source)


if __name__ == "__main__":
    unittest.main()
