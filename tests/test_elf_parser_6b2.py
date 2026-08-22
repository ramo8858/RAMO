from __future__ import annotations

import io
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ramo.native.elf import (
    ELF32_HEADER_SIZE,
    ELF32_PROGRAM_HEADER_SIZE,
    ELF32_SECTION_HEADER_SIZE,
    ELF64_HEADER_SIZE,
    ELF64_PROGRAM_HEADER_SIZE,
    ELF64_SECTION_HEADER_SIZE,
    SHT_NOBITS,
    parse_elf,
)
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    MIB,
    ElfEndianness,
    ElfParseStatus,
    ElfParserPolicy,
)
from ramo.native.reader import BoundedFileReader, ElfReaderError


def parser_policy(**overrides: int) -> ElfParserPolicy:
    values = {
        "max_file_size": 128 * MIB,
        "max_single_read": 1 * MIB,
        "max_total_read_bytes": 64 * MIB,
        "max_program_headers": 256,
        "max_section_headers": 4096,
    }
    values.update(overrides)
    return ElfParserPolicy(**values)


def elf_ident(
    class_bits: int = 64,
    endianness: str = "little",
    *,
    magic: bytes = b"\x7fELF",
    os_abi: int = 0,
    abi_version: int = 0,
) -> bytes:
    class_value = {32: 1, 64: 2}.get(class_bits, class_bits)
    data_value = {"little": 1, "big": 2}.get(endianness, endianness)
    return (
        magic
        + bytes((class_value, data_value, 1, os_abi, abi_version))
        + (b"\x00" * 7)
    )


def _header_size(class_bits: int) -> int:
    return ELF32_HEADER_SIZE if class_bits == 32 else ELF64_HEADER_SIZE


def _program_size(class_bits: int) -> int:
    return (
        ELF32_PROGRAM_HEADER_SIZE
        if class_bits == 32
        else ELF64_PROGRAM_HEADER_SIZE
    )


def _section_size(class_bits: int) -> int:
    return (
        ELF32_SECTION_HEADER_SIZE
        if class_bits == 32
        else ELF64_SECTION_HEADER_SIZE
    )


def pack_program_header(
    class_bits: int,
    endianness: str,
    **overrides: int,
) -> bytes:
    fields = {
        "p_type": 1,
        "p_flags": 5,
        "p_offset": 0,
        "p_vaddr": 2,
        "p_paddr": 3,
        "p_filesz": 0,
        "p_memsz": 4,
        "p_align": 8,
    }
    fields.update(overrides)
    prefix = "<" if endianness == "little" else ">"
    if class_bits == 32:
        values = (
            fields["p_type"],
            fields["p_offset"],
            fields["p_vaddr"],
            fields["p_paddr"],
            fields["p_filesz"],
            fields["p_memsz"],
            fields["p_flags"],
            fields["p_align"],
        )
        return struct.pack(prefix + "IIIIIIII", *values)
    values = (
        fields["p_type"],
        fields["p_flags"],
        fields["p_offset"],
        fields["p_vaddr"],
        fields["p_paddr"],
        fields["p_filesz"],
        fields["p_memsz"],
        fields["p_align"],
    )
    return struct.pack(prefix + "IIQQQQQQ", *values)


def pack_section_header(
    class_bits: int,
    endianness: str,
    **overrides: int,
) -> bytes:
    fields = {
        "sh_name": 1,
        "sh_type": 1,
        "sh_flags": 2,
        "sh_addr": 3,
        "sh_offset": 0,
        "sh_size": 0,
        "sh_link": 4,
        "sh_info": 5,
        "sh_addralign": 8,
        "sh_entsize": 0,
    }
    fields.update(overrides)
    values = tuple(fields[name] for name in (
        "sh_name",
        "sh_type",
        "sh_flags",
        "sh_addr",
        "sh_offset",
        "sh_size",
        "sh_link",
        "sh_info",
        "sh_addralign",
        "sh_entsize",
    ))
    prefix = "<" if endianness == "little" else ">"
    format_string = "IIIIIIIIII" if class_bits == 32 else "IIQQQQIIQQ"
    return struct.pack(prefix + format_string, *values)


def build_elf(
    class_bits: int = 64,
    endianness: str = "little",
    *,
    ident: bytes | None = None,
    header_overrides: dict[str, int] | None = None,
    program_headers: tuple[bytes, ...] = (),
    section_headers: tuple[bytes, ...] = (),
    suffix: bytes = b"",
) -> bytes:
    header_size = _header_size(class_bits)
    program_blob = b"".join(program_headers)
    section_blob = b"".join(section_headers)
    fields = {
        "e_type": 2,
        "e_machine": 3,
        "e_version": 1,
        "e_entry": 0,
        "e_phoff": header_size if program_headers else 0,
        "e_shoff": header_size + len(program_blob) if section_headers else 0,
        "e_flags": 0,
        "e_ehsize": header_size,
        "e_phentsize": _program_size(class_bits) if program_headers else 0,
        "e_phnum": len(program_headers),
        "e_shentsize": _section_size(class_bits) if section_headers else 0,
        "e_shnum": len(section_headers),
        "e_shstrndx": 0,
    }
    fields.update(header_overrides or {})
    values = tuple(fields[name] for name in (
        "e_type",
        "e_machine",
        "e_version",
        "e_entry",
        "e_phoff",
        "e_shoff",
        "e_flags",
        "e_ehsize",
        "e_phentsize",
        "e_phnum",
        "e_shentsize",
        "e_shnum",
        "e_shstrndx",
    ))
    prefix = "<" if endianness == "little" else ">"
    format_string = "HHIIIIIHHHHHH" if class_bits == 32 else "HHIQQQIHHHHHH"
    return (
        (ident if ident is not None else elf_ident(class_bits, endianness))
        + struct.pack(prefix + format_string, *values)
        + program_blob
        + section_blob
        + suffix
    )


class ElfFixtureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_file(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def parse_bytes(
        self,
        data: bytes,
        *,
        policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
        name: str = "fixture.so",
    ):
        return parse_elf(self.write_file(name, data), policy=policy)


class ElfPolicyTests(unittest.TestCase):
    def test_00_production_policy_defaults_are_exact(self) -> None:
        self.assertEqual(
            DEFAULT_ELF_PARSER_POLICY,
            ElfParserPolicy(
                max_file_size=128 * MIB,
                max_single_read=1 * MIB,
                max_total_read_bytes=64 * MIB,
                max_program_headers=256,
                max_section_headers=4096,
            ),
        )

    def test_00_policy_rejects_bool_nonpositive_and_inconsistent_values(self) -> None:
        for field_name in vars(DEFAULT_ELF_PARSER_POLICY):
            with self.subTest(field=field_name, value=True):
                with self.assertRaises(ValueError):
                    parser_policy(**{field_name: True})
            with self.subTest(field=field_name, value=0):
                with self.assertRaises(ValueError):
                    parser_policy(**{field_name: 0})
        with self.assertRaises(ValueError):
            parser_policy(max_single_read=2, max_total_read_bytes=1)


class BoundedReaderTests(ElfFixtureTestCase):
    def test_01_exact_in_bounds_read_succeeds(self) -> None:
        path = self.write_file("read.bin", b"abcdef")
        with BoundedFileReader.open(path, policy=parser_policy()) as reader:
            self.assertEqual(reader.read_exact(1, 3), b"bcd")
            self.assertEqual(reader.bytes_read, 3)

    def test_02_negative_offset_is_rejected(self) -> None:
        path = self.write_file("negative-offset.bin", b"abc")
        with BoundedFileReader.open(path, policy=parser_policy()) as reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-read-range-invalid"):
                reader.read_exact(-1, 1)

    def test_03_negative_size_is_rejected(self) -> None:
        path = self.write_file("negative-size.bin", b"abc")
        with BoundedFileReader.open(path, policy=parser_policy()) as reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-read-range-invalid"):
                reader.read_exact(0, -1)

    def test_04_offset_beyond_eof_is_rejected(self) -> None:
        path = self.write_file("offset-eof.bin", b"abc")
        with BoundedFileReader.open(path, policy=parser_policy()) as reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-read-out-of-bounds"):
                reader.read_exact(4, 0)

    def test_05_size_beyond_eof_is_rejected_with_safe_subtraction(self) -> None:
        path = self.write_file("size-eof.bin", b"abc")
        with BoundedFileReader.open(path, policy=parser_policy()) as reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-read-out-of-bounds"):
                reader.read_exact(2, 2)

    def test_06_single_read_limit_is_checked_before_read(self) -> None:
        path = self.write_file("single-limit.bin", b"abcdef")
        policy = parser_policy(max_single_read=2, max_total_read_bytes=6)
        with BoundedFileReader.open(path, policy=policy) as reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-single-read-limit"):
                reader.read_exact(0, 3)
            self.assertEqual(reader.bytes_read, 0)

    def test_07_cumulative_budget_is_checked_before_read(self) -> None:
        path = self.write_file("total-limit.bin", b"abcdefgh")
        policy = parser_policy(max_single_read=4, max_total_read_bytes=6)
        with BoundedFileReader.open(path, policy=policy) as reader:
            self.assertEqual(reader.read_exact(0, 4), b"abcd")
            with self.assertRaisesRegex(ElfReaderError, "elf-read-budget"):
                reader.read_exact(4, 3)
            self.assertEqual(reader.bytes_read, 4)

    def test_08_short_read_is_deterministic(self) -> None:
        reader = BoundedFileReader(
            io.BytesIO(b"abc"),
            file_size=4,
            policy=parser_policy(max_single_read=4, max_total_read_bytes=4),
        )
        with reader:
            with self.assertRaisesRegex(ElfReaderError, "elf-short-read"):
                reader.read_exact(0, 4)
            self.assertEqual(reader.bytes_read, 3)

    def test_09_oversized_file_is_rejected_before_structural_reads(self) -> None:
        path = self.write_file("oversized.so", b"123456789")
        result = parse_elf(
            path,
            policy=parser_policy(
                max_file_size=8,
                max_single_read=8,
                max_total_read_bytes=8,
            ),
        )
        self.assertEqual(result.status, ElfParseStatus.OVERSIZED)
        self.assertEqual(result.reason_code, "elf-file-size-limit")
        self.assertEqual((result.file_size, result.bytes_read), (9, 0))

    def test_10_missing_file_returns_deterministic_io_error(self) -> None:
        missing = self.root / "missing-user-secret.so"
        result = parse_elf(missing)
        self.assertEqual(result.status, ElfParseStatus.IO_ERROR)
        self.assertEqual(result.reason_code, "elf-io-error")
        self.assertNotIn(str(self.root), result.reason_code)
        self.assertEqual((result.header, result.program_headers, result.section_headers), (None, (), ()))

    def test_11_directory_is_rejected_as_non_regular(self) -> None:
        result = parse_elf(self.root)
        self.assertEqual(result.status, ElfParseStatus.UNSUPPORTED)
        self.assertEqual(result.reason_code, "elf-non-regular-file")

    def test_12_reader_closes_file_after_failure(self) -> None:
        path = self.write_file("close.bin", b"abc")
        reader = BoundedFileReader.open(path, policy=parser_policy())
        with reader:
            with self.assertRaises(ElfReaderError):
                reader.read_exact(-1, 1)
        self.assertTrue(reader.closed)

        parser_reader = BoundedFileReader.open(path, policy=parser_policy())
        with patch.object(BoundedFileReader, "open", return_value=parser_reader):
            result = parse_elf(path)
        self.assertEqual(result.reason_code, "elf-truncated-ident")
        self.assertTrue(parser_reader.closed)


class ElfIdentTests(ElfFixtureTestCase):
    def test_13_valid_elf32_little_endian_ident(self) -> None:
        result = self.parse_bytes(build_elf(32, "little"))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.header.class_bits, 32)
        self.assertEqual(result.header.endianness, ElfEndianness.LITTLE)

    def test_14_valid_elf64_little_endian_ident(self) -> None:
        result = self.parse_bytes(build_elf(64, "little"))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.header.class_bits, 64)
        self.assertEqual(result.header.endianness, ElfEndianness.LITTLE)

    def test_15_valid_elf32_big_endian_ident(self) -> None:
        program_header = pack_program_header(32, "big", p_type=0x10203040)
        result = self.parse_bytes(build_elf(32, "big", program_headers=(program_header,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.header.endianness, ElfEndianness.BIG)
        self.assertEqual(result.program_headers[0].p_type, 0x10203040)

    def test_16_valid_elf64_big_endian_ident(self) -> None:
        section_header = pack_section_header(64, "big", sh_flags=0x1020304050607080)
        result = self.parse_bytes(build_elf(64, "big", section_headers=(section_header,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.header.endianness, ElfEndianness.BIG)
        self.assertEqual(result.section_headers[0].sh_flags, 0x1020304050607080)

    def test_17_wrong_magic_is_malformed(self) -> None:
        ident = elf_ident(magic=b"NOPE")
        result = self.parse_bytes(build_elf(ident=ident))
        self.assertEqual(result.status, ElfParseStatus.MALFORMED)
        self.assertEqual(result.reason_code, "elf-invalid-magic")

    def test_18_truncated_ident_is_malformed(self) -> None:
        result = self.parse_bytes(b"\x7fELF\x02\x01")
        self.assertEqual(result.status, ElfParseStatus.MALFORMED)
        self.assertEqual(result.reason_code, "elf-truncated-ident")

    def test_19_invalid_elf_class_is_malformed(self) -> None:
        ident = elf_ident(3)
        result = self.parse_bytes(ident + (b"\x00" * 64))
        self.assertEqual(result.status, ElfParseStatus.MALFORMED)
        self.assertEqual(result.reason_code, "elf-invalid-class")

    def test_20_invalid_data_encoding_is_malformed(self) -> None:
        ident = bytearray(elf_ident())
        ident[5] = 3
        result = self.parse_bytes(bytes(ident) + (b"\x00" * 64))
        self.assertEqual(result.status, ElfParseStatus.MALFORMED)
        self.assertEqual(result.reason_code, "elf-invalid-data-encoding")


class ElfHeaderTests(ElfFixtureTestCase):
    def test_21_minimal_elf32_without_tables_is_parsed(self) -> None:
        result = self.parse_bytes(build_elf(32))
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.PARSED, "elf-parsed"))
        self.assertEqual((result.program_headers, result.section_headers), ((), ()))

    def test_22_minimal_elf64_without_tables_is_parsed(self) -> None:
        result = self.parse_bytes(build_elf(64))
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.PARSED, "elf-parsed"))
        self.assertEqual((result.program_headers, result.section_headers), ((), ()))

    def test_23_truncated_elf32_header_is_malformed(self) -> None:
        result = self.parse_bytes(build_elf(32)[:-1])
        self.assertEqual(result.reason_code, "elf-truncated-header")
        self.assertIsNone(result.header)

    def test_24_truncated_elf64_header_is_malformed(self) -> None:
        result = self.parse_bytes(build_elf(64)[:-1])
        self.assertEqual(result.reason_code, "elf-truncated-header")
        self.assertIsNone(result.header)

    def test_25_header_size_mismatch_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={"e_ehsize": 63})
        result = self.parse_bytes(data)
        self.assertEqual(result.reason_code, "elf-header-size-invalid")

    def test_26_raw_type_machine_and_flags_are_retained(self) -> None:
        data = build_elf(64, header_overrides={
            "e_type": 0x1234,
            "e_machine": 0x4321,
            "e_flags": 0xDEADBEEF,
        })
        header = self.parse_bytes(data).header
        self.assertEqual((header.e_type, header.e_machine, header.e_flags), (0x1234, 0x4321, 0xDEADBEEF))

    def test_27_ident_metadata_is_retained_exactly(self) -> None:
        ident = elf_ident(32, "big", os_abi=9, abi_version=7)
        header = self.parse_bytes(build_elf(32, "big", ident=ident)).header
        self.assertEqual(
            (header.class_bits, header.endianness, header.os_abi, header.abi_version),
            (32, ElfEndianness.BIG, 9, 7),
        )


class ElfProgramHeaderTests(ElfFixtureTestCase):
    def test_28_valid_one_entry_elf32_program_table(self) -> None:
        entry = pack_program_header(32, "little", p_type=7, p_flags=6)
        result = self.parse_bytes(build_elf(32, program_headers=(entry,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual((result.program_headers[0].p_type, result.program_headers[0].p_flags), (7, 6))

    def test_29_valid_one_entry_elf64_program_table(self) -> None:
        entry = pack_program_header(64, "little", p_type=7, p_flags=6)
        result = self.parse_bytes(build_elf(64, program_headers=(entry,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual((result.program_headers[0].p_type, result.program_headers[0].p_flags), (7, 6))

    def test_30_program_count_limit_precedes_table_read(self) -> None:
        data = build_elf(32, header_overrides={
            "e_phoff": ELF32_HEADER_SIZE,
            "e_phentsize": ELF32_PROGRAM_HEADER_SIZE,
            "e_phnum": 2,
        })
        result = self.parse_bytes(data, policy=parser_policy(max_program_headers=1))
        self.assertEqual(result.status, ElfParseStatus.BUDGET_EXCEEDED)
        self.assertEqual(result.reason_code, "elf-program-header-limit")
        self.assertEqual(result.bytes_read, ELF32_HEADER_SIZE)

    def test_31_program_table_start_outside_file_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_phoff": 1000,
            "e_phentsize": ELF64_PROGRAM_HEADER_SIZE,
            "e_phnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-program-table-out-of-bounds")

    def test_32_program_table_extension_outside_file_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_phoff": ELF64_HEADER_SIZE,
            "e_phentsize": ELF64_PROGRAM_HEADER_SIZE,
            "e_phnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-program-table-out-of-bounds")

    def test_33_incorrect_program_entry_size_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_phoff": ELF64_HEADER_SIZE,
            "e_phentsize": ELF64_PROGRAM_HEADER_SIZE + 1,
            "e_phnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-program-entry-size-invalid")

    def test_34_program_payload_range_outside_file_is_rejected(self) -> None:
        entry = pack_program_header(64, "little", p_offset=1000, p_filesz=1)
        result = self.parse_bytes(build_elf(64, program_headers=(entry,)))
        self.assertEqual(result.reason_code, "elf-segment-out-of-bounds")

    def test_35_zero_program_headers_reject_nonzero_table_offset(self) -> None:
        data = build_elf(64, header_overrides={
            "e_phoff": 9999,
            "e_phentsize": 999,
            "e_phnum": 0,
        })
        result = self.parse_bytes(data)
        self.assertEqual(result.status, ElfParseStatus.MALFORMED)
        self.assertEqual(result.reason_code, "elf-program-table-offset-invalid")
        self.assertEqual(result.program_headers, ())

    def test_36_multiple_program_headers_preserve_file_order(self) -> None:
        entries = (
            pack_program_header(64, "little", p_type=9),
            pack_program_header(64, "little", p_type=3),
        )
        result = self.parse_bytes(build_elf(64, program_headers=entries))
        self.assertEqual([entry.p_type for entry in result.program_headers], [9, 3])


class ElfSectionHeaderTests(ElfFixtureTestCase):
    def test_37_valid_one_entry_elf32_section_table(self) -> None:
        entry = pack_section_header(32, "little", sh_name=7, sh_type=3)
        result = self.parse_bytes(build_elf(32, section_headers=(entry,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual((result.section_headers[0].sh_name, result.section_headers[0].sh_type), (7, 3))

    def test_38_valid_one_entry_elf64_section_table(self) -> None:
        entry = pack_section_header(64, "little", sh_name=7, sh_type=3)
        result = self.parse_bytes(build_elf(64, section_headers=(entry,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual((result.section_headers[0].sh_name, result.section_headers[0].sh_type), (7, 3))

    def test_39_section_count_limit_precedes_table_read(self) -> None:
        data = build_elf(32, header_overrides={
            "e_shoff": ELF32_HEADER_SIZE,
            "e_shentsize": ELF32_SECTION_HEADER_SIZE,
            "e_shnum": 2,
        })
        result = self.parse_bytes(data, policy=parser_policy(max_section_headers=1))
        self.assertEqual(result.status, ElfParseStatus.BUDGET_EXCEEDED)
        self.assertEqual(result.reason_code, "elf-section-header-limit")
        self.assertEqual(result.bytes_read, ELF32_HEADER_SIZE)

    def test_40_section_table_start_outside_file_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_shoff": 1000,
            "e_shentsize": ELF64_SECTION_HEADER_SIZE,
            "e_shnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-section-table-out-of-bounds")

    def test_41_section_table_extension_outside_file_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_shoff": ELF64_HEADER_SIZE,
            "e_shentsize": ELF64_SECTION_HEADER_SIZE,
            "e_shnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-section-table-out-of-bounds")

    def test_42_incorrect_section_entry_size_is_rejected(self) -> None:
        data = build_elf(64, header_overrides={
            "e_shoff": ELF64_HEADER_SIZE,
            "e_shentsize": ELF64_SECTION_HEADER_SIZE + 1,
            "e_shnum": 1,
        })
        self.assertEqual(self.parse_bytes(data).reason_code, "elf-section-entry-size-invalid")

    def test_43_file_backed_section_outside_file_is_rejected(self) -> None:
        entry = pack_section_header(
            64,
            "little",
            sh_type=1,
            sh_offset=ELF64_HEADER_SIZE + ELF64_SECTION_HEADER_SIZE,
            sh_size=1,
        )
        result = self.parse_bytes(build_elf(64, section_headers=(entry,)))
        self.assertEqual(result.reason_code, "elf-section-out-of-bounds")

    def test_44_nobits_logical_size_beyond_eof_is_accepted(self) -> None:
        entry = pack_section_header(
            64,
            "little",
            sh_type=SHT_NOBITS,
            sh_offset=ELF64_HEADER_SIZE + ELF64_SECTION_HEADER_SIZE,
            sh_size=10_000,
        )
        result = self.parse_bytes(build_elf(64, section_headers=(entry,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)

    def test_45_sectionless_file_is_parsed(self) -> None:
        result = self.parse_bytes(build_elf(64, header_overrides={"e_shoff": 0, "e_shnum": 0}))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.section_headers, ())

    def test_46_multiple_section_headers_preserve_file_order(self) -> None:
        entries = (
            pack_section_header(64, "little", sh_name=9),
            pack_section_header(64, "little", sh_name=3),
        )
        result = self.parse_bytes(build_elf(64, section_headers=entries))
        self.assertEqual([entry.sh_name for entry in result.section_headers], [9, 3])


class ElfExtendedNumberingTests(ElfFixtureTestCase):
    def test_47_extended_program_count_is_unsupported(self) -> None:
        data = build_elf(64, header_overrides={"e_phnum": 0xFFFF})
        result = self.parse_bytes(data)
        self.assertEqual(result.status, ElfParseStatus.UNSUPPORTED)
        self.assertEqual(result.reason_code, "elf-extended-numbering-unsupported")

    def test_48_extended_section_name_index_is_unsupported(self) -> None:
        data = build_elf(64, header_overrides={"e_shstrndx": 0xFFFF})
        result = self.parse_bytes(data)
        self.assertEqual(result.status, ElfParseStatus.UNSUPPORTED)
        self.assertEqual(result.reason_code, "elf-extended-numbering-unsupported")

    def test_49_zero_section_count_with_offset_is_unsupported(self) -> None:
        data = build_elf(64, header_overrides={"e_shnum": 0, "e_shoff": 64})
        result = self.parse_bytes(data)
        self.assertEqual(result.status, ElfParseStatus.UNSUPPORTED)
        self.assertEqual(result.reason_code, "elf-extended-numbering-unsupported")

    def test_50_zero_section_count_without_offset_is_parsed(self) -> None:
        result = self.parse_bytes(build_elf(64))
        self.assertEqual(result.status, ElfParseStatus.PARSED)


class ElfResourceSafetyTests(ElfFixtureTestCase):
    def test_51_huge_program_count_does_not_allocate_from_count(self) -> None:
        data = build_elf(64, header_overrides={
            "e_phoff": ELF64_HEADER_SIZE,
            "e_phnum": 65_534,
        })
        result = self.parse_bytes(data, policy=parser_policy(max_program_headers=1))
        self.assertEqual(result.reason_code, "elf-program-header-limit")
        self.assertEqual((result.bytes_read, result.program_headers), (ELF64_HEADER_SIZE, ()))

    def test_52_huge_section_count_does_not_allocate_from_count(self) -> None:
        data = build_elf(64, header_overrides={
            "e_shoff": ELF64_HEADER_SIZE,
            "e_shnum": 65_534,
        })
        result = self.parse_bytes(data, policy=parser_policy(max_section_headers=1))
        self.assertEqual(result.reason_code, "elf-section-header-limit")
        self.assertEqual((result.bytes_read, result.section_headers), (ELF64_HEADER_SIZE, ()))

    def test_53_tiny_total_read_budget_stops_parser(self) -> None:
        policy = parser_policy(max_single_read=36, max_total_read_bytes=40)
        result = self.parse_bytes(build_elf(32), policy=policy)
        self.assertEqual(result.status, ElfParseStatus.BUDGET_EXCEEDED)
        self.assertEqual(result.reason_code, "elf-read-budget")
        self.assertEqual(result.bytes_read, 16)

    def test_54_tiny_single_read_limit_stops_parser(self) -> None:
        policy = parser_policy(max_single_read=8, max_total_read_bytes=64)
        result = self.parse_bytes(build_elf(64), policy=policy)
        self.assertEqual(result.status, ElfParseStatus.BUDGET_EXCEEDED)
        self.assertEqual(result.reason_code, "elf-single-read-limit")
        self.assertEqual(result.bytes_read, 0)

    def test_55_parser_never_uses_path_read_bytes(self) -> None:
        path = self.write_file("no-read-bytes.so", build_elf(64))
        with patch.object(Path, "read_bytes", side_effect=AssertionError("forbidden")):
            result = parse_elf(path)
        self.assertEqual(result.status, ElfParseStatus.PARSED)

    def test_56_parser_never_uses_mmap(self) -> None:
        path = self.write_file("no-mmap.so", build_elf(64))
        with patch("mmap.mmap", side_effect=AssertionError("forbidden")):
            result = parse_elf(path)
        self.assertEqual(result.status, ElfParseStatus.PARSED)

    def test_57_successful_parse_reads_only_structural_bytes(self) -> None:
        data = build_elf(64, suffix=b"x" * 4096)
        result = self.parse_bytes(data)
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.bytes_read, ELF64_HEADER_SIZE)
        self.assertLess(result.bytes_read, result.file_size)
        self.assertFalse(hasattr(result, "path"))


class ElfMalformedNeighborTests(ElfFixtureTestCase):
    def test_58_malformed_parse_does_not_poison_next_valid_parse(self) -> None:
        malformed = self.parse_bytes(b"not-elf", name="malformed.so")
        valid = self.parse_bytes(build_elf(64), name="valid.so")
        self.assertEqual(malformed.status, ElfParseStatus.MALFORMED)
        self.assertEqual(valid.status, ElfParseStatus.PARSED)


if __name__ == "__main__":
    unittest.main()
