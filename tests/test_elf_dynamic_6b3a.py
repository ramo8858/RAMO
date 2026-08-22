from __future__ import annotations

import dataclasses
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ramo.native.elf import (
    DT_NEEDED,
    DT_NULL,
    DT_SONAME,
    DT_STRTAB,
    DT_STRSZ,
    ELF32_DYNAMIC_ENTRY_SIZE,
    ELF64_DYNAMIC_ENTRY_SIZE,
    PT_DYNAMIC,
    PT_LOAD,
    parse_elf,
)
from ramo.native.models import (
    MIB,
    ElfDynamicMetadata,
    ElfParseStatus,
    ElfParserPolicy,
)
from ramo.native.reader import BoundedFileReader
from ramo.tests.test_elf_parser_6b2 import (
    build_elf,
    pack_program_header,
)


BASE_VADDR = 0x400000
DYNAMIC_OFFSET = 0x200
STRING_TABLE_OFFSET = 0x400
FIXTURE_SIZE = 0x800


def parser_policy(**overrides: int) -> ElfParserPolicy:
    values = {
        "max_file_size": 128 * MIB,
        "max_single_read": 1 * MIB,
        "max_total_read_bytes": 64 * MIB,
        "max_program_headers": 256,
        "max_section_headers": 4096,
        "max_dynamic_entries": 4096,
        "max_dynamic_string_table_size": 16 * MIB,
        "max_dynamic_string_length": 4096,
        "max_needed_libraries": 512,
    }
    values.update(overrides)
    return ElfParserPolicy(**values)


def pack_dynamic(
    class_bits: int,
    endianness: str,
    tag: int,
    value: int,
) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    format_string = "iI" if class_bits == 32 else "qQ"
    return struct.pack(prefix + format_string, tag, value)


def load_segment(
    *,
    p_offset: int = 0,
    p_vaddr: int = BASE_VADDR,
    p_filesz: int = FIXTURE_SIZE,
    p_memsz: int | None = None,
) -> dict[str, int]:
    return {
        "p_type": PT_LOAD,
        "p_offset": p_offset,
        "p_vaddr": p_vaddr,
        "p_paddr": p_vaddr,
        "p_filesz": p_filesz,
        "p_memsz": p_filesz if p_memsz is None else p_memsz,
        "p_flags": 5,
        "p_align": 0x1000,
    }


def build_segmented_elf(
    class_bits: int,
    endianness: str,
    *,
    segments: tuple[dict[str, int], ...],
    blobs: tuple[tuple[int, bytes], ...] = (),
    file_size: int = FIXTURE_SIZE,
) -> bytes:
    program_headers = tuple(
        pack_program_header(class_bits, endianness, **segment)
        for segment in segments
    )
    data = bytearray(build_elf(
        class_bits,
        endianness,
        program_headers=program_headers,
    ))
    target_size = max(
        (file_size, len(data), *(offset + len(blob) for offset, blob in blobs)),
    )
    data.extend(b"\x00" * (target_size - len(data)))
    for offset, blob in blobs:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def dynamic_elf(
    class_bits: int = 64,
    endianness: str = "little",
    *,
    entries: tuple[tuple[int, int], ...] = ((DT_NULL, 0),),
    string_table: bytes = b"",
    loads: tuple[dict[str, int], ...] | None = None,
    dynamic_count: int = 1,
    dynamic_filesz: int | None = None,
    file_size: int = FIXTURE_SIZE,
) -> bytes:
    dynamic_blob = b"".join(
        pack_dynamic(class_bits, endianness, tag, value)
        for tag, value in entries
    )
    if loads is None:
        loads = (load_segment(p_filesz=file_size),)
    segment_size = len(dynamic_blob) if dynamic_filesz is None else dynamic_filesz
    dynamic_segments = tuple({
        "p_type": PT_DYNAMIC,
        "p_offset": DYNAMIC_OFFSET,
        "p_vaddr": BASE_VADDR + DYNAMIC_OFFSET,
        "p_paddr": BASE_VADDR + DYNAMIC_OFFSET,
        "p_filesz": segment_size,
        "p_memsz": segment_size,
        "p_flags": 6,
        "p_align": 8,
    } for _ in range(dynamic_count))
    return build_segmented_elf(
        class_bits,
        endianness,
        segments=loads + dynamic_segments,
        blobs=(
            (DYNAMIC_OFFSET, dynamic_blob),
            (STRING_TABLE_OFFSET, string_table),
        ),
        file_size=file_size,
    )


def string_entries(
    *references: tuple[int, int],
    strtab_vaddr: int = BASE_VADDR + STRING_TABLE_OFFSET,
    strsz: int,
) -> tuple[tuple[int, int], ...]:
    return (
        (DT_STRTAB, strtab_vaddr),
        (DT_STRSZ, strsz),
        *references,
        (DT_NULL, 0),
    )


class ElfDynamicFixtureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def parse_bytes(
        self,
        data: bytes,
        *,
        policy: ElfParserPolicy | None = None,
        name: str = "fixture.so",
    ):
        path = self.root / name
        path.write_bytes(data)
        return parse_elf(path, policy=policy or parser_policy())


class ElfDynamicPolicyTests(unittest.TestCase):
    def test_policy_defaults_are_exact_and_additive(self) -> None:
        policy = ElfParserPolicy()
        self.assertEqual(policy.max_dynamic_entries, 4096)
        self.assertEqual(policy.max_dynamic_string_table_size, 16 * MIB)
        self.assertEqual(policy.max_dynamic_string_length, 4096)
        self.assertEqual(policy.max_needed_libraries, 512)

    def test_dynamic_policy_limits_reject_bool_and_nonpositive_values(self) -> None:
        fields = (
            "max_dynamic_entries",
            "max_dynamic_string_table_size",
            "max_dynamic_string_length",
            "max_needed_libraries",
        )
        for field_name in fields:
            for value in (True, 0, -1):
                with self.subTest(field=field_name, value=value):
                    with self.assertRaises(ValueError):
                        parser_policy(**{field_name: value})


class ElfCrossFieldTests(ElfDynamicFixtureTestCase):
    def test_01_zero_program_count_with_offset_is_malformed(self) -> None:
        result = self.parse_bytes(build_elf(64, header_overrides={"e_phoff": 64}))
        self.assertEqual(
            (result.status, result.reason_code),
            (ElfParseStatus.MALFORMED, "elf-program-table-offset-invalid"),
        )

    def test_02_program_count_without_offset_is_malformed(self) -> None:
        entry = pack_program_header(64, "little")
        data = build_elf(64, program_headers=(entry,), header_overrides={"e_phoff": 0})
        result = self.parse_bytes(data)
        self.assertEqual(result.reason_code, "elf-program-table-offset-invalid")

    def test_03_section_count_without_offset_is_malformed(self) -> None:
        data = build_elf(64, header_overrides={
            "e_shnum": 1,
            "e_shoff": 0,
            "e_shentsize": 64,
        })
        result = self.parse_bytes(data)
        self.assertEqual(result.reason_code, "elf-section-table-offset-invalid")

    def test_04_zero_section_count_with_offset_remains_unsupported(self) -> None:
        result = self.parse_bytes(build_elf(64, header_overrides={"e_shoff": 64}))
        self.assertEqual(
            (result.status, result.reason_code),
            (ElfParseStatus.UNSUPPORTED, "elf-extended-numbering-unsupported"),
        )


class ElfBasicDynamicTests(ElfDynamicFixtureTestCase):
    def test_05_elf32_little_endian_null_only(self) -> None:
        result = self.parse_bytes(dynamic_elf(32))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(result.dynamic.entries, ())
        self.assertEqual(result.dynamic.needed_libraries, ())
        self.assertIsNone(result.dynamic.soname)

    def test_06_elf64_little_endian_null_only(self) -> None:
        result = self.parse_bytes(dynamic_elf(64))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertIsNotNone(result.dynamic)

    def test_07_elf32_big_endian_dynamic_entry(self) -> None:
        result = self.parse_bytes(dynamic_elf(32, "big", entries=((-7, 9), (0, 0))))
        self.assertEqual((result.dynamic.entries[0].tag, result.dynamic.entries[0].value), (-7, 9))

    def test_08_elf64_big_endian_dynamic_entry(self) -> None:
        value = 0x1020304050607080
        result = self.parse_bytes(dynamic_elf(64, "big", entries=((0x33, value), (0, 0))))
        self.assertEqual(result.dynamic.entries[0].value, value)

    def test_09_no_dynamic_segment_returns_none(self) -> None:
        result = self.parse_bytes(build_elf(64))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertIsNone(result.dynamic)

    def test_10_multiple_dynamic_segments_are_unsupported(self) -> None:
        result = self.parse_bytes(dynamic_elf(dynamic_count=2))
        self.assertEqual(
            (result.status, result.reason_code),
            (ElfParseStatus.UNSUPPORTED, "elf-multiple-dynamic-segments-unsupported"),
        )

    def test_11_dynamic_size_must_be_entry_multiple(self) -> None:
        result = self.parse_bytes(dynamic_elf(dynamic_filesz=17))
        self.assertEqual(result.reason_code, "elf-dynamic-size-invalid")

    def test_12_dynamic_entry_limit_precedes_iteration(self) -> None:
        entries = ((9, 1), (9, 2), (DT_NULL, 0))
        result = self.parse_bytes(
            dynamic_elf(entries=entries),
            policy=parser_policy(max_dynamic_entries=2),
        )
        self.assertEqual(
            (result.status, result.reason_code),
            (ElfParseStatus.BUDGET_EXCEEDED, "elf-dynamic-entry-limit"),
        )

    def test_13_missing_null_is_malformed(self) -> None:
        result = self.parse_bytes(dynamic_elf(entries=((9, 1),)))
        self.assertEqual(result.reason_code, "elf-dynamic-missing-null")

    def test_14_entries_after_null_are_ignored(self) -> None:
        entries = ((9, 1), (DT_NULL, 0), (DT_NEEDED, 999))
        result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual([(entry.tag, entry.value) for entry in result.dynamic.entries], [(9, 1)])


class ElfLoadMappingTests(ElfDynamicFixtureTestCase):
    def test_15_strtab_maps_through_one_load(self) -> None:
        table = b"libone.so\x00"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("libone.so",))

    def test_16_vaddr_below_load_is_unmapped(self) -> None:
        table = b"x\x00"
        entries = string_entries((DT_NEEDED, 0), strtab_vaddr=BASE_VADDR - 1, strsz=2)
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-vaddr-unmapped")

    def test_17_bss_is_not_file_backed(self) -> None:
        table = b"x\x00"
        loads = (load_segment(p_filesz=STRING_TABLE_OFFSET, p_memsz=FIXTURE_SIZE),)
        entries = string_entries(
            (DT_NEEDED, 0),
            strtab_vaddr=BASE_VADDR + STRING_TABLE_OFFSET + 1,
            strsz=2,
        )
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=loads))
        self.assertEqual(result.reason_code, "elf-vaddr-unmapped")

    def test_18_full_strtab_range_must_fit_load_file_bytes(self) -> None:
        table = b"abc\x00"
        loads = (load_segment(p_filesz=STRING_TABLE_OFFSET + 2, p_memsz=FIXTURE_SIZE),)
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=loads))
        self.assertEqual(result.reason_code, "elf-vaddr-unmapped")

    def test_19_load_file_range_crossing_eof_is_rejected(self) -> None:
        table = b"x\x00"
        loads = (load_segment(p_offset=FIXTURE_SIZE - 1, p_filesz=2),)
        entries = string_entries((DT_NEEDED, 0), strtab_vaddr=BASE_VADDR, strsz=2)
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=loads))
        self.assertEqual(result.reason_code, "elf-segment-out-of-bounds")

    def test_20_equivalent_overlapping_mappings_are_accepted(self) -> None:
        table = b"same.so\x00"
        loads = (
            load_segment(),
            load_segment(
                p_offset=0x100,
                p_vaddr=BASE_VADDR + 0x100,
                p_filesz=FIXTURE_SIZE - 0x100,
            ),
        )
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=loads))
        self.assertEqual(result.dynamic.needed_libraries, ("same.so",))

    def test_21_different_overlapping_mappings_are_ambiguous(self) -> None:
        table = b"bad.so\x00"
        loads = (
            load_segment(),
            load_segment(
                p_offset=0x80,
                p_vaddr=BASE_VADDR + 0x100,
                p_filesz=FIXTURE_SIZE - 0x100,
            ),
        )
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=loads))
        self.assertEqual(result.reason_code, "elf-vaddr-map-ambiguous")

    def test_22_mapping_is_independent_of_program_header_order(self) -> None:
        table = b"order.so\x00"
        first = load_segment()
        second = load_segment(
            p_offset=0x100,
            p_vaddr=BASE_VADDR + 0x100,
            p_filesz=FIXTURE_SIZE - 0x100,
        )
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        one = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=(first, second)), name="one.so")
        two = self.parse_bytes(dynamic_elf(entries=entries, string_table=table, loads=(second, first)), name="two.so")
        self.assertEqual(one.dynamic, two.dynamic)


class ElfDynamicStringTableTests(ElfDynamicFixtureTestCase):
    def assert_reason(self, entries: tuple[tuple[int, int], ...], reason: str) -> None:
        result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.MALFORMED, reason))

    def test_23_needed_requires_strtab(self) -> None:
        self.assert_reason(((DT_STRSZ, 2), (DT_NEEDED, 0), (DT_NULL, 0)), "elf-dynamic-strtab-missing")

    def test_24_needed_requires_strsz(self) -> None:
        self.assert_reason(((DT_STRTAB, BASE_VADDR), (DT_NEEDED, 0), (DT_NULL, 0)), "elf-dynamic-strsz-missing")

    def test_25_soname_requires_strtab(self) -> None:
        self.assert_reason(((DT_STRSZ, 2), (DT_SONAME, 0), (DT_NULL, 0)), "elf-dynamic-strtab-missing")

    def test_26_soname_requires_strsz(self) -> None:
        self.assert_reason(((DT_STRTAB, BASE_VADDR), (DT_SONAME, 0), (DT_NULL, 0)), "elf-dynamic-strsz-missing")

    def test_27_conflicting_strtab_is_malformed(self) -> None:
        entries = ((DT_STRTAB, 1), (DT_STRTAB, 2), (DT_NULL, 0))
        self.assert_reason(entries, "elf-dynamic-strtab-conflict")

    def test_28_identical_strtab_is_accepted(self) -> None:
        entries = ((DT_STRTAB, 1), (DT_STRTAB, 1), (DT_NULL, 0))
        result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual(result.dynamic.string_table_vaddr, 1)

    def test_29_conflicting_strsz_is_malformed(self) -> None:
        entries = ((DT_STRSZ, 1), (DT_STRSZ, 2), (DT_NULL, 0))
        self.assert_reason(entries, "elf-dynamic-strsz-conflict")

    def test_30_identical_strsz_is_accepted(self) -> None:
        entries = ((DT_STRSZ, 1), (DT_STRSZ, 1), (DT_NULL, 0))
        result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual(result.dynamic.string_table_size, 1)

    def test_31_conflicting_soname_is_malformed(self) -> None:
        entries = ((DT_SONAME, 1), (DT_SONAME, 2), (DT_NULL, 0))
        self.assert_reason(entries, "elf-dynamic-soname-conflict")

    def test_32_identical_soname_is_accepted(self) -> None:
        table = b"x\x00name\x00"
        entries = string_entries((DT_SONAME, 2), (DT_SONAME, 2), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.soname, "name")

    def test_33_strsz_limit_precedes_string_reads(self) -> None:
        entries = string_entries((DT_NEEDED, 0), strsz=5)
        result = self.parse_bytes(
            dynamic_elf(entries=entries, string_table=b"x\x00abc"),
            policy=parser_policy(max_dynamic_string_table_size=4),
        )
        self.assertEqual(result.reason_code, "elf-dynamic-string-table-limit")

    def test_34_zero_strsz_with_reference_is_malformed(self) -> None:
        entries = string_entries((DT_NEEDED, 0), strsz=0)
        result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual(result.reason_code, "elf-dynamic-string-table-size-invalid")


class ElfNeededTests(ElfDynamicFixtureTestCase):
    def test_35_one_needed_resolves_exactly(self) -> None:
        table = b"libfoo.so\x00"
        result = self.parse_bytes(dynamic_elf(entries=string_entries((DT_NEEDED, 0), strsz=len(table)), string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("libfoo.so",))

    def test_36_needed_order_is_preserved(self) -> None:
        table = b"first.so\x00second.so\x00"
        entries = string_entries((DT_NEEDED, 9), (DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("second.so", "first.so"))

    def test_37_duplicate_needed_names_remain_duplicated(self) -> None:
        table = b"same.so\x00"
        entries = string_entries((DT_NEEDED, 0), (DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("same.so", "same.so"))

    def test_38_offset_equal_to_strsz_is_invalid(self) -> None:
        table = b"x\x00"
        entries = string_entries((DT_NEEDED, len(table)), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-dynamic-string-offset-invalid")

    def test_39_offset_above_strsz_is_invalid(self) -> None:
        table = b"x\x00"
        entries = string_entries((DT_NEEDED, len(table) + 1), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-dynamic-string-offset-invalid")

    def test_40_empty_string_is_deterministic(self) -> None:
        table = b"\x00tail"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("",))

    def test_41_unterminated_string_is_malformed(self) -> None:
        table = b"abc"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-dynamic-string-unterminated")

    def test_42_string_over_length_limit_is_budget_failure(self) -> None:
        table = b"abcd\x00"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(
            dynamic_elf(entries=entries, string_table=table),
            policy=parser_policy(max_dynamic_string_length=3),
        )
        self.assertEqual(
            (result.status, result.reason_code),
            (ElfParseStatus.BUDGET_EXCEEDED, "elf-dynamic-string-limit"),
        )

    def test_43_invalid_utf8_is_malformed(self) -> None:
        table = b"\xff\x00"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-dynamic-string-invalid-encoding")

    def test_44_needed_count_limit_precedes_resolution(self) -> None:
        table = b"x\x00"
        entries = string_entries((DT_NEEDED, 0), (DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(
            dynamic_elf(entries=entries, string_table=table),
            policy=parser_policy(max_needed_libraries=1),
        )
        self.assertEqual(result.reason_code, "elf-needed-library-limit")

    def test_45_repeated_offset_cache_preserves_multiplicity(self) -> None:
        table = b"cached.so\x00"
        entries = string_entries((DT_NEEDED, 0), (DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.needed_libraries, ("cached.so", "cached.so"))
        expected_structural = 64 + (2 * 56) + (5 * ELF64_DYNAMIC_ENTRY_SIZE)
        self.assertEqual(result.bytes_read, expected_structural + len(table))


class ElfSonameTests(ElfDynamicFixtureTestCase):
    def test_46_valid_soname_resolves(self) -> None:
        table = b"libself.so\x00"
        entries = string_entries((DT_SONAME, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.dynamic.soname, "libself.so")

    def test_47_missing_soname_is_none(self) -> None:
        table = b"libdep.so\x00"
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertIsNone(result.dynamic.soname)

    def test_48_soname_and_needed_can_share_offset(self) -> None:
        table = b"shared.so\x00"
        entries = string_entries((DT_NEEDED, 0), (DT_SONAME, 0), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual((result.dynamic.needed_libraries, result.dynamic.soname), (("shared.so",), "shared.so"))

    def test_49_invalid_soname_offset_fails_atomically(self) -> None:
        table = b"x\x00"
        entries = string_entries((DT_SONAME, len(table)), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertEqual(result.reason_code, "elf-dynamic-string-offset-invalid")
        self.assertEqual((result.header, result.program_headers, result.section_headers, result.dynamic), (None, (), (), None))


class ElfDynamicResourceTests(ElfDynamicFixtureTestCase):
    def test_50_total_reader_budget_stops_dynamic_entries(self) -> None:
        result = self.parse_bytes(
            dynamic_elf(),
            policy=parser_policy(max_single_read=56, max_total_read_bytes=180),
        )
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.BUDGET_EXCEEDED, "elf-read-budget"))

    def test_51_single_read_limit_is_enforced_for_string_chunk(self) -> None:
        table = b"x\x00" + (b"z" * 298)
        entries = string_entries((DT_NEEDED, 0), strsz=len(table))
        result = self.parse_bytes(
            dynamic_elf(entries=entries, string_table=table),
            policy=parser_policy(max_single_read=128),
        )
        self.assertEqual(result.reason_code, "elf-single-read-limit")

    def test_52_dynamic_segment_is_read_entry_by_entry(self) -> None:
        entries = ((9, 1), (9, 2), (9, 3), (DT_NULL, 0))
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact

        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)

        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(dynamic_elf(entries=entries))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertNotIn(
            (DYNAMIC_OFFSET, len(entries) * ELF64_DYNAMIC_ENTRY_SIZE),
            reads,
        )
        dynamic_reads = [
            size
            for offset, size in reads
            if DYNAMIC_OFFSET <= offset < DYNAMIC_OFFSET + len(entries) * ELF64_DYNAMIC_ENTRY_SIZE
        ]
        self.assertEqual(dynamic_reads, [ELF64_DYNAMIC_ENTRY_SIZE] * len(entries))

    def test_53_large_string_table_is_not_read_whole(self) -> None:
        table_size = 16 * MIB
        table = b"x\x00" + (b"\x00" * (table_size - 2))
        file_size = STRING_TABLE_OFFSET + table_size
        entries = string_entries((DT_NEEDED, 0), strsz=table_size)
        reads: list[int] = []
        original = BoundedFileReader.read_exact

        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append(size)
            return original(reader, offset, size)

        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(dynamic_elf(
                entries=entries,
                string_table=table,
                loads=(load_segment(p_filesz=file_size),),
                file_size=file_size,
            ))
        self.assertEqual(result.dynamic.needed_libraries, ("x",))
        self.assertNotIn(table_size, reads)
        self.assertLess(result.bytes_read, 1024)

    def test_54_malformed_parse_does_not_poison_valid_neighbor(self) -> None:
        malformed = self.parse_bytes(dynamic_elf(entries=((9, 1),)), name="bad.so")
        valid = self.parse_bytes(dynamic_elf(), name="good.so")
        self.assertEqual(malformed.status, ElfParseStatus.MALFORMED)
        self.assertEqual(valid.status, ElfParseStatus.PARSED)

    def test_55_failure_after_resolved_needed_is_atomic(self) -> None:
        table = b"first.so\x00"
        entries = string_entries((DT_NEEDED, 0), (DT_NEEDED, len(table)), strsz=len(table))
        result = self.parse_bytes(dynamic_elf(entries=entries, string_table=table))
        self.assertGreater(result.bytes_read, 0)
        self.assertEqual((result.header, result.program_headers, result.section_headers, result.dynamic), (None, (), (), None))

    def test_56_reasons_are_path_neutral(self) -> None:
        secret = self.root / "private-user-dependency.so"
        result = parse_elf(secret, policy=parser_policy())
        self.assertEqual(result.reason_code, "elf-io-error")
        self.assertNotIn(str(self.root), result.reason_code)
        self.assertNotIn(secret.name, result.reason_code)


class ElfDynamicScopeTests(ElfDynamicFixtureTestCase):
    def test_57_unknown_tags_are_retained_numerically(self) -> None:
        result = self.parse_bytes(dynamic_elf(entries=((0x1234, 0x5678), (0, 0))))
        self.assertEqual(dataclasses.astuple(result.dynamic.entries[0]), (0x1234, 0x5678))

    def test_58_negative_tag_round_trips_signed(self) -> None:
        result = self.parse_bytes(dynamic_elf(entries=((-0x1234, 7), (0, 0))))
        self.assertEqual(result.dynamic.entries[0].tag, -0x1234)

    def test_59_no_symbol_import_or_export_models_exist(self) -> None:
        names = {field.name for field in dataclasses.fields(ElfDynamicMetadata)}
        self.assertTrue({"entries", "needed_libraries", "soname"}.issubset(names))
        self.assertTrue(names.isdisjoint({"symbols", "imports", "exports"}))

    def test_60_hardening_tags_produce_no_hardening_result(self) -> None:
        result = self.parse_bytes(dynamic_elf(entries=((22, 1), (24, 1), (0, 0))))
        self.assertEqual([entry.tag for entry in result.dynamic.entries], [22, 24])
        self.assertFalse(hasattr(result.dynamic, "hardening"))

    def test_61_pt_note_produces_no_build_id(self) -> None:
        note = {
            "p_type": 4,
            "p_offset": 0,
            "p_vaddr": 0,
            "p_paddr": 0,
            "p_filesz": 0,
            "p_memsz": 0,
            "p_flags": 0,
            "p_align": 4,
        }
        result = self.parse_bytes(build_segmented_elf(64, "little", segments=(note,)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertIsNone(result.dynamic)
        self.assertFalse(hasattr(result, "build_id"))


if __name__ == "__main__":
    unittest.main()
