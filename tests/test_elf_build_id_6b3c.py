from __future__ import annotations

import dataclasses
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ramo.native.elf import (
    ELF_NOTE_HEADER_SIZE,
    NT_GNU_BUILD_ID,
    PT_DYNAMIC,
    PT_NOTE,
    parse_elf,
)
from ramo.native.models import (
    MIB,
    ElfBuildIdMetadata,
    ElfBuildIdStatus,
    ElfParseResult,
    ElfParseStatus,
    ElfParserPolicy,
    ElfSymbolStatus,
)
from ramo.native.reader import BoundedFileReader
from ramo.tests.test_elf_parser_6b2 import (
    build_elf,
    pack_program_header,
    pack_section_header,
)


NOTE_BASE = 0x300
NOTE_STRIDE = 0x400
DYNAMIC_OFFSET = 0x180


def parser_policy(**overrides: int) -> ElfParserPolicy:
    return dataclasses.replace(ElfParserPolicy(), **overrides)


def align4(value: int) -> int:
    return value + ((-value) & 3)


def pack_note_header(
    namesz: int,
    descsz: int,
    note_type: int,
    *,
    endianness: str = "little",
) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    return struct.pack(prefix + "III", namesz, descsz, note_type)


def note_record(
    *,
    name: bytes = b"GNU\x00",
    descriptor: bytes = b"\x01",
    note_type: int = NT_GNU_BUILD_ID,
    endianness: str = "little",
) -> bytes:
    return b"".join((
        pack_note_header(len(name), len(descriptor), note_type, endianness=endianness),
        name,
        b"\x00" * (align4(len(name)) - len(name)),
        descriptor,
        b"\x00" * (align4(len(descriptor)) - len(descriptor)),
    ))


def note_fixture(
    note_blobs: tuple[bytes, ...] = (),
    *,
    class_bits: int = 64,
    endianness: str = "little",
    offsets: tuple[int, ...] | None = None,
    declared_sizes: tuple[int, ...] | None = None,
    program_order: tuple[int, ...] | None = None,
    include_dynamic: bool = False,
) -> bytes:
    active_offsets = offsets or tuple(
        NOTE_BASE + index * NOTE_STRIDE for index in range(len(note_blobs))
    )
    active_sizes = declared_sizes or tuple(len(blob) for blob in note_blobs)
    note_headers = tuple(
        pack_program_header(
            class_bits,
            endianness,
            p_type=PT_NOTE,
            p_offset=active_offsets[index],
            p_vaddr=0,
            p_paddr=0,
            p_filesz=active_sizes[index],
            p_memsz=active_sizes[index],
            p_flags=4,
            p_align=4,
        )
        for index in range(len(note_blobs))
    )
    order = program_order or tuple(range(len(note_headers)))
    program_headers = tuple(note_headers[index] for index in order)
    dynamic_blob = b""
    if include_dynamic:
        prefix = "<" if endianness == "little" else ">"
        dynamic_blob = struct.pack(
            prefix + ("iI" if class_bits == 32 else "qQ"),
            0,
            0,
        )
        program_headers += (pack_program_header(
            class_bits,
            endianness,
            p_type=PT_DYNAMIC,
            p_offset=DYNAMIC_OFFSET,
            p_vaddr=0,
            p_paddr=0,
            p_filesz=len(dynamic_blob),
            p_memsz=len(dynamic_blob),
            p_flags=4,
            p_align=8,
        ),)

    data = bytearray(build_elf(
        class_bits,
        endianness,
        program_headers=program_headers,
    ))
    target_size = max(
        len(data),
        DYNAMIC_OFFSET + len(dynamic_blob),
        *(offset + len(blob) for offset, blob in zip(active_offsets, note_blobs)),
    )
    data.extend(b"\x00" * (target_size - len(data)))
    for offset, blob in zip(active_offsets, note_blobs):
        data[offset:offset + len(blob)] = blob
    if dynamic_blob:
        data[DYNAMIC_OFFSET:DYNAMIC_OFFSET + len(dynamic_blob)] = dynamic_blob
    return bytes(data)


class BuildIdFixtureTestCase(unittest.TestCase):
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
    ) -> ElfParseResult:
        path = self.root / name
        path.write_bytes(data)
        return parse_elf(path, policy=policy or ElfParserPolicy())

    def metadata(self, result: ElfParseResult) -> ElfBuildIdMetadata:
        return result.build_id_metadata


class BuildIdPolicyModelTests(BuildIdFixtureTestCase):
    def test_01_note_record_default_is_exact(self) -> None:
        self.assertEqual(ElfParserPolicy().max_note_records, 4096)

    def test_02_build_id_byte_default_is_exact(self) -> None:
        self.assertEqual(ElfParserPolicy().max_build_id_bytes, 128)

    def test_03_new_policy_fields_reject_bool(self) -> None:
        for field in ("max_note_records", "max_build_id_bytes"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                parser_policy(**{field: True})

    def test_04_new_policy_fields_reject_nonpositive(self) -> None:
        for field in ("max_note_records", "max_build_id_bytes"):
            for value in (0, -1):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    parser_policy(**{field: value})

    def test_05_build_id_status_members_are_exact(self) -> None:
        self.assertEqual(
            [(item.name, item.value) for item in ElfBuildIdStatus],
            [("ABSENT", "absent"), ("PARSED", "parsed"), ("UNSUPPORTED", "unsupported")],
        )

    def test_06_parse_result_default_build_id_is_absent(self) -> None:
        result = ElfParseResult(
            status=ElfParseStatus.PARSED,
            reason_code="elf-parsed",
            file_size=0,
            bytes_read=0,
        )
        self.assertEqual(
            result.build_id_metadata,
            ElfBuildIdMetadata(ElfBuildIdStatus.ABSENT, "elf-build-id-absent", None),
        )


class NoteHeaderEndianTests(BuildIdFixtureTestCase):
    def assert_build_id(self, class_bits: int, endianness: str) -> None:
        blob = note_record(descriptor=b"\x12\xAB", endianness=endianness)
        result = self.parse_bytes(note_fixture((blob,), class_bits=class_bits, endianness=endianness))
        self.assertEqual(
            (result.status, self.metadata(result).value),
            (ElfParseStatus.PARSED, "12ab"),
        )

    def test_07_elf32_little_endian_note_header(self) -> None:
        self.assert_build_id(32, "little")

    def test_08_elf64_little_endian_note_header(self) -> None:
        self.assert_build_id(64, "little")

    def test_09_elf32_big_endian_note_header(self) -> None:
        self.assert_build_id(32, "big")

    def test_10_elf64_big_endian_note_header(self) -> None:
        self.assert_build_id(64, "big")

    def test_11_note_header_fields_are_unsigned(self) -> None:
        cases = (
            (pack_note_header(0xFFFFFFFF, 0, 0), "elf-note-name-out-of-bounds"),
            (pack_note_header(0, 0xFFFFFFFF, 0), "elf-note-descriptor-out-of-bounds"),
            (pack_note_header(0, 0, 0xFFFFFFFF), "elf-parsed"),
        )
        for index, (blob, reason) in enumerate(cases):
            with self.subTest(field=index):
                result = self.parse_bytes(note_fixture((blob,)), name=f"unsigned-{index}.so")
                self.assertEqual(result.reason_code, reason)


class BuildIdAbsenceTests(BuildIdFixtureTestCase):
    def test_12_no_pt_note_is_absent(self) -> None:
        result = self.parse_bytes(note_fixture())
        self.assertEqual((result.status, self.metadata(result).status), (ElfParseStatus.PARSED, ElfBuildIdStatus.ABSENT))

    def test_13_empty_pt_note_is_absent(self) -> None:
        result = self.parse_bytes(note_fixture((b"",)))
        self.assertEqual(self.metadata(result).reason_code, "elf-build-id-absent")

    def test_14_unrelated_note_type_is_absent(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(note_type=1),)))
        self.assertEqual(self.metadata(result).status, ElfBuildIdStatus.ABSENT)

    def test_15_build_id_type_with_nonfour_name_is_ignored(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(name=b"GNU", note_type=3),)))
        self.assertEqual(self.metadata(result).status, ElfBuildIdStatus.ABSENT)

    def test_16_non_gnu_four_byte_name_is_ignored(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(name=b"NOPE", note_type=3),)))
        self.assertEqual(self.metadata(result).status, ElfBuildIdStatus.ABSENT)


class ValidBuildIdTests(BuildIdFixtureTestCase):
    def test_17_one_byte_build_id_is_two_lowercase_hex_characters(self) -> None:
        metadata = self.metadata(self.parse_bytes(note_fixture((note_record(descriptor=b"\x0A"),))))
        self.assertEqual(metadata.value, "0a")

    def test_18_common_twenty_byte_build_id_is_exact(self) -> None:
        descriptor = bytes(range(20))
        metadata = self.metadata(self.parse_bytes(note_fixture((note_record(descriptor=descriptor),))))
        self.assertEqual(metadata.value, descriptor.hex())

    def test_19_high_bytes_have_no_signedness_corruption(self) -> None:
        metadata = self.metadata(self.parse_bytes(note_fixture((note_record(descriptor=b"\x80\xFE\xFF"),))))
        self.assertEqual(metadata.value, "80feff")

    def test_20_exact_build_id_limit_succeeds(self) -> None:
        descriptor = bytes(range(8))
        result = self.parse_bytes(
            note_fixture((note_record(descriptor=descriptor),)),
            policy=parser_policy(max_build_id_bytes=8),
        )
        self.assertEqual(self.metadata(result).value, descriptor.hex())

    def test_21_descriptor_padding_is_not_encoded(self) -> None:
        metadata = self.metadata(self.parse_bytes(note_fixture((note_record(descriptor=b"\x01\x02\x03"),))))
        self.assertEqual(metadata.value, "010203")

    def test_22_result_retains_no_raw_build_id_bytes(self) -> None:
        metadata = self.metadata(self.parse_bytes(note_fixture((note_record(descriptor=b"\xAA"),))))
        self.assertIsInstance(metadata.value, str)
        self.assertFalse(any(isinstance(value, bytes) for value in dataclasses.asdict(metadata).values()))


class NoteAlignmentTests(BuildIdFixtureTestCase):
    def assert_unknown_name_alignment(self, size: int) -> None:
        blob = note_record(name=b"n" * size, descriptor=b"", note_type=1) + note_record(descriptor=b"\x44")
        self.assertEqual(self.metadata(self.parse_bytes(note_fixture((blob,)))).value, "44")

    def assert_unknown_descriptor_alignment(self, size: int) -> None:
        blob = note_record(name=b"", descriptor=b"d" * size, note_type=1) + note_record(descriptor=b"\x55")
        self.assertEqual(self.metadata(self.parse_bytes(note_fixture((blob,)))).value, "55")

    def test_23_name_one_byte_padding(self) -> None:
        self.assert_unknown_name_alignment(3)

    def test_24_name_two_byte_padding(self) -> None:
        self.assert_unknown_name_alignment(2)

    def test_25_name_three_byte_padding(self) -> None:
        self.assert_unknown_name_alignment(1)

    def test_26_descriptor_one_byte_padding(self) -> None:
        self.assert_unknown_descriptor_alignment(3)

    def test_27_descriptor_two_byte_padding(self) -> None:
        self.assert_unknown_descriptor_alignment(2)

    def test_28_descriptor_three_byte_padding(self) -> None:
        self.assert_unknown_descriptor_alignment(1)

    def test_29_consecutive_records_remain_aligned(self) -> None:
        blob = note_record(name=b"x", descriptor=b"yz", note_type=1) + note_record(descriptor=b"\x66")
        self.assertEqual(self.metadata(self.parse_bytes(note_fixture((blob,)))).value, "66")

    def test_30_up_to_three_final_padding_bytes_are_accepted(self) -> None:
        for count in range(4):
            with self.subTest(count=count):
                blob = note_record(descriptor=b"\x77") + (b"x" * count)
                result = self.parse_bytes(note_fixture((blob,)), name=f"padding-{count}.so")
                self.assertEqual(self.metadata(result).value, "77")

    def test_31_four_trailing_bytes_are_malformed(self) -> None:
        result = self.parse_bytes(note_fixture((note_record() + b"xxxx",)))
        self.assertEqual(result.reason_code, "elf-note-trailing-data-invalid")

    def test_32_eleven_trailing_bytes_are_malformed(self) -> None:
        result = self.parse_bytes(note_fixture((note_record() + (b"x" * 11),)))
        self.assertEqual(result.reason_code, "elf-note-trailing-data-invalid")


class NoteBoundsTests(BuildIdFixtureTestCase):
    def test_33_truncated_note_header_is_malformed(self) -> None:
        result = self.parse_bytes(note_fixture((b"x" * 8,)))
        self.assertEqual(result.reason_code, "elf-note-trailing-data-invalid")

    def test_34_logical_name_extent_cannot_escape_segment(self) -> None:
        blob = pack_note_header(5, 0, 1) + b"xxxx"
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual(result.reason_code, "elf-note-name-out-of-bounds")

    def test_35_padded_name_extent_cannot_escape_segment(self) -> None:
        blob = pack_note_header(1, 0, 1) + b"x"
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual(result.reason_code, "elf-note-name-out-of-bounds")

    def test_36_logical_descriptor_extent_cannot_escape_segment(self) -> None:
        blob = pack_note_header(0, 5, 1) + b"xxxx"
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual(result.reason_code, "elf-note-descriptor-out-of-bounds")

    def test_37_padded_descriptor_extent_cannot_escape_segment(self) -> None:
        blob = pack_note_header(0, 1, 1) + b"x"
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual(result.reason_code, "elf-note-descriptor-out-of-bounds")

    def test_38_note_cannot_consume_adjacent_pt_note(self) -> None:
        first = pack_note_header(4, 0, 1)
        second = note_record(descriptor=b"\x22")
        result = self.parse_bytes(note_fixture(
            (first, second),
            offsets=(NOTE_BASE, NOTE_BASE + len(first)),
        ))
        self.assertEqual(result.reason_code, "elf-note-name-out-of-bounds")

    def test_39_note_cannot_consume_arbitrary_later_file_bytes(self) -> None:
        stored = pack_note_header(4, 0, 1) + b"ABCD"
        result = self.parse_bytes(note_fixture((stored,), declared_sizes=(ELF_NOTE_HEADER_SIZE,)))
        self.assertEqual(result.reason_code, "elf-note-name-out-of-bounds")


class UnknownNoteReadTests(BuildIdFixtureTestCase):
    def tracked_reads(self, blob: bytes) -> tuple[ElfParseResult, list[tuple[int, int]]]:
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact

        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)

        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(note_fixture((blob,)))
        return result, reads

    def test_40_unknown_large_name_is_not_read(self) -> None:
        blob = note_record(name=b"n" * 512, descriptor=b"", note_type=1)
        result, reads = self.tracked_reads(blob)
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertFalse(any(NOTE_BASE + 12 <= offset < NOTE_BASE + len(blob) for offset, _ in reads))

    def test_41_unknown_large_descriptor_is_not_read(self) -> None:
        blob = note_record(name=b"", descriptor=b"d" * 512, note_type=1)
        result, reads = self.tracked_reads(blob)
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertFalse(any(NOTE_BASE + 12 <= offset < NOTE_BASE + len(blob) for offset, _ in reads))

    def test_42_candidate_reads_exactly_four_name_bytes(self) -> None:
        blob = note_record(descriptor=b"\x01\x02")
        result, reads = self.tracked_reads(blob)
        self.assertEqual(self.metadata(result).value, "0102")
        self.assertIn((NOTE_BASE + 12, 4), reads)
        self.assertEqual([size for offset, size in reads if NOTE_BASE + 12 <= offset < NOTE_BASE + 16], [4])

    def test_43_non_gnu_name_does_not_read_descriptor(self) -> None:
        blob = note_record(name=b"NOPE", descriptor=b"secret")
        result, reads = self.tracked_reads(blob)
        descriptor_start = NOTE_BASE + 16
        self.assertEqual(self.metadata(result).status, ElfBuildIdStatus.ABSENT)
        self.assertFalse(any(offset == descriptor_start for offset, _ in reads))

    def test_44_pt_note_segment_is_never_read_wholesale(self) -> None:
        blob = note_record(descriptor=b"\x01" * 20)
        result, reads = self.tracked_reads(blob)
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertNotIn((NOTE_BASE, len(blob)), reads)


class BuildIdLimitTests(BuildIdFixtureTestCase):
    def test_45_exact_descriptor_limit_succeeds(self) -> None:
        descriptor = b"x" * 16
        result = self.parse_bytes(note_fixture((note_record(descriptor=descriptor),)), policy=parser_policy(max_build_id_bytes=16))
        self.assertEqual(self.metadata(result).value, descriptor.hex())

    def test_46_descriptor_over_limit_is_subfeature_unsupported(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(descriptor=b"x" * 9),)), policy=parser_policy(max_build_id_bytes=8))
        self.assertEqual(
            (result.status, self.metadata(result).status, self.metadata(result).reason_code),
            (ElfParseStatus.PARSED, ElfBuildIdStatus.UNSUPPORTED, "elf-build-id-size-limit"),
        )

    def test_47_oversized_descriptor_is_not_read_or_truncated(self) -> None:
        blob = note_record(descriptor=b"s" * 9)
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_build_id_bytes=8))
        self.assertIsNone(self.metadata(result).value)
        self.assertFalse(any(offset == NOTE_BASE + 16 for offset, _ in reads))

    def test_48_empty_gnu_build_id_is_subfeature_unsupported(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(descriptor=b""),)))
        self.assertEqual(
            (result.status, self.metadata(result).status, self.metadata(result).reason_code),
            (ElfParseStatus.PARSED, ElfBuildIdStatus.UNSUPPORTED, "elf-build-id-empty"),
        )

    def test_49_exact_note_record_limit_is_accepted(self) -> None:
        blob = note_record(note_type=1) + note_record(descriptor=b"\x09")
        result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_note_records=2))
        self.assertEqual(self.metadata(result).value, "09")

    def test_50_record_limit_plus_one_is_subfeature_unsupported(self) -> None:
        blob = note_record(note_type=1) * 3
        result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_note_records=2))
        self.assertEqual(
            (result.status, self.metadata(result).status, self.metadata(result).reason_code),
            (ElfParseStatus.PARSED, ElfBuildIdStatus.UNSUPPORTED, "elf-note-record-limit"),
        )

    def test_51_build_id_before_record_limit_is_not_retained(self) -> None:
        blob = note_record(descriptor=b"\x0A") + note_record(note_type=1) + note_record(note_type=1)
        result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_note_records=2))
        self.assertEqual((self.metadata(result).reason_code, self.metadata(result).value), ("elf-note-record-limit", None))

    def test_52_shared_total_read_budget_is_global(self) -> None:
        result = self.parse_bytes(
            note_fixture((note_record(descriptor=b"x" * 20),)),
            policy=parser_policy(max_single_read=56, max_total_read_bytes=130),
        )
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.BUDGET_EXCEEDED, "elf-read-budget"))

    def test_53_shared_single_read_limit_is_enforced(self) -> None:
        result = self.parse_bytes(
            note_fixture((note_record(descriptor=b"x" * 64),)),
            policy=parser_policy(max_single_read=56),
        )
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.BUDGET_EXCEEDED, "elf-single-read-limit"))


class MultipleBuildIdTests(BuildIdFixtureTestCase):
    def test_54_identical_build_ids_succeed(self) -> None:
        blob = note_record(descriptor=b"same") * 2
        self.assertEqual(self.metadata(self.parse_bytes(note_fixture((blob,)))).value, b"same".hex())

    def test_55_different_build_ids_are_subfeature_unsupported(self) -> None:
        blob = note_record(descriptor=b"a") + note_record(descriptor=b"b")
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual((result.status, self.metadata(result).reason_code), (ElfParseStatus.PARSED, "elf-build-id-conflict"))

    def test_56_conflict_value_is_none(self) -> None:
        blob = note_record(descriptor=b"a") + note_record(descriptor=b"b")
        self.assertIsNone(self.metadata(self.parse_bytes(note_fixture((blob,)))).value)

    def test_57_identical_ids_in_different_segments_succeed(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(descriptor=b"id"), note_record(descriptor=b"id"))))
        self.assertEqual(self.metadata(result).value, b"id".hex())

    def test_58_conflicting_ids_in_different_segments_are_unsupported(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(descriptor=b"a"), note_record(descriptor=b"b"))))
        self.assertEqual(self.metadata(result).reason_code, "elf-build-id-conflict")

    def test_59_result_is_independent_of_program_header_order(self) -> None:
        blobs = (note_record(descriptor=b"a"), note_record(descriptor=b"b"))
        first = self.metadata(self.parse_bytes(note_fixture(blobs, program_order=(0, 1)), name="first.so"))
        second = self.metadata(self.parse_bytes(note_fixture(blobs, program_order=(1, 0)), name="second.so"))
        self.assertEqual(first, second)

    def test_60_valid_then_oversized_remains_unsupported(self) -> None:
        blob = note_record(descriptor=b"ok") + note_record(descriptor=b"x" * 9)
        result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_build_id_bytes=8))
        self.assertEqual((self.metadata(result).reason_code, self.metadata(result).value), ("elf-build-id-size-limit", None))

    def test_61_oversized_then_valid_remains_unsupported(self) -> None:
        blob = note_record(descriptor=b"x" * 9) + note_record(descriptor=b"ok")
        result = self.parse_bytes(note_fixture((blob,)), policy=parser_policy(max_build_id_bytes=8))
        self.assertEqual((self.metadata(result).reason_code, self.metadata(result).value), ("elf-build-id-size-limit", None))

    def test_62_valid_then_empty_remains_unsupported(self) -> None:
        blob = note_record(descriptor=b"ok") + note_record(descriptor=b"")
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual((self.metadata(result).reason_code, self.metadata(result).value), ("elf-build-id-empty", None))

    def test_63_empty_then_valid_remains_unsupported(self) -> None:
        blob = note_record(descriptor=b"") + note_record(descriptor=b"ok")
        result = self.parse_bytes(note_fixture((blob,)))
        self.assertEqual((self.metadata(result).reason_code, self.metadata(result).value), ("elf-build-id-empty", None))


class BuildIdAtomicityScopeTests(BuildIdFixtureTestCase):
    def test_64_malformed_after_valid_build_id_is_globally_atomic(self) -> None:
        result = self.parse_bytes(note_fixture((note_record(descriptor=b"ok") + b"xxxx",)))
        self.assertEqual(
            (result.header, result.program_headers, result.section_headers, result.dynamic, result.build_id_metadata.value),
            (None, (), (), None, None),
        )

    def test_65_malformed_note_does_not_poison_next_parse(self) -> None:
        bad = self.parse_bytes(note_fixture((b"x" * 8,)), name="bad.so")
        good = self.parse_bytes(note_fixture((note_record(descriptor=b"good"),)), name="good.so")
        self.assertEqual((bad.status, good.status, self.metadata(good).value), (ElfParseStatus.MALFORMED, ElfParseStatus.PARSED, b"good".hex()))

    def test_66_subfeature_unsupported_retains_dynamic_and_symbol_metadata(self) -> None:
        result = self.parse_bytes(
            note_fixture((note_record(descriptor=b"x" * 9),), include_dynamic=True),
            policy=parser_policy(max_build_id_bytes=8),
        )
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertIsNotNone(result.header)
        self.assertIsNotNone(result.dynamic)
        self.assertEqual(result.dynamic.symbol_metadata.status, ElfSymbolStatus.ABSENT)

    def test_67_reasons_are_path_and_content_neutral(self) -> None:
        secret = "customer-secret-build-id"
        blob = pack_note_header(5, 0, 1) + b"x"
        result = self.parse_bytes(note_fixture((blob,)), name=secret + ".so")
        self.assertEqual(result.reason_code, "elf-note-name-out-of-bounds")
        self.assertNotIn(secret, result.reason_code)
        self.assertNotIn(str(self.root), result.reason_code)

    def test_68_sht_note_is_not_parsed(self) -> None:
        blob = note_record(descriptor=b"section-only")
        section_offset = 64 + 64
        section = pack_section_header(64, "little", sh_type=7, sh_offset=section_offset, sh_size=len(blob))
        result = self.parse_bytes(build_elf(64, "little", section_headers=(section,), suffix=blob))
        self.assertEqual(self.metadata(result).status, ElfBuildIdStatus.ABSENT)

    def test_69_no_gnu_abi_tag_model_exists(self) -> None:
        self.assertFalse(hasattr(ElfBuildIdMetadata, "abi_tag"))

    def test_70_no_gnu_property_model_exists(self) -> None:
        self.assertFalse(hasattr(ElfBuildIdMetadata, "properties"))

    def test_71_no_hardening_result_is_created(self) -> None:
        self.assertNotIn("hardening", {field.name for field in dataclasses.fields(ElfParseResult)})

    def test_72_no_version_package_or_cve_inference_exists(self) -> None:
        fields = {field.name for field in dataclasses.fields(ElfBuildIdMetadata)}
        self.assertTrue(fields.isdisjoint({"version", "package", "cves", "provenance"}))


if __name__ == "__main__":
    unittest.main()
