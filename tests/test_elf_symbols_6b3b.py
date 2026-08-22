from __future__ import annotations

import dataclasses
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ramo.native.elf import (
    DT_GNU_HASH,
    DT_HASH,
    DT_NULL,
    DT_STRTAB,
    DT_STRSZ,
    DT_SYMENT,
    DT_SYMTAB,
    ELF32_SYMBOL_ENTRY_SIZE,
    ELF64_SYMBOL_ENTRY_SIZE,
    PT_DYNAMIC,
    PT_LOAD,
    parse_elf,
)
from ramo.native.models import (
    MIB,
    ElfDynamicSymbol,
    ElfDynamicSymbolMetadata,
    ElfParseStatus,
    ElfParserPolicy,
    ElfSymbolStatus,
)
from ramo.native.reader import BoundedFileReader
from ramo.tests.test_elf_parser_6b2 import build_elf, pack_program_header


BASE_VADDR = 0x500000
DYNAMIC_OFFSET = 0x200
STRTAB_OFFSET = 0x400
SYMTAB_OFFSET = 0x600
SYSV_HASH_OFFSET = 0x800
GNU_HASH_OFFSET = 0xA00
FIXTURE_SIZE = 0x2000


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
        "max_dynamic_symbols": 32768,
        "max_hash_buckets": 32768,
        "max_gnu_hash_bloom_words": 8192,
        "max_symbol_name_length": 4096,
        "max_total_symbol_name_bytes": 16 * MIB,
    }
    values.update(overrides)
    return ElfParserPolicy(**values)


def pack_dynamic(class_bits: int, endianness: str, tag: int, value: int) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    return struct.pack(prefix + ("iI" if class_bits == 32 else "qQ"), tag, value)


def pack_symbol(
    class_bits: int = 64,
    endianness: str = "little",
    *,
    name_offset: int = 0,
    value: int = 0,
    size: int = 0,
    info: int = 0,
    other: int = 0,
    section_index: int = 0,
) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    if class_bits == 32:
        return struct.pack(
            prefix + "IIIBBH",
            name_offset,
            value,
            size,
            info,
            other,
            section_index,
        )
    return struct.pack(
        prefix + "IBBHQQ",
        name_offset,
        info,
        other,
        section_index,
        value,
        size,
    )


def sysv_hash_blob(
    endianness: str = "little",
    *,
    nbucket: int = 1,
    nchain: int = 1,
) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    return struct.pack(
        prefix + "II" + ("I" * (nbucket + nchain)),
        nbucket,
        nchain,
        *((0,) * (nbucket + nchain)),
    )


def gnu_hash_blob(
    class_bits: int = 64,
    endianness: str = "little",
    *,
    nbuckets: int = 1,
    symoffset: int = 1,
    bloom_size: int = 1,
    bloom_shift: int = 0,
    buckets: tuple[int, ...] | None = None,
    chains: tuple[int, ...] = (1,),
) -> bytes:
    prefix = "<" if endianness == "little" else ">"
    actual_buckets = buckets if buckets is not None else ((symoffset,) * nbuckets)
    word_format = "I" if class_bits == 32 else "Q"
    return b"".join((
        struct.pack(prefix + "IIII", nbuckets, symoffset, bloom_size, bloom_shift),
        struct.pack(prefix + (word_format * bloom_size), *((0,) * bloom_size)),
        struct.pack(prefix + ("I" * nbuckets), *actual_buckets),
        struct.pack(prefix + ("I" * len(chains)), *chains),
    ))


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


def build_fixture(
    entries: tuple[tuple[int, int], ...],
    *,
    class_bits: int = 64,
    endianness: str = "little",
    blobs: tuple[tuple[int, bytes], ...] = (),
    loads: tuple[dict[str, int], ...] | None = None,
    file_size: int = FIXTURE_SIZE,
) -> bytes:
    dynamic_blob = b"".join(
        pack_dynamic(class_bits, endianness, tag, value) for tag, value in entries
    )
    active_loads = loads if loads is not None else (load_segment(p_filesz=file_size),)
    dynamic_segment = {
        "p_type": PT_DYNAMIC,
        "p_offset": DYNAMIC_OFFSET,
        "p_vaddr": BASE_VADDR + DYNAMIC_OFFSET,
        "p_paddr": BASE_VADDR + DYNAMIC_OFFSET,
        "p_filesz": len(dynamic_blob),
        "p_memsz": len(dynamic_blob),
        "p_flags": 6,
        "p_align": 8,
    }
    program_headers = tuple(
        pack_program_header(class_bits, endianness, **segment)
        for segment in active_loads + (dynamic_segment,)
    )
    data = bytearray(build_elf(
        class_bits,
        endianness,
        program_headers=program_headers,
    ))
    all_blobs = ((DYNAMIC_OFFSET, dynamic_blob),) + blobs
    target_size = max(file_size, len(data), *(offset + len(blob) for offset, blob in all_blobs))
    data.extend(b"\x00" * (target_size - len(data)))
    for offset, blob in all_blobs:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def standard_entries(
    *,
    class_bits: int = 64,
    count_source: str | None = "sysv",
    extras: tuple[tuple[int, int], ...] = (),
    strtab_vaddr: int = BASE_VADDR + STRTAB_OFFSET,
    strsz: int = 1,
    symtab_vaddr: int = BASE_VADDR + SYMTAB_OFFSET,
    syment: int | None = None,
    hash_vaddr: int = BASE_VADDR + SYSV_HASH_OFFSET,
    gnu_hash_vaddr: int = BASE_VADDR + GNU_HASH_OFFSET,
) -> tuple[tuple[int, int], ...]:
    entry_size = ELF32_SYMBOL_ENTRY_SIZE if class_bits == 32 else ELF64_SYMBOL_ENTRY_SIZE
    entries: list[tuple[int, int]] = [
        (DT_STRTAB, strtab_vaddr),
        (DT_STRSZ, strsz),
        (DT_SYMTAB, symtab_vaddr),
        (DT_SYMENT, entry_size if syment is None else syment),
    ]
    if count_source in ("sysv", "both"):
        entries.append((DT_HASH, hash_vaddr))
    if count_source in ("gnu", "both"):
        entries.append((DT_GNU_HASH, gnu_hash_vaddr))
    entries.extend(extras)
    entries.append((DT_NULL, 0))
    return tuple(entries)


def symbol_fixture(
    symbols: tuple[bytes, ...] = (pack_symbol(),),
    *,
    class_bits: int = 64,
    endianness: str = "little",
    string_table: bytes = b"\x00",
    count_source: str | None = "sysv",
    sysv_count: int | None = None,
    sysv_nbucket: int = 1,
    gnu_blob: bytes | None = None,
    extras: tuple[tuple[int, int], ...] = (),
    loads: tuple[dict[str, int], ...] | None = None,
    file_size: int = FIXTURE_SIZE,
    symtab_vaddr: int = BASE_VADDR + SYMTAB_OFFSET,
) -> bytes:
    actual_sysv_count = len(symbols) if sysv_count is None else sysv_count
    blobs: list[tuple[int, bytes]] = [
        (STRTAB_OFFSET, string_table),
        (SYMTAB_OFFSET, b"".join(symbols)),
    ]
    if count_source in ("sysv", "both"):
        blobs.append((SYSV_HASH_OFFSET, sysv_hash_blob(
            endianness,
            nbucket=sysv_nbucket,
            nchain=actual_sysv_count,
        )))
    if count_source in ("gnu", "both"):
        blobs.append((GNU_HASH_OFFSET, gnu_blob or gnu_hash_blob(
            class_bits,
            endianness,
            symoffset=len(symbols),
            buckets=(0,),
            chains=(),
        )))
    return build_fixture(
        standard_entries(
            class_bits=class_bits,
            count_source=count_source,
            extras=extras,
            strsz=len(string_table),
            symtab_vaddr=symtab_vaddr,
        ),
        class_bits=class_bits,
        endianness=endianness,
        blobs=tuple(blobs),
        loads=loads,
        file_size=file_size,
    )


class SymbolFixtureTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def parse_bytes(self, data: bytes, *, policy: ElfParserPolicy | None = None, name: str = "fixture.so"):
        path = self.root / name
        path.write_bytes(data)
        return parse_elf(path, policy=policy or parser_policy())

    def symbols(self, result):
        return result.dynamic.symbol_metadata


class SymbolPolicyAndConsistencyTests(SymbolFixtureTestCase):
    def test_01_new_policy_defaults_are_exact(self) -> None:
        policy = ElfParserPolicy()
        self.assertEqual((policy.max_dynamic_symbols, policy.max_hash_buckets, policy.max_gnu_hash_bloom_words, policy.max_symbol_name_length, policy.max_total_symbol_name_bytes), (32768, 32768, 8192, 4096, 16 * MIB))

    def test_02_new_policy_fields_reject_bool_and_nonpositive(self) -> None:
        fields = ("max_dynamic_symbols", "max_hash_buckets", "max_gnu_hash_bloom_words", "max_symbol_name_length", "max_total_symbol_name_bytes")
        for field in fields:
            for value in (True, 0, -1):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    parser_policy(**{field: value})

    def test_03_identical_repeated_symtab_is_accepted(self) -> None:
        extra = ((DT_SYMTAB, BASE_VADDR + SYMTAB_OFFSET),)
        result = self.parse_bytes(symbol_fixture(extras=extra))
        self.assertEqual(result.status, ElfParseStatus.PARSED)

    def test_04_conflicting_symtab_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture(extras=((DT_SYMTAB, 1),)))
        self.assertEqual(result.reason_code, "elf-symbol-symtab-conflict")

    def test_05_identical_repeated_syment_is_accepted(self) -> None:
        result = self.parse_bytes(symbol_fixture(extras=((DT_SYMENT, 24),)))
        self.assertEqual(result.status, ElfParseStatus.PARSED)

    def test_06_conflicting_syment_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture(extras=((DT_SYMENT, 16),)))
        self.assertEqual(result.reason_code, "elf-symbol-syment-conflict")

    def test_07_conflicting_hash_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture(extras=((DT_HASH, 1),)))
        self.assertEqual(result.reason_code, "elf-symbol-hash-conflict")

    def test_08_conflicting_gnu_hash_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture(count_source="gnu", extras=((DT_GNU_HASH, 1),)))
        self.assertEqual(result.reason_code, "elf-symbol-gnu-hash-conflict")


class SymbolPresenceTests(SymbolFixtureTestCase):
    def test_09_no_symbol_tags_is_absent(self) -> None:
        result = self.parse_bytes(build_fixture(((DT_NULL, 0),)))
        self.assertEqual((result.status, self.symbols(result).status), (ElfParseStatus.PARSED, ElfSymbolStatus.ABSENT))
        self.assertEqual(self.symbols(result).reason_code, "elf-symbols-absent")

    def test_10_coherent_without_count_oracle_is_subfeature_unsupported(self) -> None:
        result = self.parse_bytes(symbol_fixture(count_source=None))
        metadata = self.symbols(result)
        self.assertEqual((result.status, metadata.status, metadata.reason_code), (ElfParseStatus.PARSED, ElfSymbolStatus.UNSUPPORTED, "elf-symbol-count-source-unsupported"))

    def test_11_hash_without_symtab_is_malformed(self) -> None:
        result = self.parse_bytes(build_fixture(((DT_HASH, BASE_VADDR + SYSV_HASH_OFFSET), (DT_NULL, 0))))
        self.assertEqual(result.reason_code, "elf-symbol-symtab-missing")

    def test_12_gnu_hash_without_symtab_is_malformed(self) -> None:
        result = self.parse_bytes(build_fixture(((DT_GNU_HASH, BASE_VADDR + GNU_HASH_OFFSET), (DT_NULL, 0))))
        self.assertEqual(result.reason_code, "elf-symbol-symtab-missing")

    def test_13_syment_without_symtab_is_malformed(self) -> None:
        result = self.parse_bytes(build_fixture(((DT_SYMENT, 24), (DT_NULL, 0))))
        self.assertEqual(result.reason_code, "elf-symbol-symtab-missing")

    def test_14_symtab_without_syment_is_malformed(self) -> None:
        entries = ((DT_STRTAB, BASE_VADDR + STRTAB_OFFSET), (DT_STRSZ, 1), (DT_SYMTAB, BASE_VADDR + SYMTAB_OFFSET), (DT_NULL, 0))
        self.assertEqual(self.parse_bytes(build_fixture(entries)).reason_code, "elf-symbol-syment-missing")

    def test_15_symtab_without_strtab_is_malformed(self) -> None:
        entries = ((DT_STRSZ, 1), (DT_SYMTAB, BASE_VADDR + SYMTAB_OFFSET), (DT_SYMENT, 24), (DT_NULL, 0))
        self.assertEqual(self.parse_bytes(build_fixture(entries)).reason_code, "elf-symbol-strtab-missing")

    def test_16_symtab_without_strsz_is_malformed(self) -> None:
        entries = ((DT_STRTAB, BASE_VADDR + STRTAB_OFFSET), (DT_SYMTAB, BASE_VADDR + SYMTAB_OFFSET), (DT_SYMENT, 24), (DT_NULL, 0))
        self.assertEqual(self.parse_bytes(build_fixture(entries)).reason_code, "elf-symbol-strsz-missing")


class SymbolLayoutTests(SymbolFixtureTestCase):
    def test_17_elf32_standard_syment_is_accepted(self) -> None:
        result = self.parse_bytes(symbol_fixture((pack_symbol(32),), class_bits=32))
        self.assertEqual(self.symbols(result).status, ElfSymbolStatus.PARSED)

    def test_18_elf64_standard_syment_is_accepted(self) -> None:
        self.assertEqual(self.symbols(self.parse_bytes(symbol_fixture())).status, ElfSymbolStatus.PARSED)

    def test_19_incorrect_elf32_syment_is_rejected(self) -> None:
        entries = standard_entries(class_bits=32, syment=24)
        self.assertEqual(self.parse_bytes(build_fixture(entries, class_bits=32)).reason_code, "elf-symbol-entry-size-invalid")

    def test_20_incorrect_elf64_syment_is_rejected(self) -> None:
        entries = standard_entries(syment=16)
        self.assertEqual(self.parse_bytes(build_fixture(entries)).reason_code, "elf-symbol-entry-size-invalid")

    def test_21_elf32_symbol_raw_fields_decode_exactly(self) -> None:
        raw = pack_symbol(32, name_offset=1, value=2, size=3, info=4, other=5, section_index=6)
        symbol = self.symbols(self.parse_bytes(symbol_fixture((raw,), class_bits=32, string_table=b"\x00x\x00"))).symbols[0]
        self.assertEqual(dataclasses.astuple(symbol), (0, 1, "x", 2, 3, 4, 5, 6))

    def test_22_elf64_symbol_raw_fields_decode_exactly(self) -> None:
        raw = pack_symbol(name_offset=1, value=0x1122334455667788, size=9, info=0x21, other=3, section_index=7)
        symbol = self.symbols(self.parse_bytes(symbol_fixture((raw,), string_table=b"\x00x\x00"))).symbols[0]
        self.assertEqual(dataclasses.astuple(symbol), (0, 1, "x", 0x1122334455667788, 9, 0x21, 3, 7))

    def test_23_big_endian_elf32_symbol(self) -> None:
        raw = pack_symbol(32, "big", name_offset=1, value=0x10203040, info=0x10)
        symbol = self.symbols(self.parse_bytes(symbol_fixture((raw,), class_bits=32, endianness="big", string_table=b"\x00x\x00"))).symbols[0]
        self.assertEqual((symbol.value, symbol.info), (0x10203040, 0x10))

    def test_24_big_endian_elf64_symbol(self) -> None:
        raw = pack_symbol(64, "big", name_offset=1, value=0x1020304050607080, info=0x20)
        symbol = self.symbols(self.parse_bytes(symbol_fixture((raw,), endianness="big", string_table=b"\x00x\x00"))).symbols[0]
        self.assertEqual((symbol.value, symbol.info), (0x1020304050607080, 0x20))


class SysvHashTests(SymbolFixtureTestCase):
    def test_25_nchain_derives_symbol_count(self) -> None:
        symbols = (pack_symbol(), pack_symbol())
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols)))
        self.assertEqual((len(metadata.symbols), metadata.count_source), (2, "sysv-hash"))

    def test_26_zero_nchain_is_deterministic(self) -> None:
        metadata = self.symbols(self.parse_bytes(symbol_fixture((), sysv_count=0)))
        self.assertEqual((metadata.status, metadata.symbols), (ElfSymbolStatus.PARSED, ()))

    def test_27_bucket_limit_precedes_count_allocation(self) -> None:
        result = self.parse_bytes(symbol_fixture((), sysv_count=0, sysv_nbucket=2), policy=parser_policy(max_hash_buckets=1))
        self.assertEqual(result.reason_code, "elf-sysv-hash-bucket-limit")

    def test_28_nchain_limit_precedes_symbol_reads(self) -> None:
        result = self.parse_bytes(symbol_fixture((), sysv_count=2), policy=parser_policy(max_dynamic_symbols=1))
        self.assertEqual(result.reason_code, "elf-symbol-count-limit")

    def test_29_complete_hash_range_must_be_file_backed(self) -> None:
        loads = (load_segment(p_filesz=SYSV_HASH_OFFSET + 8, p_memsz=FIXTURE_SIZE),)
        result = self.parse_bytes(symbol_fixture(loads=loads))
        self.assertEqual(result.reason_code, "elf-sysv-hash-out-of-bounds")

    def test_30_hash_in_bss_is_rejected(self) -> None:
        loads = (load_segment(p_filesz=SYSV_HASH_OFFSET, p_memsz=FIXTURE_SIZE),)
        result = self.parse_bytes(symbol_fixture(loads=loads))
        self.assertEqual(result.reason_code, "elf-sysv-hash-out-of-bounds")

    def test_31_hash_virtual_address_is_not_file_offset(self) -> None:
        shift = 0x100
        loads = (load_segment(p_offset=shift, p_filesz=FIXTURE_SIZE - shift),)
        entries = standard_entries(
            strtab_vaddr=BASE_VADDR + STRTAB_OFFSET - shift,
            symtab_vaddr=BASE_VADDR + SYMTAB_OFFSET - shift,
            hash_vaddr=BASE_VADDR + SYSV_HASH_OFFSET - shift,
        )
        blobs = (
            (STRTAB_OFFSET, b"\x00"),
            (SYMTAB_OFFSET, pack_symbol()),
            (SYSV_HASH_OFFSET, sysv_hash_blob()),
        )
        result = self.parse_bytes(build_fixture(entries, blobs=blobs, loads=loads))
        self.assertEqual(self.symbols(result).status, ElfSymbolStatus.PARSED)

    def test_32_hash_arrays_are_not_read_whole(self) -> None:
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(symbol_fixture(sysv_nbucket=8))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertNotIn((SYSV_HASH_OFFSET, 8 + 4 * 8 + 4), reads)


class GnuHashTests(SymbolFixtureTestCase):
    def test_33_valid_elf32_gnu_hash_derives_count(self) -> None:
        symbols = (pack_symbol(32), pack_symbol(32))
        blob = gnu_hash_blob(32, symoffset=1, buckets=(1,), chains=(1,))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, class_bits=32, count_source="gnu", gnu_blob=blob)))
        self.assertEqual((len(metadata.symbols), metadata.count_source), (2, "gnu-hash"))

    def test_34_valid_elf64_gnu_hash_derives_count(self) -> None:
        symbols = (pack_symbol(), pack_symbol())
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(1,))
        self.assertEqual(len(self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=blob))).symbols), 2)

    def test_35_big_endian_gnu_hash_derives_count(self) -> None:
        symbols = (pack_symbol(64, "big"), pack_symbol(64, "big"))
        blob = gnu_hash_blob(64, "big", symoffset=1, buckets=(1,), chains=(1,))
        result = self.parse_bytes(symbol_fixture(symbols, endianness="big", count_source="gnu", gnu_blob=blob))
        self.assertEqual(len(self.symbols(result).symbols), 2)

    def test_36_zero_bloom_size_is_rejected(self) -> None:
        blob = gnu_hash_blob(bloom_size=0, buckets=(0,), chains=())
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob))
        self.assertEqual(result.reason_code, "elf-gnu-hash-header-invalid")

    def test_37_bloom_limit_is_enforced(self) -> None:
        blob = gnu_hash_blob(bloom_size=2, buckets=(0,), chains=())
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob), policy=parser_policy(max_gnu_hash_bloom_words=1))
        self.assertEqual(result.reason_code, "elf-gnu-hash-bloom-limit")

    def test_38_bucket_limit_is_enforced(self) -> None:
        blob = gnu_hash_blob(nbuckets=2, buckets=(0, 0), chains=())
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob), policy=parser_policy(max_hash_buckets=1))
        self.assertEqual(result.reason_code, "elf-gnu-hash-bucket-limit")

    def test_39_symoffset_limit_is_enforced(self) -> None:
        blob = gnu_hash_blob(symoffset=2, buckets=(0,), chains=())
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob), policy=parser_policy(max_dynamic_symbols=1))
        self.assertEqual(result.reason_code, "elf-symbol-count-limit")

    def test_40_all_zero_buckets_derive_symoffset(self) -> None:
        symbols = (pack_symbol(), pack_symbol())
        blob = gnu_hash_blob(symoffset=2, buckets=(0,), chains=())
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=blob)))
        self.assertEqual(len(metadata.symbols), 2)

    def test_41_bucket_below_symoffset_is_rejected(self) -> None:
        blob = gnu_hash_blob(symoffset=2, buckets=(1,), chains=(1,))
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob))
        self.assertEqual(result.reason_code, "elf-gnu-hash-bucket-invalid")

    def test_42_maximum_bucket_controls_chain_start(self) -> None:
        symbols = (pack_symbol(), pack_symbol(), pack_symbol())
        blob = gnu_hash_blob(nbuckets=2, symoffset=1, buckets=(1, 2), chains=(0, 1))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=blob)))
        self.assertEqual(len(metadata.symbols), 3)

    def test_43_chain_low_bit_terminates(self) -> None:
        symbols = (pack_symbol(), pack_symbol())
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(0xABCDEF01,))
        self.assertEqual(len(self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=blob))).symbols), 2)

    def test_44_chain_does_not_read_after_first_terminator(self) -> None:
        symbols = (pack_symbol(), pack_symbol())
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(1, 0, 0))
        chain_start = GNU_HASH_OFFSET + 16 + 8 + 4
        reads: list[int] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            if offset >= chain_start and size == 4:
                reads.append(offset)
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=blob))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertEqual(reads, [chain_start])

    def test_45_unterminated_chain_hits_symbol_bound(self) -> None:
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(0, 0, 0))
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob), policy=parser_policy(max_dynamic_symbols=3))
        self.assertEqual(result.reason_code, "elf-symbol-count-limit")

    def test_46_chain_cannot_escape_file_backed_load(self) -> None:
        base_size = 16 + 8 + 4
        loads = (load_segment(p_filesz=GNU_HASH_OFFSET + base_size, p_memsz=FIXTURE_SIZE),)
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(1,))
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob, loads=loads))
        self.assertEqual(result.reason_code, "elf-gnu-hash-chain-unterminated")

    def test_47_chain_cannot_use_bss_memsz(self) -> None:
        base_size = 16 + 8 + 4
        loads = (load_segment(p_filesz=GNU_HASH_OFFSET + base_size, p_memsz=FIXTURE_SIZE + 100),)
        blob = gnu_hash_blob(symoffset=1, buckets=(1,), chains=(1,))
        result = self.parse_bytes(symbol_fixture((), count_source="gnu", gnu_blob=blob, loads=loads))
        self.assertEqual(result.reason_code, "elf-gnu-hash-chain-unterminated")

    def test_48_bucket_order_does_not_change_count(self) -> None:
        symbols = (pack_symbol(), pack_symbol(), pack_symbol())
        one = gnu_hash_blob(nbuckets=2, symoffset=1, buckets=(1, 2), chains=(0, 1))
        two = gnu_hash_blob(nbuckets=2, symoffset=1, buckets=(2, 1), chains=(0, 1))
        first = self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=one), name="one.so"))
        second = self.symbols(self.parse_bytes(symbol_fixture(symbols, count_source="gnu", gnu_blob=two), name="two.so"))
        self.assertEqual(first, second)

    def test_49_gnu_hash_is_not_buffered_wholesale(self) -> None:
        blob = gnu_hash_blob(nbuckets=8, symoffset=1, buckets=(1,) * 8, chains=(1,) + (0,) * 32)
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(symbol_fixture((pack_symbol(), pack_symbol()), count_source="gnu", gnu_blob=blob))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertNotIn((GNU_HASH_OFFSET, len(blob)), reads)


class CountSourceTests(SymbolFixtureTestCase):
    def test_50_sysv_only_count_source(self) -> None:
        self.assertEqual(self.symbols(self.parse_bytes(symbol_fixture())).count_source, "sysv-hash")

    def test_51_gnu_only_count_source(self) -> None:
        blob = gnu_hash_blob(symoffset=1, buckets=(0,), chains=())
        metadata = self.symbols(self.parse_bytes(symbol_fixture(count_source="gnu", gnu_blob=blob)))
        self.assertEqual(metadata.count_source, "gnu-hash")

    def test_52_both_equal_count_sources(self) -> None:
        blob = gnu_hash_blob(symoffset=1, buckets=(0,), chains=())
        metadata = self.symbols(self.parse_bytes(symbol_fixture(count_source="both", gnu_blob=blob)))
        self.assertEqual(metadata.count_source, "sysv+gnu-hash")

    def test_53_both_disagree_is_malformed(self) -> None:
        blob = gnu_hash_blob(symoffset=2, buckets=(0,), chains=())
        result = self.parse_bytes(symbol_fixture(count_source="both", gnu_blob=blob))
        self.assertEqual(result.reason_code, "elf-symbol-count-conflict")


class SymbolTableMappingTests(SymbolFixtureTestCase):
    def test_54_complete_symbol_table_maps(self) -> None:
        result = self.parse_bytes(symbol_fixture((pack_symbol(), pack_symbol())))
        self.assertEqual(len(self.symbols(result).symbols), 2)

    def test_55_complete_table_crossing_p_filesz_is_rejected(self) -> None:
        first_end = SYMTAB_OFFSET + ELF64_SYMBOL_ENTRY_SIZE
        hash_load = load_segment(
            p_offset=SYSV_HASH_OFFSET,
            p_vaddr=BASE_VADDR + SYSV_HASH_OFFSET,
            p_filesz=len(sysv_hash_blob(nchain=2)),
        )
        loads = (load_segment(p_filesz=first_end, p_memsz=FIXTURE_SIZE), hash_load)
        result = self.parse_bytes(symbol_fixture((pack_symbol(), pack_symbol()), loads=loads))
        self.assertEqual(result.reason_code, "elf-symbol-table-unmapped")

    def test_56_symbol_table_in_bss_is_rejected(self) -> None:
        hash_load = load_segment(
            p_offset=SYSV_HASH_OFFSET,
            p_vaddr=BASE_VADDR + SYSV_HASH_OFFSET,
            p_filesz=len(sysv_hash_blob()),
        )
        loads = (load_segment(p_filesz=SYMTAB_OFFSET, p_memsz=FIXTURE_SIZE), hash_load)
        result = self.parse_bytes(symbol_fixture(loads=loads))
        self.assertEqual(result.reason_code, "elf-symbol-table-unmapped")

    def test_57_different_overlapping_symbol_mappings_are_rejected(self) -> None:
        second = load_segment(p_offset=0x1000, p_vaddr=BASE_VADDR + SYMTAB_OFFSET, p_filesz=ELF64_SYMBOL_ENTRY_SIZE)
        result = self.parse_bytes(symbol_fixture(loads=(load_segment(), second)))
        self.assertEqual(result.reason_code, "elf-symbol-table-unmapped")

    def test_58_equivalent_overlapping_symbol_mappings_are_accepted(self) -> None:
        second = load_segment(p_offset=SYMTAB_OFFSET, p_vaddr=BASE_VADDR + SYMTAB_OFFSET, p_filesz=ELF64_SYMBOL_ENTRY_SIZE)
        result = self.parse_bytes(symbol_fixture(loads=(load_segment(), second)))
        self.assertEqual(self.symbols(result).status, ElfSymbolStatus.PARSED)

    def test_59_mapping_is_independent_of_program_header_order(self) -> None:
        first = load_segment()
        second = load_segment(p_offset=SYMTAB_OFFSET, p_vaddr=BASE_VADDR + SYMTAB_OFFSET, p_filesz=ELF64_SYMBOL_ENTRY_SIZE)
        one = self.parse_bytes(symbol_fixture(loads=(first, second)), name="one.so")
        two = self.parse_bytes(symbol_fixture(loads=(second, first)), name="two.so")
        self.assertEqual(self.symbols(one), self.symbols(two))


class SymbolNameTests(SymbolFixtureTestCase):
    def test_60_name_offset_zero_resolves_empty(self) -> None:
        symbol = self.symbols(self.parse_bytes(symbol_fixture())).symbols[0]
        self.assertEqual(symbol.name, "")

    def test_61_name_offset_equal_strsz_is_rejected(self) -> None:
        raw = pack_symbol(name_offset=2)
        result = self.parse_bytes(symbol_fixture((raw,), string_table=b"x\x00"))
        self.assertEqual(result.reason_code, "elf-symbol-name-offset-invalid")

    def test_62_name_offset_above_strsz_is_rejected(self) -> None:
        raw = pack_symbol(name_offset=3)
        result = self.parse_bytes(symbol_fixture((raw,), string_table=b"x\x00"))
        self.assertEqual(result.reason_code, "elf-symbol-name-offset-invalid")

    def test_63_valid_symbol_name_resolves_exactly(self) -> None:
        raw = pack_symbol(name_offset=1)
        symbol = self.symbols(self.parse_bytes(symbol_fixture((raw,), string_table=b"\x00exact_name\x00"))).symbols[0]
        self.assertEqual(symbol.name, "exact_name")

    def test_64_duplicate_offsets_reuse_cache_and_preserve_symbols(self) -> None:
        symbols = (pack_symbol(name_offset=1), pack_symbol(name_offset=1))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=b"\x00same\x00")))
        self.assertEqual(([s.name for s in metadata.symbols], len(metadata.symbols)), (["same", "same"], 2))

    def test_65_invalid_utf8_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=b"\x00\xff\x00"))
        self.assertEqual(result.reason_code, "elf-symbol-name-invalid-encoding")

    def test_66_unterminated_name_is_rejected(self) -> None:
        result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=b"\x00abc"))
        self.assertEqual(result.reason_code, "elf-symbol-name-unterminated")

    def test_67_per_name_limit_rejects_without_truncation(self) -> None:
        result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=b"\x00abcd\x00"), policy=parser_policy(max_symbol_name_length=3))
        self.assertEqual(result.reason_code, "elf-symbol-name-limit")

    def test_68_total_unique_name_budget_is_enforced(self) -> None:
        table = b"\x00abc\x00def\x00"
        symbols = (pack_symbol(name_offset=1), pack_symbol(name_offset=5))
        result = self.parse_bytes(symbol_fixture(symbols, string_table=table), policy=parser_policy(max_total_symbol_name_bytes=5))
        self.assertEqual(result.reason_code, "elf-symbol-name-total-limit")

    def test_69_cached_name_is_not_charged_twice(self) -> None:
        symbols = (pack_symbol(name_offset=1), pack_symbol(name_offset=1))
        result = self.parse_bytes(symbol_fixture(symbols, string_table=b"\x00abc\x00"), policy=parser_policy(max_total_symbol_name_bytes=3))
        self.assertEqual(self.symbols(result).status, ElfSymbolStatus.PARSED)

    def test_70_symbol_resolver_does_not_read_whole_dynstr(self) -> None:
        table = b"\x00x\x00" + (b"z" * 509)
        reads: list[int] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append(size)
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=table))
        self.assertEqual(self.symbols(result).symbols[0].name, "x")
        self.assertNotIn(len(table), reads)


class ImportClassificationTests(SymbolFixtureTestCase):
    def parse_symbol_set(self, specs: tuple[dict[str, int], ...], table: bytes = b"\x00name\x00"):
        symbols = tuple(pack_symbol(name_offset=1, **spec) for spec in specs)
        return self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=table)))

    def test_71_named_global_undefined_is_import(self) -> None:
        self.assertEqual(self.parse_symbol_set(({"info": 0x10, "section_index": 0},)).imports, ("name",))

    def test_72_named_weak_undefined_is_import(self) -> None:
        self.assertEqual(self.parse_symbol_set(({"info": 0x20, "section_index": 0},)).imports, ("name",))

    def test_73_local_undefined_is_not_import(self) -> None:
        self.assertEqual(self.parse_symbol_set(({"info": 0x00, "section_index": 0},)).imports, ())

    def test_74_defined_global_is_not_import(self) -> None:
        self.assertEqual(self.parse_symbol_set(({"info": 0x10, "section_index": 1},)).imports, ())

    def test_75_empty_name_undefined_is_not_import(self) -> None:
        metadata = self.symbols(self.parse_bytes(symbol_fixture((pack_symbol(info=0x10),))))
        self.assertEqual(metadata.imports, ())

    def test_76_import_order_follows_dynsym(self) -> None:
        table = b"\x00first\x00second\x00"
        symbols = (pack_symbol(name_offset=1, info=0x10), pack_symbol(name_offset=7, info=0x20))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=table)))
        self.assertEqual(metadata.imports, ("first", "second"))

    def test_77_duplicate_import_names_remain_duplicated(self) -> None:
        symbols = (pack_symbol(name_offset=1, info=0x10), pack_symbol(name_offset=1, info=0x10))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=b"\x00same\x00")))
        self.assertEqual(metadata.imports, ("same", "same"))


class ExportClassificationTests(SymbolFixtureTestCase):
    def export_for(self, *, info: int, other: int = 0, section_index: int = 1, name_offset: int = 1) -> tuple[str, ...]:
        raw = pack_symbol(name_offset=name_offset, info=info, other=other, section_index=section_index)
        return self.symbols(self.parse_bytes(symbol_fixture((raw,), string_table=b"\x00name\x00"))).exports

    def test_78_named_global_defined_default_is_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10), ("name",))

    def test_79_named_weak_defined_default_is_export(self) -> None:
        self.assertEqual(self.export_for(info=0x20), ("name",))

    def test_80_named_global_defined_protected_is_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10, other=3), ("name",))

    def test_81_local_defined_is_not_export(self) -> None:
        self.assertEqual(self.export_for(info=0x00), ())

    def test_82_global_hidden_is_not_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10, other=2), ())

    def test_83_global_internal_is_not_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10, other=1), ())

    def test_84_undefined_global_is_not_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10, section_index=0), ())

    def test_85_empty_name_defined_is_not_export(self) -> None:
        self.assertEqual(self.export_for(info=0x10, name_offset=0), ())

    def test_86_export_order_follows_dynsym(self) -> None:
        table = b"\x00first\x00second\x00"
        symbols = (pack_symbol(name_offset=1, info=0x10, section_index=1), pack_symbol(name_offset=7, info=0x20, section_index=2))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=table)))
        self.assertEqual(metadata.exports, ("first", "second"))

    def test_87_duplicate_export_names_remain_duplicated(self) -> None:
        symbols = (pack_symbol(name_offset=1, info=0x10, section_index=1), pack_symbol(name_offset=1, info=0x10, section_index=2))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=b"\x00same\x00")))
        self.assertEqual(metadata.exports, ("same", "same"))


class SymbolRawScopeTests(SymbolFixtureTestCase):
    def test_88_raw_symbols_preserve_table_order(self) -> None:
        table = b"\x00a\x00b\x00"
        symbols = (pack_symbol(name_offset=3, value=2), pack_symbol(name_offset=1, value=1))
        metadata = self.symbols(self.parse_bytes(symbol_fixture(symbols, string_table=table)))
        self.assertEqual([(s.index, s.name, s.value) for s in metadata.symbols], [(0, "b", 2), (1, "a", 1)])

    def test_89_st_info_raw_byte_is_retained(self) -> None:
        symbol = self.symbols(self.parse_bytes(symbol_fixture((pack_symbol(info=0xAF),)))).symbols[0]
        self.assertEqual(symbol.info, 0xAF)

    def test_90_st_other_raw_byte_is_retained(self) -> None:
        symbol = self.symbols(self.parse_bytes(symbol_fixture((pack_symbol(other=0xFE),)))).symbols[0]
        self.assertEqual(symbol.other, 0xFE)

    def test_91_st_shndx_raw_value_is_retained(self) -> None:
        symbol = self.symbols(self.parse_bytes(symbol_fixture((pack_symbol(section_index=0xFF12),)))).symbols[0]
        self.assertEqual(symbol.section_index, 0xFF12)

    def test_92_symbol_type_bits_have_no_extra_semantics(self) -> None:
        raw = pack_symbol(name_offset=1, info=0x1F, section_index=1)
        metadata = self.symbols(self.parse_bytes(symbol_fixture((raw,), string_table=b"\x00typed\x00")))
        self.assertEqual((metadata.symbols[0].info, metadata.status), (0x1F, ElfSymbolStatus.PARSED))

    def test_93_version_tags_remain_raw_only(self) -> None:
        version_tag = 0x6FFFFFF0
        result = self.parse_bytes(symbol_fixture(extras=((version_tag, 7),)))
        self.assertIn((version_tag, 7), [(e.tag, e.value) for e in result.dynamic.entries])
        self.assertFalse(hasattr(self.symbols(result), "versions"))

    def test_94_relocation_tags_remain_raw_only(self) -> None:
        result = self.parse_bytes(symbol_fixture(extras=((7, 123), (17, 456))))
        self.assertTrue({(7, 123), (17, 456)}.issubset({(e.tag, e.value) for e in result.dynamic.entries}))
        self.assertFalse(hasattr(self.symbols(result), "relocations"))

    def test_95_no_provider_library_attribution(self) -> None:
        self.assertFalse(hasattr(ElfDynamicSymbol, "provider_library"))

    def test_96_no_demangled_name_field(self) -> None:
        self.assertNotIn("demangled_name", {field.name for field in dataclasses.fields(ElfDynamicSymbol)})

    def test_97_no_static_symtab_model(self) -> None:
        names = {field.name for field in dataclasses.fields(ElfDynamicSymbolMetadata)}
        self.assertNotIn("static_symbols", names)


class SymbolResourceAtomicityTests(SymbolFixtureTestCase):
    def test_98_symbol_count_limit_stops_before_iteration(self) -> None:
        result = self.parse_bytes(symbol_fixture((), sysv_count=2), policy=parser_policy(max_dynamic_symbols=1))
        self.assertEqual((result.reason_code, result.bytes_read < FIXTURE_SIZE), ("elf-symbol-count-limit", True))

    def test_99_total_reader_budget_stops_symbol_parsing(self) -> None:
        result = self.parse_bytes(symbol_fixture(), policy=parser_policy(max_single_read=56, max_total_read_bytes=260))
        self.assertEqual((result.status, result.reason_code), (ElfParseStatus.BUDGET_EXCEEDED, "elf-read-budget"))

    def test_100_single_read_budget_is_enforced_for_symbol_name_chunk(self) -> None:
        table = b"\x00x\x00" + (b"z" * 297)
        result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=table), policy=parser_policy(max_single_read=128))
        self.assertEqual(result.reason_code, "elf-single-read-limit")

    def test_101_symbol_table_is_read_entry_by_entry(self) -> None:
        symbols = (pack_symbol(), pack_symbol(), pack_symbol())
        reads: list[tuple[int, int]] = []
        original = BoundedFileReader.read_exact
        def tracking(reader: BoundedFileReader, offset: int, size: int) -> bytes:
            reads.append((offset, size))
            return original(reader, offset, size)
        with patch.object(BoundedFileReader, "read_exact", new=tracking):
            result = self.parse_bytes(symbol_fixture(symbols))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertNotIn((SYMTAB_OFFSET, len(symbols) * ELF64_SYMBOL_ENTRY_SIZE), reads)
        symbol_reads = [size for offset, size in reads if SYMTAB_OFFSET <= offset < SYMTAB_OFFSET + len(symbols) * ELF64_SYMBOL_ENTRY_SIZE]
        self.assertEqual(symbol_reads, [ELF64_SYMBOL_ENTRY_SIZE] * len(symbols))

    def test_102_failure_after_valid_symbol_is_globally_atomic(self) -> None:
        table = b"\x00good\x00"
        symbols = (pack_symbol(name_offset=1), pack_symbol(name_offset=len(table)))
        result = self.parse_bytes(symbol_fixture(symbols, string_table=table))
        self.assertEqual((result.header, result.program_headers, result.section_headers, result.dynamic), (None, (), (), None))

    def test_103_unsupported_count_retains_trusted_dynamic_metadata(self) -> None:
        result = self.parse_bytes(symbol_fixture(count_source=None))
        self.assertEqual(result.status, ElfParseStatus.PARSED)
        self.assertIsNotNone(result.header)
        self.assertIsNotNone(result.dynamic)
        self.assertEqual(self.symbols(result).status, ElfSymbolStatus.UNSUPPORTED)

    def test_104_malformed_symbol_does_not_poison_next_parse(self) -> None:
        bad = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=2),), string_table=b"x\x00"), name="bad.so")
        good = self.parse_bytes(symbol_fixture(), name="good.so")
        self.assertEqual(bad.status, ElfParseStatus.MALFORMED)
        self.assertEqual(good.status, ElfParseStatus.PARSED)

    def test_105_reasons_are_path_and_content_neutral(self) -> None:
        secret_name = "customer-secret-symbol"
        result = self.parse_bytes(symbol_fixture((pack_symbol(name_offset=1),), string_table=b"\x00\xff\x00"), name=secret_name + ".so")
        self.assertEqual(result.reason_code, "elf-symbol-name-invalid-encoding")
        self.assertNotIn(secret_name, result.reason_code)
        self.assertNotIn(str(self.root), result.reason_code)


if __name__ == "__main__":
    unittest.main()
