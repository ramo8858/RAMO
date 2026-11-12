"""Dependency-free bounded structural parsing for untrusted ELF files."""

from __future__ import annotations

import struct
from pathlib import Path

from ramo.native.models import (
    ABSENT_ELF_BUILD_ID_METADATA,
    ABSENT_ELF_DYNAMIC_SYMBOL_METADATA,
    DEFAULT_ELF_PARSER_POLICY,
    ElfBuildIdMetadata,
    ElfBuildIdStatus,
    ElfDynamicEntry,
    ElfDynamicMetadata,
    ElfDynamicSymbol,
    ElfDynamicSymbolMetadata,
    ElfEndianness,
    ElfHeader,
    ElfParseResult,
    ElfParseStatus,
    ElfParserPolicy,
    ElfProgramHeader,
    ElfSectionHeader,
    ElfSymbolStatus,
)
from ramo.native.reader import BoundedFileReader, ElfReaderError


ELF_IDENT_SIZE = 16
ELF32_HEADER_SIZE = 52
ELF64_HEADER_SIZE = 64
ELF32_PROGRAM_HEADER_SIZE = 32
ELF64_PROGRAM_HEADER_SIZE = 56
ELF32_SECTION_HEADER_SIZE = 40
ELF64_SECTION_HEADER_SIZE = 64
PN_XNUM = 0xFFFF
SHN_XINDEX = 0xFFFF
SHT_NOBITS = 8
PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
DT_NULL = 0
DT_NEEDED = 1
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_SONAME = 14
DT_GNU_HASH = 0x6FFFFEF5
ELF32_DYNAMIC_ENTRY_SIZE = 8
ELF64_DYNAMIC_ENTRY_SIZE = 16
ELF32_SYMBOL_ENTRY_SIZE = 16
ELF64_SYMBOL_ENTRY_SIZE = 24
DYNAMIC_STRING_CHUNK_SIZE = 256
STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STV_DEFAULT = 0
STV_INTERNAL = 1
STV_HIDDEN = 2
STV_PROTECTED = 3
SHN_UNDEF = 0
NT_GNU_BUILD_ID = 3
ELF_NOTE_HEADER_SIZE = 12

_ELF32_HEADER_FORMAT = "HHIIIIIHHHHHH"
_ELF64_HEADER_FORMAT = "HHIQQQIHHHHHH"
_ELF32_PROGRAM_HEADER_FORMAT = "IIIIIIII"
_ELF64_PROGRAM_HEADER_FORMAT = "IIQQQQQQ"
_ELF32_SECTION_HEADER_FORMAT = "IIIIIIIIII"
_ELF64_SECTION_HEADER_FORMAT = "IIQQQQIIQQ"
_ELF32_DYNAMIC_ENTRY_FORMAT = "iI"
_ELF64_DYNAMIC_ENTRY_FORMAT = "qQ"
_ELF32_SYMBOL_ENTRY_FORMAT = "IIIBBH"
_ELF64_SYMBOL_ENTRY_FORMAT = "IBBHQQ"
_ELF_NOTE_HEADER_FORMAT = "III"


class _ElfParseFailure(Exception):
    def __init__(self, status: ElfParseStatus, reason_code: str) -> None:
        super().__init__(reason_code)
        self.status = status
        self.reason_code = reason_code


def _failure_result(
    status: ElfParseStatus,
    reason_code: str,
    *,
    file_size: int,
    bytes_read: int,
) -> ElfParseResult:
    return ElfParseResult(
        status=status,
        reason_code=reason_code,
        file_size=file_size,
        bytes_read=bytes_read,
    )


def _fail(status: ElfParseStatus, reason_code: str) -> None:
    raise _ElfParseFailure(status, reason_code)


def _table_range_is_valid(
    *,
    offset: int,
    entry_size: int,
    count: int,
    file_size: int,
) -> bool:
    if offset > file_size:
        return False
    if count == 0:
        return True
    return entry_size <= (file_size - offset) // count


def _parse_header(reader: BoundedFileReader) -> tuple[ElfHeader, str]:
    if reader.file_size < ELF_IDENT_SIZE:
        _fail(ElfParseStatus.MALFORMED, "elf-truncated-ident")
    ident = reader.read_exact(0, ELF_IDENT_SIZE)
    if ident[:4] != b"\x7fELF":
        _fail(ElfParseStatus.MALFORMED, "elf-invalid-magic")

    elf_class = ident[4]
    if elf_class == 1:
        class_bits = 32
        expected_header_size = ELF32_HEADER_SIZE
        header_format = _ELF32_HEADER_FORMAT
    elif elf_class == 2:
        class_bits = 64
        expected_header_size = ELF64_HEADER_SIZE
        header_format = _ELF64_HEADER_FORMAT
    else:
        _fail(ElfParseStatus.MALFORMED, "elf-invalid-class")

    data_encoding = ident[5]
    if data_encoding == 1:
        endianness = ElfEndianness.LITTLE
        endian_prefix = "<"
    elif data_encoding == 2:
        endianness = ElfEndianness.BIG
        endian_prefix = ">"
    else:
        _fail(ElfParseStatus.MALFORMED, "elf-invalid-data-encoding")

    if reader.file_size < expected_header_size:
        _fail(ElfParseStatus.MALFORMED, "elf-truncated-header")
    remaining_header = reader.read_exact(
        ELF_IDENT_SIZE,
        expected_header_size - ELF_IDENT_SIZE,
    )
    try:
        values = struct.unpack(endian_prefix + header_format, remaining_header)
    except struct.error:
        _fail(ElfParseStatus.MALFORMED, "elf-truncated-header")

    header = ElfHeader(
        class_bits=class_bits,
        endianness=endianness,
        os_abi=ident[7],
        abi_version=ident[8],
        e_type=values[0],
        e_machine=values[1],
        e_version=values[2],
        e_entry=values[3],
        e_phoff=values[4],
        e_shoff=values[5],
        e_flags=values[6],
        e_ehsize=values[7],
        e_phentsize=values[8],
        e_phnum=values[9],
        e_shentsize=values[10],
        e_shnum=values[11],
        e_shstrndx=values[12],
    )
    if header.e_ehsize != expected_header_size:
        _fail(ElfParseStatus.MALFORMED, "elf-header-size-invalid")
    return header, endian_prefix


def _validate_extended_numbering(header: ElfHeader) -> None:
    if (
        header.e_phnum == PN_XNUM
        or header.e_shstrndx == SHN_XINDEX
        or (header.e_shnum == 0 and header.e_shoff != 0)
    ):
        _fail(
            ElfParseStatus.UNSUPPORTED,
            "elf-extended-numbering-unsupported",
        )


def _validate_table_offsets(header: ElfHeader) -> None:
    if (header.e_phnum == 0) != (header.e_phoff == 0):
        _fail(ElfParseStatus.MALFORMED, "elf-program-table-offset-invalid")
    if header.e_shnum > 0 and header.e_shoff == 0:
        _fail(ElfParseStatus.MALFORMED, "elf-section-table-offset-invalid")


def _parse_program_headers(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
) -> tuple[ElfProgramHeader, ...]:
    count = header.e_phnum
    if count == 0:
        return ()
    if count > reader.policy.max_program_headers:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-program-header-limit")

    if header.class_bits == 32:
        expected_size = ELF32_PROGRAM_HEADER_SIZE
        entry_format = _ELF32_PROGRAM_HEADER_FORMAT
    else:
        expected_size = ELF64_PROGRAM_HEADER_SIZE
        entry_format = _ELF64_PROGRAM_HEADER_FORMAT
    if header.e_phentsize != expected_size:
        _fail(ElfParseStatus.MALFORMED, "elf-program-entry-size-invalid")
    if not _table_range_is_valid(
        offset=header.e_phoff,
        entry_size=expected_size,
        count=count,
        file_size=reader.file_size,
    ):
        _fail(ElfParseStatus.MALFORMED, "elf-program-table-out-of-bounds")

    entries: list[ElfProgramHeader] = []
    for index in range(count):
        raw_entry = reader.read_exact(
            header.e_phoff + index * expected_size,
            expected_size,
        )
        values = struct.unpack(endian_prefix + entry_format, raw_entry)
        if header.class_bits == 32:
            entry = ElfProgramHeader(
                p_type=values[0],
                p_flags=values[6],
                p_offset=values[1],
                p_vaddr=values[2],
                p_paddr=values[3],
                p_filesz=values[4],
                p_memsz=values[5],
                p_align=values[7],
            )
        else:
            entry = ElfProgramHeader(
                p_type=values[0],
                p_flags=values[1],
                p_offset=values[2],
                p_vaddr=values[3],
                p_paddr=values[4],
                p_filesz=values[5],
                p_memsz=values[6],
                p_align=values[7],
            )
        if entry.p_offset > reader.file_size or (
            entry.p_filesz > 0
            and entry.p_filesz > reader.file_size - entry.p_offset
        ):
            _fail(ElfParseStatus.MALFORMED, "elf-segment-out-of-bounds")
        entries.append(entry)
    return tuple(entries)


def _parse_section_headers(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
) -> tuple[ElfSectionHeader, ...]:
    count = header.e_shnum
    if count == 0:
        return ()
    if count > reader.policy.max_section_headers:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-section-header-limit")

    if header.class_bits == 32:
        expected_size = ELF32_SECTION_HEADER_SIZE
        entry_format = _ELF32_SECTION_HEADER_FORMAT
    else:
        expected_size = ELF64_SECTION_HEADER_SIZE
        entry_format = _ELF64_SECTION_HEADER_FORMAT
    if header.e_shentsize != expected_size:
        _fail(ElfParseStatus.MALFORMED, "elf-section-entry-size-invalid")
    if not _table_range_is_valid(
        offset=header.e_shoff,
        entry_size=expected_size,
        count=count,
        file_size=reader.file_size,
    ):
        _fail(ElfParseStatus.MALFORMED, "elf-section-table-out-of-bounds")

    entries: list[ElfSectionHeader] = []
    for index in range(count):
        raw_entry = reader.read_exact(
            header.e_shoff + index * expected_size,
            expected_size,
        )
        values = struct.unpack(endian_prefix + entry_format, raw_entry)
        entry = ElfSectionHeader(
            sh_name=values[0],
            sh_type=values[1],
            sh_flags=values[2],
            sh_addr=values[3],
            sh_offset=values[4],
            sh_size=values[5],
            sh_link=values[6],
            sh_info=values[7],
            sh_addralign=values[8],
            sh_entsize=values[9],
        )
        if entry.sh_offset > reader.file_size or (
            entry.sh_type != SHT_NOBITS
            and entry.sh_size > 0
            and entry.sh_size > reader.file_size - entry.sh_offset
        ):
            _fail(ElfParseStatus.MALFORMED, "elf-section-out-of-bounds")
        entries.append(entry)
    return tuple(entries)


def _parse_dynamic_entries(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
    segment: ElfProgramHeader,
) -> tuple[ElfDynamicEntry, ...]:
    if header.class_bits == 32:
        entry_size = ELF32_DYNAMIC_ENTRY_SIZE
        entry_format = _ELF32_DYNAMIC_ENTRY_FORMAT
    else:
        entry_size = ELF64_DYNAMIC_ENTRY_SIZE
        entry_format = _ELF64_DYNAMIC_ENTRY_FORMAT
    if segment.p_filesz == 0 or segment.p_filesz % entry_size != 0:
        _fail(ElfParseStatus.MALFORMED, "elf-dynamic-size-invalid")

    possible_entry_count = segment.p_filesz // entry_size
    if possible_entry_count > reader.policy.max_dynamic_entries:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-dynamic-entry-limit")

    entries: list[ElfDynamicEntry] = []
    for index in range(possible_entry_count):
        raw_entry = reader.read_exact(
            segment.p_offset + index * entry_size,
            entry_size,
        )
        tag, value = struct.unpack(endian_prefix + entry_format, raw_entry)
        if tag == DT_NULL:
            return tuple(entries)
        entries.append(ElfDynamicEntry(tag=tag, value=value))
    _fail(ElfParseStatus.MALFORMED, "elf-dynamic-missing-null")


def _unique_dynamic_value(
    entries: tuple[ElfDynamicEntry, ...],
    tag: int,
    conflict_reason: str,
) -> int | None:
    value: int | None = None
    for entry in entries:
        if entry.tag != tag:
            continue
        if value is None:
            value = entry.value
        elif entry.value != value:
            _fail(ElfParseStatus.MALFORMED, conflict_reason)
    return value


def _map_vaddr_to_file_offset(
    reader: BoundedFileReader,
    program_headers: tuple[ElfProgramHeader, ...],
    virtual_address: int,
    byte_length: int,
) -> int:
    candidates: set[int] = set()
    for segment in program_headers:
        if segment.p_type != PT_LOAD or virtual_address < segment.p_vaddr:
            continue
        delta = virtual_address - segment.p_vaddr
        if delta > segment.p_filesz:
            continue
        if byte_length > segment.p_filesz - delta:
            continue
        file_offset = segment.p_offset + delta
        if file_offset > reader.file_size:
            continue
        if byte_length > reader.file_size - file_offset:
            continue
        candidates.add(file_offset)

    if not candidates:
        _fail(ElfParseStatus.MALFORMED, "elf-vaddr-unmapped")
    if len(candidates) > 1:
        _fail(ElfParseStatus.MALFORMED, "elf-vaddr-map-ambiguous")
    return candidates.pop()


def _read_bounded_c_string(
    reader: BoundedFileReader,
    *,
    string_table_file_offset: int,
    string_table_size: int,
    string_offset: int,
    max_length: int,
    offset_reason: str,
    encoding_reason: str,
    unterminated_reason: str,
    limit_reason: str,
) -> tuple[str, int]:
    if string_offset >= string_table_size:
        _fail(ElfParseStatus.MALFORMED, offset_reason)

    available = string_table_size - string_offset
    probe_size = min(available, max_length + 1)
    encoded = bytearray()
    cursor = 0
    while cursor < probe_size:
        chunk_size = min(DYNAMIC_STRING_CHUNK_SIZE, probe_size - cursor)
        chunk = reader.read_exact(
            string_table_file_offset + string_offset + cursor,
            chunk_size,
        )
        terminator = chunk.find(b"\x00")
        if terminator >= 0:
            encoded.extend(chunk[:terminator])
            if len(encoded) > max_length:
                _fail(ElfParseStatus.BUDGET_EXCEEDED, limit_reason)
            try:
                return (
                    bytes(encoded).decode("utf-8", errors="strict"),
                    len(encoded),
                )
            except UnicodeDecodeError:
                _fail(ElfParseStatus.MALFORMED, encoding_reason)
        encoded.extend(chunk)
        cursor += chunk_size

    if available > max_length:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, limit_reason)
    _fail(ElfParseStatus.MALFORMED, unterminated_reason)


def _read_dynamic_string(
    reader: BoundedFileReader,
    *,
    string_table_file_offset: int,
    string_table_size: int,
    string_offset: int,
) -> str:
    value, _ = _read_bounded_c_string(
        reader,
        string_table_file_offset=string_table_file_offset,
        string_table_size=string_table_size,
        string_offset=string_offset,
        max_length=reader.policy.max_dynamic_string_length,
        offset_reason="elf-dynamic-string-offset-invalid",
        encoding_reason="elf-dynamic-string-invalid-encoding",
        unterminated_reason="elf-dynamic-string-unterminated",
        limit_reason="elf-dynamic-string-limit",
    )
    return value


def _map_vaddr_with_reason(
    reader: BoundedFileReader,
    program_headers: tuple[ElfProgramHeader, ...],
    virtual_address: int,
    byte_length: int,
    reason_code: str,
) -> int:
    try:
        return _map_vaddr_to_file_offset(
            reader,
            program_headers,
            virtual_address,
            byte_length,
        )
    except _ElfParseFailure as exc:
        if exc.reason_code in ("elf-vaddr-unmapped", "elf-vaddr-map-ambiguous"):
            _fail(ElfParseStatus.MALFORMED, reason_code)
        raise


def _derive_sysv_symbol_count(
    reader: BoundedFileReader,
    endian_prefix: str,
    program_headers: tuple[ElfProgramHeader, ...],
    hash_vaddr: int,
) -> int:
    header_offset = _map_vaddr_with_reason(
        reader,
        program_headers,
        hash_vaddr,
        8,
        "elf-sysv-hash-out-of-bounds",
    )
    nbucket, nchain = struct.unpack(
        endian_prefix + "II",
        reader.read_exact(header_offset, 8),
    )
    if nbucket > reader.policy.max_hash_buckets:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-sysv-hash-bucket-limit")
    if nchain > reader.policy.max_dynamic_symbols:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-symbol-count-limit")

    table_size = 8 + (4 * nbucket) + (4 * nchain)
    _map_vaddr_with_reason(
        reader,
        program_headers,
        hash_vaddr,
        table_size,
        "elf-sysv-hash-out-of-bounds",
    )
    return nchain


def _derive_gnu_symbol_count(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
    program_headers: tuple[ElfProgramHeader, ...],
    gnu_hash_vaddr: int,
) -> int:
    header_offset = _map_vaddr_with_reason(
        reader,
        program_headers,
        gnu_hash_vaddr,
        16,
        "elf-gnu-hash-header-invalid",
    )
    nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack(
        endian_prefix + "IIII",
        reader.read_exact(header_offset, 16),
    )
    if bloom_size == 0:
        _fail(ElfParseStatus.MALFORMED, "elf-gnu-hash-header-invalid")
    if nbuckets > reader.policy.max_hash_buckets:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-gnu-hash-bucket-limit")
    if bloom_size > reader.policy.max_gnu_hash_bloom_words:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-gnu-hash-bloom-limit")
    if symoffset > reader.policy.max_dynamic_symbols:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-symbol-count-limit")

    bloom_word_size = 4 if header.class_bits == 32 else 8
    bloom_byte_size = bloom_size * bloom_word_size
    bucket_byte_size = nbuckets * 4
    base_size = 16 + bloom_byte_size + bucket_byte_size
    base_offset = _map_vaddr_with_reason(
        reader,
        program_headers,
        gnu_hash_vaddr,
        base_size,
        "elf-gnu-hash-header-invalid",
    )
    bucket_offset = base_offset + 16 + bloom_byte_size

    max_bucket = 0
    for index in range(nbuckets):
        (bucket,) = struct.unpack(
            endian_prefix + "I",
            reader.read_exact(bucket_offset + index * 4, 4),
        )
        if bucket == 0:
            continue
        if bucket < symoffset:
            _fail(ElfParseStatus.MALFORMED, "elf-gnu-hash-bucket-invalid")
        if bucket >= reader.policy.max_dynamic_symbols:
            _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-symbol-count-limit")
        max_bucket = max(max_bucket, bucket)

    if max_bucket == 0:
        return symoffset

    current_symbol_index = max_bucket
    chain_vaddr = gnu_hash_vaddr + base_size + (max_bucket - symoffset) * 4
    while True:
        if current_symbol_index >= reader.policy.max_dynamic_symbols:
            _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-symbol-count-limit")
        chain_offset = _map_vaddr_with_reason(
            reader,
            program_headers,
            chain_vaddr,
            4,
            "elf-gnu-hash-chain-unterminated",
        )
        (chain_value,) = struct.unpack(
            endian_prefix + "I",
            reader.read_exact(chain_offset, 4),
        )
        if chain_value & 1:
            return current_symbol_index + 1
        current_symbol_index += 1
        chain_vaddr += 4


def _parse_dynamic_symbols(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
    program_headers: tuple[ElfProgramHeader, ...],
    entries: tuple[ElfDynamicEntry, ...],
    string_table_vaddr: int | None,
    string_table_size: int | None,
) -> ElfDynamicSymbolMetadata:
    symbol_table_vaddr = _unique_dynamic_value(
        entries,
        DT_SYMTAB,
        "elf-symbol-symtab-conflict",
    )
    symbol_entry_size = _unique_dynamic_value(
        entries,
        DT_SYMENT,
        "elf-symbol-syment-conflict",
    )
    sysv_hash_vaddr = _unique_dynamic_value(
        entries,
        DT_HASH,
        "elf-symbol-hash-conflict",
    )
    gnu_hash_vaddr = _unique_dynamic_value(
        entries,
        DT_GNU_HASH,
        "elf-symbol-gnu-hash-conflict",
    )
    if all(value is None for value in (
        symbol_table_vaddr,
        symbol_entry_size,
        sysv_hash_vaddr,
        gnu_hash_vaddr,
    )):
        return ABSENT_ELF_DYNAMIC_SYMBOL_METADATA
    if symbol_table_vaddr is None:
        _fail(ElfParseStatus.MALFORMED, "elf-symbol-symtab-missing")
    if symbol_entry_size is None:
        _fail(ElfParseStatus.MALFORMED, "elf-symbol-syment-missing")
    if string_table_vaddr is None:
        _fail(ElfParseStatus.MALFORMED, "elf-symbol-strtab-missing")
    if string_table_size is None:
        _fail(ElfParseStatus.MALFORMED, "elf-symbol-strsz-missing")

    if header.class_bits == 32:
        expected_entry_size = ELF32_SYMBOL_ENTRY_SIZE
        entry_format = _ELF32_SYMBOL_ENTRY_FORMAT
    else:
        expected_entry_size = ELF64_SYMBOL_ENTRY_SIZE
        entry_format = _ELF64_SYMBOL_ENTRY_FORMAT
    if symbol_entry_size != expected_entry_size:
        _fail(ElfParseStatus.MALFORMED, "elf-symbol-entry-size-invalid")

    if sysv_hash_vaddr is None and gnu_hash_vaddr is None:
        return ElfDynamicSymbolMetadata(
            status=ElfSymbolStatus.UNSUPPORTED,
            reason_code="elf-symbol-count-source-unsupported",
            count_source=None,
        )

    sysv_count = (
        _derive_sysv_symbol_count(
            reader,
            endian_prefix,
            program_headers,
            sysv_hash_vaddr,
        )
        if sysv_hash_vaddr is not None
        else None
    )
    gnu_count = (
        _derive_gnu_symbol_count(
            reader,
            header,
            endian_prefix,
            program_headers,
            gnu_hash_vaddr,
        )
        if gnu_hash_vaddr is not None
        else None
    )
    if sysv_count is not None and gnu_count is not None:
        if sysv_count != gnu_count:
            _fail(ElfParseStatus.MALFORMED, "elf-symbol-count-conflict")
        symbol_count = sysv_count
        count_source = "sysv+gnu-hash"
    elif sysv_count is not None:
        symbol_count = sysv_count
        count_source = "sysv-hash"
    else:
        symbol_count = gnu_count
        count_source = "gnu-hash"
    if symbol_count is None or symbol_count > reader.policy.max_dynamic_symbols:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-symbol-count-limit")

    symbol_table_offset = _map_vaddr_with_reason(
        reader,
        program_headers,
        symbol_table_vaddr,
        symbol_count * expected_entry_size,
        "elf-symbol-table-unmapped",
    )
    string_table_offset: int | None = None
    if symbol_count > 0:
        if string_table_size > reader.policy.max_dynamic_string_table_size:
            _fail(
                ElfParseStatus.BUDGET_EXCEEDED,
                "elf-dynamic-string-table-limit",
            )
        string_table_offset = _map_vaddr_to_file_offset(
            reader,
            program_headers,
            string_table_vaddr,
            string_table_size,
        )

    name_cache: dict[int, str] = {}
    retained_name_bytes = 0

    def resolve_name(name_offset: int) -> str:
        nonlocal retained_name_bytes
        if name_offset in name_cache:
            return name_cache[name_offset]
        if string_table_offset is None:
            _fail(ElfParseStatus.MALFORMED, "elf-symbol-name-offset-invalid")
        name, name_byte_length = _read_bounded_c_string(
            reader,
            string_table_file_offset=string_table_offset,
            string_table_size=string_table_size,
            string_offset=name_offset,
            max_length=reader.policy.max_symbol_name_length,
            offset_reason="elf-symbol-name-offset-invalid",
            encoding_reason="elf-symbol-name-invalid-encoding",
            unterminated_reason="elf-symbol-name-unterminated",
            limit_reason="elf-symbol-name-limit",
        )
        if name_byte_length > (
            reader.policy.max_total_symbol_name_bytes - retained_name_bytes
        ):
            _fail(
                ElfParseStatus.BUDGET_EXCEEDED,
                "elf-symbol-name-total-limit",
            )
        retained_name_bytes += name_byte_length
        name_cache[name_offset] = name
        return name

    symbols: list[ElfDynamicSymbol] = []
    imports: list[str] = []
    exports: list[str] = []
    for index in range(symbol_count):
        values = struct.unpack(
            endian_prefix + entry_format,
            reader.read_exact(
                symbol_table_offset + index * expected_entry_size,
                expected_entry_size,
            ),
        )
        if header.class_bits == 32:
            name_offset, value, size, info, other, section_index = values
        else:
            name_offset, info, other, section_index, value, size = values
        name = resolve_name(name_offset)
        symbol = ElfDynamicSymbol(
            index=index,
            name_offset=name_offset,
            name=name,
            value=value,
            size=size,
            info=info,
            other=other,
            section_index=section_index,
        )
        symbols.append(symbol)

        binding = info >> 4
        visibility = other & 0x03
        if (
            name
            and section_index == SHN_UNDEF
            and binding in (STB_GLOBAL, STB_WEAK)
        ):
            imports.append(name)
        if (
            name
            and section_index != SHN_UNDEF
            and binding in (STB_GLOBAL, STB_WEAK)
            and visibility in (STV_DEFAULT, STV_PROTECTED)
        ):
            exports.append(name)

    return ElfDynamicSymbolMetadata(
        status=ElfSymbolStatus.PARSED,
        reason_code="elf-symbols-parsed",
        count_source=count_source,
        symbols=tuple(symbols),
        imports=tuple(imports),
        exports=tuple(exports),
    )


def _parse_dynamic_metadata(
    reader: BoundedFileReader,
    header: ElfHeader,
    endian_prefix: str,
    program_headers: tuple[ElfProgramHeader, ...],
) -> ElfDynamicMetadata | None:
    dynamic_segments = tuple(
        segment for segment in program_headers if segment.p_type == PT_DYNAMIC
    )
    if not dynamic_segments:
        return None
    if len(dynamic_segments) > 1:
        _fail(
            ElfParseStatus.UNSUPPORTED,
            "elf-multiple-dynamic-segments-unsupported",
        )

    entries = _parse_dynamic_entries(
        reader,
        header,
        endian_prefix,
        dynamic_segments[0],
    )
    string_table_vaddr = _unique_dynamic_value(
        entries,
        DT_STRTAB,
        "elf-dynamic-strtab-conflict",
    )
    string_table_size = _unique_dynamic_value(
        entries,
        DT_STRSZ,
        "elf-dynamic-strsz-conflict",
    )
    soname_offset = _unique_dynamic_value(
        entries,
        DT_SONAME,
        "elf-dynamic-soname-conflict",
    )
    needed_count = sum(1 for entry in entries if entry.tag == DT_NEEDED)
    if needed_count > reader.policy.max_needed_libraries:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-needed-library-limit")

    has_string_reference = needed_count > 0 or soname_offset is not None
    needed_libraries: tuple[str, ...] = ()
    soname: str | None = None
    if has_string_reference:
        if string_table_vaddr is None:
            _fail(ElfParseStatus.MALFORMED, "elf-dynamic-strtab-missing")
        if string_table_size is None:
            _fail(ElfParseStatus.MALFORMED, "elf-dynamic-strsz-missing")
        if string_table_size == 0:
            _fail(
                ElfParseStatus.MALFORMED,
                "elf-dynamic-string-table-size-invalid",
            )
        if string_table_size > reader.policy.max_dynamic_string_table_size:
            _fail(
                ElfParseStatus.BUDGET_EXCEEDED,
                "elf-dynamic-string-table-limit",
            )

        string_table_file_offset = _map_vaddr_to_file_offset(
            reader,
            program_headers,
            string_table_vaddr,
            string_table_size,
        )
        cache: dict[int, str] = {}

        def resolve(string_offset: int) -> str:
            cached = cache.get(string_offset)
            if cached is not None:
                return cached
            value = _read_dynamic_string(
                reader,
                string_table_file_offset=string_table_file_offset,
                string_table_size=string_table_size,
                string_offset=string_offset,
            )
            cache[string_offset] = value
            return value

        needed_libraries = tuple(
            resolve(entry.value) for entry in entries if entry.tag == DT_NEEDED
        )
        soname = resolve(soname_offset) if soname_offset is not None else None

    symbol_metadata = _parse_dynamic_symbols(
        reader,
        header,
        endian_prefix,
        program_headers,
        entries,
        string_table_vaddr,
        string_table_size,
    )
    return ElfDynamicMetadata(
        entries=entries,
        needed_libraries=needed_libraries,
        soname=soname,
        string_table_vaddr=string_table_vaddr,
        string_table_size=string_table_size,
        symbol_metadata=symbol_metadata,
    )


def _align_to_four(value: int) -> int:
    """Return the smallest four-byte-aligned integer not below ``value``."""

    return value + ((-value) & 3)


def _parse_build_id_metadata(
    reader: BoundedFileReader,
    endian_prefix: str,
    program_headers: tuple[ElfProgramHeader, ...],
) -> ElfBuildIdMetadata:
    parsed_values: set[str] = set()
    saw_size_limit = False
    saw_empty = False
    note_count = 0

    for segment in program_headers:
        if segment.p_type != PT_NOTE or segment.p_filesz == 0:
            continue
        cursor = segment.p_offset
        segment_end = segment.p_offset + segment.p_filesz
        while cursor < segment_end:
            remaining = segment_end - cursor
            if remaining < ELF_NOTE_HEADER_SIZE:
                if remaining <= 3:
                    break
                _fail(ElfParseStatus.MALFORMED, "elf-note-trailing-data-invalid")

            note_count += 1
            if note_count > reader.policy.max_note_records:
                return ElfBuildIdMetadata(
                    status=ElfBuildIdStatus.UNSUPPORTED,
                    reason_code="elf-note-record-limit",
                    value=None,
                )

            namesz, descsz, note_type = struct.unpack(
                endian_prefix + _ELF_NOTE_HEADER_FORMAT,
                reader.read_exact(cursor, ELF_NOTE_HEADER_SIZE),
            )
            name_start = cursor + ELF_NOTE_HEADER_SIZE
            padded_name_size = _align_to_four(namesz)
            if padded_name_size > segment_end - name_start:
                _fail(ElfParseStatus.MALFORMED, "elf-note-name-out-of-bounds")

            descriptor_start = name_start + padded_name_size
            padded_descriptor_size = _align_to_four(descsz)
            if padded_descriptor_size > segment_end - descriptor_start:
                _fail(
                    ElfParseStatus.MALFORMED,
                    "elf-note-descriptor-out-of-bounds",
                )

            if note_type == NT_GNU_BUILD_ID and namesz == 4:
                note_name = reader.read_exact(name_start, 4)
                if note_name == b"GNU\x00":
                    if descsz == 0:
                        saw_empty = True
                    elif descsz > reader.policy.max_build_id_bytes:
                        saw_size_limit = True
                    else:
                        parsed_values.add(
                            reader.read_exact(descriptor_start, descsz).hex()
                        )

            cursor = descriptor_start + padded_descriptor_size

    if len(parsed_values) > 1:
        return ElfBuildIdMetadata(
            status=ElfBuildIdStatus.UNSUPPORTED,
            reason_code="elf-build-id-conflict",
            value=None,
        )
    if saw_size_limit:
        return ElfBuildIdMetadata(
            status=ElfBuildIdStatus.UNSUPPORTED,
            reason_code="elf-build-id-size-limit",
            value=None,
        )
    if saw_empty:
        return ElfBuildIdMetadata(
            status=ElfBuildIdStatus.UNSUPPORTED,
            reason_code="elf-build-id-empty",
            value=None,
        )
    if parsed_values:
        return ElfBuildIdMetadata(
            status=ElfBuildIdStatus.PARSED,
            reason_code="elf-build-id-parsed",
            value=next(iter(parsed_values)),
        )
    return ABSENT_ELF_BUILD_ID_METADATA


def _parse_elf_reader(reader: BoundedFileReader) -> ElfParseResult:
    """Parse one already-validated bounded reader through the shared core."""

    try:
        header, endian_prefix = _parse_header(reader)
        _validate_extended_numbering(header)
        _validate_table_offsets(header)
        program_headers = _parse_program_headers(reader, header, endian_prefix)
        section_headers = _parse_section_headers(reader, header, endian_prefix)
        dynamic = _parse_dynamic_metadata(
            reader,
            header,
            endian_prefix,
            program_headers,
        )
        build_id_metadata = _parse_build_id_metadata(
            reader,
            endian_prefix,
            program_headers,
        )
    except ElfReaderError as exc:
        return _failure_result(
            exc.status,
            exc.reason_code,
            file_size=reader.file_size,
            bytes_read=reader.bytes_read,
        )
    except _ElfParseFailure as exc:
        return _failure_result(
            exc.status,
            exc.reason_code,
            file_size=reader.file_size,
            bytes_read=reader.bytes_read,
        )
    except (OSError, struct.error):
        return _failure_result(
            ElfParseStatus.IO_ERROR,
            "elf-io-error",
            file_size=reader.file_size,
            bytes_read=reader.bytes_read,
        )

    return ElfParseResult(
        status=ElfParseStatus.PARSED,
        reason_code="elf-parsed",
        file_size=reader.file_size,
        bytes_read=reader.bytes_read,
        header=header,
        program_headers=program_headers,
        section_headers=section_headers,
        dynamic=dynamic,
        build_id_metadata=build_id_metadata,
    )


def _reader_failure_result(exc: ElfReaderError) -> ElfParseResult:
    return _failure_result(
        exc.status,
        exc.reason_code,
        file_size=exc.file_size,
        bytes_read=0,
    )


def parse_elf(
    path: str | Path,
    *,
    policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
) -> ElfParseResult:
    """Parse bounded ELF metadata from one owned path-opened reader."""

    try:
        reader = BoundedFileReader.open(path, policy=policy)
    except ElfReaderError as exc:
        return _reader_failure_result(exc)

    with reader:
        return _parse_elf_reader(reader)


def parse_elf_fd(
    file_descriptor: int,
    *,
    policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
) -> ElfParseResult:
    """Parse bounded ELF metadata from a caller-owned regular file descriptor.

    The caller must keep the descriptor open and avoid concurrent I/O on it
    during parsing. Parsing may change its offset; it does not close it.
    """

    try:
        reader = BoundedFileReader.from_fd(file_descriptor, policy=policy)
    except ElfReaderError as exc:
        return _reader_failure_result(exc)

    with reader:
        return _parse_elf_reader(reader)
