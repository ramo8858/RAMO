"""Dependency-free bounded structural parsing for untrusted ELF files."""

from __future__ import annotations

import struct
from pathlib import Path

from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    ElfDynamicEntry,
    ElfDynamicMetadata,
    ElfEndianness,
    ElfHeader,
    ElfParseResult,
    ElfParseStatus,
    ElfParserPolicy,
    ElfProgramHeader,
    ElfSectionHeader,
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
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
ELF32_DYNAMIC_ENTRY_SIZE = 8
ELF64_DYNAMIC_ENTRY_SIZE = 16
DYNAMIC_STRING_CHUNK_SIZE = 256

_ELF32_HEADER_FORMAT = "HHIIIIIHHHHHH"
_ELF64_HEADER_FORMAT = "HHIQQQIHHHHHH"
_ELF32_PROGRAM_HEADER_FORMAT = "IIIIIIII"
_ELF64_PROGRAM_HEADER_FORMAT = "IIQQQQQQ"
_ELF32_SECTION_HEADER_FORMAT = "IIIIIIIIII"
_ELF64_SECTION_HEADER_FORMAT = "IIQQQQIIQQ"
_ELF32_DYNAMIC_ENTRY_FORMAT = "iI"
_ELF64_DYNAMIC_ENTRY_FORMAT = "qQ"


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


def _read_dynamic_string(
    reader: BoundedFileReader,
    *,
    string_table_file_offset: int,
    string_table_size: int,
    string_offset: int,
) -> str:
    if string_offset >= string_table_size:
        _fail(ElfParseStatus.MALFORMED, "elf-dynamic-string-offset-invalid")

    available = string_table_size - string_offset
    probe_size = min(available, reader.policy.max_dynamic_string_length + 1)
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
            if len(encoded) > reader.policy.max_dynamic_string_length:
                _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-dynamic-string-limit")
            try:
                return bytes(encoded).decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                _fail(
                    ElfParseStatus.MALFORMED,
                    "elf-dynamic-string-invalid-encoding",
                )
        encoded.extend(chunk)
        cursor += chunk_size

    if available > reader.policy.max_dynamic_string_length:
        _fail(ElfParseStatus.BUDGET_EXCEEDED, "elf-dynamic-string-limit")
    _fail(ElfParseStatus.MALFORMED, "elf-dynamic-string-unterminated")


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
    if not has_string_reference:
        return ElfDynamicMetadata(
            entries=entries,
            needed_libraries=(),
            soname=None,
            string_table_vaddr=string_table_vaddr,
            string_table_size=string_table_size,
        )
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
    return ElfDynamicMetadata(
        entries=entries,
        needed_libraries=needed_libraries,
        soname=soname,
        string_table_vaddr=string_table_vaddr,
        string_table_size=string_table_size,
    )


def parse_elf(
    path: str | Path,
    *,
    policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY,
) -> ElfParseResult:
    """Parse bounded structural and PT_DYNAMIC metadata from one ELF file."""

    try:
        reader = BoundedFileReader.open(path, policy=policy)
    except ElfReaderError as exc:
        return _failure_result(
            exc.status,
            exc.reason_code,
            file_size=exc.file_size,
            bytes_read=0,
        )

    with reader:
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
        )
