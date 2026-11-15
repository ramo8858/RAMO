"""Bounded internal models for authoritative Native archive inventory."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ramo.native.dart_semantic.analysis import SemanticAnalysis
    from ramo.native.flutter_aot_compat import DartAotProbeBatch
    from ramo.native.flutter_evidence import FlutterEvidenceBatch
    from ramo.native.flutter_identity import FlutterEngineIdentityBatch


MIB = 1024 * 1024


@dataclass(frozen=True)
class NativeInventoryPolicy:
    """Trusted, injectable limits for retained Native analysis metadata."""

    max_retained_entries: int = 128
    max_retained_declared_bytes: int = 512 * MIB

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer.")


DEFAULT_NATIVE_INVENTORY_POLICY = NativeInventoryPolicy()


@dataclass(frozen=True)
class NativeIntegrationPolicy:
    """Trusted aggregate limits for one internal Native coordination pass."""

    max_full_parse_results: int = 8
    max_total_elf_read_bytes: int = 256 * MIB

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{field_name} must be a positive integer.")


DEFAULT_NATIVE_INTEGRATION_POLICY = NativeIntegrationPolicy()


_ZIP_UINT16_MAX = (1 << 16) - 1
_ZIP_UINT32_MAX = (1 << 32) - 1
_ZIP_UINT64_MAX = (1 << 64) - 1


def _validate_zip_integer(field_name: str, value: int, maximum: int) -> None:
    if type(value) is not int or value < 0 or value > maximum:
        raise ValueError(
            f"{field_name} must be an integer from 0 through {maximum}."
        )


def _validate_logical_archive_path(logical_path: str) -> None:
    if type(logical_path) is not str or not logical_path or "\x00" in logical_path:
        raise ValueError("logical_path must be a non-empty normalized string.")
    if (
        "\\" in logical_path
        or logical_path.startswith("/")
        or (
            len(logical_path) >= 2
            and logical_path[0].isalpha()
            and logical_path[1] == ":"
        )
    ):
        raise ValueError("logical_path must use normalized relative ZIP separators.")
    parts = logical_path.split("/")
    if any(
        part in {"", ".", ".."} or unicodedata.normalize("NFC", part) != part
        for part in parts
    ):
        raise ValueError("logical_path must be a normalized safe archive path.")


@dataclass(frozen=True)
class NativeArchiveIdentity:
    """Internal identity of one accepted physical Central Directory record.

    CRC32 is retained as an archive integrity invariant for later streaming
    verification. It is not a cryptographic identity proof.
    """

    physical_index: int
    central_directory_offset: int
    local_header_offset: int
    compression_method: int
    general_purpose_flags: int
    crc32: int
    compressed_size: int
    uncompressed_size: int
    logical_path: str

    def __post_init__(self) -> None:
        for field_name in (
            "physical_index",
            "central_directory_offset",
            "local_header_offset",
            "compressed_size",
            "uncompressed_size",
        ):
            _validate_zip_integer(field_name, getattr(self, field_name), _ZIP_UINT64_MAX)
        _validate_zip_integer(
            "compression_method",
            self.compression_method,
            _ZIP_UINT16_MAX,
        )
        _validate_zip_integer(
            "general_purpose_flags",
            self.general_purpose_flags,
            _ZIP_UINT16_MAX,
        )
        _validate_zip_integer("crc32", self.crc32, _ZIP_UINT32_MAX)
        _validate_logical_archive_path(self.logical_path)


def native_logical_key(logical_path: str) -> str:
    """Return a deterministic comparison key for a safe logical APK path."""

    return "/".join(
        unicodedata.normalize("NFC", part).casefold()
        for part in str(logical_path).replace("\\", "/").split("/")
        if part
    )


def abi_from_logical_path(logical_path: str) -> str:
    """Classify ABI only for exact ``lib/<abi>/<filename>.so`` paths."""

    parts = str(logical_path).split("/")
    if (
        len(parts) == 3
        and parts[0] == "lib"
        and bool(parts[1])
        and parts[2].endswith(".so")
    ):
        return parts[1]
    return "unknown"


@dataclass(frozen=True)
class NativeArchiveEntry:
    """Retained metadata from one validated physical Central Directory entry."""

    logical_path: str
    filename: str
    abi: str
    compressed_size: int
    uncompressed_size: int
    identity: NativeArchiveIdentity

    def __post_init__(self) -> None:
        if not isinstance(self.identity, NativeArchiveIdentity):
            raise ValueError("identity must be a NativeArchiveIdentity.")
        _validate_logical_archive_path(self.logical_path)
        _validate_zip_integer(
            "compressed_size",
            self.compressed_size,
            _ZIP_UINT64_MAX,
        )
        _validate_zip_integer(
            "uncompressed_size",
            self.uncompressed_size,
            _ZIP_UINT64_MAX,
        )
        if self.identity.logical_path != self.logical_path:
            raise ValueError("identity logical_path must match the archive entry.")
        if self.identity.compressed_size != self.compressed_size:
            raise ValueError("identity compressed_size must match the archive entry.")
        if self.identity.uncompressed_size != self.uncompressed_size:
            raise ValueError("identity uncompressed_size must match the archive entry.")


@dataclass(frozen=True)
class NativeArchiveInventory:
    """Bounded authoritative summary of every safe Native archive entry."""

    total_native_count: int = 0
    total_declared_native_bytes: int = 0
    retained_entries: tuple[NativeArchiveEntry, ...] = ()
    entry_limit_exceeded: bool = False
    byte_limit_exceeded: bool = False

    @property
    def complete(self) -> bool:
        return not self.entry_limit_exceeded and not self.byte_limit_exceeded


EMPTY_NATIVE_ARCHIVE_INVENTORY = NativeArchiveInventory()


class FlutterPackagingState(str, Enum):
    """Conservative state of Flutter native-library packaging signals."""

    ABSENT = "absent"
    DETECTED = "detected"
    PARTIAL = "partial"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FlutterAbiPackaging:
    """Exact standard Flutter native-library presence for one ABI."""

    abi: str
    has_libflutter: bool
    has_libapp: bool

    @property
    def has_complete_pair(self) -> bool:
        return self.has_libflutter and self.has_libapp


@dataclass(frozen=True)
class FlutterPackagingMetadata:
    """Path-free Flutter packaging observations from authoritative inventory."""

    state: FlutterPackagingState
    reason_code: str
    abis: tuple[FlutterAbiPackaging, ...]


class ElfParseStatus(str, Enum):
    """Internal outcome of parsing one untrusted ELF file."""

    PARSED = "parsed"
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    OVERSIZED = "oversized"
    BUDGET_EXCEEDED = "budget-exceeded"
    IO_ERROR = "io-error"


class ElfEndianness(str, Enum):
    """Byte order declared by ``EI_DATA``."""

    LITTLE = "little"
    BIG = "big"


class ElfSymbolStatus(str, Enum):
    """Internal availability of the bounded dynamic-symbol subfeature."""

    ABSENT = "absent"
    PARSED = "parsed"
    UNSUPPORTED = "unsupported"


class ElfBuildIdStatus(str, Enum):
    """Internal availability of bounded GNU Build ID metadata."""

    ABSENT = "absent"
    PARSED = "parsed"
    UNSUPPORTED = "unsupported"


class ElfFeatureState(str, Enum):
    """Evidence state for one narrowly named ELF feature."""

    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True)
class ElfHardeningObservation:
    """Path-free state and canonical reason for one ELF feature."""

    state: ElfFeatureState
    reason_code: str


@dataclass(frozen=True)
class ElfHardeningMetadata:
    """Independent conservative observations from trusted ELF metadata."""

    non_executable_stack: ElfHardeningObservation
    gnu_relro: ElfHardeningObservation
    bind_now: ElfHardeningObservation
    full_relro: ElfHardeningObservation
    pie: ElfHardeningObservation
    text_relocations: ElfHardeningObservation


@dataclass(frozen=True)
class ElfParserPolicy:
    """Independent resource limits for structural ELF parsing."""

    max_file_size: int = 128 * MIB
    max_single_read: int = 1 * MIB
    max_total_read_bytes: int = 64 * MIB
    max_program_headers: int = 256
    max_section_headers: int = 4096
    max_dynamic_entries: int = 4096
    max_dynamic_string_table_size: int = 16 * MIB
    max_dynamic_string_length: int = 4096
    max_needed_libraries: int = 512
    max_dynamic_symbols: int = 32768
    max_hash_buckets: int = 32768
    max_gnu_hash_bloom_words: int = 8192
    max_symbol_name_length: int = 4096
    max_total_symbol_name_bytes: int = 16 * MIB
    max_note_records: int = 4096
    max_build_id_bytes: int = 128

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{field_name} must be a positive integer.")
        if self.max_single_read > self.max_total_read_bytes:
            raise ValueError("max_single_read cannot exceed max_total_read_bytes.")


DEFAULT_ELF_PARSER_POLICY = ElfParserPolicy()


@dataclass(frozen=True)
class ElfHeader:
    """Standard ELF identification and file-header fields."""

    class_bits: int
    endianness: ElfEndianness
    os_abi: int
    abi_version: int
    e_type: int
    e_machine: int
    e_version: int
    e_entry: int
    e_phoff: int
    e_shoff: int
    e_flags: int
    e_ehsize: int
    e_phentsize: int
    e_phnum: int
    e_shentsize: int
    e_shnum: int
    e_shstrndx: int


@dataclass(frozen=True)
class ElfProgramHeader:
    """Raw structural fields from one program-header entry."""

    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int


@dataclass(frozen=True)
class ElfSectionHeader:
    """Raw structural fields from one section-header entry."""

    sh_name: int
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


@dataclass(frozen=True)
class ElfDynamicEntry:
    """One bounded non-terminator entry from PT_DYNAMIC."""

    tag: int
    value: int


@dataclass(frozen=True)
class ElfDynamicSymbol:
    """One bounded raw dynamic symbol with its resolved name."""

    index: int
    name_offset: int
    name: str
    value: int
    size: int
    info: int
    other: int
    section_index: int


@dataclass(frozen=True)
class ElfDynamicSymbolMetadata:
    """Internal dynamic-symbol coverage and conservative classifications."""

    status: ElfSymbolStatus
    reason_code: str
    count_source: str | None
    symbols: tuple[ElfDynamicSymbol, ...] = ()
    imports: tuple[str, ...] = ()
    exports: tuple[str, ...] = ()


ABSENT_ELF_DYNAMIC_SYMBOL_METADATA = ElfDynamicSymbolMetadata(
    status=ElfSymbolStatus.ABSENT,
    reason_code="elf-symbols-absent",
    count_source=None,
)


@dataclass(frozen=True)
class ElfBuildIdMetadata:
    """Internal GNU Build ID coverage without raw note bytes or paths."""

    status: ElfBuildIdStatus
    reason_code: str
    value: str | None


ABSENT_ELF_BUILD_ID_METADATA = ElfBuildIdMetadata(
    status=ElfBuildIdStatus.ABSENT,
    reason_code="elf-build-id-absent",
    value=None,
)


@dataclass(frozen=True)
class ElfDynamicMetadata:
    """Resolved dynamic-link metadata without raw bytes or physical paths."""

    entries: tuple[ElfDynamicEntry, ...]
    needed_libraries: tuple[str, ...]
    soname: str | None
    string_table_vaddr: int | None
    string_table_size: int | None
    symbol_metadata: ElfDynamicSymbolMetadata = ABSENT_ELF_DYNAMIC_SYMBOL_METADATA


@dataclass(frozen=True)
class ElfParseResult:
    """Path-free deterministic result for one structural ELF parse."""

    status: ElfParseStatus
    reason_code: str
    file_size: int
    bytes_read: int
    header: ElfHeader | None = None
    program_headers: tuple[ElfProgramHeader, ...] = ()
    section_headers: tuple[ElfSectionHeader, ...] = ()
    dynamic: ElfDynamicMetadata | None = None
    build_id_metadata: ElfBuildIdMetadata = ABSENT_ELF_BUILD_ID_METADATA


NATIVE_INTEGRATION_REASON_CODES = frozenset((
    "native-elf-result-limit",
    "native-elf-read-budget",
))


@dataclass(frozen=True)
class NativeBinaryAnalysis:
    """Path-free result for one reconciled extracted Native candidate."""

    logical_path: str
    abi: str
    parse_result: ElfParseResult | None
    hardening: ElfHardeningMetadata | None
    integration_reason_code: str | None

    def __post_init__(self) -> None:
        if self.parse_result is None:
            if self.hardening is not None:
                raise ValueError("An uninvoked parser cannot have hardening metadata.")
            if self.integration_reason_code not in NATIVE_INTEGRATION_REASON_CODES:
                raise ValueError("An uninvoked parser requires an approved integration reason.")
            return

        if not isinstance(self.parse_result, ElfParseResult):
            raise TypeError("parse_result must be an ElfParseResult or None.")
        if self.integration_reason_code is not None:
            raise ValueError("An invoked parser cannot have an integration reason.")
        if self.parse_result.status is ElfParseStatus.PARSED:
            if self.hardening is None:
                raise ValueError("A parsed ELF result requires hardening metadata.")
        elif self.hardening is not None:
            raise ValueError("A non-parsed ELF result cannot have hardening metadata.")


@dataclass(frozen=True)
class NativeScanAnalysis:
    """Path-free bounded internal Native analysis for one APK scan."""

    binaries: tuple[NativeBinaryAnalysis, ...]
    flutter_packaging: FlutterPackagingMetadata
    total_elf_bytes_read: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.total_elf_bytes_read, bool)
            or not isinstance(self.total_elf_bytes_read, int)
            or self.total_elf_bytes_read < 0
        ):
            raise ValueError("total_elf_bytes_read must be a non-negative integer.")


@dataclass(frozen=True)
class AuthoritativeNativeBinaryAnalysis:
    """Outcome for one exact retained ZIP entry, without workspace state."""

    entry: NativeArchiveEntry
    parse_result: ElfParseResult | None = None
    hardening: ElfHardeningMetadata | None = None
    reason_code: str | None = None


@dataclass(frozen=True)
class AuthoritativeNativeScanAnalysis:
    """Internal results in physical ZIP order, including skips and failures."""

    binaries: tuple[AuthoritativeNativeBinaryAnalysis, ...]
    flutter_packaging: FlutterPackagingMetadata
    total_elf_bytes_read: int
    flutter_evidence: FlutterEvidenceBatch | None = field(default=None, repr=False)
    flutter_engine_identity: FlutterEngineIdentityBatch | None = field(default=None, repr=False)
    flutter_aot: DartAotProbeBatch | None = field(default=None, repr=False)
    flutter_semantic: SemanticAnalysis | None = field(default=None, repr=False)
