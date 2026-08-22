from __future__ import annotations

import copy
import dataclasses
import inspect
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ramo.native.hardening as hardening_module
import ramo.orchestration as orchestration_module
import ramo.reporting.html_helpers as html_helpers_module
import ramo.reporting.html_reporter as html_reporter_module
import ramo.reporting.json_reporter as json_reporter_module
import ramo.scanner as scanner_module
from ramo.core.check_results import CHECK_SOURCE_IDS
from ramo.models import CheckResult, ReportModel, RuleNote
from ramo.native.elf import parse_elf
from ramo.native.hardening import (
    DF_1_NOW,
    DF_BIND_NOW,
    DF_TEXTREL,
    DT_BIND_NOW,
    DT_FLAGS,
    DT_FLAGS_1,
    DT_TEXTREL,
    ET_DYN,
    ET_EXEC,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_INTERP,
    evaluate_elf_hardening,
)
from ramo.native.models import (
    ABSENT_ELF_BUILD_ID_METADATA,
    ABSENT_ELF_DYNAMIC_SYMBOL_METADATA,
    ElfBuildIdMetadata,
    ElfBuildIdStatus,
    ElfDynamicEntry,
    ElfDynamicMetadata,
    ElfDynamicSymbol,
    ElfDynamicSymbolMetadata,
    ElfEndianness,
    ElfFeatureState,
    ElfHardeningMetadata,
    ElfHardeningObservation,
    ElfHeader,
    ElfParseResult,
    ElfParseStatus,
    ElfProgramHeader,
    ElfSymbolStatus,
)
from ramo.rules.registry import RULES_BY_ID
from ramo.tests.test_elf_parser_6b2 import build_elf, pack_program_header


PT_DYNAMIC = 2
DT_NULL = 0
DYNAMIC_OFFSET = 0x300


def elf_header(e_type: int = ET_EXEC) -> ElfHeader:
    return ElfHeader(
        class_bits=64,
        endianness=ElfEndianness.LITTLE,
        os_abi=0,
        abi_version=0,
        e_type=e_type,
        e_machine=62,
        e_version=1,
        e_entry=0,
        e_phoff=0,
        e_shoff=0,
        e_flags=0,
        e_ehsize=64,
        e_phentsize=56,
        e_phnum=0,
        e_shentsize=0,
        e_shnum=0,
        e_shstrndx=0,
    )


def program_header(
    p_type: int,
    *,
    p_flags: int = 0,
    p_offset: int = 0,
    p_filesz: int = 0,
) -> ElfProgramHeader:
    return ElfProgramHeader(
        p_type=p_type,
        p_flags=p_flags,
        p_offset=p_offset,
        p_vaddr=0,
        p_paddr=0,
        p_filesz=p_filesz,
        p_memsz=p_filesz,
        p_align=1,
    )


def dynamic_metadata(
    *entries: tuple[int, int],
    symbol_metadata: ElfDynamicSymbolMetadata = ABSENT_ELF_DYNAMIC_SYMBOL_METADATA,
) -> ElfDynamicMetadata:
    return ElfDynamicMetadata(
        entries=tuple(ElfDynamicEntry(tag, value) for tag, value in entries),
        needed_libraries=(),
        soname=None,
        string_table_vaddr=None,
        string_table_size=None,
        symbol_metadata=symbol_metadata,
    )


def parsed_result(
    *,
    e_type: int = ET_EXEC,
    program_headers: tuple[ElfProgramHeader, ...] = (),
    dynamic: ElfDynamicMetadata | None = None,
    build_id_metadata: ElfBuildIdMetadata = ABSENT_ELF_BUILD_ID_METADATA,
) -> ElfParseResult:
    return ElfParseResult(
        status=ElfParseStatus.PARSED,
        reason_code="elf-parsed",
        file_size=0,
        bytes_read=0,
        header=elf_header(e_type),
        program_headers=program_headers,
        dynamic=dynamic,
        build_id_metadata=build_id_metadata,
    )


def observations(
    metadata: ElfHardeningMetadata,
) -> tuple[ElfHardeningObservation, ...]:
    return tuple(
        getattr(metadata, field.name)
        for field in dataclasses.fields(ElfHardeningMetadata)
    )


def pack_dynamic(tag: int, value: int) -> bytes:
    return struct.pack("<qQ", tag, value)


def synthetic_elf(
    *,
    e_type: int = ET_EXEC,
    stack_flags: int = 0,
    include_relro: bool = False,
    include_interp: bool = False,
    dynamic_entries: tuple[tuple[int, int], ...] | None = None,
) -> bytes:
    segments = [{"p_type": PT_GNU_STACK, "p_flags": stack_flags}]
    if include_relro:
        segments.append({"p_type": PT_GNU_RELRO, "p_flags": 4})
    if include_interp:
        segments.append({"p_type": PT_INTERP, "p_flags": 4})
    dynamic_blob = b""
    if dynamic_entries is not None:
        dynamic_blob = b"".join(
            pack_dynamic(tag, value)
            for tag, value in (*dynamic_entries, (DT_NULL, 0))
        )
        segments.append({
            "p_type": PT_DYNAMIC,
            "p_flags": 6,
            "p_offset": DYNAMIC_OFFSET,
            "p_filesz": len(dynamic_blob),
            "p_memsz": len(dynamic_blob),
            "p_align": 8,
        })
    headers = tuple(
        pack_program_header(64, "little", **segment)
        for segment in segments
    )
    data = bytearray(build_elf(
        header_overrides={"e_type": e_type},
        program_headers=headers,
    ))
    if dynamic_blob:
        data.extend(b"\x00" * (DYNAMIC_OFFSET + len(dynamic_blob) - len(data)))
        data[DYNAMIC_OFFSET:DYNAMIC_OFFSET + len(dynamic_blob)] = dynamic_blob
    return bytes(data)


class HardeningModelPurityTests(unittest.TestCase):
    def test_01_feature_state_members_are_exact(self) -> None:
        self.assertEqual(
            [(item.name, item.value) for item in ElfFeatureState],
            [
                ("PRESENT", "present"),
                ("ABSENT", "absent"),
                ("UNKNOWN", "unknown"),
                ("NOT_APPLICABLE", "not-applicable"),
            ],
        )

    def test_02_observation_is_frozen(self) -> None:
        observation = ElfHardeningObservation(ElfFeatureState.PRESENT, "reason")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            observation.state = ElfFeatureState.ABSENT  # type: ignore[misc]

    def test_03_metadata_is_frozen(self) -> None:
        metadata = evaluate_elf_hardening(parsed_result())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            metadata.pie = metadata.gnu_relro  # type: ignore[misc]

    def test_04_metadata_fields_are_exact(self) -> None:
        self.assertEqual(
            [field.name for field in dataclasses.fields(ElfHardeningMetadata)],
            [
                "non_executable_stack",
                "gnu_relro",
                "bind_now",
                "full_relro",
                "pie",
                "text_relocations",
            ],
        )

    def test_05_evaluator_does_not_mutate_parse_result(self) -> None:
        parse_result = parsed_result(
            program_headers=(program_header(PT_GNU_STACK),),
            dynamic=dynamic_metadata((DT_BIND_NOW, 0)),
        )
        original = copy.deepcopy(parse_result)
        evaluate_elf_hardening(parse_result)
        self.assertEqual(parse_result, original)

    def test_06_evaluator_performs_no_filesystem_read(self) -> None:
        with patch("builtins.open", side_effect=AssertionError("unexpected I/O")):
            evaluate_elf_hardening(parsed_result())

    def test_07_evaluator_accepts_only_parse_result(self) -> None:
        signature = inspect.signature(evaluate_elf_hardening)
        self.assertEqual(list(signature.parameters), ["parse_result"])
        self.assertNotIn("path", str(signature))

    def test_08_non_parsed_results_are_all_unknown(self) -> None:
        for status in ElfParseStatus:
            if status is ElfParseStatus.PARSED:
                continue
            with self.subTest(status=status):
                metadata = evaluate_elf_hardening(ElfParseResult(
                    status=status,
                    reason_code="failed",
                    file_size=0,
                    bytes_read=0,
                ))
                self.assertTrue(all(
                    observation.state is ElfFeatureState.UNKNOWN
                    for observation in observations(metadata)
                ))

    def test_09_failed_result_does_not_leak_path_or_content(self) -> None:
        metadata = evaluate_elf_hardening(ElfParseResult(
            status=ElfParseStatus.MALFORMED,
            reason_code=r"C:\Users\private\secret.so token=SensitiveValue",
            file_size=999,
            bytes_read=17,
            program_headers=(program_header(PT_GNU_STACK, p_flags=PF_X),),
        ))
        reasons = {item.reason_code for item in observations(metadata)}
        self.assertEqual(reasons, {"hardening-elf-not-parsed"})


class NxTests(unittest.TestCase):
    def nx(self, *headers: ElfProgramHeader) -> ElfHardeningObservation:
        return evaluate_elf_hardening(
            parsed_result(program_headers=tuple(headers)),
        ).non_executable_stack

    def test_10_non_executable_gnu_stack_is_present(self) -> None:
        self.assertEqual(
            self.nx(program_header(PT_GNU_STACK)),
            ElfHardeningObservation(ElfFeatureState.PRESENT, "hardening-nx-enabled"),
        )

    def test_11_executable_gnu_stack_is_absent(self) -> None:
        self.assertEqual(
            self.nx(program_header(PT_GNU_STACK, p_flags=PF_X)),
            ElfHardeningObservation(ElfFeatureState.ABSENT, "hardening-nx-disabled"),
        )

    def test_12_missing_gnu_stack_is_unknown(self) -> None:
        self.assertEqual(
            self.nx(),
            ElfHardeningObservation(
                ElfFeatureState.UNKNOWN,
                "hardening-nx-gnu-stack-missing",
            ),
        )

    def test_13_duplicate_non_executable_stacks_agree(self) -> None:
        self.assertIs(
            self.nx(program_header(PT_GNU_STACK), program_header(PT_GNU_STACK)).state,
            ElfFeatureState.PRESENT,
        )

    def test_14_duplicate_executable_stacks_agree(self) -> None:
        stack = program_header(PT_GNU_STACK, p_flags=PF_X)
        self.assertIs(self.nx(stack, stack).state, ElfFeatureState.ABSENT)

    def test_15_conflicting_stacks_are_unknown(self) -> None:
        self.assertEqual(
            self.nx(
                program_header(PT_GNU_STACK),
                program_header(PT_GNU_STACK, p_flags=PF_X),
            ),
            ElfHardeningObservation(
                ElfFeatureState.UNKNOWN,
                "hardening-nx-gnu-stack-conflict",
            ),
        )

    def test_16_stack_order_does_not_change_result(self) -> None:
        first = program_header(PT_GNU_STACK)
        second = program_header(PT_GNU_STACK, p_flags=PF_X)
        self.assertEqual(self.nx(first, second), self.nx(second, first))

    def test_17_unrelated_flags_do_not_affect_nx(self) -> None:
        unrelated = program_header(1, p_flags=PF_X)
        self.assertIs(
            self.nx(unrelated, program_header(PT_GNU_STACK, p_flags=6)).state,
            ElfFeatureState.PRESENT,
        )


class GnuRelroTests(unittest.TestCase):
    def relro(self, *headers: ElfProgramHeader) -> ElfHardeningObservation:
        return evaluate_elf_hardening(
            parsed_result(program_headers=tuple(headers)),
        ).gnu_relro

    def test_18_no_gnu_relro_is_absent(self) -> None:
        self.assertEqual(
            self.relro(),
            ElfHardeningObservation(
                ElfFeatureState.ABSENT,
                "hardening-gnu-relro-absent",
            ),
        )

    def test_19_one_gnu_relro_is_present(self) -> None:
        self.assertIs(
            self.relro(program_header(PT_GNU_RELRO)).state,
            ElfFeatureState.PRESENT,
        )

    def test_20_multiple_gnu_relro_segments_are_present(self) -> None:
        relro = program_header(PT_GNU_RELRO)
        self.assertIs(self.relro(relro, relro).state, ElfFeatureState.PRESENT)

    def test_21_gnu_relro_does_not_inspect_payload(self) -> None:
        relro = program_header(
            PT_GNU_RELRO,
            p_offset=2**63,
            p_filesz=2**31,
        )
        with patch("builtins.open", side_effect=AssertionError("unexpected I/O")):
            self.assertIs(self.relro(relro).state, ElfFeatureState.PRESENT)


class BindNowTests(unittest.TestCase):
    def bind(self, dynamic: ElfDynamicMetadata | None) -> ElfHardeningObservation:
        return evaluate_elf_hardening(parsed_result(dynamic=dynamic)).bind_now

    def test_22_no_dynamic_is_not_applicable(self) -> None:
        self.assertEqual(
            self.bind(None),
            ElfHardeningObservation(
                ElfFeatureState.NOT_APPLICABLE,
                "hardening-bind-now-no-dynamic",
            ),
        )

    def test_23_no_now_signal_is_absent(self) -> None:
        self.assertIs(self.bind(dynamic_metadata()).state, ElfFeatureState.ABSENT)

    def test_24_bind_now_tag_is_present(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_BIND_NOW, 1))).state,
            ElfFeatureState.PRESENT,
        )

    def test_25_bind_now_zero_value_is_present(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_BIND_NOW, 0))).state,
            ElfFeatureState.PRESENT,
        )

    def test_26_dt_flags_bind_now_is_present(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_FLAGS, DF_BIND_NOW))).state,
            ElfFeatureState.PRESENT,
        )

    def test_27_dt_flags_without_bind_now_is_absent(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_FLAGS, DF_TEXTREL))).state,
            ElfFeatureState.ABSENT,
        )

    def test_28_dt_flags_1_now_is_present(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_FLAGS_1, DF_1_NOW))).state,
            ElfFeatureState.PRESENT,
        )

    def test_29_dt_flags_1_without_now_is_absent(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((DT_FLAGS_1, 0x2))).state,
            ElfFeatureState.ABSENT,
        )

    def test_30_multiple_positive_sources_remain_present(self) -> None:
        metadata = dynamic_metadata(
            (DT_BIND_NOW, 0),
            (DT_FLAGS, DF_BIND_NOW),
            (DT_FLAGS_1, DF_1_NOW),
        )
        self.assertIs(self.bind(metadata).state, ElfFeatureState.PRESENT)

    def test_31_unrelated_dynamic_flags_do_not_enable_bind_now(self) -> None:
        metadata = dynamic_metadata(
            (DT_FLAGS, DF_TEXTREL),
            (DT_FLAGS_1, 0x40000000),
        )
        self.assertIs(self.bind(metadata).state, ElfFeatureState.ABSENT)

    def test_32_unknown_dynamic_tags_do_not_enable_bind_now(self) -> None:
        self.assertIs(
            self.bind(dynamic_metadata((0x12345678, 0xFFFFFFFF))).state,
            ElfFeatureState.ABSENT,
        )


class FullRelroTests(unittest.TestCase):
    def full(
        self,
        *,
        relro: bool,
        dynamic: ElfDynamicMetadata | None,
    ) -> ElfHardeningObservation:
        headers = (program_header(PT_GNU_RELRO),) if relro else ()
        return evaluate_elf_hardening(parsed_result(
            program_headers=headers,
            dynamic=dynamic,
        )).full_relro

    def test_33_no_gnu_relro_is_full_relro_absent(self) -> None:
        self.assertEqual(
            self.full(relro=False, dynamic=dynamic_metadata((DT_BIND_NOW, 0))),
            ElfHardeningObservation(
                ElfFeatureState.ABSENT,
                "hardening-full-relro-no-gnu-relro",
            ),
        )

    def test_34_gnu_relro_and_bind_now_is_present(self) -> None:
        self.assertEqual(
            self.full(relro=True, dynamic=dynamic_metadata((DT_BIND_NOW, 0))),
            ElfHardeningObservation(
                ElfFeatureState.PRESENT,
                "hardening-full-relro-enabled",
            ),
        )

    def test_35_gnu_relro_without_now_is_absent(self) -> None:
        self.assertEqual(
            self.full(relro=True, dynamic=dynamic_metadata()),
            ElfHardeningObservation(
                ElfFeatureState.ABSENT,
                "hardening-full-relro-bind-now-missing",
            ),
        )

    def test_36_gnu_relro_without_dynamic_is_not_applicable(self) -> None:
        self.assertEqual(
            self.full(relro=True, dynamic=None),
            ElfHardeningObservation(
                ElfFeatureState.NOT_APPLICABLE,
                "hardening-full-relro-no-dynamic",
            ),
        )

    def test_37_unrelated_dynamic_tags_do_not_create_full_relro(self) -> None:
        self.assertIs(
            self.full(relro=True, dynamic=dynamic_metadata((99, 1))).state,
            ElfFeatureState.ABSENT,
        )


class PieTests(unittest.TestCase):
    def pie(
        self,
        e_type: int,
        *headers: ElfProgramHeader,
    ) -> ElfHardeningObservation:
        return evaluate_elf_hardening(parsed_result(
            e_type=e_type,
            program_headers=tuple(headers),
        )).pie

    def test_38_et_exec_is_pie_absent(self) -> None:
        self.assertEqual(
            self.pie(ET_EXEC),
            ElfHardeningObservation(ElfFeatureState.ABSENT, "hardening-pie-et-exec"),
        )

    def test_39_et_dyn_with_interp_is_pie_present(self) -> None:
        self.assertEqual(
            self.pie(ET_DYN, program_header(PT_INTERP)),
            ElfHardeningObservation(
                ElfFeatureState.PRESENT,
                "hardening-pie-et-dyn-interp",
            ),
        )

    def test_40_et_dyn_without_interp_is_unknown(self) -> None:
        self.assertEqual(
            self.pie(ET_DYN),
            ElfHardeningObservation(
                ElfFeatureState.UNKNOWN,
                "hardening-pie-et-dyn-no-interp",
            ),
        )

    def test_41_et_dyn_without_interp_is_not_present(self) -> None:
        self.assertIsNot(self.pie(ET_DYN).state, ElfFeatureState.PRESENT)

    def test_42_et_dyn_without_interp_is_not_not_applicable(self) -> None:
        self.assertIsNot(self.pie(ET_DYN).state, ElfFeatureState.NOT_APPLICABLE)

    def test_43_other_object_type_is_not_applicable(self) -> None:
        self.assertEqual(
            self.pie(1),
            ElfHardeningObservation(
                ElfFeatureState.NOT_APPLICABLE,
                "hardening-pie-object-type-not-applicable",
            ),
        )

    def test_44_interp_order_does_not_change_pie(self) -> None:
        interp = program_header(PT_INTERP)
        other = program_header(1)
        self.assertEqual(
            self.pie(ET_DYN, interp, other),
            self.pie(ET_DYN, other, interp),
        )

    def test_45_interp_payload_is_not_read(self) -> None:
        interp = program_header(PT_INTERP, p_offset=2**63, p_filesz=2**31)
        with patch("builtins.open", side_effect=AssertionError("unexpected I/O")):
            self.assertIs(self.pie(ET_DYN, interp).state, ElfFeatureState.PRESENT)


class TextRelocationTests(unittest.TestCase):
    def textrel(self, dynamic: ElfDynamicMetadata | None) -> ElfHardeningObservation:
        return evaluate_elf_hardening(
            parsed_result(dynamic=dynamic),
        ).text_relocations

    def test_46_no_dynamic_is_not_applicable(self) -> None:
        self.assertEqual(
            self.textrel(None),
            ElfHardeningObservation(
                ElfFeatureState.NOT_APPLICABLE,
                "hardening-textrel-no-dynamic",
            ),
        )

    def test_47_no_textrel_signal_is_absent(self) -> None:
        self.assertEqual(
            self.textrel(dynamic_metadata()),
            ElfHardeningObservation(
                ElfFeatureState.ABSENT,
                "hardening-textrel-absent",
            ),
        )

    def test_48_dt_textrel_is_present(self) -> None:
        self.assertIs(
            self.textrel(dynamic_metadata((DT_TEXTREL, 1))).state,
            ElfFeatureState.PRESENT,
        )

    def test_49_dt_textrel_zero_value_is_present(self) -> None:
        self.assertIs(
            self.textrel(dynamic_metadata((DT_TEXTREL, 0))).state,
            ElfFeatureState.PRESENT,
        )

    def test_50_dt_flags_textrel_is_present(self) -> None:
        self.assertIs(
            self.textrel(dynamic_metadata((DT_FLAGS, DF_TEXTREL))).state,
            ElfFeatureState.PRESENT,
        )

    def test_51_dt_flags_without_textrel_is_absent(self) -> None:
        self.assertIs(
            self.textrel(dynamic_metadata((DT_FLAGS, DF_BIND_NOW))).state,
            ElfFeatureState.ABSENT,
        )

    def test_52_dt_flags_1_does_not_imply_textrel(self) -> None:
        self.assertIs(
            self.textrel(dynamic_metadata((DT_FLAGS_1, DF_1_NOW))).state,
            ElfFeatureState.ABSENT,
        )

    def test_53_symbol_names_do_not_imply_textrel(self) -> None:
        symbol = ElfDynamicSymbol(0, 0, "DT_TEXTREL", 0, 0, 0, 0, 0)
        symbols = ElfDynamicSymbolMetadata(
            status=ElfSymbolStatus.PARSED,
            reason_code="elf-symbols-parsed",
            count_source="sysv-hash",
            symbols=(symbol,),
            imports=("textrel",),
            exports=("DF_TEXTREL",),
        )
        self.assertIs(
            self.textrel(dynamic_metadata(symbol_metadata=symbols)).state,
            ElfFeatureState.ABSENT,
        )


class FeatureIndependenceTests(unittest.TestCase):
    def unsupported_symbols(self) -> ElfDynamicSymbolMetadata:
        return ElfDynamicSymbolMetadata(
            status=ElfSymbolStatus.UNSUPPORTED,
            reason_code="elf-symbol-count-oracle-unavailable",
            count_source=None,
        )

    def test_54_unsupported_symbols_do_not_degrade_nx(self) -> None:
        metadata = evaluate_elf_hardening(parsed_result(
            program_headers=(program_header(PT_GNU_STACK),),
            dynamic=dynamic_metadata(symbol_metadata=self.unsupported_symbols()),
        ))
        self.assertIs(metadata.non_executable_stack.state, ElfFeatureState.PRESENT)

    def test_55_unsupported_symbols_do_not_degrade_bind_now(self) -> None:
        metadata = evaluate_elf_hardening(parsed_result(dynamic=dynamic_metadata(
            (DT_BIND_NOW, 0),
            symbol_metadata=self.unsupported_symbols(),
        )))
        self.assertIs(metadata.bind_now.state, ElfFeatureState.PRESENT)

    def test_56_unsupported_build_id_does_not_degrade_hardening(self) -> None:
        build_id = ElfBuildIdMetadata(
            ElfBuildIdStatus.UNSUPPORTED,
            "elf-build-id-size-limit",
            None,
        )
        metadata = evaluate_elf_hardening(parsed_result(
            program_headers=(program_header(PT_GNU_STACK),),
            build_id_metadata=build_id,
        ))
        self.assertIs(metadata.non_executable_stack.state, ElfFeatureState.PRESENT)

    def test_57_build_id_conflict_does_not_change_hardening(self) -> None:
        conflict = ElfBuildIdMetadata(
            ElfBuildIdStatus.UNSUPPORTED,
            "elf-build-id-conflict",
            None,
        )
        baseline = evaluate_elf_hardening(parsed_result())
        actual = evaluate_elf_hardening(parsed_result(build_id_metadata=conflict))
        self.assertEqual(actual, baseline)

    def test_58_one_absent_observation_does_not_alter_another(self) -> None:
        metadata = evaluate_elf_hardening(parsed_result(
            e_type=ET_EXEC,
            program_headers=(program_header(PT_GNU_STACK),),
        ))
        self.assertIs(metadata.pie.state, ElfFeatureState.ABSENT)
        self.assertIs(metadata.non_executable_stack.state, ElfFeatureState.PRESENT)

    def test_59_repeated_evaluation_is_deterministic(self) -> None:
        result = parsed_result(
            e_type=ET_DYN,
            program_headers=(
                program_header(PT_GNU_STACK),
                program_header(PT_GNU_RELRO),
                program_header(PT_INTERP),
            ),
            dynamic=dynamic_metadata((DT_BIND_NOW, 0)),
        )
        self.assertEqual(
            evaluate_elf_hardening(result),
            evaluate_elf_hardening(result),
        )

    def test_60_program_header_order_does_not_change_metadata(self) -> None:
        headers = (
            program_header(PT_GNU_STACK),
            program_header(PT_GNU_RELRO),
            program_header(PT_INTERP),
            program_header(1, p_flags=PF_X),
        )
        first = parsed_result(
            e_type=ET_DYN,
            program_headers=headers,
            dynamic=dynamic_metadata((DT_BIND_NOW, 0)),
        )
        second = dataclasses.replace(first, program_headers=tuple(reversed(headers)))
        self.assertEqual(
            evaluate_elf_hardening(first),
            evaluate_elf_hardening(second),
        )


class SyntheticElfEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def parse(self, blob: bytes, name: str = "synthetic.so") -> ElfParseResult:
        path = self.root / name
        path.write_bytes(blob)
        return parse_elf(path)

    def test_61_full_hardening_synthetic_elf(self) -> None:
        result = self.parse(synthetic_elf(
            e_type=ET_DYN,
            include_relro=True,
            include_interp=True,
            dynamic_entries=((DT_BIND_NOW, 0),),
        ))
        self.assertIs(result.status, ElfParseStatus.PARSED)
        metadata = evaluate_elf_hardening(result)
        self.assertEqual(
            tuple(item.state for item in observations(metadata)),
            (
                ElfFeatureState.PRESENT,
                ElfFeatureState.PRESENT,
                ElfFeatureState.PRESENT,
                ElfFeatureState.PRESENT,
                ElfFeatureState.PRESENT,
                ElfFeatureState.ABSENT,
            ),
        )

    def test_62_executable_stack_does_not_corrupt_parser(self) -> None:
        result = self.parse(synthetic_elf(stack_flags=PF_X))
        self.assertIs(result.status, ElfParseStatus.PARSED)
        self.assertIs(
            evaluate_elf_hardening(result).non_executable_stack.state,
            ElfFeatureState.ABSENT,
        )

    def test_63_synthetic_dt_textrel_is_present(self) -> None:
        result = self.parse(synthetic_elf(dynamic_entries=((DT_TEXTREL, 0),)))
        self.assertIs(result.status, ElfParseStatus.PARSED)
        self.assertIs(
            evaluate_elf_hardening(result).text_relocations.state,
            ElfFeatureState.PRESENT,
        )

    def test_64_parser_failure_does_not_poison_later_evaluation(self) -> None:
        failed = self.parse(b"not an ELF", "failed.so")
        valid = self.parse(synthetic_elf(), "valid.so")
        self.assertTrue(all(
            item.state is ElfFeatureState.UNKNOWN
            for item in observations(evaluate_elf_hardening(failed))
        ))
        self.assertIs(valid.status, ElfParseStatus.PARSED)
        self.assertIs(
            evaluate_elf_hardening(valid).non_executable_stack.state,
            ElfFeatureState.PRESENT,
        )


class DeferredScopeRegressionTests(unittest.TestCase):
    def test_65_public_report_has_no_hardening_field(self) -> None:
        fields = {field.name for field in dataclasses.fields(ReportModel)}
        self.assertNotIn("hardening", fields)

    def test_66_no_hardening_source_result_exists(self) -> None:
        self.assertNotIn("hardening", CHECK_SOURCE_IDS)
        self.assertFalse(any("hardening" in source_id for source_id in CHECK_SOURCE_IDS))

    def test_67_no_hardening_finding_or_rule_id_exists(self) -> None:
        self.assertFalse(any("HARDEN" in rule_id for rule_id in RULES_BY_ID))

    def test_68_evaluator_has_no_check_result_dependency(self) -> None:
        self.assertNotIn("CheckResult", vars(hardening_module))
        self.assertNotIsInstance(evaluate_elf_hardening(parsed_result()), CheckResult)

    def test_69_evaluator_has_no_rule_note_dependency(self) -> None:
        self.assertNotIn("RuleNote", vars(hardening_module))
        self.assertNotIsInstance(evaluate_elf_hardening(parsed_result()), RuleNote)

    def test_70_reporters_do_not_render_hardening(self) -> None:
        for module in (
            html_helpers_module,
            html_reporter_module,
            json_reporter_module,
        ):
            with self.subTest(module=module.__name__):
                self.assertNotIn("hardening", inspect.getsource(module).lower())

    def test_71_production_native_binary_behavior_is_unchanged(self) -> None:
        source = inspect.getsource(orchestration_module.record_file_source_health)
        self.assertIn("native-structured-analysis-unsupported", source)
        self.assertIn("Structured Native binary analysis is not implemented", source)
        self.assertNotIn("evaluate_elf_hardening", source)

    def test_72_no_scanner_or_orchestration_integration_exists(self) -> None:
        self.assertNotIn("evaluate_elf_hardening", inspect.getsource(scanner_module))
        self.assertNotIn("evaluate_elf_hardening", inspect.getsource(orchestration_module))


if __name__ == "__main__":
    unittest.main()
