"""Pure conservative hardening semantics over trusted ELF parse metadata."""

from __future__ import annotations

from ramo.native.models import (
    ElfFeatureState,
    ElfHardeningMetadata,
    ElfHardeningObservation,
    ElfParseResult,
    ElfParseStatus,
)


PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552
PF_X = 0x1
ET_EXEC = 2
ET_DYN = 3
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8
DF_1_NOW = 0x1


def _observation(
    state: ElfFeatureState,
    reason_code: str,
) -> ElfHardeningObservation:
    return ElfHardeningObservation(state=state, reason_code=reason_code)


def _unknown_metadata() -> ElfHardeningMetadata:
    unknown = _observation(
        ElfFeatureState.UNKNOWN,
        "hardening-elf-not-parsed",
    )
    return ElfHardeningMetadata(
        non_executable_stack=unknown,
        gnu_relro=unknown,
        bind_now=unknown,
        full_relro=unknown,
        pie=unknown,
        text_relocations=unknown,
    )


def _evaluate_non_executable_stack(
    parse_result: ElfParseResult,
) -> ElfHardeningObservation:
    executable_states = {
        bool(program_header.p_flags & PF_X)
        for program_header in parse_result.program_headers
        if program_header.p_type == PT_GNU_STACK
    }
    if not executable_states:
        return _observation(
            ElfFeatureState.UNKNOWN,
            "hardening-nx-gnu-stack-missing",
        )
    if len(executable_states) > 1:
        return _observation(
            ElfFeatureState.UNKNOWN,
            "hardening-nx-gnu-stack-conflict",
        )
    if executable_states == {False}:
        return _observation(ElfFeatureState.PRESENT, "hardening-nx-enabled")
    return _observation(ElfFeatureState.ABSENT, "hardening-nx-disabled")


def _evaluate_gnu_relro(parse_result: ElfParseResult) -> ElfHardeningObservation:
    if any(
        program_header.p_type == PT_GNU_RELRO
        for program_header in parse_result.program_headers
    ):
        return _observation(
            ElfFeatureState.PRESENT,
            "hardening-gnu-relro-present",
        )
    return _observation(ElfFeatureState.ABSENT, "hardening-gnu-relro-absent")


def _evaluate_bind_now(parse_result: ElfParseResult) -> ElfHardeningObservation:
    if parse_result.dynamic is None:
        return _observation(
            ElfFeatureState.NOT_APPLICABLE,
            "hardening-bind-now-no-dynamic",
        )
    for entry in parse_result.dynamic.entries:
        if entry.tag == DT_BIND_NOW:
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-bind-now-enabled",
            )
        if entry.tag == DT_FLAGS and entry.value & DF_BIND_NOW:
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-bind-now-enabled",
            )
        if entry.tag == DT_FLAGS_1 and entry.value & DF_1_NOW:
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-bind-now-enabled",
            )
    return _observation(ElfFeatureState.ABSENT, "hardening-bind-now-disabled")


def _evaluate_full_relro(
    gnu_relro: ElfHardeningObservation,
    bind_now: ElfHardeningObservation,
) -> ElfHardeningObservation:
    if (
        gnu_relro.state is ElfFeatureState.UNKNOWN
        or bind_now.state is ElfFeatureState.UNKNOWN
    ):
        return _observation(
            ElfFeatureState.UNKNOWN,
            "hardening-full-relro-unknown",
        )
    if gnu_relro.state is ElfFeatureState.ABSENT:
        return _observation(
            ElfFeatureState.ABSENT,
            "hardening-full-relro-no-gnu-relro",
        )
    if bind_now.state is ElfFeatureState.PRESENT:
        return _observation(
            ElfFeatureState.PRESENT,
            "hardening-full-relro-enabled",
        )
    if bind_now.state is ElfFeatureState.NOT_APPLICABLE:
        return _observation(
            ElfFeatureState.NOT_APPLICABLE,
            "hardening-full-relro-no-dynamic",
        )
    return _observation(
        ElfFeatureState.ABSENT,
        "hardening-full-relro-bind-now-missing",
    )


def _evaluate_pie(parse_result: ElfParseResult) -> ElfHardeningObservation:
    if parse_result.header is None:
        return _observation(
            ElfFeatureState.UNKNOWN,
            "hardening-pie-header-missing",
        )
    if parse_result.header.e_type == ET_EXEC:
        return _observation(ElfFeatureState.ABSENT, "hardening-pie-et-exec")
    if parse_result.header.e_type == ET_DYN:
        if any(
            program_header.p_type == PT_INTERP
            for program_header in parse_result.program_headers
        ):
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-pie-et-dyn-interp",
            )
        return _observation(
            ElfFeatureState.UNKNOWN,
            "hardening-pie-et-dyn-no-interp",
        )
    return _observation(
        ElfFeatureState.NOT_APPLICABLE,
        "hardening-pie-object-type-not-applicable",
    )


def _evaluate_text_relocations(
    parse_result: ElfParseResult,
) -> ElfHardeningObservation:
    if parse_result.dynamic is None:
        return _observation(
            ElfFeatureState.NOT_APPLICABLE,
            "hardening-textrel-no-dynamic",
        )
    for entry in parse_result.dynamic.entries:
        if entry.tag == DT_TEXTREL:
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-textrel-present",
            )
        if entry.tag == DT_FLAGS and entry.value & DF_TEXTREL:
            return _observation(
                ElfFeatureState.PRESENT,
                "hardening-textrel-present",
            )
    return _observation(ElfFeatureState.ABSENT, "hardening-textrel-absent")


def evaluate_elf_hardening(
    parse_result: ElfParseResult,
) -> ElfHardeningMetadata:
    """Evaluate path-free hardening facts without I/O or input mutation."""

    if parse_result.status is not ElfParseStatus.PARSED:
        return _unknown_metadata()

    non_executable_stack = _evaluate_non_executable_stack(parse_result)
    gnu_relro = _evaluate_gnu_relro(parse_result)
    bind_now = _evaluate_bind_now(parse_result)
    return ElfHardeningMetadata(
        non_executable_stack=non_executable_stack,
        gnu_relro=gnu_relro,
        bind_now=bind_now,
        full_relro=_evaluate_full_relro(gnu_relro, bind_now),
        pie=_evaluate_pie(parse_result),
        text_relocations=_evaluate_text_relocations(parse_result),
    )
