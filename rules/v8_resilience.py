"""
MASVS V8 - Resilience Against Reverse Engineering rules.
"""

from __future__ import annotations

from typing import Sequence

from ramo.models import Evidence
from ramo.core.context import AnalysisContext
from ramo.search.text import compile_any_regex, search_text_files
from ramo.search.filters import dedupe_evidences
from ramo.search.correlation import correlate_group_hits, correlate_group_hits_binary


def run_v8_resilience_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V8")

    def summary_messages(
        rule_id: str,
        title: str,
        evidences: Sequence[Evidence],
    ) -> tuple[str, str]:
        file_count = len({ev.path for ev in evidences if ev.path})
        sample = "; ".join(
            ctx.public_evidence_text(ev)
            for ev in list(dedupe_evidences(evidences))[:3]
        )
        structured = (
            f"[{rule_id}] {title}: observed {len(evidences)} evidence lines "
            f"across {file_count} files."
        )
        return structured, f"{structured} Sample: {sample}"

    def add_structured_summary(
        rule_id: str,
        title: str,
        evidences: Sequence[Evidence],
    ) -> None:
        structured, legacy = summary_messages(rule_id, title, evidences)
        ctx.add_rule_note(rule_id, structured, legacy_message=legacy)

    root_groups_text = {
        "root_artifact": compile_any_regex([
            r"/system/(?:bin|xbin|sbin)/su",
            r"\bbusybox\b",
            r"\bmagisk\b",
            r"\bsupersu\b",
            r"\btest-keys\b",
            r"com\.topjohnwu\.magisk",
            r"eu\.chainfire\.supersu",
        ], ignore_case=True),
        "root_api": compile_any_regex([
            r"Runtime\.getRuntime\s*\(\s*\)\.exec",
            r"new\s+ProcessBuilder\s*\(",
            r"SystemProperties\.get",
            r"which\s+su",
            r"Build\.TAGS",
            r"Ljava/lang/Runtime;->exec",
            r"Landroid/os/SystemProperties;->get",
        ], ignore_case=True),
        "root_library": compile_any_regex([
            r"RootBeer",
            r"RootTools",
            r"libsu",
        ], ignore_case=True),
    }
    root_text_hits = correlate_group_hits(
        ctx.code_app_files,
        root_groups_text,
        {"root_artifact", "root_api"},
        window=24,
    )
    root_library_hits = search_text_files(ctx.code_app_files, regexes=root_groups_text["root_library"], max_total=30)
    root_native_hits = correlate_group_hits_binary(
        ctx.native_app_files,
        root_groups_text,
        {"root_artifact", "root_api"},
        window=18,
    )
    root_hits = dedupe_evidences(root_text_hits + root_library_hits + root_native_hits)
    if root_hits:
        add_structured_summary("V8-ROOT-DETECTION", "Root-detection logic observed", root_hits)

    anti_debug_patterns = compile_any_regex([
        r"\bDebug\.isDebuggerConnected\s*\(",
        r"\bDebug\.waitingForDebugger\s*\(",
        r"TracerPid",
        r"\bptrace\b",
        r"Landroid/os/Debug;->isDebuggerConnected",
    ], ignore_case=True)
    anti_debug_hits = search_text_files(ctx.code_app_files, regexes=anti_debug_patterns, max_total=60)
    if anti_debug_hits:
        add_structured_summary("V8-ANTI-DEBUG", "Anti-debug logic observed", anti_debug_hits)

    integrity_patterns = compile_any_regex([
        r"getPackageInfo\s*\([^\n]*(?:GET_SIGNING_CERTIFICATES|GET_SIGNATURES)",
        r"getSigningInfo\s*\(",
        r"Signature\.getInstance\s*\(",
        r"getEntry\s*\(\s*[\"']classes",
        r"classes\.dex",
    ], ignore_case=True)
    integrity_hits = search_text_files(ctx.jvm_app_files, regexes=integrity_patterns, max_total=60)
    if integrity_hits:
        add_structured_summary(
            "V8-INTEGRITY-CHECKS",
            "Integrity or self-check logic observed",
            integrity_hits,
        )

    emulator_groups = {
        "emu_build_fields": compile_any_regex([
            r"Build\.(?:FINGERPRINT|MODEL|MANUFACTURER|BRAND|DEVICE|PRODUCT|HARDWARE|BOARD)",
            r"Landroid/os/Build;->(?:FINGERPRINT|MODEL|MANUFACTURER|BRAND|DEVICE|PRODUCT|HARDWARE|BOARD)",
        ], ignore_case=True),
        "emu_values": compile_any_regex([
            r"\bgeneric\b",
            r"\bgoldfish\b",
            r"\branchu\b",
            r"\bsdk_gphone\b",
            r"\bgoogle_sdk\b",
            r"\bgenymotion\b",
            r"\bvbox86\b",
            r"\bemulator\b",
        ], ignore_case=True),
        "emu_artifact": compile_any_regex([
            r"ro\.kernel\.qemu",
            r"/dev/qemu_pipe",
            r"/dev/socket/qemud",
        ], ignore_case=True),
    }
    emulator_text_hits = correlate_group_hits(
        ctx.code_app_files,
        emulator_groups,
        {"emu_build_fields", "emu_values"},
        window=24,
    )
    emulator_native_hits = correlate_group_hits_binary(
        ctx.native_app_files,
        emulator_groups,
        {"emu_build_fields", "emu_values"},
        window=18,
    )
    emulator_hits = dedupe_evidences(emulator_text_hits + emulator_native_hits)
    if emulator_hits:
        add_structured_summary(
            "V8-EMULATOR-DETECTION",
            "Emulator-detection logic observed",
            emulator_hits,
        )

    safety_net_patterns = compile_any_regex([
        r"SafetyNetClient",
        r"SafetyNet\.getClient",
        r"\.attest\s*\(",
    ], ignore_case=True)
    play_integrity_patterns = compile_any_regex([
        r"PlayIntegrity",
        r"IntegrityManager",
        r"requestIntegrityToken",
        r"StandardIntegrityManager",
    ], ignore_case=True)
    safety_net_hits = search_text_files(ctx.code_app_files, regexes=safety_net_patterns, max_total=30)
    play_integrity_hits = search_text_files(ctx.code_app_files, regexes=play_integrity_patterns, max_total=30)
    if safety_net_hits:
        title = "Legacy SafetyNet references observed"
        if play_integrity_hits:
            title += "; Play Integrity references also observed"
        add_structured_summary(
            "V8-SAFETYNET-LEGACY",
            title,
            safety_net_hits,
        )
