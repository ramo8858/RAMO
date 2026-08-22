"""Central, terminal CheckResult finalization through the 5A.3F4 batch."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ramo.constants import CONFIDENCE_ORDER
from ramo.core.check_results import ordered_check_results
from ramo.core.context import AnalysisContext
from ramo.models import CheckOutcome, CheckResult, Finding, RuleNote, SourceState
from ramo.rules.registry import RULE_ORDER


@dataclass(frozen=True)
class RuleResultContract:
    """The intentionally small decision contract for one migrated rule."""

    rule_id: str
    positive_outcome: CheckOutcome
    required_sources: tuple[str, ...]
    applicability: str
    no_finding_policy: str


_CONTRACTS = (
    RuleResultContract(
        rule_id="V2-WORLD-READABLE-WRITABLE",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-EXTERNAL-STORAGE-SENSITIVE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-SENSITIVE-LOGGING",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-CLIPBOARD-SENSITIVE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-ALLOW-BACKUP",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest",),
        applicability="manifest-backup-configuration",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V2-HARDCODED-SECRETS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree", "resource_text", "native_strings"),
        applicability="developer-owned-text-or-native-string-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-WEAK-HASH",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-WEAK-CIPHER",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-STATIC-IV-NONCE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-HARDCODED-CRYPTO-KEY",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-WEAK-PRNG",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V3-NONCRYPTO-RANDOM-SENSITIVE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V4-THIRD-PARTY-COOKIES",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V4-SENSITIVE-COOKIE-MANAGEMENT",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V4-WEBVIEW-SAVE-PASSWORD",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-CLEARTEXT-TRAFFIC",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest", "network_security_config"),
        applicability="conditional-network-security-config-policy",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest", "network_security_config"),
        applicability="network-security-config-reference",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-HTTP-URL-LITERALS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree", "resource_text"),
        applicability="developer-owned-code-or-resource-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-WEAK-TLS",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-TRUSTMANAGER-ACCEPT-ALL",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-HOSTNAME-VERIFIER-BYPASS",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-WEBVIEW-SSL-BYPASS",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-USER-ADDED-TRUST-ANCHORS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest", "network_security_config"),
        applicability="conditional-network-security-config-policy",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest", "network_security_config"),
        applicability="network-security-config-reference",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("apktool_tree",),
        applicability="apktool-artifact-tree-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-DEPRECATED-PERMISSIONS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest",),
        applicability="always-after-manifest-parse",
        no_finding_policy="complete-source-safe-condition",
    ),
    RuleResultContract(
        rule_id="V6-EXPORTED-COMPONENTS-NO-PERMISSION",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest",),
        applicability="parsed-manifest-component-observation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-CUSTOM-URL-SCHEMES",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("manifest",),
        applicability="parsed-manifest-custom-scheme-declaration",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-RAW-SQL-CONCAT",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-heuristic",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-OS-COMMAND-EXEC",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-WEBVIEW-JS-INTERFACE",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-WEBVIEW-FILE-ACCESS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V6-WEBVIEW-DEBUGGING",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V7-DEBUGGABLE",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("manifest",),
        applicability="manifest-config",
        no_finding_policy="explicit-false-only",
    ),
    RuleResultContract(
        rule_id="V7-TEST-ONLY",
        positive_outcome=CheckOutcome.FAIL,
        required_sources=("manifest",),
        applicability="manifest-config",
        no_finding_policy="explicit-false-only",
    ),
    RuleResultContract(
        rule_id="V7-WEAK-OBFUSCATION-HEURISTIC",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-heuristic",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V8-ROOT-DETECTION",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree", "native_strings"),
        applicability="developer-owned-code-and-native-string-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V8-ANTI-DEBUG",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V8-INTEGRITY-CHECKS",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source",),
        applicability="developer-owned-jvm-source-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V8-EMULATOR-DETECTION",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree", "native_strings"),
        applicability="developer-owned-code-and-native-string-correlation",
        no_finding_policy="semantic-negative-not-provable",
    ),
    RuleResultContract(
        rule_id="V8-SAFETYNET-LEGACY",
        positive_outcome=CheckOutcome.REVIEW,
        required_sources=("jadx_source", "apktool_tree"),
        applicability="developer-owned-code-search",
        no_finding_policy="semantic-negative-not-provable",
    ),
)

CONTRACTS_BY_RULE_ID = {contract.rule_id: contract for contract in _CONTRACTS}
MIGRATED_RULE_IDS = tuple(sorted(CONTRACTS_BY_RULE_ID, key=RULE_ORDER.__getitem__))


def _findings_for(ctx: AnalysisContext, rule_id: str) -> list[Finding]:
    return [finding for finding in ctx.report.findings if finding.rule_id == rule_id]


def _rule_notes_for(ctx: AnalysisContext, rule_id: str) -> list[RuleNote]:
    return [note for note in ctx.report.rule_notes if note.rule_id == rule_id]


def _strongest_confidence(findings: list[Finding]) -> str:
    return max(findings, key=lambda finding: CONFIDENCE_ORDER[finding.confidence]).confidence


def _source_state(ctx: AnalysisContext, source_id: str) -> SourceState | None:
    return ctx.source_state(source_id)


def _available_sources(ctx: AnalysisContext, required_sources: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        source_id
        for source_id in required_sources
        if _source_state(ctx, source_id) is SourceState.COMPLETE
    )


def _coverage_notes(ctx: AnalysisContext, required_sources: tuple[str, ...]) -> tuple[str, ...]:
    notes: list[str] = []
    for source_id in required_sources:
        state = _source_state(ctx, source_id)
        if state is SourceState.COMPLETE:
            continue
        state_label = state.value if state is not None else "UNAVAILABLE"
        notes.append(f"Required source {source_id} is {state_label}.")
    return tuple(notes)


def _source_outcome(
    ctx: AnalysisContext,
    required_sources: tuple[str, ...],
    *,
    complete_outcome: CheckOutcome,
    complete_reason: str,
    complete_confidence: str,
) -> CheckResult:
    available_sources = _available_sources(ctx, required_sources)
    states = tuple(_source_state(ctx, source_id) for source_id in required_sources)
    notes = _coverage_notes(ctx, required_sources)
    if SourceState.ERROR in states:
        return CheckResult(
            rule_id="",
            outcome=CheckOutcome.ERROR,
            confidence="High",
            reason_code="required-source-error",
            required_sources=required_sources,
            available_sources=available_sources,
            coverage_notes=notes,
        )
    if any(state is None for state in states):
        return CheckResult(
            rule_id="",
            outcome=CheckOutcome.UNKNOWN,
            confidence="High",
            reason_code="required-source-unavailable",
            required_sources=required_sources,
            available_sources=available_sources,
            coverage_notes=notes,
        )
    if any(state is not SourceState.COMPLETE for state in states):
        return CheckResult(
            rule_id="",
            outcome=CheckOutcome.UNKNOWN,
            confidence="High",
            reason_code="required-source-incomplete",
            required_sources=required_sources,
            available_sources=available_sources,
            coverage_notes=notes,
        )
    return CheckResult(
        rule_id="",
        outcome=complete_outcome,
        confidence=complete_confidence,
        reason_code=complete_reason,
        required_sources=required_sources,
        available_sources=available_sources,
        coverage_notes=notes,
    )


def _with_rule_id(
    result: CheckResult,
    rule_id: str,
    finding_count: int = 0,
    note_count: int = 0,
) -> CheckResult:
    return CheckResult(
        rule_id=rule_id,
        outcome=result.outcome,
        confidence=result.confidence,
        reason_code=result.reason_code,
        required_sources=result.required_sources,
        available_sources=result.available_sources,
        coverage_notes=result.coverage_notes,
        finding_count=finding_count,
        note_count=note_count,
    )


def _positive_result(
    ctx: AnalysisContext,
    contract: RuleResultContract,
    findings: list[Finding],
    *,
    outcome: CheckOutcome | None = None,
    required_sources: tuple[str, ...] | None = None,
) -> CheckResult:
    effective_sources = (
        contract.required_sources if required_sources is None else required_sources
    )
    return CheckResult(
        rule_id=contract.rule_id,
        outcome=outcome or contract.positive_outcome,
        confidence=_strongest_confidence(findings),
        reason_code="finding-present",
        required_sources=effective_sources,
        available_sources=_available_sources(ctx, effective_sources),
        coverage_notes=_coverage_notes(ctx, effective_sources),
        finding_count=len(findings),
    )


def _positive_note_result(
    ctx: AnalysisContext,
    contract: RuleResultContract,
    notes: list[RuleNote],
) -> CheckResult:
    return CheckResult(
        rule_id=contract.rule_id,
        outcome=CheckOutcome.REVIEW,
        confidence="Medium",
        reason_code="note-present",
        required_sources=contract.required_sources,
        available_sources=_available_sources(ctx, contract.required_sources),
        coverage_notes=_coverage_notes(ctx, contract.required_sources),
        note_count=len(notes),
    )


def _finalize_deprecated_permissions(ctx: AnalysisContext, contract: RuleResultContract) -> CheckResult:
    findings = _findings_for(ctx, contract.rule_id)
    if findings:
        return _positive_result(ctx, contract, findings)
    result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.PASS,
        complete_reason="complete-source-safe-condition",
        complete_confidence="High",
    )
    return _with_rule_id(result, contract.rule_id)


def _finalize_unknown_only_rule(ctx: AnalysisContext, contract: RuleResultContract) -> CheckResult:
    """Finalize a heuristic rule without treating a zero-hit as safe."""
    findings = _findings_for(ctx, contract.rule_id)
    if findings:
        if contract.rule_id == "V2-HARDCODED-SECRETS":
            outcome = (
                CheckOutcome.FAIL
                if any(finding.status == "Confirmed" for finding in findings)
                else CheckOutcome.REVIEW
            )
            return _positive_result(ctx, contract, findings, outcome=outcome)
        return _positive_result(ctx, contract, findings)
    result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    return _with_rule_id(result, contract.rule_id)


def _finalize_note_rule(ctx: AnalysisContext, contract: RuleResultContract) -> CheckResult:
    """Finalize a NOTE observation without treating regex non-detection as safe."""
    notes = _rule_notes_for(ctx, contract.rule_id)
    if notes:
        return _positive_note_result(ctx, contract, notes)
    result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    return _with_rule_id(result, contract.rule_id)


def _manifest_declares_custom_scheme(ctx: AnalysisContext) -> bool:
    """True when the complete parsed Manifest inventory has a non-HTTP(S) scheme."""
    return any(
        scheme.strip().lower() not in {"http", "https"}
        for component in ctx.report.manifest.components
        for scheme in component.schemes
        if scheme.strip()
    )


def _finalize_custom_url_schemes(
    ctx: AnalysisContext,
    contract: RuleResultContract,
) -> CheckResult:
    findings = _findings_for(ctx, contract.rule_id)
    if findings:
        return _positive_result(ctx, contract, findings)

    result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    if (
        result.outcome is CheckOutcome.UNKNOWN
        and result.reason_code == "semantic-negative-not-provable"
        and not _manifest_declares_custom_scheme(ctx)
    ):
        return CheckResult(
            rule_id=contract.rule_id,
            outcome=CheckOutcome.NOT_APPLICABLE,
            confidence="Medium",
            reason_code="no-custom-scheme-declared",
            required_sources=contract.required_sources,
            available_sources=result.available_sources,
            coverage_notes=result.coverage_notes,
        )
    return _with_rule_id(result, contract.rule_id)


def _finalize_manifest_boolean(
    ctx: AnalysisContext,
    contract: RuleResultContract,
    value: bool | None,
) -> CheckResult:
    findings = _findings_for(ctx, contract.rule_id)
    if findings:
        return _positive_result(ctx, contract, findings)
    source_result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="manifest-value-unspecified",
        complete_confidence="High",
    )
    if source_result.outcome is not CheckOutcome.UNKNOWN or source_result.reason_code != "manifest-value-unspecified":
        return _with_rule_id(source_result, contract.rule_id)
    if value is False:
        return _with_rule_id(
            CheckResult(
                rule_id="",
                outcome=CheckOutcome.PASS,
                confidence="High",
                reason_code="complete-source-safe-condition",
                required_sources=contract.required_sources,
                available_sources=source_result.available_sources,
                coverage_notes=source_result.coverage_notes,
            ),
            contract.rule_id,
        )
    return _with_rule_id(source_result, contract.rule_id)


def _finalize_scoped_cleartext(ctx: AnalysisContext, contract: RuleResultContract) -> CheckResult:
    findings = _findings_for(ctx, contract.rule_id)
    manifest_state = _source_state(ctx, "manifest")
    has_nsc_reference = bool(ctx.report.manifest.network_security_config)

    if manifest_state is SourceState.COMPLETE and not has_nsc_reference:
        if findings:
            raise ValueError(
                "V5-CLEARTEXT-DOMAIN-EXCEPTIONS has a Finding while NSC applicability is false"
            )
        return CheckResult(
            rule_id=contract.rule_id,
            outcome=CheckOutcome.NOT_APPLICABLE,
            confidence="High",
            reason_code="network-config-not-referenced",
            required_sources=("manifest",),
            available_sources=("manifest",),
            coverage_notes=(),
        )

    if findings:
        return _positive_result(ctx, contract, findings)
    result = _source_outcome(
        ctx,
        contract.required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    return _with_rule_id(result, contract.rule_id)


def _conditional_nsc_required_sources(ctx: AnalysisContext) -> tuple[str, ...]:
    """Use Manifest alone only when complete source health proves no NSC reference."""
    if (
        _source_state(ctx, "manifest") is SourceState.COMPLETE
        and not ctx.report.manifest.network_security_config
    ):
        return ("manifest",)
    return ("manifest", "network_security_config")


def _finalize_conditional_nsc_rule(
    ctx: AnalysisContext,
    contract: RuleResultContract,
) -> CheckResult:
    required_sources = _conditional_nsc_required_sources(ctx)
    findings = _findings_for(ctx, contract.rule_id)
    if findings:
        return _positive_result(
            ctx,
            contract,
            findings,
            required_sources=required_sources,
        )
    result = _source_outcome(
        ctx,
        required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    return _with_rule_id(result, contract.rule_id)


def _finalize_scoped_user_trust(
    ctx: AnalysisContext,
    contract: RuleResultContract,
) -> CheckResult:
    findings = _findings_for(ctx, contract.rule_id)
    manifest_complete = _source_state(ctx, "manifest") is SourceState.COMPLETE
    has_nsc_reference = bool(ctx.report.manifest.network_security_config)
    if manifest_complete and not has_nsc_reference:
        if findings:
            raise ValueError(
                "V5-USER-ADDED-TRUST-ANCHORS-SCOPED has a Finding while NSC "
                "applicability is false"
            )
        return CheckResult(
            rule_id=contract.rule_id,
            outcome=CheckOutcome.NOT_APPLICABLE,
            confidence="Medium",
            reason_code="network-config-not-referenced",
            required_sources=("manifest",),
            available_sources=("manifest",),
            coverage_notes=(),
        )

    required_sources = ("manifest", "network_security_config")
    if findings:
        return _positive_result(
            ctx,
            contract,
            findings,
            required_sources=required_sources,
        )
    result = _source_outcome(
        ctx,
        required_sources,
        complete_outcome=CheckOutcome.UNKNOWN,
        complete_reason="semantic-negative-not-provable",
        complete_confidence="Medium",
    )
    return _with_rule_id(result, contract.rule_id)


_FINALIZERS: dict[str, Callable[[AnalysisContext, RuleResultContract], CheckResult]] = {
    "V2-WORLD-READABLE-WRITABLE": _finalize_unknown_only_rule,
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE": _finalize_unknown_only_rule,
    "V2-EXTERNAL-STORAGE-SENSITIVE": _finalize_unknown_only_rule,
    "V2-SENSITIVE-LOGGING": _finalize_unknown_only_rule,
    "V2-CLIPBOARD-SENSITIVE": _finalize_unknown_only_rule,
    "V2-ALLOW-BACKUP": _finalize_unknown_only_rule,
    "V2-HARDCODED-SECRETS": _finalize_unknown_only_rule,
    "V3-WEAK-HASH": _finalize_unknown_only_rule,
    "V3-WEAK-CIPHER": _finalize_unknown_only_rule,
    "V3-STATIC-IV-NONCE": _finalize_unknown_only_rule,
    "V3-HARDCODED-CRYPTO-KEY": _finalize_unknown_only_rule,
    "V3-WEAK-PRNG": _finalize_unknown_only_rule,
    "V3-NONCRYPTO-RANDOM-SENSITIVE": _finalize_unknown_only_rule,
    "V4-THIRD-PARTY-COOKIES": _finalize_unknown_only_rule,
    "V4-SENSITIVE-COOKIE-MANAGEMENT": _finalize_unknown_only_rule,
    "V4-WEBVIEW-SAVE-PASSWORD": _finalize_unknown_only_rule,
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION": _finalize_unknown_only_rule,
    "V5-CLEARTEXT-TRAFFIC": _finalize_conditional_nsc_rule,
    "V5-CLEARTEXT-DOMAIN-EXCEPTIONS": _finalize_scoped_cleartext,
    "V5-HTTP-URL-LITERALS": _finalize_unknown_only_rule,
    "V5-WEAK-TLS": _finalize_unknown_only_rule,
    "V5-TRUSTMANAGER-ACCEPT-ALL": _finalize_unknown_only_rule,
    "V5-HOSTNAME-VERIFIER-BYPASS": _finalize_unknown_only_rule,
    "V5-WEBVIEW-SSL-BYPASS": _finalize_unknown_only_rule,
    "V5-USER-ADDED-TRUST-ANCHORS": _finalize_conditional_nsc_rule,
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED": _finalize_scoped_user_trust,
    "V5-SENSITIVE-ARTIFACTS-IN-APP": _finalize_unknown_only_rule,
    "V6-DEPRECATED-PERMISSIONS": _finalize_deprecated_permissions,
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION": _finalize_unknown_only_rule,
    "V6-CUSTOM-URL-SCHEMES": _finalize_custom_url_schemes,
    "V6-RAW-SQL-CONCAT": _finalize_unknown_only_rule,
    "V6-OS-COMMAND-EXEC": _finalize_unknown_only_rule,
    "V6-WEBVIEW-JS-INTERFACE": _finalize_unknown_only_rule,
    "V6-WEBVIEW-FILE-ACCESS": _finalize_unknown_only_rule,
    "V6-WEBVIEW-DEBUGGING": _finalize_unknown_only_rule,
    "V7-DEBUGGABLE": lambda ctx, contract: _finalize_manifest_boolean(
        ctx, contract, ctx.report.manifest.debuggable,
    ),
    "V7-TEST-ONLY": lambda ctx, contract: _finalize_manifest_boolean(
        ctx, contract, ctx.report.manifest.test_only,
    ),
    "V7-WEAK-OBFUSCATION-HEURISTIC": _finalize_note_rule,
    "V8-ROOT-DETECTION": _finalize_note_rule,
    "V8-ANTI-DEBUG": _finalize_note_rule,
    "V8-INTEGRITY-CHECKS": _finalize_note_rule,
    "V8-EMULATOR-DETECTION": _finalize_note_rule,
    "V8-SAFETYNET-LEGACY": _finalize_note_rule,
}


def validate_migrated_rule_results(ctx: AnalysisContext) -> None:
    """Validate terminal results against registry-kind structured observations."""
    actual_ids = tuple(result.rule_id for result in ctx.report.check_results)
    if actual_ids != MIGRATED_RULE_IDS:
        raise ValueError(
            "migrated CheckResult IDs must exactly match the 5A.3F4 contract set"
        )
    if ctx.report.check_results != ordered_check_results(ctx.report.check_results):
        raise ValueError("migrated CheckResults must use registry order")
    for result in ctx.report.check_results:
        ctx.validate_check_result_linkage(result)


def finalize_migrated_rule_results(ctx: AnalysisContext) -> tuple[CheckResult, ...]:
    """Record migrated decisions after all legacy rule groups are stable."""
    ctx.ensure_rule_result_finalization_open()
    if ctx.report.check_results:
        raise ValueError("migrated finalization requires an empty CheckResult collection")

    planned = [
        _FINALIZERS[rule_id](ctx, CONTRACTS_BY_RULE_ID[rule_id])
        for rule_id in MIGRATED_RULE_IDS
    ]
    for result in planned:
        ctx.validate_check_result_linkage(result)

    previous_results = list(ctx.report.check_results)
    try:
        for result in planned:
            ctx.record_check_result(result)
        validate_migrated_rule_results(ctx)
    except Exception:
        ctx.report.check_results[:] = previous_results
        raise

    ctx.mark_rule_result_finalization_complete()
    return tuple(ctx.report.check_results)
