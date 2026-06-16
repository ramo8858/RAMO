"""
Analysis context, finding emission, and context support helpers.

Moved from RAMO_V5.py section:
  [ SECTION: ANALYSIS CONTEXT / RULE SUPPORT HELPERS ]
"""

from __future__ import annotations

from typing import Optional, Sequence

from ramo.constants import (
    CATEGORY_TITLES,
    CONFIDENCE_ORDER,
    SEVERITY_ORDER,
    STATUS_ORDER,
    COLOR_BLUE_BOLD,
    COLOR_CYAN,
    COLOR_PURPLE,
    COLOR_RED,
    COLOR_RESET,
)
from ramo.masvs_mapping import get_finding_standard_mapping
from ramo.models import DecompiledLayout, Evidence, Finding, ReportModel
from ramo.output import Output
from ramo.search.filters import (
    dedupe_evidences,
    filter_developer_owned_paths,
    is_probably_documentation_path,
    is_probably_test_or_sample_path,
)
from ramo.core.decision import RULE_DECISION_PROFILES, evaluate_rule_decision


def score_finding(finding: Finding) -> int:
    sev = SEVERITY_ORDER.get(finding.severity, 1)
    conf = CONFIDENCE_ORDER.get(finding.confidence, 1)
    status = STATUS_ORDER.get(finding.status, 1)
    evidence_bonus = min(finding.evidence_count_total, 25)
    return sev * 100 + conf * 20 + status * 10 + evidence_bonus


def _apply_standard_mapping_metadata(finding: Finding) -> None:
    mapping = get_finding_standard_mapping(finding.rule_id)
    if mapping is None:
        return
    finding.masvs_groups = list(mapping.masvs_groups)
    finding.masvs_controls = list(mapping.masvs_controls)
    finding.maswe_refs = list(mapping.maswe_refs)
    finding.mastg_tests = list(mapping.mastg_tests)
    finding.cwe_refs = list(mapping.cwe_refs)
    finding.mapping_strength = mapping.mapping_strength
    finding.automation_scope = mapping.automation_scope


class AnalysisContext:
    def __init__(self, report: ReportModel, layout: DecompiledLayout, out: Output, *, max_evidence: int = 200):
        self.report = report
        self.layout = layout
        self.out = out
        self.max_evidence = max_evidence
        self.app_package = report.manifest.package or ""
        self.jvm_files = layout.java_files + layout.kotlin_files
        self.code_files = layout.java_files + layout.kotlin_files + layout.smali_files
        self.text_resource_files = layout.xml_files + layout.asset_text_files
        self.all_text_files = self.code_files + self.text_resource_files
        self.jvm_app_files = filter_developer_owned_paths(self.jvm_files, app_package=self.app_package)
        self.code_app_files = filter_developer_owned_paths(self.code_files, app_package=self.app_package)

        resource_candidates = filter_developer_owned_paths(
            self.text_resource_files,
            app_package=self.app_package,
            keep_resources=True,
        )
        self.text_resource_app_files = [
            path for path in resource_candidates
            if not is_probably_documentation_path(path) and not is_probably_test_or_sample_path(path)
        ]
        self.all_text_app_files = list(dict.fromkeys(self.code_app_files + self.text_resource_app_files))
        self.native_app_files = filter_developer_owned_paths(
            layout.native_libs,
            app_package=self.app_package,
            keep_native=True,
        )
        excluded_count = max(0, len(self.code_files) - len(self.code_app_files))
        if excluded_count:
            note = f"Excluded {excluded_count} third-party/generated code files from rule scanning."
            if note not in self.report.notes:
                self.report.notes.append(note)

    def add_warning(self, message: str) -> None:
        if message not in self.report.warnings:
            self.report.warnings.append(message)
        self.out.c(COLOR_RED)
        self.out.line(f"[!] {message}")
        self.out.c(COLOR_RESET)

    def add_note(self, message: str) -> None:
        if message not in self.report.notes:
            self.report.notes.append(message)
        self.out.c(COLOR_CYAN)
        self.out.line(f"[*] {message}")
        self.out.c(COLOR_RESET)

    def _clamp_value(self, current: str, maximum: str, order: dict[str, int]) -> str:
        if current not in order or maximum not in order:
            return current
        if order[current] <= order[maximum]:
            return current
        return maximum

    # 
    _HEURISTIC_REVIEW_RULES = {
        "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
        "V2-EXTERNAL-STORAGE-SENSITIVE",
        "V2-CLIPBOARD-SENSITIVE",
        "V3-NONCRYPTO-RANDOM-SENSITIVE",
        "V6-CUSTOM-URL-SCHEMES",
        "V6-OS-COMMAND-EXEC",
    }
    _OBSERVATION_ONLY_RULES = {
        # في المستقبل 
    }

    def _apply_finding_profile(
        self,
        *,
        rule_id: str,
        severity: str,
        confidence: str,
        status: str,
        evidences: Sequence[Evidence],
        evidences_by_group: Optional[dict[str, Sequence[Evidence]]] = None,
    ) -> tuple[str, str, str, str, dict[str, int], list[str]]:
        """Apply the rule-decision profile.

        Returns a 6-tuple: (severity, confidence, status, decision_reason,
        evidence_groups, extra_tags). decision_reason / evidence_groups /
        extra_tags are empty when the legacy fallback is used.
        """
        profile = RULE_DECISION_PROFILES.get(rule_id)
        if profile is not None:
            groups = evidences_by_group or {}
            if not groups:
               
                default_group = (profile.required_evidence_groups or ("default",))[0]
                groups = {default_group: list(evidences)}
            result = evaluate_rule_decision(
                rule_id,
                groups,
                profile,
                severity=severity,
                confidence=confidence,
                status=status,
                context=self,
            )
            extra_tags: list[str] = []
            if profile.review_required:
                extra_tags.append("review-required")
            if not result.should_emit:
                # Caller will detect this via decision_reason starting with "SUPPRESSED".
                return (
                    result.severity,
                    result.confidence,
                    result.status,
                    f"SUPPRESSED: {result.reason}",
                    result.evidence_groups,
                    extra_tags,
                )
            return (
                result.severity,
                result.confidence,
                result.status,
                result.reason,
                result.evidence_groups,
                extra_tags,
            )

        # Legacy fallback path for rules without a registered profile.
        evidence_count = len(evidences)
        if rule_id in self._HEURISTIC_REVIEW_RULES:
            severity = self._clamp_value(severity, "Medium", SEVERITY_ORDER)
            confidence = self._clamp_value(confidence, "Medium", CONFIDENCE_ORDER)
            if status == "Confirmed":
                status = "Risky"
            if evidence_count <= 2 and status == "Risky":
                status = "Observed"

        if rule_id in self._OBSERVATION_ONLY_RULES:
            severity = self._clamp_value(severity, "Low", SEVERITY_ORDER)
            confidence = self._clamp_value(confidence, "Medium", CONFIDENCE_ORDER)
            status = "Observed"

        if rule_id.startswith("V8-"):
            severity = "Info"
            confidence = self._clamp_value(confidence, "Medium", CONFIDENCE_ORDER)
            status = "Observed"

        return severity, confidence, status, "", {}, []

    def add_finding(
        self,
        *,
        rule_id: str,
        category: str,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        status: str,
        recommendation: str,
        references: Sequence[str],
        evidences: Sequence[Evidence],
        tags: Optional[Sequence[str]] = None,
        evidences_by_group: Optional[dict[str, Sequence[Evidence]]] = None,
    ) -> Optional[Finding]:
        #ازاله التكرار من الادله 
        deduped = dedupe_evidences(evidences)
        total = len(deduped)
        limited = deduped[: self.max_evidence] if self.max_evidence > 0 else deduped
        severity, confidence, status, decision_reason, evidence_groups, extra_tags = self._apply_finding_profile(
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            status=status,
            evidences=limited,
            evidences_by_group=evidences_by_group,
        )
        # Suppressed by profile? Emit a note instead and return None so the
        # caller can detect that the finding was filtered out.
       
       
        # هنا نبدا شغل Finding و كتابتها ب التقرير
        if decision_reason.startswith("SUPPRESSED"):
            self.add_note(f"[{rule_id}] {decision_reason}")
            return None
        source_types = sorted({ev.source_type for ev in limited})
        source_type = source_types[0] if len(source_types) == 1 else ("mixed" if source_types else "unknown")
        merged_tags = list(dict.fromkeys(list(tags or []) + list(extra_tags)))
        suppressed_count = max(0, total - len(limited))
        finding = Finding(
            rule_id=rule_id,
            category=category,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            status=status,
            source_type=source_type,
            recommendation=recommendation,
            references=list(references),
            evidences=limited,
            tags=merged_tags,
            evidence_count_total=total,
            truncated_evidence_count=suppressed_count,
            decision_reason=decision_reason,
            suppressed_count=suppressed_count,
            evidence_groups=dict(evidence_groups),
        )
        _apply_standard_mapping_metadata(finding)
        self.report.findings.append(finding)
        self.emit_finding(finding)
        return finding

    # الطباعه 
    def emit_category(self, code: str) -> None:
        self.out.line("")
        self.out.c(COLOR_BLUE_BOLD)
        self.out.line(f'[+] {code} - {CATEGORY_TITLES.get(code, code)}')
        self.out.c(COLOR_RESET)
        self.out.hr()

    def emit_finding(self, finding: Finding) -> None:
        self.out.c(COLOR_PURPLE)
        self.out.line(f"\n==>> {finding.title}\n")
        self.out.c(COLOR_RESET)
        self.out.line(f"    Rule: {finding.rule_id}")
        self.out.line(f"    Severity: {finding.severity} | Confidence: {finding.confidence} | Status: {finding.status} | Source: {finding.source_type}")
        self.out.line(f"    Files: {finding.file_count} | Evidence lines: {finding.evidence_count_total}")
        self.out.line(f"    Description: {finding.description}")
        if finding.tags:
            self.out.line(f"    Tags: {', '.join(finding.tags)}")
        for evidence in finding.evidences:
            self.out.line(f"    - {evidence.grep_like()}")
        if finding.truncated_evidence_count:
            self.out.line(f"    - ... {finding.truncated_evidence_count} additional evidence lines omitted by --max-evidence")
        self.out.line(f"    Recommendation: {finding.recommendation}")
        if finding.references:
            self.out.line("    References:")
            for ref in finding.references:
                self.out.line(f"      - {ref}")


def evidence_note(path: str, message: str, source_type: str = "note") -> Evidence:
    return Evidence(path=path, line_no=None, snippet=message, source_type=source_type)
