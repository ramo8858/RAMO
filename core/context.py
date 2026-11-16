"""
Analysis context, finding emission, and context support helpers.

Moved from RAMO_V5.py section:
  [ SECTION: ANALYSIS CONTEXT / RULE SUPPORT HELPERS ]
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace
from typing import Optional, Sequence, TYPE_CHECKING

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

try:
    from ramo.constants import MASVS_21_CATEGORY_TITLES, standards_for_rule
except ImportError:  # Backward compatibility with pre-phase-1 constants.py.
    MASVS_21_CATEGORY_TITLES: dict[str, str] = {}

    def standards_for_rule(rule_id: str, fallback_category: str = "") -> dict[str, object]:
        return {"standard_category": fallback_category, "standards": {}}
from ramo.models import CheckResult, DecompiledLayout, Evidence, Finding, ReportModel, RuleNote, SourceState
from ramo.native.models import AuthoritativeNativeScanAnalysis
from ramo.output import Output
from ramo.search.filters import (
    dedupe_evidences,
    filter_developer_owned_paths,
    is_probably_documentation_path,
    is_probably_test_or_sample_path,
    normalize_evidence_snippet,
    normalize_scan_path,
)
from ramo.core.decision import RULE_DECISION_PROFILES, evaluate_rule_decision
from ramo.core.check_results import check_execution_line, ordered_check_results, validate_check_result
from ramo.core.source_health import SourceHealthTracker, ordered_source_results
from ramo.rules.registry import LegacyOutputType, RULES_BY_ID
from ramo.search.binary import binary_string_offsets

if TYPE_CHECKING:
    from ramo.core.apk_recovery import RecoveredOrigin


_MAX_RULE_NOTES_PER_REPORT = 200


def _normalise_standards(value: object) -> dict[str, list[str]]:
    """Return standards metadata as a stable dict[str, list[str]].

    RULE_STANDARDS is intentionally data-only. This helper makes AnalysisContext
    tolerant of missing keys, single-string values, duplicate entries, and future
    standard namespaces.
    """
    normalised: dict[str, list[str]] = {}
    if not isinstance(value, dict):
        return normalised

    for raw_key, raw_values in value.items():
        key = str(raw_key).strip()
        if not key:
            continue
        if raw_values is None:
            values: list[object] = []
        elif isinstance(raw_values, str):
            values = [raw_values]
        else:
            try:
                values = list(raw_values)  # type: ignore[arg-type]
            except TypeError:
                values = [raw_values]

        cleaned: list[str] = []
        for item in values:
            item_text = str(item).strip()
            if item_text and item_text not in cleaned:
                cleaned.append(item_text)
        normalised[key] = cleaned
    return normalised


def _merge_cwe_references(standards: dict[str, list[str]], references: Sequence[str]) -> dict[str, list[str]]:
    """Keep CWE references visible in the structured standards field."""
    cwe_values = standards.setdefault("CWE", [])
    for ref in references:
        for cwe in re.findall(r"\bCWE-\d+\b", str(ref), flags=re.IGNORECASE):
            cwe = cwe.upper()
            if cwe not in cwe_values:
                cwe_values.append(cwe)
    return standards


def score_finding(finding: Finding) -> int:
    sev = SEVERITY_ORDER.get(finding.severity, 1)
    conf = CONFIDENCE_ORDER.get(finding.confidence, 1)
    status = STATUS_ORDER.get(finding.status, 1)
    evidence_bonus = min(finding.evidence_count_total, 25)
    return sev * 100 + conf * 20 + status * 10 + evidence_bonus


def _evidence_candidate_key(evidence: Evidence) -> tuple[str, int, str, str]:
    """Match evidence identity used by dedupe_evidences without changing it."""
    path = normalize_scan_path(evidence.path)
    line_no = evidence.line_no if evidence.line_no is not None else -1
    snippet = "" if evidence.line_no is not None else normalize_evidence_snippet(evidence.snippet)
    return path, line_no, evidence.source_type, snippet


def _bounded_profile_groups(
    candidate_evidences: Sequence[Evidence],
    evidences_by_group: Optional[dict[str, Sequence[Evidence]]],
) -> Optional[dict[str, list[Evidence]]]:
    """Keep profile groups within the already deduped/bounded candidate set."""
    if evidences_by_group is None:
        return None
    candidates = {
        _evidence_candidate_key(evidence): evidence
        for evidence in candidate_evidences
    }
    groups: dict[str, list[Evidence]] = {}
    for group, evidences in evidences_by_group.items():
        selected: list[Evidence] = []
        seen: set[tuple[str, int, str, str]] = set()
        for evidence in evidences:
            key = _evidence_candidate_key(evidence)
            candidate = candidates.get(key)
            if candidate is None or key in seen:
                continue
            seen.add(key)
            selected.append(candidate)
        groups[group] = selected
    return groups


class AnalysisContext:
    def __init__(
        self,
        report: ReportModel,
        layout: DecompiledLayout,
        out: Output,
        *,
        max_evidence: int = 200,
        native_scan_analysis: AuthoritativeNativeScanAnalysis | None = None,
        recovered_origins: dict[str, RecoveredOrigin] | None = None,
    ):
        self.report = report
        self.layout = layout
        self.out = out
        self.max_evidence = max_evidence
        self.native_scan_analysis = native_scan_analysis
        self.recovered_origins = recovered_origins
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
        self.source_health = SourceHealthTracker(report)
        self._rule_result_finalization_complete = False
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

    def add_rule_note(
        self,
        rule_id: str,
        message: str,
        *,
        legacy_message: str | None = None,
    ) -> RuleNote:
        """Record one structured NOTE observation and its legacy rendering."""
        note = RuleNote(rule_id=rule_id, message=message)
        existing = next((item for item in self.report.rule_notes if item == note), None)
        if existing is None:
            if len(self.report.rule_notes) >= _MAX_RULE_NOTES_PER_REPORT:
                raise ValueError("structured RuleNote storage exceeds the bounded report count")
            self.report.rule_notes.append(note)
        else:
            note = existing
        self.add_note(message if legacy_message is None else legacy_message)
        return note

    def validate_check_result_linkage(self, result: CheckResult) -> CheckResult:
        """Validate exact same-rule observations using the registered output kind."""
        validated = validate_check_result(result)
        identity = RULES_BY_ID[validated.rule_id]
        actual_finding_count = sum(
            1 for finding in self.report.findings if finding.rule_id == validated.rule_id
        )
        actual_note_count = sum(
            1 for note in self.report.rule_notes if note.rule_id == validated.rule_id
        )
        if identity.legacy_output_type is LegacyOutputType.FINDING:
            if validated.note_count or actual_note_count:
                raise ValueError(
                    f"FINDING registry rule {validated.rule_id} cannot link RuleNotes"
                )
            if validated.finding_count != actual_finding_count:
                raise ValueError(
                    f"CheckResult finding_count mismatch for rule {validated.rule_id}: "
                    f"declared={validated.finding_count}, actual={actual_finding_count}"
                )
        else:
            if validated.finding_count or actual_finding_count:
                raise ValueError(
                    f"NOTE registry rule {validated.rule_id} cannot link Findings"
                )
            if validated.note_count != actual_note_count:
                raise ValueError(
                    f"CheckResult note_count mismatch for rule {validated.rule_id}: "
                    f"declared={validated.note_count}, actual={actual_note_count}"
                )
        return validated

    def record_check_result(self, result: CheckResult) -> CheckResult:
        """Validate and record exactly one decision per registered rule."""
        validated = validate_check_result(result)
        if any(existing.rule_id == validated.rule_id for existing in self.report.check_results):
            raise ValueError(f"duplicate CheckResult for rule {validated.rule_id}")
        self.validate_check_result_linkage(validated)
        self.report.check_results.append(validated)
        self.report.check_results[:] = ordered_check_results(self.report.check_results)
        return validated

    def ensure_rule_result_finalization_open(self) -> None:
        if self._rule_result_finalization_complete:
            raise RuntimeError("migrated rule-result finalization is already complete")

    def mark_rule_result_finalization_complete(self) -> None:
        self.ensure_rule_result_finalization_open()
        self._rule_result_finalization_complete = True

    @property
    def rule_result_finalization_complete(self) -> bool:
        return self._rule_result_finalization_complete

    def emit_check_results(self) -> None:
        """Emit the additive console/TXT section only when decisions exist."""
        results = ordered_check_results(self.report.check_results)
        if not results:
            return
        self.out.line("")
        self.out.line("==>> Check / Coverage Results")
        self.out.hr()
        self.out.line(f"    {check_execution_line(results)}")
        for result in results:
            required = ",".join(result.required_sources) or "-"
            available = ",".join(result.available_sources) or "-"
            self.out.structured_line(
                "    {}: {} | Confidence: {} | Reason: {} | Required: {} | Available: {} | Findings: {} | Notes: {}",
                result.rule_id, result.outcome.value, result.confidence, result.reason_code,
                required, available, result.finding_count, result.note_count,
            )
            for note in result.coverage_notes:
                self.out.line(f"      Coverage: {note}")

    def source_state(self, source_id: str) -> Optional[SourceState]:
        """Return the exact current health state for one symbolic source."""
        return self.source_health.source_state(source_id)

    def required_sources_complete(self, *source_ids: str) -> bool:
        """True only when every named source is explicitly COMPLETE."""
        return self.source_health.required_sources_complete(*source_ids)

    def emit_source_results(self) -> None:
        """Emit the additive console/TXT source-health section when present."""
        results = ordered_source_results(self.report.source_results)
        if not results:
            return
        self.out.line("")
        self.out.line("==>> Source Coverage / Source Health")
        self.out.hr()
        for result in results:
            reasons = ",".join(result.reason_codes) or "-"
            self.out.structured_line(
                "    {}: {} | Reasons: {} | Observed: {} | Failed: {} | Skipped: {}",
                result.source_id, result.state.value, reasons,
                result.observed_items, result.failed_items, result.skipped_items,
            )
            for note in result.coverage_notes:
                self.out.line(f"      Coverage: {note}")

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
    ) -> tuple[str, str, str, str, dict[str, int], list[str], Optional[list[Evidence]]]:
        """Apply the rule-decision profile.

        Returns a 7-tuple: (severity, confidence, status, decision_reason,
        evidence_groups, extra_tags, selected_evidences). selected_evidences is
        None when the legacy fallback is used.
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
                    result.selected_evidences,
                )
            return (
                result.severity,
                result.confidence,
                result.status,
                result.reason,
                result.evidence_groups,
                extra_tags,
                result.selected_evidences,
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

        return severity, confidence, status, "", {}, [], None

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
        standard_category: str = "",
        standards: Optional[dict[str, Sequence[str]]] = None,
    ) -> Optional[Finding]:
        #ازاله التكرار من الادله 
        deduped = dedupe_evidences(evidences)
        limited = deduped[: self.max_evidence] if self.max_evidence > 0 else deduped
        bounded_groups = _bounded_profile_groups(limited, evidences_by_group)
        severity, confidence, status, decision_reason, evidence_groups, extra_tags, selected_evidences = self._apply_finding_profile(
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            status=status,
            evidences=limited,
            evidences_by_group=bounded_groups,
        )
        # Suppressed by profile? Emit a note instead and return None so the
        # caller can detect that the finding was filtered out.
       
       
        # هنا نبدا شغل Finding و كتابتها ب التقرير
        if decision_reason.startswith("SUPPRESSED"):
            self.add_note(f"[{rule_id}] {decision_reason}")
            return None
        if selected_evidences is not None:
            selected_keys = {_evidence_candidate_key(evidence) for evidence in selected_evidences}
            limited = [
                evidence
                for evidence in limited
                if _evidence_candidate_key(evidence) in selected_keys
            ]
            total = len(limited)
        else:
            total = len(deduped)
        if self.recovered_origins:
            limited = self._locate_recovered_evidence(limited)
        source_types = sorted({ev.source_type for ev in limited})
        source_type = source_types[0] if len(source_types) == 1 else ("mixed" if source_types else "unknown")
        merged_tags = list(dict.fromkeys(list(tags or []) + list(extra_tags)))
        suppressed_count = max(0, total - len(limited))

        standards_meta = standards_for_rule(rule_id, category)
        resolved_standard_category = standard_category or str(standards_meta.get("standard_category") or category)
        resolved_standards = _normalise_standards(
            standards if standards is not None else standards_meta.get("standards")
        )
        resolved_standards = _merge_cwe_references(resolved_standards, references)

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
            standard_category=resolved_standard_category,
            standards=resolved_standards,
            evidences=limited,
            tags=merged_tags,
            evidence_count_total=total,
            truncated_evidence_count=suppressed_count,
            decision_reason=decision_reason,
            suppressed_count=suppressed_count,
            evidence_groups=dict(evidence_groups),
        )
        self.report.findings.append(finding)
        self.emit_finding(finding)
        return finding

    def _locate_recovered_evidence(self, evidences: Sequence[Evidence]) -> list[Evidence]:
        origins = self.recovered_origins or {}
        indexes: dict[str, set[int]] = defaultdict(set)
        for evidence in evidences:
            if evidence.path in origins and evidence.source_type == "native" and evidence.line_no is not None:
                indexes[evidence.path].add(evidence.line_no)
        offsets = {path: binary_string_offsets(path, numbers) for path, numbers in indexes.items()}
        located = []
        for evidence in evidences:
            origin = origins.get(evidence.path)
            if origin is not None:
                native = evidence.source_type == "native"
                evidence = replace(
                    evidence, apk_entry_ordinal=origin.record.ordinal,
                    line_no=None if origin.rendered or native else evidence.line_no,
                    byte_offset=offsets.get(evidence.path, {}).get(evidence.line_no) if native else None,
                )
            located.append(evidence)
        return located

    # الطباعه 
    def emit_category(self, code: str) -> None:
        self.out.line("")
        self.out.c(COLOR_BLUE_BOLD)
        title = CATEGORY_TITLES.get(code, code)
        standards_meta = standards_for_rule("", code)
        category_standards = _normalise_standards(standards_meta.get("standards"))
        masvs_categories = [item for item in category_standards.get("MASVS", []) if item]
        if masvs_categories:
            self.out.line(f"[+] {code} - {title} -> {' / '.join(masvs_categories)}")
        else:
            self.out.line(f"[+] {code} - {title}")
        self.out.c(COLOR_RESET)
        self.out.hr()

    def emit_finding(self, finding: Finding) -> None:
        self.out.c(COLOR_PURPLE)
        self.out.line(f"\n==>> {finding.title}\n")
        self.out.c(COLOR_RESET)
        self.out.structured_line("    Rule: {}", finding.rule_id)
        if getattr(finding, "standard_category", ""):
            title = MASVS_21_CATEGORY_TITLES.get(finding.standard_category, finding.standard_category)
            if title and title != finding.standard_category:
                self.out.line(f"    Standard category: {finding.standard_category} - {title}")
            else:
                self.out.line(f"    Standard category: {finding.standard_category}")
        non_empty_standards = {
            key: values
            for key, values in getattr(finding, "standards", {}).items()
            if values
        }
        if non_empty_standards:
            self.out.line("    Standards:")
            printed_keys: set[str] = set()
            for key in ("MASVS", "MASWE", "MASTG", "CWE"):
                values = non_empty_standards.get(key)
                if values:
                    self.out.line(f"      {key}: {', '.join(values)}")
                    printed_keys.add(key)
            for key in sorted(k for k in non_empty_standards if k not in printed_keys):
                self.out.line(f"      {key}: {', '.join(non_empty_standards[key])}")
        self.out.structured_line(
            "    Severity: {} | Confidence: {} | Status: {} | Source: {}",
            finding.severity, finding.confidence, finding.status, finding.source_type,
        )
        self.out.line(f"    Files: {finding.file_count} | Evidence lines: {finding.evidence_count_total}")
        self.out.line(f"    Description: {finding.description}")
        if finding.tags:
            self.out.line(f"    Tags: {', '.join(finding.tags)}")
        for evidence in finding.evidences:
            self.out.line(f"    - {self.public_evidence_text(evidence)}")
        if finding.truncated_evidence_count:
            self.out.line(f"    - ... {finding.truncated_evidence_count} additional evidence lines omitted by --max-evidence")
        self.out.line(f"    Recommendation: {finding.recommendation}")
        if finding.references:
            self.out.line("    References:")
            for ref in finding.references:
                self.out.line(f"      - {ref}")

    def public_evidence_text(self, evidence: Evidence) -> str:
        rendered = evidence.grep_like(self.out.path_label(evidence.path))
        return self.out.public_text(rendered)


def evidence_note(path: str, message: str, source_type: str = "note") -> Evidence:
    return Evidence(path=path, line_no=None, snippet=message, source_type=source_type)
