"""
Data-only structures used across the RAMO tool.

Moved from RAMO_V5.py sections:
  [ SECTION: CORE DATA MODELS ]
  ObfuscationStats (originally near [ SECTION: COMMAND EXECUTION HELPERS ])
  RuleDecisionProfile, DecisionResult (originally near [ SECTION: RULE DECISION PROFILES ])
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ====================================================================
# [ SECTION: CORE DATA MODELS ]
# ====================================================================
@dataclass
class Evidence:
    path: str
    line_no: Optional[int]
    snippet: str
    source_type: str
    group: str = ""
    apk_entry_ordinal: int | None = None
    byte_offset: int | None = None

    def grep_like(self, display_path: Optional[str] = None) -> str:
        path = self.path if display_path is None else display_path
        if self.apk_entry_ordinal is not None:
            path = f"{path} [ZIP #{self.apk_entry_ordinal}]"
        if self.byte_offset is not None:
            return f"{path}@0x{self.byte_offset:x}: {self.snippet}"
        if self.line_no is None:
            return f"{path}: {self.snippet}"
        return f"{path}:{self.line_no}:{self.snippet}"


@dataclass
class Finding:
    rule_id: str
    category: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    source_type: str
    recommendation: str
    references: list[str]
    # Modern standards metadata populated from constants.RULE_STANDARDS.
    # Keep the legacy `category` field intact for backward compatibility while
    # allowing reports to display MASVS 2.1 categories such as MASVS-STORAGE.
    standard_category: str = ""
    standards: dict[str, list[str]] = field(default_factory=dict)
    evidences: list[Evidence] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    evidence_count_total: int = 0
    truncated_evidence_count: int = 0
    # Optional fields populated by the RuleDecisionProfile pipeline. They are
    # safe to ignore for backward-compatible callers / serializers because they
    # all default to neutral values that asdict()/json.dumps handle natively.
    decision_reason: str = ""
    suppressed_count: int = 0
    evidence_groups: dict[str, int] = field(default_factory=dict)

    @property
    def file_count(self) -> int:
        return len({ev.path for ev in self.evidences if ev.path})


_MAX_RULE_NOTE_MESSAGE_LENGTH = 2000


@dataclass(frozen=True)
class RuleNote:
    """Bounded structured linkage for one registry-kind NOTE observation."""

    rule_id: str
    message: str

    def __post_init__(self) -> None:
        from ramo.rules.registry import LegacyOutputType, RULES_BY_ID

        identity = RULES_BY_ID.get(self.rule_id) if isinstance(self.rule_id, str) else None
        if identity is None:
            raise ValueError("RuleNote rule_id must be a registered rule identifier")
        if identity.legacy_output_type is not LegacyOutputType.NOTE:
            raise ValueError("RuleNote rule_id must identify a registry-kind NOTE rule")
        if (
            not isinstance(self.message, str)
            or not self.message
            or self.message != self.message.strip()
            or len(self.message) > _MAX_RULE_NOTE_MESSAGE_LENGTH
            or any(character in self.message for character in ("\x00", "\r", "\n"))
        ):
            raise ValueError("RuleNote message must be a bounded normalized non-empty line")


class CheckOutcome(str, Enum):
    """Canonical outcome of one security-rule check."""

    FAIL = "FAIL"
    REVIEW = "REVIEW"
    PASS = "PASS"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"


@dataclass(frozen=True)
class CheckResult:
    """Deterministic, serializable decision metadata for one registered rule."""

    rule_id: str
    outcome: CheckOutcome
    confidence: str
    reason_code: str
    required_sources: tuple[str, ...] = ()
    available_sources: tuple[str, ...] = ()
    coverage_notes: tuple[str, ...] = ()
    finding_count: int = 0
    note_count: int = 0


class SourceState(str, Enum):
    """Availability and processing health for one symbolic analysis source."""

    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    MISSING = "MISSING"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class SourceResult:
    """Bounded public summary of scan-local source coverage."""

    source_id: str
    state: SourceState
    reason_codes: tuple[str, ...] = ()
    observed_items: int = 0
    failed_items: int = 0
    skipped_items: int = 0
    coverage_notes: tuple[str, ...] = ()


@dataclass
class ToolRun:
    name: str
    command: list[str]
    status: str
    exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    output_tail: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class Coverage:
    java_files: int = 0
    kotlin_files: int = 0
    smali_files: int = 0
    xml_files: int = 0
    asset_text_files: int = 0
    native_libs: int = 0


@dataclass
class ManifestComponent:
    kind: str
    name: str
    exported: Optional[bool]
    effective_exported: Optional[bool]
    permission: str
    intent_filters: int
    browsable: bool = False
    schemes: list[str] = field(default_factory=list)
    authorities: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    read_permission: str = ""
    write_permission: str = ""

    @property
    def protection_declared(self) -> bool:
        return bool(self.permission or self.read_permission or self.write_permission)

    @property
    def is_launcher(self) -> bool:
        return "android.intent.action.MAIN" in self.actions and "android.intent.category.LAUNCHER" in self.categories


@dataclass
class ManifestModel:
    path: str = ""
    package: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    compile_sdk: str = ""
    application_label: str = ""
    allow_backup: Optional[bool] = None
    debuggable: Optional[bool] = None
    test_only: Optional[bool] = None
    uses_cleartext_traffic: Optional[bool] = None
    network_security_config: str = ""
    permissions: list[str] = field(default_factory=list)
    components: list[ManifestComponent] = field(default_factory=list)
    parse_error: str = ""

    @property
    def exported_counts(self) -> dict[str, int]:
        counters = {"activity": 0, "provider": 0, "receiver": 0, "service": 0, "activity-alias": 0}
        for component in self.components:
            if component.effective_exported:
                counters[component.kind] = counters.get(component.kind, 0) + 1
        return counters


@dataclass
class NetworkSecurityModel:
    path: str = ""
    exists: bool = False
    referenced_in_manifest: bool = False
    # Keep the original aggregate fields for backward compatibility.
    # Unlike the previous implementation, these now represent APP-WIDE settings only.
    cleartext_permitted: Optional[bool] = None
    pins_present: bool = False
    pin_count: int = 0
    trust_anchors: list[str] = field(default_factory=list)
    trusts_user_certificates: bool = False
    # NEW scoped fields to avoid flattening domain-specific configuration into global findings.
    base_cleartext_permitted: Optional[bool] = None
    cleartext_domains: list[str] = field(default_factory=list)
    base_trusts_user_certificates: bool = False
    user_certificate_domains: list[str] = field(default_factory=list)
    domain_configs: list[dict[str, object]] = field(default_factory=list)
    parse_error: str = ""


@dataclass
class DecompiledLayout:
    jadx_dir: str = ""
    apktool_dir: str = ""
    manifest_path: str = ""
    sources_root: str = ""
    resources_root: str = ""
    java_files: list[str] = field(default_factory=list)
    kotlin_files: list[str] = field(default_factory=list)
    smali_files: list[str] = field(default_factory=list)
    xml_files: list[str] = field(default_factory=list)
    asset_text_files: list[str] = field(default_factory=list)
    native_libs: list[str] = field(default_factory=list)


@dataclass
class ReportModel:
    tool_name: str
    tool_tagline: str
    tool_version: str
    apk_path: str
    apk_name: str
    output_base: str
    started_at: str
    finished_at: str = ""
    duration_seconds: float = 0.0
    apk_size_mb: float = 0.0
    md5: str = ""
    sha256: str = ""
    partial_scan: bool = False
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tool_runs: list[ToolRun] = field(default_factory=list)
    coverage: Coverage = field(default_factory=Coverage)
    manifest: ManifestModel = field(default_factory=ManifestModel)
    network_security: NetworkSecurityModel = field(default_factory=NetworkSecurityModel)
    findings: list[Finding] = field(default_factory=list)
    check_results: list[CheckResult] = field(default_factory=list)
    source_results: list[SourceResult] = field(default_factory=list)
    rule_notes: list[RuleNote] = field(default_factory=list)
    source_recovery: dict | None = None


@dataclass
class ObfuscationStats:
    class_count: int
    short_name_ratio: float
    median_length: float
    average_length: float
    examples: list[str]


@dataclass
class RuleDecisionProfile:
    rule_id: str
    required_evidence_groups: tuple[str, ...] = ()
    optional_evidence_groups: tuple[str, ...] = ()
    negative_evidence_groups: tuple[str, ...] = ()
    suppressors: tuple[str, ...] = ()
    minimum_score: int = 1
    severity_cap: str = "Critical"
    confidence_cap: str = "High"
    default_status: str = ""
    confirmed_status_conditions: tuple[str, ...] = ()
    observation_only_conditions: tuple[str, ...] = ()
    max_evidence_per_group: int = 0  # 0 = unlimited
    group_weights: dict[str, int] = field(default_factory=dict)
    explanation: str = ""
    review_required: bool = True


@dataclass
class DecisionResult:
    should_emit: bool
    severity: str
    confidence: str
    status: str
    reason: str
    selected_evidences: list[Evidence]
    suppressed_by: list[str]
    review_required: bool
    evidence_groups: dict[str, int] = field(default_factory=dict)
