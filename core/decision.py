"""
Rule decision profile system and evidence scoring.

Moved from RAMO_V5.py section:
  [ SECTION: RULE DECISION PROFILES / EVIDENCE SCORING ]

Unified rule-decision pipeline. Each noisy rule can declare a RuleDecisionProfile
describing which evidence groups must / may / must-not be present, how much each
group contributes to a numeric score, the maximum severity/confidence/status the
rule may emit at, and the conditions that elevate a finding to "Confirmed" or
downgrade it to "Observed" / "Note". evaluate_rule_decision() then returns a
DecisionResult describing exactly how AnalysisContext.add_finding() should emit
(or suppress) the finding.

The system is intentionally additive:
  - Rules without a profile keep behaving exactly as before.
  - Rules with a profile go through the new scoring pipeline.
  - All severity / confidence / status changes are *capped* downwards only,
    so a rule profile never escalates a finding above what the rule author
    declared at the call-site.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Optional, Sequence

from ramo.constants import CONFIDENCE_ORDER, SEVERITY_ORDER, STATUS_ORDER
from ramo.models import (
    DecisionResult,
    Evidence,
    ManifestComponent,
    NetworkSecurityModel,
    RuleDecisionProfile,
)
from ramo.search.filters import (
    is_probably_documentation_path,
    is_probably_library_path,
    is_probably_test_or_sample_path,
)

if TYPE_CHECKING:
    pass  # AnalysisContext is referenced only as a string annotation below


# Registry of profiles. Populated below. Rules without entries pass through unchanged.
RULE_DECISION_PROFILES: dict[str, RuleDecisionProfile] = {}


def _register_profile(profile: RuleDecisionProfile) -> None:
    RULE_DECISION_PROFILES[profile.rule_id] = profile


def _rank(value: str, order: dict[str, int]) -> int:
    return order.get(value, 0)


def _clamp_down(current: str, cap: str, order: dict[str, int]) -> str:
    if current not in order or cap not in order:
        return current
    if order[current] <= order[cap]:
        return current
    return cap


def is_placeholder_evidence_value(snippet: str) -> bool:
    """True for obvious placeholder/example strings inside evidence snippets."""
    if not snippet:
        return True
    lowered = snippet.lower()
    placeholder_markers = (
        "example", "sample", "dummy", "changeme", "replace_me", "replaceme",
        "your_key", "your-key", "your_api", "your-api", "your_token", "your-token",
        "todo", "fixme", "lorem", "xxxx", "0000", "placeholder", "mock",
    )
    return any(marker in lowered for marker in placeholder_markers)


def has_safe_sql_marker(text: str) -> bool:
    """True when the surrounding text shows parameterised query usage."""
    if not text:
        return False
    return bool(re.search(
        r"(?i)(?:selectionArgs|\?\s*,|\?\s*\)|DatabaseUtils\.sqlEscapeString|"
        r"SQLiteQueryBuilder|PreparedStatement|bindString|bindLong|bindDouble|bindBlob|bindNull)",
        text,
    ))


def has_debug_only_guard(text: str) -> bool:
    """True when the surrounding text gates logging behind a debug-only check."""
    if not text:
        return False
    return bool(re.search(
        r"(?i)(?:BuildConfig\.DEBUG|isLoggable\s*\(|if\s*\(\s*DEBUG\b|"
        r"if\s*\(\s*BuildConfig\.DEBUG\b|@VisibleForTesting)",
        text,
    ))


def has_encryption_context(text: str) -> bool:
    """True when nearby code suggests the value is protected before storage."""
    if not text:
        return False
    return bool(re.search(
        r"(?i)(?:EncryptedSharedPreferences|MasterKey|EncryptedFile|Keystore|"
        r"AndroidKeyStore|Cipher\.getInstance|SecretKeySpec|KeyGenParameterSpec|"
        r"PBEKeySpec|AES/GCM|AES/CBC|TinkConfig|Tink\.|com\.google\.crypto\.tink)",
        text,
    ))


def has_network_context(text: str) -> bool:
    """True when nearby code looks like real network/HTTP usage rather than docs."""
    if not text:
        return False
    return bool(re.search(
        r"(?i)(?:OkHttpClient|Retrofit|HttpURLConnection|HttpsURLConnection|"
        r"WebView|webView\.loadUrl|baseUrl\s*\(|\.url\s*\(|\.client\s*\(|"
        r"\bRequest\.Builder|\bnewBuilder\b|HttpClient|RestTemplate|"
        r"\bendpoint\b|\bbase_?url\b|\bapi_?host\b)",
        text,
    ))


def is_external_reachable_component(component: ManifestComponent) -> bool:
    """A component is meaningfully externally reachable if it is exported, not a
    launcher, has no permission protection, and has either browsable filters
    (deep links) or any intent-filter that hints at external invocation."""
    if not component.effective_exported:
        return False
    if component.is_launcher:
        return False
    if component.protection_declared:
        return False
    if component.browsable:
        return True
    if component.kind == "provider":
        return True
    return component.intent_filters > 0


def is_app_wide_network_policy(network_model: NetworkSecurityModel) -> bool:
    """True when cleartext / user CA trust applies app-wide (not just per-domain)."""
    if network_model.base_cleartext_permitted is True:
        return True
    if network_model.base_trusts_user_certificates:
        return True
    if network_model.cleartext_permitted is True and not network_model.cleartext_domains:
        return True
    return False


def _classify_evidence(rule_id: str, ev: Evidence) -> set[str]:
    """Return suppressor tags that apply to this evidence (independent of group)."""
    tags: set[str] = set()
    path = ev.path or ""
    if is_probably_test_or_sample_path(path):
        tags.add("test_or_sample_path")
    if is_probably_documentation_path(path):
        tags.add("documentation_path")
    if is_probably_library_path(path):
        tags.add("library_path")
    snippet = ev.snippet or ""
    if is_placeholder_evidence_value(snippet):
        tags.add("placeholder_value")
    if rule_id == "V2-HARDCODED-SECRETS" and snippet:
        if re.search(
            r"(?:AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
            r"xox[baprs]-[A-Za-z0-9\-]{10,}|sk_(?:live|test)_[0-9A-Za-z]{16,}|"
            r"BEGIN (?:RSA|DSA|EC|OPENSSH|PGP|PRIVATE) KEY|"
            r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}\.[A-Za-z0-9._-]{8,})",
            snippet, re.IGNORECASE,
        ):
            tags.add("strong_secret_pattern")
    return tags


def evaluate_rule_decision(
    rule_id: str,
    evidences_by_group: dict[str, Sequence[Evidence]],
    profile: RuleDecisionProfile,
    *,
    severity: str,
    confidence: str,
    status: str,
    context: Optional["AnalysisContext"] = None,  # noqa: F821 - forward ref
) -> DecisionResult:
    """Decide whether to emit a finding, and how.

    The function is pure with respect to the input dictionaries; it does NOT
    mutate the context. Callers are expected to copy the result into the
    finding they emit (or skip emission entirely if should_emit=False).
    """
    suppressed_by: list[str] = []
    reasons: list[str] = []
    selected: list[Evidence] = []
    seen_keys: set[tuple] = set()
    group_counts: dict[str, int] = {}
    score = 0
    has_strong_secret = False

    for group, evidences in evidences_by_group.items():
        kept: list[Evidence] = []
        for ev in evidences:
            classification = _classify_evidence(rule_id, ev)
            if "strong_secret_pattern" in classification:
                has_strong_secret = True
            drop = False
            for tag in classification:
                if tag in profile.suppressors and tag != "strong_secret_pattern":
                    drop = True
                    suppressed_by.append(f"{group}:{tag}")
                    break
            if drop:
                continue
            if profile.max_evidence_per_group and len(kept) >= profile.max_evidence_per_group:
                break
            kept.append(ev)
        if kept:
            group_counts[group] = len(kept)
            weight = profile.group_weights.get(group, 1)
            score += weight * len(kept)
            for ev in kept:
                key = (ev.path or "", ev.line_no or 0, ev.snippet or "")
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                selected.append(ev)

    for neg in profile.negative_evidence_groups:
        if group_counts.get(neg, 0) > 0:
            return DecisionResult(
                should_emit=False,
                severity=severity, confidence=confidence, status=status,
                reason=f"suppressed by negative evidence group '{neg}'",
                selected_evidences=[],
                suppressed_by=[f"negative:{neg}"],
                review_required=False,
                evidence_groups=group_counts,
            )

    missing_required = [g for g in profile.required_evidence_groups if group_counts.get(g, 0) == 0]
    if missing_required:
        return DecisionResult(
            should_emit=False,
            severity=severity, confidence=confidence, status=status,
            reason=f"missing required evidence groups: {','.join(missing_required)}",
            selected_evidences=[],
            suppressed_by=[f"missing:{g}" for g in missing_required],
            review_required=False,
            evidence_groups=group_counts,
        )

    if score < profile.minimum_score:
        return DecisionResult(
            should_emit=False,
            severity=severity, confidence=confidence, status=status,
            reason=f"evidence score {score} below minimum {profile.minimum_score}",
            selected_evidences=[],
            suppressed_by=["low_score"],
            review_required=False,
            evidence_groups=group_counts,
        )

    out_severity = _clamp_down(severity, profile.severity_cap, SEVERITY_ORDER)
    out_confidence = _clamp_down(confidence, profile.confidence_cap, CONFIDENCE_ORDER)
    out_status = status or profile.default_status or status

    confirmed = False
    if "strong_secret_pattern" in profile.confirmed_status_conditions and has_strong_secret:
        confirmed = True
    if "all_required_present" in profile.confirmed_status_conditions and not missing_required:
        if len(profile.required_evidence_groups) >= 2:
            confirmed = True
    if "app_wide_policy" in profile.confirmed_status_conditions:
        if context is not None and is_app_wide_network_policy(context.report.network_security):
            confirmed = True

    observation = False
    if "single_evidence" in profile.observation_only_conditions and len(selected) <= 1:
        observation = True
    if "no_strong_secret" in profile.observation_only_conditions and not has_strong_secret:
        observation = True
    if "domain_scoped_policy" in profile.observation_only_conditions:
        if context is not None and not is_app_wide_network_policy(context.report.network_security):
            if (context.report.network_security.cleartext_domains
                    or context.report.network_security.user_certificate_domains):
                observation = True

    if confirmed and not observation:
        out_status = "Confirmed"
        reasons.append("strong evidence: Confirmed")
    elif observation:
        out_status = "Observed"
        out_severity = _clamp_down(out_severity, "Low", SEVERITY_ORDER)
        out_confidence = _clamp_down(out_confidence, "Medium", CONFIDENCE_ORDER)
        reasons.append("downgraded: observation-only condition met")
    else:
        if profile.default_status:
            if STATUS_ORDER.get(profile.default_status, 0) <= STATUS_ORDER.get(out_status, 0):
                out_status = profile.default_status

    if len(selected) <= 2 and not confirmed:
        out_confidence = _clamp_down(out_confidence, "Medium", CONFIDENCE_ORDER)
        if out_status == "Confirmed":
            out_status = "Risky"
            reasons.append("limited evidence: status capped to Risky")

    reasons.append(f"score={score}")
    reasons.append("groups=" + ",".join(f"{g}:{c}" for g, c in sorted(group_counts.items())))
    reason_text = "; ".join(reasons)

    return DecisionResult(
        should_emit=True,
        severity=out_severity,
        confidence=out_confidence,
        status=out_status,
        reason=reason_text,
        selected_evidences=selected,
        suppressed_by=suppressed_by,
        review_required=profile.review_required,
        evidence_groups=group_counts,
    )


# --- Profile registrations for the noisiest rules ---
_register_profile(RuleDecisionProfile(
    rule_id="V2-HARDCODED-SECRETS",
    required_evidence_groups=("secret_value",),
    optional_evidence_groups=("sensitive_identifier",),
    suppressors=("test_or_sample_path", "documentation_path", "library_path", "placeholder_value"),
    minimum_score=1,
    severity_cap="High",
    confidence_cap="High",
    default_status="Risky",
    confirmed_status_conditions=("strong_secret_pattern",),
    observation_only_conditions=("no_strong_secret",),
    group_weights={"secret_value": 2, "sensitive_identifier": 1},
    explanation="Only emit at High when a well-known vendor pattern is present; generic name+entropy assignments are Observed.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V5-HTTP-URL-LITERALS",
    required_evidence_groups=("http_url",),
    suppressors=("test_or_sample_path", "documentation_path"),
    minimum_score=1,
    severity_cap="Low",
    confidence_cap="Medium",
    default_status="Observed",
    explanation="HTTP literals are an observation; combine with NSC analysis before treating as a vulnerability.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
    required_evidence_groups=("scoped_cleartext",),
    suppressors=(),
    minimum_score=1,
    severity_cap="Low",
    confidence_cap="Medium",
    default_status="Observed",
    observation_only_conditions=("domain_scoped_policy",),
    explanation="Domain-scoped cleartext exceptions are not app-wide cleartext; keep them as Observed.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
    required_evidence_groups=("scoped_user_ca",),
    minimum_score=1,
    severity_cap="Low",
    confidence_cap="Medium",
    default_status="Observed",
    observation_only_conditions=("domain_scoped_policy",),
    explanation="Domain-scoped user CA trust is review-only, not an application-wide failure.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V6-RAW-SQL-CONCAT",
    required_evidence_groups=("sql_sink", "concat_or_format", "tainted_input"),
    negative_evidence_groups=("safe_marker",),
    minimum_score=2,
    severity_cap="High",
    confidence_cap="High",
    default_status="Risky",
    confirmed_status_conditions=("all_required_present",),
    explanation="Need a sink + concatenation + tainted source in the same statement; selectionArgs/? placeholders suppress.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V2-SENSITIVE-LOGGING",
    required_evidence_groups=("log_sink", "sensitive_identifier"),
    negative_evidence_groups=("debug_guard",),
    minimum_score=2,
    severity_cap="Medium",
    confidence_cap="Medium",
    default_status="Risky",
    explanation="Need a log sink AND a sensitive identifier in the same call arguments; BuildConfig.DEBUG guard suppresses.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V6-EXPORTED-COMPONENTS-NO-PERMISSION",
    required_evidence_groups=("exported_component",),
    optional_evidence_groups=("external_reachability",),
    suppressors=("library_path",),
    minimum_score=1,
    severity_cap="Medium",
    confidence_cap="Medium",
    default_status="Observed",
    observation_only_conditions=("single_evidence",),
    explanation="Treat exported components as review-required observations unless additional reachability signal is present.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V6-WEBVIEW-JS-INTERFACE",
    required_evidence_groups=("js_enabled", "interface_added"),
    optional_evidence_groups=("remote_loader",),
    suppressors=("library_path", "test_or_sample_path"),
    minimum_score=2,
    severity_cap="Medium",
    confidence_cap="Medium",
    default_status="Observed",
    confirmed_status_conditions=("all_required_present",),
    observation_only_conditions=("single_evidence",),
    explanation="JS-enabled + addJavascriptInterface in the same block; elevate only with an additional remote-loader signal.",
))
_register_profile(RuleDecisionProfile(
    rule_id="V5-CLEARTEXT-TRAFFIC",
    required_evidence_groups=("app_wide_cleartext",),
    minimum_score=1,
    severity_cap="Medium",
    confidence_cap="High",
    default_status="Enabled",
    confirmed_status_conditions=("app_wide_policy",),
    explanation="Only app-wide cleartext config maps to the global cleartext finding.",
    review_required=False,
))
