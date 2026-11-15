"""
HTML rendering helpers for RAMO Investigation Timeline report.

Moved from RAMO_V5.py section:
  [ SECTION: HTML RENDERING HELPERS — Investigation Timeline design ]
Public helpers used by build_html_report(). They are intentionally small,
pure, and side-effect-free so they can be unit-tested in isolation. All
user-facing text reaches the document through html_escape() — APK content
is never embedded raw.
"""

from __future__ import annotations

import hashlib
import html
import re
from pathlib import Path
from typing import Iterable, Optional

try:
    from ramo.constants import (
        MASVS_21_CATEGORY_ORDER,
        MASVS_21_CATEGORY_TITLES,
        STANDARD_BASE_URLS,
        STANDARD_URLS,
        SEVERITY_ORDER,
    )
except ImportError:  # Backward compatibility when constants.py has not reached phase 1 yet.
    from ramo.constants import CATEGORY_TITLES, SEVERITY_ORDER

    MASVS_21_CATEGORY_ORDER = ["V2", "V3", "V4", "V5", "V6", "V7", "V8"]
    MASVS_21_CATEGORY_TITLES = CATEGORY_TITLES
    STANDARD_BASE_URLS = {}
    STANDARD_URLS = {}
from ramo.models import Evidence, Finding, ReportModel


EVIDENCE_VIEWER_DIR = "evidence_viewer"


def evidence_viewer_filename_for_path(raw_path: str) -> str:
    """Return the deterministic HTML viewer filename for an evidence path.

    The filename is based on a safe basename plus a hash of the public logical
    path. This avoids collisions when two decompiled files share the same name
    in different packages/directories without encoding a physical path.
    """
    raw_path = raw_path or ""
    try:
        original_name = Path(raw_path).name or "evidence-source"
    except (TypeError, ValueError):
        original_name = "evidence-source"
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", original_name).strip("._-")
    safe_name = safe_name[:90] or "evidence-source"
    digest = hashlib.sha256(raw_path.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
    return f"{safe_name}.{digest}.html"


def evidence_viewer_href(raw_path: str, line_no: Optional[int]) -> str:
    """Relative link from the report HTML to the generated evidence viewer.

    When a line number exists, the link targets #L<number> so the browser opens
    the viewer and jumps directly to the relevant source line.
    """
    if not raw_path:
        return ""
    anchor = f"#L{line_no}" if line_no is not None else ""
    return f"{EVIDENCE_VIEWER_DIR}/{evidence_viewer_filename_for_path(raw_path)}{anchor}"


def html_escape(value) -> str:
    """Escape an arbitrary value for safe HTML text-node emission. None becomes
    empty and non-strings are coerced to str() before escaping so that an integer
    or other primitive in a Finding field never crashes the report."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return html.escape(value, quote=False)


def html_attr(value) -> str:
    """Escape an arbitrary value for safe HTML attribute emission.

    Attribute contexts need quote=True; text-node escaping intentionally keeps
    quote=False to avoid noisy report text.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return html.escape(value, quote=True)


def severity_badge_class(severity: str) -> str:
    s = (severity or "").lower()
    if s in {"critical", "high"}:
        return "badge high"
    if s == "medium":
        return "badge medium"
    if s == "info":
        return "badge info"
    return "badge low"


def confidence_badge_class(confidence: str) -> str:
    c = (confidence or "").lower()
    if c == "high":
        return "badge ok"
    if c == "medium":
        return "badge medium"
    return "badge low"


def status_badge_class(status: str) -> str:
    s = (status or "").lower()
    if s in {"confirmed", "risky"}:
        return "badge high"
    if s == "enabled":
        return "badge medium"
    if s == "observed":
        return "badge info"
    return "badge low"


def safe_join(values: Iterable[str], sep: str = ", ") -> str:
    return sep.join(v for v in values if v)


def format_duration_short(seconds: float) -> str:
    """Compact runtime string used in the summary card (e.g. '203s' or '12m')."""
    try:
        secs = float(seconds or 0)
    except (TypeError, ValueError):
        return "-"
    if secs <= 0:
        return "0s"
    if secs < 60:
        return f"{secs:.0f}s"
    minutes = secs / 60.0
    if minutes < 60:
        return f"{minutes:.1f}m"
    hours = minutes / 60.0
    return f"{hours:.1f}h"


def render_metric(label: str, value: str, hint: str = "") -> str:
    hint_html = f"<div class='hint'>{html_escape(hint)}</div>" if hint else ""
    return (
        "<div class='metric'>"
        f"<div class='label'>{html_escape(label)}</div>"
        f"<div class='value'>{html_escape(str(value))}</div>"
        f"{hint_html}"
        "</div>"
    )


STANDARD_GROUP_ORDER = ("MASVS", "MASWE", "MASTG", "CWE")


def standard_category_for(finding: Finding) -> str:
    """Return the display category, preferring the MASVS 2.1 mapping."""
    return getattr(finding, "standard_category", "") or finding.category or ""


def standards_for_finding(finding: Finding) -> dict[str, list[str]]:
    """Return normalized standards mapping from a Finding.

    Phase 2/3 Findings have `standards`; older reports do not. This function
    keeps the HTML renderer backward-compatible with old JSON/report objects.
    """
    raw = getattr(finding, "standards", None) or {}
    normalized: dict[str, list[str]] = {}
    if isinstance(raw, dict):
        for group, values in raw.items():
            if values is None:
                continue
            if isinstance(values, str):
                vals = [values]
            else:
                try:
                    vals = list(values)
                except TypeError:
                    vals = [str(values)]
            cleaned = [str(v) for v in vals if v]
            if cleaned:
                normalized[str(group)] = list(dict.fromkeys(cleaned))
    return normalized


def standard_url_for(identifier: str, group: str = "") -> str:
    """Resolve a standards identifier to a URL when the mapping is known.

    MASWE is still beta and currently uses a mix of root-level pages
    (for example /MASWE-0007/) and category-nested pages
    (for example /MASWE/MASVS-CRYPTO/MASWE-0014/). Therefore exact
    STANDARD_URLS entries always win. For unknown MASWE IDs, use the
    root-level fallback instead of generating /MASWE/MASWE-XXXX/.
    """
    ident = str(identifier or "").strip()
    if not ident:
        return ""
    if ident in STANDARD_URLS:
        return STANDARD_URLS[ident]
    if ident.startswith("CWE-"):
        number = ident.split("-", 1)[1]
        if number.isdigit():
            base = STANDARD_BASE_URLS.get("CWE", "https://cwe.mitre.org/data/definitions/")
            return f"{base.rstrip('/')}/{number}.html"
    if ident.startswith("MASWE-") or group == "MASWE":
        return f"https://mas.owasp.org/{ident}/"
    group = group or ident.split("-", 1)[0]
    base = STANDARD_BASE_URLS.get(group, "")
    if base:
        return f"{base.rstrip('/')}/{ident}/"
    return ""


def render_standard_label(identifier: str, group: str = "", *, class_name: str = "badge info") -> str:
    """Render a standards identifier as a badge, linked when a URL is available."""
    url = standard_url_for(identifier, group)
    label = html_escape(identifier)
    if url:
        return (
            f"<a class='{html_attr(class_name)}' href='{html_attr(url)}' "
            "target='_blank' rel='noopener noreferrer'>"
            f"{label}</a>"
        )
    return f"<span class='{html_attr(class_name)}'>{label}</span>"


def iter_standard_items(finding: Finding) -> list[tuple[str, str]]:
    standards = standards_for_finding(finding)
    items: list[tuple[str, str]] = []
    for group in STANDARD_GROUP_ORDER:
        items.extend((group, value) for value in standards.get(group, []))
    for group in sorted(k for k in standards.keys() if k not in STANDARD_GROUP_ORDER):
        items.extend((group, value) for value in standards.get(group, []))
    return items


def compact_standard_tokens(finding: Finding, limit: int = 6) -> list[str]:
    """Small standards list for the finding summary rule line."""
    tokens: list[str] = []
    for _group, value in iter_standard_items(finding):
        if value not in tokens:
            tokens.append(value)
        if len(tokens) >= limit:
            break
    return tokens


def render_standard_chips(finding: Finding) -> str:
    category = standard_category_for(finding)
    chips: list[str] = []
    if category:
        chips.append(render_standard_label(category, "MASVS", class_name="badge info"))
    for group, value in iter_standard_items(finding):
        if value == category:
            continue
        class_name = "badge info" if group in {"MASVS", "MASTG"} else "badge low"
        chips.append(render_standard_label(value, group, class_name=class_name))
    if not chips:
        return ""
    return "<div class='tag-chips'>" + "".join(chips) + "</div>"


def render_evidence_block(finding: Finding) -> str:
    """Evidence record box.

    Each evidence row keeps the file path and the eye-button in one horizontal
    row. The eye-button points to the generated HTML evidence viewer and, when
    Evidence.line_no is available, jumps directly to that line using #L<number>.
    The public logical source label is also stored in ``data-path`` as a
    non-sensitive fallback for browsers that block the generated viewer popup.
    """
    if not finding.evidences:
        return (
            "<div class='evidence'>"
            "<div class='evidence-head'>Evidence record</div>"
            "<div class='evidence-row'><span class='code'>No evidence captured.</span></div>"
            "</div>"
        )
    rows: list[str] = []
    for ev in finding.evidences:
        raw_path = ev.path or ""
        display_path = html_escape(raw_path)
        viewer_href = evidence_viewer_href(raw_path, ev.line_no)

        eye_button_html = ""
        if raw_path and not (ev.source_type == "native" and ev.apk_entry_ordinal is not None):
            line_title = f" at line {ev.line_no}" if ev.line_no is not None else ""
            data_line = "" if ev.line_no is None else f" data-line='{html_attr(ev.line_no)}'"
            eye_button_html = (
                "<button type='button' class='eye-btn' "
                f"data-path='{html_attr(raw_path)}' "
                f"data-viewer-href='{html_attr(viewer_href)}'"
                f"{data_line} "
                f"title='Open evidence viewer{html_attr(line_title)}'"
                ">"
                # Inline SVG eye icon - no external resources.
                "<svg viewBox='0 0 24 24' width='14' height='14' aria-hidden='true' focusable='false'>"
                "<path fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round' "
                "d='M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z'/>"
                "<circle cx='12' cy='12' r='3' fill='none' stroke='currentColor' stroke-width='2'/>"
                "</svg>"
                "<span class='sr-only'>Open evidence viewer</span>"
                "</button>"
            )

        line_html = ""
        if ev.line_no is not None:
            line_html = f" <span class='evidence-line'>L{ev.line_no}</span>"
        if ev.byte_offset is not None:
            line_html = f" <span class='evidence-line'>Offset 0x{ev.byte_offset:x}</span>"
        if ev.apk_entry_ordinal is not None:
            line_html += f" <span class='evidence-group'>ZIP #{ev.apk_entry_ordinal}</span>"

        group_html = ""
        if ev.group:
            group_html = f" <span class='evidence-group'>[{html_escape(ev.group)}]</span>"

        path_line_html = (
            "<div class='path evidence-path-row'>"
            "<span class='path-main'>"
            f"<span class='path-text'>{display_path}</span>"
            f"{line_html}{group_html}"
            "</span>"
            f"{eye_button_html}"
            "</div>"
        )
        rows.append(
            "<div class='evidence-row'>"
            f"{path_line_html}"
            f"<span class='code'>{html_escape(ev.snippet or '')}</span>"
            "</div>"
        )
    truncated_html = ""
    if finding.truncated_evidence_count:
        truncated_html = (
            "<div class='evidence-row'>"
            f"<span class='code' style='color:#fbbf24'>+ {finding.truncated_evidence_count} additional evidence lines omitted by --max-evidence</span>"
            "</div>"
        )
    return (
        "<div class='evidence'>"
        "<div class='evidence-head'>Evidence record</div>"
        f"{''.join(rows)}{truncated_html}"
        "</div>"
    )


def render_references(finding: Finding) -> str:
    standards = standards_for_finding(finding)
    groups_html: list[str] = []
    consumed_labels: set[str] = set()

    for group in STANDARD_GROUP_ORDER:
        values = standards.get(group, [])
        if not values:
            continue
        consumed_labels.update(values)
        chips = "".join(
            render_standard_label(
                value,
                group,
                class_name="badge info" if group in {"MASVS", "MASTG"} else "badge low",
            )
            for value in values
        )
        groups_html.append(
            "<div class='reference-group'>"
            f"<div class='reference-group-title'>{html_escape(group)}</div>"
            f"<div class='reference-group-items'>{chips}</div>"
            "</div>"
        )

    additional_refs: list[str] = []
    for ref in finding.references or []:
        ref_text = str(ref or "").strip()
        if not ref_text or ref_text in consumed_labels:
            continue
        additional_refs.append(ref_text)

    if additional_refs:
        items = "".join(f"<li>{html_escape(ref)}</li>" for ref in additional_refs)
        groups_html.append(
            "<div class='reference-group'>"
            "<div class='reference-group-title'>Additional references</div>"
            f"<ul class='reference-list'>{items}</ul>"
            "</div>"
        )

    if not groups_html:
        return ""
    return (
        "<details class='references-box'>"
        "<summary>References &amp; mappings</summary>"
        "<div class='references-inner'>"
        "<div class='references-grid'>"
        f"{''.join(groups_html)}"
        "</div>"
        "</div>"
        "</details>"
    )


def render_decision_details(finding: Finding) -> str:
    """Optional explanatory block: decision_reason + evidence_groups counters."""
    parts: list[str] = []
    if finding.decision_reason:
        parts.append(
            "<div class='reco' style='border-left-color:#94a3b8;background:#f1f5f9;color:#334155'>"
            f"<b>Decision:</b> {html_escape(finding.decision_reason)}"
            "</div>"
        )
    if finding.evidence_groups:
        groups_html = " ".join(
            f"<span class='badge low'>{html_escape(g)}: {count}</span>"
            for g, count in sorted(finding.evidence_groups.items())
        )
        parts.append(f"<div class='meta' style='margin-top:8px'>{groups_html}</div>")
    return "".join(parts)


def render_timeline_finding(finding: Finding, idx: int) -> str:
    """A single chapter card inside the Finding timeline."""
    standard_category = standard_category_for(finding)
    standard_tokens = compact_standard_tokens(finding)
    tag_blob_parts = list(finding.tags) + [
        finding.category,
        standard_category,
        finding.source_type,
        finding.status,
        *standard_tokens,
    ]
    data_tags = " ".join(safe_join(tag_blob_parts, " ").lower().split())
    data_sev = html_attr(finding.severity)
    is_open = (finding.severity in {"Critical", "High"}) or (finding.confidence == "High")
    open_attr = " open" if is_open else ""

    summary_badges = [
        f"<span class='{severity_badge_class(finding.severity)}'>{html_escape(finding.severity)}</span>",
        f"<span class='{confidence_badge_class(finding.confidence)}'>{html_escape(finding.confidence)} confidence</span>",
        f"<span class='{status_badge_class(finding.status)}'>{html_escape(finding.status)}</span>",
    ]
    if finding.source_type:
        summary_badges.append(f"<span class='badge info'>{html_escape(finding.source_type)}</span>")
    if standard_category:
        summary_badges.append(f"<span class='badge info'>{html_escape(standard_category)}</span>")

    facts = [
        ("Rule", finding.rule_id),
        ("Category", standard_category or finding.category),
        ("Files", str(finding.file_count)),
        ("Evidence", str(finding.evidence_count_total)),
    ]
    fact_html = "".join(
        "<div class='fact-pill'>"
        f"<b>{html_escape(label)}</b>"
        f"<span class='fact-value'>{html_escape(value)}</span>"
        "</div>"
        for label, value in facts if value
    )
    finding_facts_html = f"<div class='finding-facts'>{fact_html}</div>" if fact_html else ""

    standard_chips_html = render_standard_chips(finding)
    standards_box_html = ""
    if standard_chips_html:
        standards_box_html = (
            "<div class='info-box standards-box'>"
            "<div class='info-box-title'>Standards mapping</div>"
            f"{standard_chips_html}"
            "</div>"
        )

    visible_tags = [tag for tag in finding.tags if tag and tag not in {standard_category, finding.category}]
    tags_box_html = ""
    if visible_tags:
        tags_box_html = (
            "<div class='info-box tags-box'>"
            "<div class='info-box-title'>Signals</div>"
            "<div class='tag-chips'>"
            + "".join(f"<span class='badge low'>{html_escape(tag)}</span>" for tag in visible_tags)
            + "</div></div>"
        )

    description = html_escape(finding.description) or "No additional description."
    recommendation = html_escape(finding.recommendation) or "Review the listed evidence and apply the relevant remediation."
    references_html = render_references(finding)
    return (
        f"<details class='chapter-card search-target' id='finding-{idx}' "
        f"data-sev='{data_sev}' data-tags='{html_attr(data_tags)}'{open_attr}>"
        "<summary>"
        "<div class='summary-text'>"
        f"<div class='finding-title'>{html_escape(finding.title)}</div>"
        f"{finding_facts_html}"
        "</div>"
        f"<div class='meta'>{''.join(summary_badges)}</div>"
        "</summary>"
        "<div class='chapter-body'>"
        f"{standards_box_html}"
        f"<p class='narrative'>{description}</p>"
        f"<div class='reco'><b>Recommendation:</b> {recommendation}</div>"
        f"{tags_box_html}"
        f"{render_evidence_block(finding)}"
        f"{render_decision_details(finding)}"
        f"{references_html}"
        "</div>"
        "</details>"
    )


def render_tool_health(report: ReportModel) -> str:
    if not report.tool_runs:
        return "<div class='desc'>No tool runs recorded.</div>"
    rows: list[str] = []
    for tool in report.tool_runs:
        status_lc = (tool.status or "").lower()
        if status_lc == "success":
            badge = "badge ok"
            interpretation = "Extraction completed."
        elif status_lc in {"failed", "timeout", "error"}:
            badge = "badge high"
            interpretation = "Coverage may be partial."
        elif status_lc == "skipped":
            badge = "badge low"
            interpretation = "Tool skipped; relevant coverage may be missing."
        else:
            badge = "badge low"
            interpretation = "Status unknown; review tool output."
        note = tool.note or ""
        # Always show the interpretation; append the operator note if present
        # so reviewers see both the canonical interpretation and any custom message.
        if note:
            display = f"{interpretation} {note}"
        else:
            display = interpretation
        exit_text = "-" if tool.exit_code is None else str(tool.exit_code)
        rows.append(
            "<tr>"
            f"<td>{html_escape(tool.name)}</td>"
            f"<td><span class='{badge}'>{html_escape(tool.status or 'unknown')}</span></td>"
            f"<td>{tool.duration_seconds:.2f}s</td>"
            f"<td>{html_escape(exit_text)}</td>"
            f"<td>{html_escape(display)}</td>"
            "</tr>"
        )
    return (
        "<div class='table-wrap'><table class='table'>"
        "<thead><tr><th>Tool</th><th>Status</th><th>Duration</th><th>Exit</th><th>Interpretation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table></div>"
    )


def render_methodology_map(report: ReportModel, category_counts: dict[str, int]) -> str:
    cards: list[str] = []
    for code in MASVS_21_CATEGORY_ORDER:
        count = category_counts.get(code, 0)
        title = MASVS_21_CATEGORY_TITLES.get(code, code)
        link = standard_url_for(code, "MASVS")
        code_html = html_escape(code)
        if link:
            code_html = (
                f"<a href='{html_attr(link)}' target='_blank' rel='noopener noreferrer'>"
                f"{code_html}</a>"
            )
        cards.append(
            "<div class='method'>"
            f"<b>{code_html}</b>"
            f"<span>{html_escape(title)}</span>"
            f"<strong>{count}</strong>"
            "</div>"
        )
    return f"<div class='method-grid'>{''.join(cards)}</div>"


def render_file_appendix(findings_by_file: dict[str, list[tuple[Finding, Evidence]]]) -> str:
    if not findings_by_file:
        return "<div class='desc'>No file-bound evidence captured.</div>"
    severity_rank = SEVERITY_ORDER
    cards: list[str] = []
    for path in sorted(findings_by_file.keys()):
        rows = findings_by_file[path]
        unique_findings: list[Finding] = []
        seen_rule_ids: set[str] = set()
        for finding, _ev in rows:
            if finding.rule_id in seen_rule_ids:
                continue
            seen_rule_ids.add(finding.rule_id)
            unique_findings.append(finding)
        if not unique_findings:
            continue
        unique_findings.sort(key=lambda f: severity_rank.get(f.severity, 0), reverse=True)
        worst_sev = unique_findings[0].severity if unique_findings else "Low"
        title_badges = [
            f"<span class='{severity_badge_class(worst_sev)}'>{len(unique_findings)} finding{'s' if len(unique_findings) != 1 else ''}</span>",
        ]
        categories_seen: list[str] = []
        for f in unique_findings:
            display_category = standard_category_for(f) or f.category
            if display_category not in categories_seen:
                categories_seen.append(display_category)
        title_badges.extend(
            f"<span class='badge info'>{html_escape(c)}</span>" for c in categories_seen[:4]
        )
        items_html = "".join(
            "<div class='desc' style='margin-top:6px'>"
            f"<span class='badge low'>{html_escape(f.rule_id)}</span> "
            f"<span class='badge info'>{html_escape(standard_category_for(f) or f.category)}</span> "
            f"<span class='{severity_badge_class(f.severity)}'>{html_escape(f.severity)}</span> "
            f"{html_escape(f.title)}"
            "</div>"
            for f in unique_findings[:6]
        )
        remainder = ""
        if len(unique_findings) > 6:
            remainder = (
                f"<div class='desc' style='margin-top:6px'>+ {len(unique_findings) - 6} more finding(s) for this file</div>"
            )
        cards.append(
            "<div class='file'>"
            f"<code>{html_escape(path)}</code>"
            f"<div class='meta' style='justify-content:flex-start;margin-top:4px'>{''.join(title_badges)}</div>"
            f"{items_html}{remainder}"
            "</div>"
        )
    return f"<div class='file-list'>{''.join(cards)}</div>"
