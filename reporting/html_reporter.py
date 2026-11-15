"""
HTML report builder for RAMO Investigation Timeline design.

Moved from RAMO_V5.py section:
  [ SECTION: HTML REPORT — Investigation Timeline ]
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Optional, Sequence

from ramo.core.path_privacy import PathPrivacy, public_report_copy
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.models import Evidence, Finding, ReportModel
from ramo.core.context import score_finding
from ramo.core.check_results import check_execution_line
from ramo.core.apk_recovery import recovery_summary_lines
from ramo.rules.registry import get_rule_identity
from ramo.reporting.native_report import NativeReport, render_native_report_html
from ramo.reporting.html_helpers import (
    html_escape,
    html_attr,
    severity_badge_class,
    confidence_badge_class,
    status_badge_class,
    safe_join,
    format_duration_short,
    render_metric,
    render_evidence_block,
    render_references,
    render_decision_details,
    render_timeline_finding,
    render_tool_health,
    render_methodology_map,
    render_file_appendix,
)


def build_html_report(
    report: ReportModel,
    raw_log_lines: Sequence[str],
    path_privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
    *,
    native_report: NativeReport | None = None,
) -> str:
    boundary = path_privacy or PathPrivacy(
        apk_path=report.apk_path,
        output_root=report.output_base,
    )
    report = public_report_copy(report, boundary, sensitive_redactor)
    del raw_log_lines  # Retained in the API only; raw logs are intentionally not serialized.
    findings_sorted = sorted(report.findings, key=score_finding, reverse=True)

    # Aggregations (computed once, reused by metrics, methodology, sidebar).
    severity_counts: Counter[str] = Counter(f.severity for f in report.findings)
    confidence_counts: Counter[str] = Counter(f.confidence for f in report.findings)
    status_counts: Counter[str] = Counter(f.status for f in report.findings)
    category_counts: Counter[str] = Counter(
        getattr(f, "standard_category", "") or f.category
        for f in report.findings
    )
    source_counts: Counter[str] = Counter(f.source_type for f in report.findings)

    findings_by_file: dict[str, list[tuple[Finding, Evidence]]] = defaultdict(list)
    for finding in findings_sorted:
        for ev in finding.evidences:
            if ev.path:
                findings_by_file[ev.path].append((finding, ev))

    total_findings = len(report.findings)
    critical_high = severity_counts.get("Critical", 0) + severity_counts.get("High", 0)
    high_confidence = confidence_counts.get("High", 0)
    scan_state = "Partial" if report.partial_scan else "Complete"
    package_text = report.manifest.package or "<unknown>"

    # ----- Hero / case-card -----
    sources_nav_html = '<a href="#sources">Sources</a>' if report.source_results else ""
    native_nav_html = '\n        <a href="#native-analysis">Native</a>' if native_report is not None else ""
    checks_nav_html = '<a href="#checks">Checks</a>' if report.check_results else ""
    nav_html = f"""
      <nav class="navlinks">
        <a href="#case">Case</a>
        <a href="#timeline">Timeline</a>
        {sources_nav_html}{native_nav_html}
        {checks_nav_html}
        <a href="#tools">Tools</a>
        <a href="#methodology">Methodology</a>
        <a href="#files">Files</a>
      </nav>
    """

    case_card_html = (
        "<div class='case-card'>"
        "<div class='case-title'>Case file</div>"
        f"<div class='case-row'><span>Target</span><span>{html_escape(report.apk_name or '-')}</span></div>"
        f"<div class='case-row'><span>Package</span><span>{html_escape(package_text)}</span></div>"
        f"<div class='case-row'><span>Scan state</span><span>{html_escape(scan_state)}</span></div>"
        f"<div class='case-row'><span>Findings</span><span>{total_findings}</span></div>"
        "</div>"
    )

    # ----- Summary metrics -----
    metric_findings_hint = f"{severity_counts.get('Critical', 0)} Critical · {severity_counts.get('High', 0)} High"
    duration_text = format_duration_short(report.duration_seconds)
    metrics_html = "".join([
        render_metric("Total findings", str(total_findings), metric_findings_hint),
        render_metric("High confidence", str(high_confidence), "Primary review queue"),
        render_metric("Duration", duration_text, "Scan runtime"),
        render_metric("Java files", f"{report.coverage.java_files:,}", "jadx coverage"),
        render_metric("Smali files", f"{report.coverage.smali_files:,}", "apktool coverage"),
    ])

    # ----- Sidebar -----
    sources_sidebar_html = (
        f"<a href='#sources'>Source Health <span class='count'>{len(report.source_results)}</span></a>"
        if report.source_results else ""
    )
    checks_sidebar_html = (
        f"<a href='#checks'>Check / Coverage Results <span class='count'>{len(report.check_results)}</span></a>"
        if report.check_results else ""
    )
    sidebar_html = (
        "<aside class='sidebar'>"
        "<input id='search' class='search' placeholder='Search narrative, rule, file...'>"
        "<div class='side-title'>Report sections</div>"
        "<nav class='side-nav'>"
        f"<a href='#case'>Case summary <span class='count'>{total_findings}</span></a>"
        f"<a href='#timeline'>Finding timeline <span class='count'>chapters</span></a>"
        f"{sources_sidebar_html}"
        f"{native_nav_html}"
        f"{checks_sidebar_html}"
        f"<a href='#metadata'>APK metadata <span class='count'>hash</span></a>"
        f"<a href='#tools'>Tool health <span class='count'>{len(report.tool_runs)}</span></a>"
        f"<a href='#methodology'>MASVS 2.1 map <span class='count'>controls</span></a>"
        f"<a href='#files'>File appendix <span class='count'>{len(findings_by_file)}</span></a>"
        f"<a href='#warnings'>Warnings & notes <span class='count'>{len(report.warnings) + len(report.notes)}</span></a>"
        "</nav>"
        "<div class='side-title'>Actions</div>"
        "<nav class='side-nav'>"
        "<a href='#' id='expandAll'>Expand chapters</a>"
        "<a href='#' id='collapseAll'>Collapse chapters</a>"
        "<a href='#' onclick='window.print();return false;'>Print / PDF</a>"
        "</nav>"
        "</aside>"
    )

    # ----- Finding timeline -----
    if findings_sorted:
        chapter_markers = "".join(
            f"<div class='chapter'><div class='chapter-marker'>{i + 1:02d}</div></div>"
            for i in range(len(findings_sorted))
        )
        chapter_cards = "".join(
            render_timeline_finding(finding, idx + 1)
            for idx, finding in enumerate(findings_sorted)
        )
        timeline_body = (
            "<div class='story'>"
            f"<div class='track'>{chapter_markers}</div>"
            f"<div>{chapter_cards}</div>"
            "</div>"
        )
    elif (
        any(result.outcome.value in {"UNKNOWN", "ERROR"} for result in report.check_results)
        and any(result.state.value != "COMPLETE" for result in report.source_results)
    ):
        timeline_body = (
            "<div class='desc'>No positive findings are recorded; one or more checks remain unresolved "
            "and source coverage is incomplete. Review Check / Coverage Results and Source Coverage / Source Health.</div>"
        )
    elif any(result.outcome.value in {"UNKNOWN", "ERROR"} for result in report.check_results):
        timeline_body = (
            "<div class='desc'>No positive findings are recorded; one or more checks remain unresolved. "
            "Review Check / Coverage Results.</div>"
        )
    elif any(result.state.value != "COMPLETE" for result in report.source_results):
        timeline_body = (
            "<div class='desc'>No positive findings are recorded; source coverage is incomplete. "
            "Review Source Coverage / Source Health.</div>"
        )
    elif report.check_results:
        timeline_body = (
            "<div class='desc'>No positive findings are recorded. "
            "Review Check / Coverage Results for the outcomes that were evaluated.</div>"
        )
    else:
        timeline_body = "<div class='desc'>No findings recorded for this APK.</div>"

    timeline_html = (
        "<section class='section' id='timeline'>"
        "<div class='section-head'>"
        "<div><h2>Finding timeline</h2>"
        "<div class='desc'>Each chapter reads like a review note: observation, impact, recommendation, and evidence.</div></div>"
        "<div class='actions'>"
        "<button class='btn primary' data-filter='all'>All</button>"
        "<button class='btn' data-filter='Critical'>Critical</button>"
        "<button class='btn' data-filter='High'>High</button>"
        "<button class='btn' data-filter='Medium'>Medium</button>"
        "<button class='btn' data-filter='Low'>Low</button>"
        "<button class='btn' data-filter='Info'>Info</button>"
        "<button class='btn' data-filter='network'>Network</button>"
        "<button class='btn' data-filter='platform'>Platform</button>"
        "<button class='btn' data-filter='storage'>Storage</button>"
        "</div>"
        "</div>"
        f"{timeline_body}"
        "</section>"
    )

    # ----- Case metadata -----
    manifest = report.manifest
    md_rows = [
        ("APK", report.apk_name or "-", "Path", report.apk_path or "-"),
        ("Package", package_text, "Application label", manifest.application_label or "-"),
        ("Version name", manifest.version_name or "-", "Version code", manifest.version_code or "-"),
        ("min SDK", manifest.min_sdk or "-", "target SDK", manifest.target_sdk or "-"),
        ("compile SDK", manifest.compile_sdk or "-", "Size", f"{report.apk_size_mb:.2f} MB"),
        ("Started", report.started_at or "-", "Finished", report.finished_at or "-"),
        ("Duration", f"{report.duration_seconds:.2f}s", "Partial scan", "Yes" if report.partial_scan else "No"),
    ]
    md_rows_html = "".join(
        f"<tr><th>{html_escape(a)}</th><td>{html_escape(str(b))}</td>"
        f"<th>{html_escape(c)}</th><td>{html_escape(str(d))}</td></tr>"
        for a, b, c, d in md_rows
    )
    md_rows_html += (
        f"<tr><th>MD5</th><td colspan='3'><code>{html_escape(report.md5 or '-')}</code></td></tr>"
        f"<tr><th>SHA256</th><td colspan='3'><code>{html_escape(report.sha256 or '-')}</code></td></tr>"
    )
    metadata_html = (
        "<section class='section' id='metadata'>"
        "<div class='section-head'>"
        "<div><h2>Case metadata</h2><div class='desc'>APK identity, hashes, package information, and scan timestamps.</div></div>"
        "</div>"
        f"<div class='table-wrap'><table class='table'><tbody>{md_rows_html}</tbody></table></div>"
        "</section>"
    )

    # ----- Tool health -----
    tools_html = (
        "<section class='section' id='tools'>"
        "<div class='section-head'>"
        "<div><h2>Tool health narrative</h2><div class='desc'>Explains why some findings may be partial or dependent on extraction coverage.</div></div>"
        "</div>"
        f"{render_tool_health(report)}"
        "</section>"
    )

    # ----- Additive source coverage / health -----
    source_results_html = ""
    if report.source_results:
        source_rows: list[str] = []
        for result in report.source_results:
            reasons = ", ".join(result.reason_codes) or "-"
            notes = "<br>".join(html_escape(note) for note in result.coverage_notes) or "-"
            source_rows.append(
                "<tr class='search-target' "
                f"data-sev='' data-tags='{html_attr(result.state.value.lower())}'>"
                f"<td><code>{html_escape(result.source_id)}</code></td>"
                f"<td><span class='badge info'>{html_escape(result.state.value)}</span></td>"
                f"<td><code>{html_escape(reasons)}</code></td>"
                f"<td>{result.observed_items}</td>"
                f"<td>{result.failed_items}</td>"
                f"<td>{result.skipped_items}</td>"
                f"<td>{notes}</td>"
                "</tr>"
            )
        source_results_html = (
            "<section class='section' id='sources'>"
            "<div class='section-head'><div><h2>Source Coverage / Source Health</h2>"
            "<div class='desc'>Source availability and processing reliability for later rule decisions. "
            "COMPLETE describes source processing only; it is not a security verdict.</div></div></div>"
            "<div class='table-wrap'><table class='table'>"
            "<thead><tr><th>Source</th><th>State</th><th>Reasons</th><th>Observed</th>"
            "<th>Failed</th><th>Skipped</th><th>Coverage notes</th></tr></thead>"
            f"<tbody>{''.join(source_rows)}</tbody></table></div></section>"
        )

    # ----- Additive per-rule check outcomes -----
    check_results_html = ""
    if report.check_results:
        check_rows: list[str] = []
        for result in report.check_results:
            identity = get_rule_identity(result.rule_id)
            title = identity.title if identity is not None else result.rule_id
            required = ", ".join(result.required_sources) or "-"
            available = ", ".join(result.available_sources) or "-"
            coverage = "<br>".join(html_escape(note) for note in result.coverage_notes) or "-"
            check_rows.append(
                "<tr class='search-target' "
                f"data-sev='' data-tags='{html_attr(result.outcome.value.lower())}'>"
                f"<td><code>{html_escape(result.rule_id)}</code><div class='desc'>{html_escape(title)}</div></td>"
                f"<td><span class='badge info'>{html_escape(result.outcome.value)}</span></td>"
                f"<td>{html_escape(result.confidence)}</td>"
                f"<td><code>{html_escape(result.reason_code)}</code></td>"
                f"<td>{html_escape(required)}</td>"
                f"<td>{html_escape(available)}</td>"
                f"<td>{result.finding_count}</td>"
                f"<td>{result.note_count}</td>"
                f"<td>{coverage}</td>"
                "</tr>"
            )
        recovery_html = ""
        if report.source_recovery is not None:
            recovery_html = "<ul>" + "".join(
                f"<li>{html_escape(line)}</li>" for line in recovery_summary_lines(report.source_recovery)
            ) + "</ul>"
        check_results_html = (
            "<section class='section' id='checks'>"
            "<div class='section-head'><div><h2>Check / Coverage Results</h2>"
            "<div class='desc'>Explicit per-rule outcomes and declared source coverage. "
            "UNKNOWN and ERROR are unresolved decisions, not successful checks.</div></div></div>"
            f"<div class='desc'>{html_escape(check_execution_line(report.check_results))}</div>"
            f"{recovery_html}"
            "<div class='table-wrap'><table class='table'>"
            "<thead><tr><th>Rule</th><th>Outcome</th><th>Confidence</th><th>Reason</th>"
            "<th>Required</th><th>Available</th><th>Findings</th><th>Notes</th><th>Coverage notes</th></tr></thead>"
            f"<tbody>{''.join(check_rows)}</tbody></table></div></section>"
        )

    # ----- MASVS methodology map -----
    methodology_html = (
        "<section class='section' id='methodology'>"
        "<div class='section-head'>"
        "<div><h2>MASVS 2.1 control map</h2><div class='desc'>Counts are grouped by modern MASVS categories, with rule-level MASVS/MASWE/MASTG/CWE references shown inside each finding.</div></div>"
        "</div>"
        f"{render_methodology_map(report, category_counts)}"
        "</section>"
    )

    # ----- File appendix -----
    files_html = (
        "<section class='section' id='files'>"
        "<div class='section-head'>"
        "<div><h2>File appendix</h2><div class='desc'>A file-first view for reviewers who want to inspect repeated evidence locations.</div></div>"
        "</div>"
        f"{render_file_appendix(findings_by_file)}"
        "</section>"
    )

    # ----- Warnings & notes -----
    warnings_items = "".join(f"<li>{html_escape(w)}</li>" for w in report.warnings)
    notes_items = "".join(f"<li>{html_escape(n)}</li>" for n in report.notes)
    warnings_block = (
        f"<ul>{warnings_items}</ul>" if warnings_items else "<div class='desc'>No warnings recorded.</div>"
    )
    notes_block = (
        f"<ul>{notes_items}</ul>" if notes_items else "<div class='desc'>No notes recorded.</div>"
    )
    warnings_html = (
        "<section class='section' id='warnings'>"
        "<div class='section-head'>"
        "<div><h2>Warnings &amp; notes</h2><div class='desc'>Operator-facing messages emitted during the scan.</div></div>"
        "</div>"
        "<div class='reco' style='border-left-color:#d97706;background:#fffbeb;color:#92400e'><b>Warnings</b></div>"
        f"{warnings_block}"
        "<div class='reco' style='margin-top:10px'><b>Notes</b></div>"
        f"{notes_block}"
        "</section>"
    )

    # ----- Raw log section intentionally omitted -----
    # raw_log_lines remains in the signature for backward compatibility only.
    # ----- Print-only cover page -----
    # This is hidden on-screen via .print-cover{display:none} and revealed only
    # under @media print (see CSS). It gives the printed PDF a proper title
    # page with the APK identity, hashes, and a 5-stat summary.
    cover_subtitle_bits = [
        report.apk_name or "unknown.apk",
        f"package {package_text}",
        f"scan state {scan_state.lower()}",
    ]
    cover_subtitle = " · ".join(b for b in cover_subtitle_bits if b)
    cover_meta_rows = [
        ("APK file", report.apk_name or "-"),
        ("APK path", report.apk_path or "-"),
        ("Package", package_text),
        ("Application label", manifest.application_label or "-"),
        ("Version", f"{manifest.version_name or '-'} ({manifest.version_code or '-'})"),
        ("SDK", f"min {manifest.min_sdk or '-'} / target {manifest.target_sdk or '-'} / compile {manifest.compile_sdk or '-'}"),
        ("Size", f"{report.apk_size_mb:.2f} MB"),
        ("MD5", report.md5 or "-"),
        ("SHA-256", report.sha256 or "-"),
        ("Started", report.started_at or "-"),
        ("Finished", report.finished_at or "-"),
        ("Duration", f"{report.duration_seconds:.2f}s ({format_duration_short(report.duration_seconds)})"),
        ("Scan state", scan_state),
        ("Tool runs", ", ".join(f"{t.name}={t.status}" for t in report.tool_runs) or "-"),
    ]
    cover_meta_html = "".join(
        f"<tr><th>{html_escape(k)}</th><td>{html_escape(str(v))}</td></tr>"
        for k, v in cover_meta_rows
    )
    cover_stats = [
        ("Total findings", str(total_findings)),
        ("Critical / High", str(critical_high)),
        ("High confidence", str(high_confidence)),
        ("Duration", duration_text),
        ("Files scanned", f"{report.coverage.java_files + report.coverage.kotlin_files + report.coverage.smali_files:,}"),
    ]
    cover_stats_html = "".join(
        f"<div class='pc-stat'><div class='lbl'>{html_escape(lbl)}</div><div class='val'>{html_escape(val)}</div></div>"
        for lbl, val in cover_stats
    )
    print_cover_html = (
        f"<section class='print-cover' data-apk='{html_attr(report.apk_name or '')}'>"
        f"<div class='pc-brand'>{html_escape(report.tool_name or 'RAMO')} - {html_escape(report.tool_tagline or 'Static Android APK review')}</div>"
        "<h1 class='pc-title'>APK security review</h1>"
        f"<p class='pc-sub'>{html_escape(cover_subtitle)}</p>"
        f"<div class='pc-summary'>{cover_stats_html}</div>"
        f"<table class='pc-meta'><tbody>{cover_meta_html}</tbody></table>"
        "</section>"
    )

    # ----- CSS / JS (self-contained, no external resources) -----
    css = r"""
:root{
  --bg:#0e1117;
  --paper:#fbfbf7;
  --paper2:#f2efe7;
  --ink:#1f2937;
  --muted:#6b7280;
  --line:#ded8ca;
  --accent:#0f766e;
  --accent2:#14b8a6;
  --red:#dc2626;
  --orange:#d97706;
  --blue:#0284c7;
  --slate:#64748b;
  --green:#059669;
  --shadow:0 24px 70px rgba(0,0,0,.18);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;
  background:
    radial-gradient(circle at 20% 0%,rgba(20,184,166,.20),transparent 34rem),
    linear-gradient(180deg,#0e1117 0,#111827 380px,#e9e4d8 380px,#f4f0e7 100%);
  color:var(--ink);
  font-family:ui-serif,Georgia,"Times New Roman",serif;
}
a{color:inherit;text-decoration:none}
button,input{font:inherit}
.top{color:white;padding:22px 24px 42px}
.top-inner{max-width:1180px;margin:auto}
.nav{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:44px}
.brand{display:flex;align-items:center;gap:12px}
.logo{width:42px;height:42px;border-radius:50%;border:1px solid rgba(255,255,255,.35);display:grid;place-items:center;font-family:ui-sans-serif,system-ui;font-weight:950;background:rgba(255,255,255,.08);box-shadow:0 0 30px rgba(20,184,166,.25)}
.brand strong{display:block;font-family:ui-sans-serif,system-ui;font-size:15px}
.brand span{display:block;color:#cbd5e1;font-family:ui-sans-serif,system-ui;font-size:12px;margin-top:2px}
.navlinks{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.navlinks a,.top-btn{border:1px solid rgba(255,255,255,.18);background:rgba(255,255,255,.06);color:#e5e7eb;padding:8px 11px;border-radius:999px;font-family:ui-sans-serif,system-ui;font-size:12px;font-weight:800}
.hero{display:grid;grid-template-columns:minmax(0,1fr) 330px;gap:28px;align-items:end}
.kicker{color:#5eead4;font-family:ui-sans-serif,system-ui;font-weight:900;font-size:12px;letter-spacing:.16em;text-transform:uppercase}
h1{font-size:56px;line-height:.98;letter-spacing:-.055em;margin:12px 0 16px;max-width:820px}
.lead{color:#cbd5e1;line-height:1.75;font-size:16px;margin:0;max-width:740px;font-family:ui-sans-serif,system-ui}
.case-card{border:1px solid rgba(255,255,255,.16);background:rgba(255,255,255,.07);border-radius:26px;padding:18px;box-shadow:0 20px 70px rgba(0,0,0,.22);font-family:ui-sans-serif,system-ui}
.case-title{font-size:12px;text-transform:uppercase;letter-spacing:.13em;color:#99f6e4;font-weight:900;margin-bottom:12px}
.case-row{display:flex;justify-content:space-between;gap:16px;padding:10px 0;border-top:1px dashed rgba(255,255,255,.14);font-size:13px}
.case-row:first-of-type{border-top:0}
.case-row span:first-child{color:#cbd5e1}.case-row span:last-child{font-weight:900;text-align:right;word-break:break-word}
.wrap{max-width:1180px;margin:-26px auto 0;padding:0 24px 60px}
.summary{background:var(--paper);border:1px solid var(--line);border-radius:30px;box-shadow:var(--shadow);padding:24px;margin-bottom:18px}
.summary-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:12px}
.metric{background:#fff;border:1px solid var(--line);border-radius:20px;padding:16px;font-family:ui-sans-serif,system-ui}
.metric .label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.10em;font-weight:900}
.metric .value{font-size:31px;font-weight:950;letter-spacing:-.05em;margin-top:8px}
.metric .hint{color:#8a8072;font-size:12px;margin-top:5px}
.layout{display:grid;grid-template-columns:280px minmax(0,1fr);gap:18px}
.sidebar{position:sticky;top:18px;align-self:start;background:rgba(251,251,247,.92);border:1px solid var(--line);border-radius:26px;box-shadow:var(--shadow);padding:16px}
.search{width:100%;border:1px solid var(--line);background:white;border-radius:14px;padding:11px 12px;outline:none;font-family:ui-sans-serif,system-ui}
.search:focus{border-color:var(--accent);box-shadow:0 0 0 4px rgba(20,184,166,.12)}
.side-title{font-family:ui-sans-serif,system-ui;font-size:12px;text-transform:uppercase;letter-spacing:.12em;font-weight:950;color:var(--accent);margin:16px 0 8px}
.side-nav{display:flex;flex-direction:column}
.side-nav a{display:flex;justify-content:space-between;gap:10px;padding:9px 10px;border-radius:13px;font-family:ui-sans-serif,system-ui;font-size:13px;color:#374151}
.side-nav a:hover{background:#edf7f5}
.count{color:var(--muted);font-size:12px}
.main{min-width:0;display:flex;flex-direction:column;gap:18px}
.section{background:var(--paper);border:1px solid var(--line);border-radius:26px;box-shadow:var(--shadow);padding:24px}
.section-head{display:flex;justify-content:space-between;gap:18px;align-items:flex-start;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:18px;flex-wrap:wrap}
h2{font-size:28px;line-height:1.1;margin:0;letter-spacing:-.035em}
.desc{font-family:ui-sans-serif,system-ui;color:var(--muted);font-size:13px;line-height:1.55;margin-top:5px}
.actions{display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.btn{border:1px solid var(--line);background:white;color:#374151;border-radius:13px;padding:9px 11px;font-family:ui-sans-serif,system-ui;font-size:12px;font-weight:900;cursor:pointer}
.btn.primary{background:var(--accent);border-color:var(--accent);color:white}
.btn:hover{border-color:var(--accent)}
.story{display:grid;grid-template-columns:34px minmax(0,1fr);gap:14px}
.track{position:relative}
.track:before{content:"";position:absolute;top:0;bottom:0;left:16px;width:2px;background:linear-gradient(var(--accent2),var(--line))}
.chapter{position:relative;padding-bottom:16px}
.chapter-marker{width:34px;height:34px;border-radius:50%;background:var(--accent);color:white;display:grid;place-items:center;font-family:ui-sans-serif,system-ui;font-size:12px;font-weight:950;position:sticky;top:18px;z-index:2}
.chapter-card{background:white;border:1px solid var(--line);border-radius:22px;overflow:hidden;margin-bottom:16px}
.chapter-card summary{list-style:none;cursor:pointer;padding:17px;display:grid;grid-template-columns:minmax(220px,1fr) minmax(0,auto);gap:14px;align-items:start}
.chapter-card summary::-webkit-details-marker{display:none}
.finding-title{font-family:ui-sans-serif,system-ui;font-weight:950;letter-spacing:-.02em;line-height:1.25;overflow-wrap:break-word;word-wrap:break-word}
.rule{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:var(--muted);font-size:12px;margin-top:5px;overflow-wrap:anywhere;word-break:normal;line-height:1.45}
.chapter-card summary .meta{max-width:60%;justify-content:flex-end}
.summary-text{min-width:0}
.tag-chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.meta{display:flex;gap:4px;flex-wrap:wrap;justify-content:flex-end}
.badge{display:inline-flex;align-items:center;border-radius:999px;padding:5px 9px;font-family:ui-sans-serif,system-ui;font-size:11px;font-weight:900;border:1px solid transparent;white-space:nowrap}
.high{color:#b91c1c;background:#fef2f2;border-color:#fecaca}
.medium{color:#92400e;background:#fffbeb;border-color:#fde68a}
.low{color:#475569;background:#f8fafc;border-color:#cbd5e1}
.info{color:#075985;background:#f0f9ff;border-color:#bae6fd}
.ok{color:#047857;background:#ecfdf5;border-color:#a7f3d0}
.fail{color:#b91c1c;background:#fef2f2;border-color:#fecaca}
.chapter-body{border-top:1px solid var(--line);padding:17px}
.narrative{font-size:16px;line-height:1.75;color:#374151;margin:0 0 14px}
.reco{border-left:4px solid var(--accent2);background:#edf7f5;border-radius:0 16px 16px 0;padding:13px 14px;margin:14px 0;font-family:ui-sans-serif,system-ui;font-size:13px;line-height:1.55;color:#134e4a}
.evidence{border:1px solid #111827;background:#111827;color:#f9fafb;border-radius:18px;overflow:hidden;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;margin-top:10px}
.evidence-head{padding:10px 12px;background:#020617;color:#99f6e4;border-bottom:1px solid rgba(255,255,255,.10);font-weight:900}
.evidence-row{padding:11px 12px;border-top:1px dashed rgba(255,255,255,.11)}
.evidence-row:first-of-type{border-top:0}
.path{
  display:flex;align-items:flex-start;gap:8px;color:#bae6fd;margin-bottom:5px;
  min-width:0;width:100%;line-height:1.45;
}
.path-main{flex:1 1 auto;min-width:0;overflow-wrap:anywhere;word-break:break-word}
.path-text{overflow-wrap:anywhere;word-break:break-word}
.evidence-group{color:#5eead4;font-weight:700}
.evidence-line{color:#fbbf24;font-weight:900;white-space:nowrap}
.eye-btn{
  display:inline-flex;align-items:center;justify-content:center;gap:0;
  background:transparent;border:1px solid rgba(186,230,253,.35);color:#bae6fd;
  border-radius:6px;padding:2px 6px;cursor:pointer;line-height:0;
  transition:background .15s ease,color .15s ease,border-color .15s ease;
  /* fixed control: stays on the same evidence path row instead of wrapping below */
  flex:0 0 auto;margin-top:0;
}
.eye-btn:hover{background:rgba(94,234,212,.12);color:#5eead4;border-color:rgba(94,234,212,.6)}
.eye-btn:focus{outline:2px solid rgba(94,234,212,.45);outline-offset:1px}
.eye-btn svg{display:block}
.sr-only{
  position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
  clip:rect(0 0 0 0);white-space:nowrap;border:0;
}
/* Lightweight toast used when the path cannot be opened (e.g. popup blocked)
   and we fall back to clipboard copy. */
.ramo-toast{
  position:fixed;left:50%;bottom:24px;transform:translateX(-50%);
  background:rgba(15,23,42,.95);color:#f8fafc;padding:11px 16px;border-radius:12px;
  font-family:ui-sans-serif,system-ui;font-size:13px;font-weight:600;
  box-shadow:0 12px 36px rgba(0,0,0,.28);z-index:1000;
  border:1px solid rgba(94,234,212,.35);
  max-width:80vw;word-break:break-all;
  pointer-events:none;opacity:0;transition:opacity .2s ease;
}
.ramo-toast.show{opacity:1}
.code{display:block;color:#fff;white-space:pre-wrap;word-break:break-word}
.references-box{margin-top:10px;font-family:ui-sans-serif,system-ui;font-size:13px}
.references-box summary{cursor:pointer;color:var(--accent);font-weight:900}
.references-box ul{padding-left:22px;margin:8px 0 0;color:#475569}
.table-wrap{overflow:auto;border:1px solid var(--line);border-radius:18px}
.table{width:100%;border-collapse:collapse;background:white;min-width:650px}
.table th,.table td{padding:13px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-family:ui-sans-serif,system-ui;font-size:13px;word-break:break-word}
.table th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.09em;background:#f8fafc;font-weight:900}
.table tr:last-child td{border-bottom:0}
.table code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;color:#334155}
.method-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.method{background:white;border:1px solid var(--line);border-radius:18px;padding:14px;font-family:ui-sans-serif,system-ui}
.method b{display:block;font-size:14px}.method span{display:block;color:var(--muted);font-size:11px;margin-top:4px}
.method strong{display:block;font-size:24px;margin-top:10px}
.file-list{display:grid;gap:10px}
.file{background:white;border:1px solid var(--line);border-radius:18px;padding:14px;font-family:ui-sans-serif,system-ui}
.file code{display:block;word-break:break-all;color:#374151;font-size:12px;margin-bottom:8px}
.raw{max-height:260px;overflow:auto;background:#111827;color:#d1fae5;border-radius:18px;padding:15px;white-space:pre-wrap;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;display:none}
.hidden{display:none!important}
.footer{text-align:center;color:#7c7468;font-family:ui-sans-serif,system-ui;font-size:12px;margin-top:28px}
@media (max-width:980px){
  .hero,.layout{grid-template-columns:1fr}
  .sidebar{position:relative;top:0}
  .summary-grid{grid-template-columns:repeat(2,1fr)}
  .method-grid{grid-template-columns:repeat(2,1fr)}
}
@media (max-width:620px){
  .top{padding:18px 14px 34px}.wrap{padding:0 14px 44px}
  h1{font-size:38px}.nav{align-items:flex-start;flex-direction:column}.navlinks{display:none}
  .summary-grid{grid-template-columns:1fr}.section{padding:18px}
  .chapter-card summary{grid-template-columns:1fr;align-items:stretch}
  .chapter-card summary .meta{justify-content:flex-start;max-width:100%}
}
/* ====================================================================
   PRINT / PDF TEMPLATE - A4 paged media
   ====================================================================
   Goal: produce a clean, professional PDF when the user prints (Ctrl+P
   or "Print / PDF" sidebar action). The layout below uses CSS Paged
   Media (Level 3) so common browsers (Chrome, Edge, Safari, Firefox)
   render the report as multi-page A4 with proper margins, page numbers,
   running headers, and avoid awkward mid-card breaks.
   Browsers vary in support for @page named pages and string-set, so
   the template stays defensive: it works without those features and
   gracefully enhances when supported.
*/
@page{
  size:A4 portrait;
  margin:16mm 14mm 18mm 14mm;
  /* Page header (shows tool + APK name on every page). */
  @top-left{
    content:"RAMO Investigation Report";
    font-family:ui-sans-serif,system-ui,sans-serif;
    font-size:9pt;color:#475569;
  }
  @top-right{
    content:string(apk-name);
    font-family:ui-sans-serif,system-ui,sans-serif;
    font-size:9pt;color:#475569;
  }
  /* Footer with page number / total pages. */
  @bottom-left{
    content:"Static analysis findings must be validated by a reviewer.";
    font-family:ui-sans-serif,system-ui,sans-serif;
    font-size:8pt;color:#94a3b8;
  }
  @bottom-right{
    content:"Page " counter(page) " of " counter(pages);
    font-family:ui-sans-serif,system-ui,sans-serif;
    font-size:8pt;color:#475569;
  }
}
/* First page gets no top header so the cover panel sits clean. */
@page :first{
  margin-top:20mm;
  @top-left{content:""}
  @top-right{content:""}
}
@media print{
  /* ----- Document-wide reset for paper output ----- */
  html,body{
    background:white!important;
    color:#1f2937!important;
    margin:0;padding:0;
    font-family:ui-serif,Georgia,"Times New Roman",serif;
    font-size:10pt;line-height:1.45;
  }
  /* Hide screen-only chrome. */
  .top,.sidebar,.actions,.navlinks,.nav,.hero,#search,.footer{display:none!important}
  header.top{display:none!important}
  /* Remove the gradient page background and decorative tracks. */
  body{background-image:none!important;background-color:white!important}
  .wrap{max-width:none;margin:0;padding:0;display:block}
  .layout{display:block}
  .main{display:block;gap:0}
  /* The story timeline marker rail is decorative; hide on print. */
  .track,.chapter-marker{display:none!important}
  .story{display:block}
  /* Force the title block to a paper-friendly heading. */
  .summary,.section,.chapter-card{
    box-shadow:none!important;
    border:1px solid #cbd5e1!important;
    background:white!important;
    border-radius:6pt!important;
    margin:0 0 8pt!important;
    padding:8pt 10pt!important;
  }
  /* Page-break rules: every section starts cleanly; chapter cards
     stay intact whenever they fit on a page. */
  section.section{
    page-break-inside:auto;
    break-inside:auto;
  }
  /* Strong section breaks before major appendices for readability. */
  #metadata,#tools,#methodology,#files,#warnings{
    page-break-before:auto;
    break-before:auto;
  }
  .chapter-card{
    page-break-inside:avoid;
    break-inside:avoid;
    border:1px solid #cbd5e1!important;
  }
  /* Force-open every <details> so reviewers see the full content. */
  details{display:block!important}
  details > *:not(summary){display:block!important}
  details > summary{cursor:default;list-style:none}
  details > summary::-webkit-details-marker{display:none}
  /* ----- Cover page (print-only) ----- */
  .print-cover{
    display:block!important;
    string-set:apk-name attr(data-apk);
    page-break-after:always;
    break-after:page;
    text-align:left;
    border:none;
    padding:0 0 12pt 0;
    margin-bottom:12pt;
    border-bottom:2pt solid #0f766e;
  }
  .print-cover .pc-brand{
    font-family:ui-sans-serif,system-ui,sans-serif;
    font-weight:900;font-size:11pt;color:#0f766e;letter-spacing:.18em;
    text-transform:uppercase;margin-bottom:18pt;
  }
  .print-cover .pc-title{
    font-size:28pt;line-height:1.05;letter-spacing:-.02em;
    margin:0 0 14pt;color:#0f172a;font-weight:800;
  }
  .print-cover .pc-sub{
    font-family:ui-sans-serif,system-ui,sans-serif;
    color:#475569;font-size:11pt;line-height:1.55;margin:0 0 18pt;
  }
  .print-cover .pc-meta{
    width:100%;border-collapse:collapse;margin-top:14pt;
    font-family:ui-sans-serif,system-ui,sans-serif;font-size:10pt;
  }
  .print-cover .pc-meta th{
    text-align:left;color:#64748b;font-weight:700;
    text-transform:uppercase;font-size:8pt;letter-spacing:.08em;
    padding:6pt 8pt 6pt 0;border-bottom:1px solid #e2e8f0;width:32%;
  }
  .print-cover .pc-meta td{
    padding:6pt 0;border-bottom:1px solid #e2e8f0;color:#0f172a;
    font-weight:600;word-break:break-all;
  }
  .print-cover .pc-meta tr:last-child th,
  .print-cover .pc-meta tr:last-child td{border-bottom:none}
  .print-cover .pc-summary{
    display:grid;grid-template-columns:repeat(5,1fr);gap:6pt;margin-top:18pt;
  }
  .print-cover .pc-stat{
    border:1px solid #cbd5e1;border-radius:4pt;padding:6pt 8pt;
    font-family:ui-sans-serif,system-ui,sans-serif;
  }
  .print-cover .pc-stat .lbl{
    color:#64748b;font-size:7pt;font-weight:800;
    text-transform:uppercase;letter-spacing:.10em;
  }
  .print-cover .pc-stat .val{
    font-size:16pt;font-weight:800;letter-spacing:-.02em;
    color:#0f172a;margin-top:3pt;
  }
  /* Section headings: smaller and balanced for paper. */
  .section-head{
    border-bottom:1px solid #cbd5e1!important;
    padding-bottom:4pt!important;margin-bottom:8pt!important;
    page-break-after:avoid;break-after:avoid;
  }
  h2{font-size:14pt!important;letter-spacing:-.01em!important;color:#0f172a!important}
  .desc{font-size:9pt!important;color:#64748b!important}
  /* Summary grid on paper: 5 metrics in one row. */
  .summary-grid{
    display:grid!important;
    grid-template-columns:repeat(5,1fr)!important;
    gap:6pt!important;
  }
  .metric{
    border:1px solid #cbd5e1!important;border-radius:4pt!important;
    padding:6pt 8pt!important;background:white!important;
  }
  .metric .label{font-size:7pt!important}
  .metric .value{font-size:14pt!important;margin-top:2pt!important}
  .metric .hint{font-size:8pt!important;margin-top:2pt!important}
  /* Finding cards: tightened spacing for paper. */
  .chapter-card summary{
    padding:8pt 10pt!important;
    grid-template-columns:minmax(60%,1fr) auto!important;
    align-items:start!important;
    page-break-after:avoid;break-after:avoid;
  }
  .finding-title{
    font-size:12pt!important;line-height:1.25!important;
    color:#0f172a!important;font-weight:800!important;
  }
  .rule{font-size:8pt!important;color:#64748b!important;margin-top:3pt!important}
  .chapter-body{
    border-top:1px solid #e2e8f0!important;
    padding:8pt 10pt!important;
  }
  .narrative{font-size:10pt!important;line-height:1.55!important;color:#1f2937!important;margin:0 0 6pt!important}
  .reco{
    border-left:2pt solid #0f766e!important;
    background:#f0fdfa!important;color:#134e4a!important;
    border-radius:0 4pt 4pt 0!important;
    padding:6pt 8pt!important;margin:6pt 0!important;font-size:9pt!important;
    page-break-inside:avoid;break-inside:avoid;
  }
  /* Evidence boxes on paper: white background, dark text, NOT inverted */
  .evidence{
    background:#f8fafc!important;color:#0f172a!important;
    border:1px solid #cbd5e1!important;border-radius:4pt!important;
    margin-top:6pt!important;
    page-break-inside:avoid;break-inside:avoid;
    font-size:8.5pt!important;
  }
  .evidence-head{
    background:#e2e8f0!important;color:#0f172a!important;
    padding:4pt 8pt!important;font-size:8pt!important;font-weight:800!important;
    border-bottom:1px solid #cbd5e1!important;
  }
  .evidence-row{
    padding:5pt 8pt!important;
    border-top:1px dashed #cbd5e1!important;
  }
  .evidence-row:first-of-type{border-top:none!important}
  .path{color:#0369a1!important;font-size:8pt!important;font-weight:700!important}
  .path-main,.path-text{overflow-wrap:anywhere!important;word-break:break-word!important}
  .evidence-line{color:#92400e!important;font-weight:800!important}
  .evidence-group{color:#0f766e!important}
  /* The eye-button is a screen-only affordance. Hide on paper. */
  .eye-btn,.ramo-toast{display:none!important}
  .code{color:#0f172a!important;font-size:8.5pt!important;white-space:pre-wrap!important;word-break:break-word!important}
  /* Badges on paper: avoid heavy backgrounds; rely on borders + color */
  .badge{
    font-size:7.5pt!important;padding:1pt 5pt!important;
    border-width:0.5pt!important;font-weight:700!important;
  }
  .high{color:#b91c1c!important;background:#fef2f2!important;border-color:#fca5a5!important}
  .medium{color:#92400e!important;background:#fffbeb!important;border-color:#fcd34d!important}
  .low{color:#475569!important;background:#f8fafc!important;border-color:#cbd5e1!important}
  .info{color:#075985!important;background:#f0f9ff!important;border-color:#7dd3fc!important}
  .ok{color:#047857!important;background:#ecfdf5!important;border-color:#86efac!important}
  /* Tag chips inside body */
  .tag-chips{margin-bottom:6pt!important;gap:3pt!important}
  /* Tables on paper */
  .table-wrap{border:1px solid #cbd5e1!important;border-radius:4pt!important;overflow:visible!important}
  .table{min-width:0!important;font-size:9pt!important}
  .table th,.table td{padding:5pt 8pt!important;font-size:9pt!important}
  .table th{background:#f1f5f9!important;font-size:7.5pt!important}
  /* MASVS map */
  .method-grid{
    display:grid!important;
    grid-template-columns:repeat(7,1fr)!important;gap:4pt!important;
  }
  .method{
    border:1px solid #cbd5e1!important;border-radius:4pt!important;
    padding:6pt!important;background:white!important;
  }
  .method b{font-size:10pt!important}
  .method span{font-size:7pt!important;margin-top:2pt!important}
  .method strong{font-size:14pt!important;margin-top:4pt!important}
  /* File appendix */
  .file{
    border:1px solid #cbd5e1!important;border-radius:4pt!important;
    background:white!important;padding:6pt 8pt!important;
    page-break-inside:avoid;break-inside:avoid;
    margin-bottom:4pt!important;
  }
  .file code{font-size:8pt!important;color:#0369a1!important;margin-bottom:4pt!important}
  /* Refs box: small, after the evidence */
  .references-box{font-size:8.5pt!important;margin-top:6pt!important}
  .references-box ul{padding-left:14pt!important;margin:3pt 0 0!important}
  /* Color accents stay legible */
  a{color:#0369a1!important;text-decoration:none}
  /* Avoid orphans/widows for long paragraphs */
  p,li,.narrative{orphans:3;widows:3}
  /* Print-only footer per section so reviewers can annotate */
  section.section{page-break-inside:auto}
  /* Force chapter-card group not to start at very bottom of a page */
  .chapter-card{margin-top:4pt!important}
  /* Methodology card under appendix kept compact */
  .reco[style*="d97706"]{background:#fffbeb!important;color:#92400e!important}
  .reco[style*="94a3b8"]{background:#f1f5f9!important;color:#334155!important;border-left-color:#94a3b8!important}
}
/* Print-cover is hidden on screen; the @media print block reveals it. */
.print-cover{display:none}
"""
    if native_report is not None:
        css += """
#native-analysis{overflow-wrap:anywhere}
#native-analysis details{margin-block:.65rem;padding:.6rem .8rem;border:1px solid var(--line);border-radius:8px}
#native-analysis details summary{cursor:pointer;font-weight:700}
"""

    js = r"""
(function(){
  const search = document.getElementById('search');
  const targets = Array.from(document.querySelectorAll('.search-target'));

  function categoryFromTags(el){
    return (el.dataset.tags || '').toLowerCase();
  }

  function showMatch(el, f){
    const sev = (el.dataset.sev || '').toLowerCase();
    const tags = categoryFromTags(el);
    f = (f || 'all').toLowerCase();
    if (f === 'all') return true;
    if (sev === f) return true;
    return tags.indexOf(f) !== -1;
  }

  function applyFilter(f){
    targets.forEach(el => el.classList.toggle('hidden', !showMatch(el, f)));
    document.querySelectorAll('[data-filter]').forEach(btn => {
      btn.classList.toggle('primary',
        (btn.dataset.filter || '').toLowerCase() === (f || 'all').toLowerCase());
    });
  }

  if (search){
    search.addEventListener('input', () => {
      const q = search.value.trim().toLowerCase();
      targets.forEach(el => {
        const text = (el.innerText + ' ' + (el.dataset.tags || '') + ' ' + (el.dataset.sev || '')).toLowerCase();
        const hit = !q || text.indexOf(q) !== -1;
        el.classList.toggle('hidden', !hit);
        if (q && hit) el.open = true;
      });
    });
  }

  document.querySelectorAll('[data-filter]').forEach(btn => {
    btn.addEventListener('click', e => {
      e.preventDefault();
      applyFilter(btn.dataset.filter);
    });
  });

  const expandAll = document.getElementById('expandAll');
  if (expandAll){
    expandAll.addEventListener('click', e => {
      e.preventDefault();
      document.querySelectorAll('details').forEach(d => d.open = true);
    });
  }
  const collapseAll = document.getElementById('collapseAll');
  if (collapseAll){
    collapseAll.addEventListener('click', e => {
      e.preventDefault();
      document.querySelectorAll('details').forEach(d => d.open = false);
    });
  }

  // ---- Eye-button: open generated evidence viewer at the exact source line ----
  // Each button has data-viewer-href="evidence_viewer/<file>.html#L<number>".
  // This is more reliable than linking to the raw .java/.smali file because the
  // generated viewer contains real anchors for line numbers. data-path remains
  // as a fallback: if the viewer cannot open, the raw path is copied/opened.
  function showToast(message){
    let toast = document.getElementById('ramo-toast');
    if (!toast){
      toast = document.createElement('div');
      toast.id = 'ramo-toast';
      toast.className = 'ramo-toast';
      document.body.appendChild(toast);
    }
    toast.textContent = message;
    toast.classList.add('show');
    clearTimeout(toast._hide);
    toast._hide = setTimeout(() => toast.classList.remove('show'), 2600);
  }
  function buildFileUrl(rawPath){
    if (!rawPath) return null;
    // Already a URL? Leave it alone.
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawPath)) return rawPath;
    // Windows path C:\... or \\server\share?
    if (/^[a-zA-Z]:[\\/]/.test(rawPath) || /^\\\\/.test(rawPath)){
      return 'file:///' + rawPath.replace(/\\/g, '/');
    }
    // POSIX absolute path /...?
    if (rawPath.charAt(0) === '/') return 'file://' + rawPath;
    // Relative path: just return as-is, browser will resolve against the report.
    return rawPath;
  }
  function copyToClipboard(text){
    if (navigator.clipboard && navigator.clipboard.writeText){
      return navigator.clipboard.writeText(text);
    }
    // Legacy fallback.
    return new Promise((resolve, reject) => {
      try{
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'absolute';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        resolve();
      } catch(err){ reject(err); }
    });
  }
  document.addEventListener('click', function(e){
    const btn = e.target.closest('.eye-btn');
    if (!btn) return;
    e.preventDefault();
    const rawPath = btn.getAttribute('data-path') || '';
    const viewerHref = btn.getAttribute('data-viewer-href') || '';
    if (!rawPath && !viewerHref){
      showToast('No file path available for this evidence.');
      return;
    }

    if (viewerHref){
      try{
        const viewerWin = window.open(viewerHref, '_blank', 'noopener');
        if (viewerWin) return;
      } catch(err){ /* fall through to raw-path fallback */ }
    }

    const url = buildFileUrl(rawPath);
    let win = null;
    try{ win = url ? window.open(url, '_blank', 'noopener') : null; }
    catch(err){ win = null; }
    if (!win){
      // Popup blocked or navigation denied (common for file:// from file://).
      copyToClipboard(rawPath || viewerHref).then(
        () => showToast('Evidence location copied to clipboard: ' + (rawPath || viewerHref)),
        () => showToast('Could not open or copy the evidence location.')
      );
    }
  });
})();
"""

    title_text = (
        f"RAMO Investigation Report - {report.apk_name or 'unknown.apk'}"
    )

    return (
        "<!doctype html>"
        "<html lang='en' dir='ltr'>"
        "<head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html_escape(title_text)}</title>"
        f"<style>{css}</style>"
        "</head>"
        "<body>"
        "<header class='top'>"
        "<div class='top-inner'>"
        "<div class='nav'>"
        "<div class='brand'>"
        "<div class='logo'>R</div>"
        "<div>"
        f"<strong>{html_escape(report.tool_name or 'RAMO')} Investigation Report</strong>"
        f"<span>{html_escape(report.tool_tagline or 'Static Android APK review')}</span>"
        "</div>"
        "</div>"
        f"{nav_html}"
        "</div>"
        "<div class='hero'>"
        "<div>"
        "<div class='kicker'>Investigation narrative</div>"
        "<h1>APK security review timeline</h1>"
        "<p class='lead'>Static Android APK review organized as an investigation timeline with evidence, recommendations, tool health, and MASVS 2.1 mapping.</p>"
        "</div>"
        f"{case_card_html}"
        "</div>"
        "</div>"
        "</header>"
        "<main class='wrap'>"
        f"{print_cover_html}"
        f"<section class='summary' id='case'><div class='summary-grid'>{metrics_html}</div></section>"
        "<div class='layout'>"
        f"{sidebar_html}"
        "<div class='main'>"
        f"{timeline_html}"
        f"{metadata_html}"
        f"{tools_html}"
        f"{source_results_html}"
        f"{render_native_report_html(native_report) if native_report is not None else ''}"
        f"{check_results_html}"
        f"{methodology_html}"
        f"{files_html}"
        f"{warnings_html}"
        f"<div class='footer'>Generated by {html_escape(report.tool_name or 'RAMO')} {html_escape(report.tool_version or '')}. Static analysis findings must be validated by a reviewer.</div>"
        "</div>"
        "</div>"
        "</main>"
        f"<script>{js}</script>"
        "</body>"
        "</html>"
    )


# ====================================================================
# [ SECTION: APK SCANNING WORKFLOW ]
