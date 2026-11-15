"""
APK scanning workflow for RAMO.

"""

from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from ramo.constants import (
    TOOL_NAME,
    TOOL_TAGLINE,
    TOOL_VERSION,
    COLOR_BROWN,
    COLOR_RESET,
)
from ramo.models import ReportModel, ToolRun
from ramo.output import Output, banner
from ramo.core.commands import is_linux, tool_exists, run_command # is_linux not used here
from ramo.core.apk_recovery import recover_independent_sources
from ramo.core.ingestion import (
    DEFAULT_APK_PREFLIGHT_LIMITS,
    ApkPreflightError,
    ApkPreflightLimits,
    FlutterAssetPolicy,
    capture_apk_snapshot,
    preflight_apk,
)
from ramo.native.analysis import analyze_authoritative_native
from ramo.native.flutter_evidence import FlutterEvidencePolicy
from ramo.native.flutter_identity import FlutterEngineIdentityOptions, FlutterEngineReferences
from ramo.native.models import (
    DEFAULT_NATIVE_INVENTORY_POLICY,
    NativeInventoryPolicy,
)
from ramo.core.layout import collect_layout
from ramo.core.path_privacy import (
    PathPrivacy,
    portable_filename,
    safe_error_message,
)
from ramo.core.resource_limits import (
    DEFAULT_RESOURCE_LIMITS,
    RESOURCE_LIMIT_REASON_CODES,
    ResourceLimitError,
    ResourceLimits,
    audit_workspace,
)
from ramo.core.runtime_containment import (
    RUNTIME_MONITOR_ERROR,
    RUNTIME_REASON_CODES,
    RuntimeContainmentBackend,
    create_runtime_containment,
)
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.core.workspace import temporary_scan_workspace
from ramo.orchestration import analyze_layout, record_resource_compatibility_scan
from ramo.reporting.json_reporter import report_to_dict
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.flutter_report import has_flutter_scope
from ramo.reporting.native_report import build_native_report, emit_native_report
from ramo.reporting.html_helpers import (
    EVIDENCE_VIEWER_DIR,
    evidence_viewer_filename_for_path,
    html_escape,
)


def safe_output_slug(name: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    slug = slug.strip("._-")
    return slug or "apk"


def file_size_mb(path: Path) -> float:
    return path.stat().st_size / (1024.0 * 1024.0)


def hash_file(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


MAX_EVIDENCE_VIEWER_BYTES = 8 * 1024 * 1024


def iter_evidence_source_paths(report: ReportModel) -> list[str]:
    """Return unique evidence source paths in report order."""
    paths: list[str] = []
    seen: set[str] = set()
    for finding in report.findings:
        for ev in finding.evidences:
            if ev.source_type == "native" and ev.apk_entry_ordinal is not None:
                continue
            raw_path = ev.path or ""
            if not raw_path or raw_path in seen:
                continue
            seen.add(raw_path)
            paths.append(raw_path)
    return paths


def build_evidence_viewer_html(
    report: ReportModel,
    raw_path: str,
    path_privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
) -> str:
    """Build a self-contained HTML source viewer for one evidence file.

    Every rendered source line receives an id in the form L<number>, so links
    such as evidence_viewer/file.html#L120 open the viewer and jump directly to
    line 120.
    """
    privacy = path_privacy or PathPrivacy(apk_path=report.apk_path)
    redactor = sensitive_redactor or SensitiveRedactor()
    source_path = Path(raw_path).expanduser()
    public_path = redactor.redact_text(privacy.public_path(raw_path))
    title = redactor.redact_text(portable_filename(public_path, "Evidence source"))
    size_text = "-"
    body_html = ""
    notice_html = ""

    try:
        if source_path.exists() and source_path.is_file():
            size = source_path.stat().st_size
            size_text = f"{size:,} bytes"
            with source_path.open("rb") as handle:
                data = handle.read(MAX_EVIDENCE_VIEWER_BYTES + 1)
            truncated = len(data) > MAX_EVIDENCE_VIEWER_BYTES
            if truncated:
                data = data[:MAX_EVIDENCE_VIEWER_BYTES]
                notice_html = (
                    "<div class='notice'>The file is large; only the first "
                    f"{MAX_EVIDENCE_VIEWER_BYTES:,} bytes are shown.</div>"
                )
            if b"\x00" in data[:4096]:
                body_html = (
                    "<div class='notice warning'>This appears to be a binary file. "
                    "RAMO generated a viewer page, but source lines are not available.</div>"
                )
            else:
                text = redactor.redact_text(
                    privacy.sanitize_text(data.decode("utf-8", errors="replace"))
                )
                lines = text.splitlines()
                if not lines and text:
                    lines = [text]
                if not lines:
                    body_html = "<div class='notice'>The file is empty.</div>"
                else:
                    body_html = "".join(
                        "<div class='code-line' id='L{line_no}'>"
                        "<a class='ln' href='#L{line_no}'>{line_no}</a>"
                        "<code>{line}</code>"
                        "</div>".format(
                            line_no=line_no,
                            line=html_escape(line),
                        )
                        for line_no, line in enumerate(lines, start=1)
                    )
        else:
            body_html = (
                "<div class='notice warning'>The original evidence file was not found "
                "at report generation time.</div>"
            )
    except OSError as exc:
        body_html = (
            "<div class='notice warning'>RAMO could not read this evidence file: "
            f"{html_escape(safe_error_message(exc, privacy, redactor))}</div>"
        )

    css = """
:root{--bg:#0f172a;--paper:#0b1220;--line:#22304a;--ink:#e5e7eb;--muted:#94a3b8;--accent:#5eead4;--mark:#3b2f13}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:#0f172a;color:var(--ink);font-family:ui-sans-serif,system-ui,Segoe UI,sans-serif}
.header{position:sticky;top:0;z-index:5;background:rgba(15,23,42,.96);border-bottom:1px solid var(--line);padding:14px 18px;backdrop-filter:blur(10px)}
.title{font-weight:900;color:white;margin-bottom:4px;overflow-wrap:anywhere}
.meta{font-size:12px;color:var(--muted);display:flex;gap:10px;flex-wrap:wrap;overflow-wrap:anywhere}
.path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#bae6fd;overflow-wrap:anywhere}
.wrap{padding:16px 18px 40px}
.notice{border:1px solid var(--line);background:#111827;border-radius:12px;padding:12px 14px;color:#cbd5e1;margin:0 0 12px;line-height:1.55}
.notice.warning{border-color:#92400e;background:#24180a;color:#fde68a}
.code{border:1px solid var(--line);background:#020617;border-radius:14px;overflow:auto}
.code-line{display:grid;grid-template-columns:72px minmax(0,1fr);min-width:max-content;border-bottom:1px solid rgba(148,163,184,.10)}
.code-line:last-child{border-bottom:0}
.code-line:target{background:linear-gradient(90deg,rgba(251,191,36,.22),rgba(251,191,36,.06))}
.code-line:target .ln{background:#78350f;color:#fde68a}
.ln{position:sticky;left:0;background:#0b1220;color:#64748b;text-align:right;padding:4px 12px;text-decoration:none;border-right:1px solid var(--line);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;user-select:none}
code{display:block;white-space:pre;padding:4px 12px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;line-height:1.45;color:#e5e7eb}
.small{font-size:12px;color:var(--muted);margin-top:6px}
@media print{body{background:white;color:#0f172a}.header{position:static;background:white}.code{background:white}.code-line{border-color:#e2e8f0}.ln{background:#f8fafc;color:#475569}.path{color:#0369a1}code{color:#0f172a}.notice{background:#f8fafc;color:#334155}}
"""
    js = """
(function(){
  if (location.hash){
    const target = document.getElementById(location.hash.slice(1));
    if (target){
      setTimeout(() => target.scrollIntoView({block:'center'}), 80);
    }
  }
})();
"""
    return (
        "<!doctype html>"
        "<html lang='en' dir='ltr'>"
        "<head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html_escape(title)} - RAMO evidence viewer</title>"
        f"<style>{css}</style>"
        "</head>"
        "<body>"
        "<div class='header'>"
        f"<div class='title'>{html_escape(title)}</div>"
        "<div class='meta'>"
        f"<span>APK: {html_escape(redactor.redact_text(report.apk_name or '-'))}</span>"
        f"<span>Size: {html_escape(size_text)}</span>"
        "</div>"
        f"<div class='small path'>{html_escape(public_path)}</div>"
        "</div>"
        "<main class='wrap'>"
        f"{notice_html}"
        f"<div class='code'>{body_html}</div>"
        "</main>"
        f"<script>{js}</script>"
        "</body></html>"
    )


def write_evidence_viewers(
    report: ReportModel,
    html_path: Path,
    path_privacy: Optional[PathPrivacy] = None,
    sensitive_redactor: Optional[SensitiveRedactor] = None,
) -> int:
    """Create source-viewer HTML files beside the main HTML report.

    Returns the number of viewer files written. The main report links to these
    pages through evidence_viewer/<deterministic-name>.html#L<number>.
    """
    source_paths = iter_evidence_source_paths(report)
    if not source_paths:
        return 0
    viewer_dir = html_path.parent / EVIDENCE_VIEWER_DIR
    ensure_dir(viewer_dir)
    written = 0
    privacy = path_privacy or PathPrivacy(apk_path=report.apk_path)
    redactor = sensitive_redactor or SensitiveRedactor()
    for raw_path in source_paths:
        public_path = redactor.redact_text(privacy.public_path(raw_path))
        viewer_path = viewer_dir / evidence_viewer_filename_for_path(public_path)
        viewer_path.write_text(
            build_evidence_viewer_html(report, raw_path, privacy, redactor),
            encoding="utf-8",
            errors="ignore",
        )
        written += 1
    return written


def scan_apk(
    apk_path: Path,
    *,
    enable_log: bool,
    out_base: Path,
    no_color: bool,
    timeout_seconds: int,
    max_evidence: int,
    skip_apktool: bool,
    preflight_limits: ApkPreflightLimits = DEFAULT_APK_PREFLIGHT_LIMITS,
    native_inventory_policy: NativeInventoryPolicy = DEFAULT_NATIVE_INVENTORY_POLICY,
    resource_limits: ResourceLimits = DEFAULT_RESOURCE_LIMITS,
    workspace_parent: Optional[Path] = None,
    runtime_containment: Optional[RuntimeContainmentBackend] = None,
    flutter: bool = False,
    flutter_semantic: bool = False,
    flutter_engine_references: FlutterEngineReferences | None = None,
) -> tuple[bool, Optional[Path], Optional[Path], Optional[Path]]:
    start = time.monotonic()
    started_at = str(datetime.now())
    flutter = flutter or flutter_semantic
    if flutter_engine_references is not None and not flutter:
        raise ValueError("Flutter engine references require enabled Flutter analysis.")
    original_apk_path = Path(apk_path).expanduser()
    containment = runtime_containment or create_runtime_containment()
    containment.ensure_supported()

    slug = safe_output_slug(original_apk_path.stem)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    txt_path = out_base / f"RAMO_{slug}_{stamp}.txt" if enable_log else None
    html_path = out_base / f"RAMO_{slug}_{stamp}.html" if enable_log else None
    json_path = out_base / f"RAMO_{slug}_{stamp}.json" if enable_log else None

    path_privacy = PathPrivacy(
        apk_path=original_apk_path,
        output_root=out_base,
        repository_root=Path(__file__).resolve().parent,
    )
    sensitive_redactor = SensitiveRedactor()
    out: Optional[Output] = None

    try:
        with temporary_scan_workspace(parent=workspace_parent) as workspace:
            jadx_dir = workspace.jadx_dir
            apktool_dir = workspace.apktool_dir
            path_privacy.bind_workspace(
                workspace_root=workspace.root,
                jadx_root=jadx_dir,
                apktool_root=apktool_dir,
            )
            authoritative_apk = workspace.input_dir / "source.apk"
            capture_apk_snapshot(
                original_apk_path,
                authoritative_apk,
                max_apk_size_bytes=preflight_limits.max_apk_size_bytes,
            )
            preflight = preflight_apk(
                authoritative_apk,
                limits=preflight_limits,
                native_policy=native_inventory_policy,
                **({"flutter_asset_policy": FlutterAssetPolicy()} if flutter else {}),
            )
            if not preflight.ok:
                raise ApkPreflightError(preflight)

            flutter_options = {
                "flutter_evidence_policy": FlutterEvidencePolicy(),
                "flutter_engine_options": FlutterEngineIdentityOptions(flutter_engine_references),
                "flutter_aot": True,
            } if flutter else {}
            if flutter_semantic:
                flutter_options["flutter_semantic"] = True
            native_scan_analysis = analyze_authoritative_native(
                authoritative_apk,
                preflight.native_inventory,
                workspace.input_dir,
                **flutter_options,
            )
            flutter_scope = (
                flutter and preflight.flutter_assets is not None
                and has_flutter_scope(preflight.flutter_assets, native_scan_analysis)
            )

            out = Output(
                enable_color=not no_color,
                txt_path=txt_path,
                text_sanitizer=path_privacy.sanitize_text,
                external_text_sanitizer=lambda text: path_privacy.sanitize_text(
                    text,
                    external=True,
                ),
                path_formatter=path_privacy.public_path,
                sensitive_redactor=sensitive_redactor,
            )
            banner(out)
            report = ReportModel(
                tool_name=TOOL_NAME,
                tool_tagline=TOOL_TAGLINE,
                tool_version=TOOL_VERSION,
                apk_path=str(original_apk_path),
                apk_name=original_apk_path.name,
                output_base=str(out_base),
                started_at=started_at,
                apk_size_mb=file_size_mb(authoritative_apk),
                md5=hash_file(authoritative_apk, "md5"),
                sha256=hash_file(authoritative_apk, "sha256"),
            )

            out.line(f"[+] Scan started at: {started_at}")
            out.line(f"[+] APK path: {original_apk_path}")
            out.line(f"[+] Output base: {out_base}")
            out.line("")
            out.c(COLOR_BROWN)
            out.line("==>> APK Information")
            out.c(COLOR_RESET)
            out.hr()
            out.line(f"    Name: {original_apk_path.name}")
            out.line(f"    Size: {report.apk_size_mb:.2f} MB")
            out.line(f"    MD5: {report.md5}")
            out.line(f"    SHA256: {report.sha256}")
            out.line("")

            if preflight.has_case_distinct_resources:
                usage = audit_workspace(workspace.root, resource_limits)
                recovery_root = workspace.root / "recovered"
                path_privacy.bind_recovered_sources(recovery_root)
                recovery = recover_independent_sources(
                    authoritative_apk, recovery_root, preflight_limits=preflight_limits,
                    resource_limits=resource_limits, usage=usage, inventory=preflight.native_inventory,
                    analyzed=native_scan_analysis,
                )
                audit_workspace(workspace.root, resource_limits, reject_hard_links=True)
                record_resource_compatibility_scan(
                    report,
                    out,
                    native_inventory=preflight.native_inventory,
                    native_scan_analysis=native_scan_analysis,
                    recovery=recovery,
                    max_evidence=max_evidence,
                )
            else:
                jadx_run = run_command(
                    out,
                    cmd=["jadx", "--deobf", str(authoritative_apk), "-d", str(jadx_dir)],
                    what="jadx (Java/Kotlin/resources decompile)",
                    timeout_seconds=timeout_seconds,
                    cwd=workspace.root,
                    resource_limits=resource_limits,
                    runtime_containment=containment,
                )
                report.tool_runs.append(jadx_run)
                if jadx_run.status == "resource-limit":
                    reason_code = jadx_run.note.partition(":")[0].strip()
                    if reason_code not in RESOURCE_LIMIT_REASON_CODES | RUNTIME_REASON_CODES:
                        reason_code = RUNTIME_MONITOR_ERROR
                    raise ResourceLimitError(
                        reason_code,
                        "An external analysis tool crossed a configured safety boundary.",
                    )
                if jadx_run.status != "success":
                    report.partial_scan = True
                    report.warnings.append("jadx did not complete successfully; Java/Kotlin/resource coverage may be partial.")

                audit_workspace(workspace.root, resource_limits)

                apktool_layout_dir: Optional[Path] = None
                if skip_apktool:
                    report.tool_runs.append(ToolRun(name="apktool", command=["apktool", "d", str(authoritative_apk)], status="skipped", note="skipped by CLI flag"))
                    report.partial_scan = True
                    report.warnings.append("apktool step was skipped by configuration; Smali/native/resource coverage is partial.")
                elif not tool_exists("apktool"):
                    report.tool_runs.append(ToolRun(name="apktool", command=["apktool", "d", str(authoritative_apk)], status="skipped", note="apktool not found in PATH"))
                    report.partial_scan = True
                    report.warnings.append("apktool is not available in PATH; Smali/native/resource coverage is partial.")
                else:
                    apktool_layout_dir = apktool_dir
                    apktool_run = run_command(
                        out,
                        cmd=["apktool", "d", "-f", str(authoritative_apk), "-o", str(apktool_dir)],
                        what="apktool (Smali/resources/native extract)",
                        timeout_seconds=timeout_seconds,
                        cwd=workspace.root,
                        resource_limits=resource_limits,
                        runtime_containment=containment,
                    )
                    report.tool_runs.append(apktool_run)
                    if apktool_run.status == "resource-limit":
                        reason_code = apktool_run.note.partition(":")[0].strip()
                        if reason_code not in RESOURCE_LIMIT_REASON_CODES | RUNTIME_REASON_CODES:
                            reason_code = RUNTIME_MONITOR_ERROR
                        raise ResourceLimitError(
                            reason_code,
                            "An external analysis tool crossed a configured safety boundary.",
                        )
                    if apktool_run.status != "success":
                        report.partial_scan = True
                        report.warnings.append("apktool did not complete successfully; Smali/native/resource coverage is partial.")

                audit_workspace(workspace.root, resource_limits)
                layout = collect_layout(jadx_dir, apktool_layout_dir)
                if not any([layout.java_files, layout.kotlin_files, layout.smali_files, layout.xml_files, layout.asset_text_files]):
                    if not flutter_scope:
                        raise RuntimeError("No decompiled content was collected from jadx/apktool output.")
                    report.partial_scan = True
                    warning = "No decompiled content was collected. Flutter coverage is limited to verified APK metadata and Native evidence."
                    report.warnings.append(warning)
                    out.line(f"[!] {warning}")

                analyze_layout(
                    report,
                    layout,
                    out,
                    max_evidence=max_evidence,
                    native_inventory=preflight.native_inventory,
                    native_scan_analysis=native_scan_analysis,
                )

            native_report = build_native_report(
                preflight.native_inventory,
                native_scan_analysis,
                next((result for result in report.source_results if result.source_id == "native_binary"), None),
                path_privacy=path_privacy,
                sensitive_redactor=sensitive_redactor,
                **({"flutter_assets": preflight.flutter_assets} if flutter else {}),
            )

            def publish_reports(output: Output, viewer_count: int | None = None) -> None:
                emit_native_report(output, native_report)

                report.finished_at = str(datetime.now())
                report.duration_seconds = time.monotonic() - start
                output.line("")
                output.line(f"[+] Scan finished at: {report.finished_at}")
                output.line(f"[+] Total duration: {report.duration_seconds:.2f} seconds")
                output.line(f"[+] Partial scan: {report.partial_scan}")

                if enable_log and html_path and json_path:
                    if viewer_count is None:
                        viewer_count = write_evidence_viewers(report, html_path, path_privacy, sensitive_redactor)
                    html_path.write_text(
                        build_html_report(report, output.raw_lines, path_privacy, sensitive_redactor, native_report=native_report),
                        encoding="utf-8",
                        errors="ignore",
                    )
                    json_path.write_text(
                        json.dumps(
                            report_to_dict(report, path_privacy, sensitive_redactor, native_report=native_report),
                            ensure_ascii=False,
                            indent=2,
                        ),
                        encoding="utf-8",
                        errors="ignore",
                    )
                    output.line(f"[+] TXT report: {txt_path}")
                    output.line(f"[+] HTML report: {html_path}")
                    output.line(f"[+] JSON report: {json_path}")
                    if viewer_count:
                        output.line(f"[+] Evidence viewers: {html_path.parent / EVIDENCE_VIEWER_DIR} ({viewer_count} files)")

            if "flutter_analysis" not in native_report and not preflight.has_case_distinct_resources:
                publish_reports(out)
                return True, txt_path, html_path, json_path
            # Legacy source viewers need the workspace. Publish the Flutter
            # projection only after its normal workspace cleanup completes.
            viewer_count = write_evidence_viewers(report, html_path, path_privacy, sensitive_redactor) if html_path else 0

        publish_reports(out, viewer_count)
        return True, txt_path, html_path, json_path
    finally:
        if out is not None:
            out.close()


def iter_apks_in_dir(root: Path) -> list[Path]:
    root = root.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError("Provided APK directory does not exist.")
    return sorted([path for path in root.rglob("*.apk") if path.is_file()], key=lambda p: str(p))
