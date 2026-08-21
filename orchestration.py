"""
Analysis orchestration for RAMO.

"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ramo.constants import (
    COLOR_BROWN,
    COLOR_CYAN_BOLD,
    COLOR_GREEN_BOLD,
    COLOR_RED_BOLD,
    COLOR_RESET,
)
from ramo.models import Coverage, DecompiledLayout, ManifestModel, ReportModel
from ramo.output import Output
from ramo.parsers.manifest import parse_manifest
from ramo.parsers.network_security import parse_network_security
from ramo.core.context import AnalysisContext
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules
from ramo.rules.v4_auth import run_v4_auth_rules
from ramo.rules.v5_network import run_v5_network_rules
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules
from ramo.rules.v8_resilience import run_v8_resilience_rules


def populate_coverage(report: ReportModel, layout: DecompiledLayout) -> None:
    report.coverage = Coverage(
        java_files=len(layout.java_files),
        kotlin_files=len(layout.kotlin_files),
        smali_files=len(layout.smali_files),
        xml_files=len(layout.xml_files),
        asset_text_files=len(layout.asset_text_files),
        native_libs=len(layout.native_libs),
    )


def print_manifest_summary(out: Output, manifest: ManifestModel) -> None:
    out.c(COLOR_BROWN)
    out.line("==>> AndroidManifest Summary")
    out.c(COLOR_RESET)
    out.hr()
    if manifest.parse_error:
        out.line(f"    Parse error: {manifest.parse_error}")
        return
    out.line(f"    package: {manifest.package or '<unknown>'}")
    out.line(f"    versionName: {manifest.version_name or '<unknown>'}")
    out.line(f"    versionCode: {manifest.version_code or '<unknown>'}")
    out.line(f"    minSdkVersion: {manifest.min_sdk or '<unknown>'}")
    out.line(f"    targetSdkVersion: {manifest.target_sdk or '<unknown>'}")
    out.line(f"    compileSdkVersion: {manifest.compile_sdk or '<unknown>'}")
    out.line(f"    allowBackup: {manifest.allow_backup}")
    out.line(f"    debuggable: {manifest.debuggable}")
    out.line(f"    testOnly: {manifest.test_only}")
    out.line(f"    usesCleartextTraffic: {manifest.uses_cleartext_traffic}")
    out.line(f"    networkSecurityConfig: {manifest.network_security_config or '<none>'}")
    out.line(f"    permissions: {len(manifest.permissions)}")
    counts = manifest.exported_counts
    out.line(
        "    exported components: "
        f"activities={counts.get('activity', 0) + counts.get('activity-alias', 0)}, "
        f"providers={counts.get('provider', 0)}, receivers={counts.get('receiver', 0)}, services={counts.get('service', 0)}"
    )


def analyze_layout(report: ReportModel, layout: DecompiledLayout, out: Output, *, max_evidence: int) -> None:
    populate_coverage(report, layout)

    if not layout.manifest_path:
        report.partial_scan = True
        report.warnings.append("AndroidManifest.xml was not found in decompiled outputs.")
        out.c(COLOR_RED_BOLD)
        out.line("[!] AndroidManifest.xml was not found in decompiled outputs.")
        out.c(COLOR_RESET)
    else:
        report.manifest = parse_manifest(Path(layout.manifest_path))
        print_manifest_summary(out, report.manifest)
        report.network_security = parse_network_security(layout, report.manifest)

    out.line("")
    out.c(COLOR_CYAN_BOLD)
    out.line('[+] Structured static review has started')
    out.c(COLOR_RESET)
    out.line("[+] ================================================================")
    out.line(
        f"[+] Coverage: java={report.coverage.java_files}, kotlin={report.coverage.kotlin_files}, smali={report.coverage.smali_files}, "
        f"xml={report.coverage.xml_files}, assets={report.coverage.asset_text_files}, native={report.coverage.native_libs}"
    )

    ctx = AnalysisContext(report, layout, out, max_evidence=max_evidence)
    if report.coverage.smali_files == 0:
        ctx.add_warning("No Smali files were available for analysis. Resilience coverage may be partial.")
        report.partial_scan = True

    run_v2_storage_rules(ctx)
    run_v3_crypto_rules(ctx)
    run_v4_auth_rules(ctx)
    run_v5_network_rules(ctx)
    run_v6_platform_rules(ctx)
    run_v7_code_quality_rules(ctx)
    run_v8_resilience_rules(ctx)
    ctx.emit_check_results()

    severity_counts = Counter(f.severity for f in report.findings)
    status_counts = Counter(f.status for f in report.findings)
    out.line("")
    out.c(COLOR_GREEN_BOLD)
    out.line("==>> Findings Summary")
    out.c(COLOR_RESET)
    out.hr()
    out.line(
        "    Severity counts: "
        + ", ".join(f"{name}={severity_counts.get(name, 0)}" for name in ["Critical", "High", "Medium", "Low", "Info"])
    )
    out.line(
        "    Status counts: "
        + ", ".join(f"{name}={status_counts.get(name, 0)}" for name in ["Confirmed", "Risky", "Enabled", "Observed", "Missing"])
    )
    out.line(f"    Total findings: {len(report.findings)}")
