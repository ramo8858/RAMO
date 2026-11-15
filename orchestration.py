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
from ramo.models import SourceState, ToolRun
from ramo.output import Output
from ramo.parsers.manifest import parse_manifest
from ramo.parsers.network_security import parse_network_security, parse_network_security_file
from ramo.core.apk_recovery import GUARD_REASON, RecoveredSources, recovery_summary_lines
from ramo.core.context import AnalysisContext
from ramo.core.rule_finalization import finalize_migrated_rule_results
from ramo.native.inventory import (
    apply_native_inventory_health,
    reconcile_native_inventory,
)
from ramo.native.models import (
    AuthoritativeNativeScanAnalysis,
    ElfBuildIdStatus,
    ElfParseStatus,
    ElfSymbolStatus,
    NATIVE_INTEGRATION_REASON_CODES,
    NativeArchiveInventory,
)
from ramo.search.binary import inspect_binary_sources
from ramo.search.text import inspect_text_sources
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules
from ramo.rules.v4_auth import run_v4_auth_rules
from ramo.rules.v5_network import run_v5_network_rules
from ramo.rules.v6_platform import run_v6_platform_rules
from ramo.rules.v7_code_quality import run_v7_code_quality_rules
from ramo.rules.v8_resilience import run_v8_resilience_rules


def populate_coverage(
    report: ReportModel,
    layout: DecompiledLayout,
    native_inventory: NativeArchiveInventory | None = None,
) -> None:
    report.coverage = Coverage(
        java_files=len(layout.java_files),
        kotlin_files=len(layout.kotlin_files),
        smali_files=len(layout.smali_files),
        xml_files=len(layout.xml_files),
        asset_text_files=len(layout.asset_text_files),
        native_libs=(
            native_inventory.total_native_count
            if native_inventory is not None
            else len(layout.native_libs)
        ),
    )


def print_manifest_summary(out: Output, manifest: ManifestModel) -> None:
    out.c(COLOR_BROWN)
    out.line("==>> AndroidManifest Summary")
    out.c(COLOR_RESET)
    out.hr()
    if manifest.parse_error:
        out.line("    Parse error: manifest parsing did not complete.")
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


def _find_tool_run(tool_runs: list[ToolRun], tool_name: str) -> ToolRun | None:
    prefix = tool_name.casefold()
    return next(
        (run for run in tool_runs if (run.name or "").casefold().startswith(prefix)),
        None,
    )


def _record_tool_source(
    ctx: AnalysisContext,
    *,
    source_id: str,
    tool_name: str,
    usable_output: bool,
) -> None:
    tool_run = _find_tool_run(ctx.report.tool_runs, tool_name)
    if tool_run is None:
        return
    item_key = f"{tool_name}-tool-output"
    if tool_run.status == "success":
        ctx.source_health.record_item(source_id, SourceState.COMPLETE, item_key=item_key)
    elif usable_output:
        ctx.source_health.record_item(
            source_id,
            SourceState.PARTIAL,
            item_key=item_key,
            reason_codes=("source-partial-tool-output",),
            coverage_notes=("The upstream tool did not complete, but usable output remained.",),
        )
    elif tool_run.status == "skipped":
        ctx.source_health.record_item(
            source_id,
            SourceState.MISSING,
            item_key=item_key,
            reason_codes=("source-tool-output-missing",),
            coverage_notes=("The expected source tree was not produced.",),
            observed=False,
            failed=True,
        )
    else:
        ctx.source_health.record_item(
            source_id,
            SourceState.ERROR,
            item_key=item_key,
            reason_codes=("source-tool-error",),
            coverage_notes=("The upstream tool failed before reliable source output was available.",),
            observed=False,
            failed=True,
        )


def record_tool_source_health(ctx: AnalysisContext) -> None:
    """Translate existing ToolRun state into source-tree health."""
    layout = ctx.layout
    _record_tool_source(
        ctx,
        source_id="jadx_source",
        tool_name="jadx",
        usable_output=bool(layout.java_files or layout.kotlin_files or layout.resources_root),
    )
    _record_tool_source(
        ctx,
        source_id="apktool_tree",
        tool_name="apktool",
        usable_output=bool(layout.apktool_dir or layout.smali_files),
    )


def record_structured_source_health(ctx: AnalysisContext) -> None:
    """Record Manifest and referenced NSC acquisition/parse reliability only."""
    manifest_path = ctx.layout.manifest_path
    if not manifest_path or not Path(manifest_path).exists():
        ctx.source_health.record_item(
            "manifest",
            SourceState.MISSING,
            item_key="manifest-artifact",
            reason_codes=("source-missing",),
            coverage_notes=("The expected Android Manifest artifact was unavailable.",),
            observed=False,
            failed=True,
        )
    elif ctx.report.manifest.parse_error:
        ctx.source_health.record_item(
            "manifest",
            SourceState.ERROR,
            item_key="manifest-artifact",
            reason_codes=("manifest-parse-error",),
            coverage_notes=("Android Manifest parsing did not complete.",),
            observed=False,
            failed=True,
        )
        ctx.add_warning("Android Manifest parsing did not complete; manifest coverage is unavailable.")
    else:
        ctx.source_health.record_item("manifest", SourceState.COMPLETE, item_key="manifest-artifact")

    if not ctx.report.manifest.network_security_config:
        return
    network = ctx.report.network_security
    if not network.exists:
        ctx.source_health.record_item(
            "network_security_config",
            SourceState.MISSING,
            item_key="network-security-config-artifact",
            reason_codes=("network-config-missing",),
            coverage_notes=("The referenced Network Security Config resource was unavailable.",),
            observed=False,
            failed=True,
        )
        ctx.add_warning("The referenced Network Security Config resource was not found; network policy coverage is incomplete.")
    elif network.parse_error:
        ctx.source_health.record_item(
            "network_security_config",
            SourceState.ERROR,
            item_key="network-security-config-artifact",
            reason_codes=("network-config-parse-error",),
            coverage_notes=("Network Security Config parsing did not complete.",),
            observed=False,
            failed=True,
        )
        ctx.add_warning("Network Security Config parsing did not complete; network policy coverage is unavailable.")
    else:
        ctx.source_health.record_item(
            "network_security_config",
            SourceState.COMPLETE,
            item_key="network-security-config-artifact",
        )


def _record_native_binary_health(
    ctx: AnalysisContext,
    inventory: NativeArchiveInventory | None,
) -> None:
    analysis = ctx.native_scan_analysis
    if inventory is None or analysis is None:
        ctx.source_health.record_item(
            "native_binary",
            SourceState.MISSING,
            item_key="native-authoritative-analysis-missing",
            reason_codes=("native-authoritative-analysis-missing",),
            coverage_notes=("Authoritative Native inventory and analysis are required for binary coverage.",),
        )
        return

    analyzed_entries = {binary.entry for binary in analysis.binaries}
    if (
        len(analysis.binaries) != len(inventory.retained_entries)
        or analyzed_entries != set(inventory.retained_entries)
        or len(analysis.binaries) > inventory.total_native_count
    ):
        raise RuntimeError("Authoritative Native results do not match the retained inventory.")

    if not inventory.complete or len(analysis.binaries) < inventory.total_native_count:
        reasons = ["native-inventory-incomplete"]
        if inventory.entry_limit_exceeded:
            reasons.append("native-inventory-entry-limit")
        if inventory.byte_limit_exceeded:
            reasons.append("native-inventory-byte-limit")
        ctx.source_health.record_item(
            "native_binary",
            SourceState.PARTIAL,
            item_key="native-inventory-incomplete",
            reason_codes=tuple(reasons),
            coverage_notes=("One or more Native entries were outside the retained authoritative inventory.",),
            observed=False,
            failed=False,
            skipped=True,
        )
    elif inventory.total_native_count == 0:
        ctx.source_health.record_item(
            "native_binary",
            SourceState.COMPLETE,
            item_key="native-inventory-empty",
            coverage_notes=("Authoritative APK inventory contains no Native libraries.",),
        )

    for binary in analysis.binaries:
        reasons = []
        failed = skipped = False
        if binary.reason_code in NATIVE_INTEGRATION_REASON_CODES or binary.reason_code in (
            "native-materialization-oversized", "elf-file-size-limit",
        ):
            reasons.append(binary.reason_code)
            skipped = True
        elif binary.reason_code is not None:
            # Keep the public reason vocabulary bounded. The internal outcome retains the exact code.
            reasons.append("native-materialization-failed")
            if binary.reason_code in {
                "native-materialization-central-record-mismatch",
                "native-materialization-identity-mismatch",
                "native-materialization-crc-mismatch",
                "native-materialization-size-mismatch",
            }:
                reasons.append("native-materialization-trust-failed")
            failed = True

        result = binary.parse_result
        parsed = result is not None and result.status is ElfParseStatus.PARSED
        if result is not None and not parsed:
            reasons.append(f"native-elf-{result.status.value}")
            if result.status in {ElfParseStatus.BUDGET_EXCEEDED, ElfParseStatus.OVERSIZED}:
                skipped = True
            else:
                failed = True
        elif result is not None:
            if result.dynamic is not None and result.dynamic.symbol_metadata.status is ElfSymbolStatus.UNSUPPORTED:
                reasons.append("native-elf-symbols-incomplete")
                skipped = True
            if result.build_id_metadata.status is ElfBuildIdStatus.UNSUPPORTED:
                reasons.append("native-elf-build-id-incomplete")
                skipped = True
        if not parsed and not reasons:
            raise RuntimeError("Authoritative Native entry has no parser outcome or skip reason.")

        ctx.source_health.record_item(
            "native_binary",
            SourceState.PARTIAL if reasons else SourceState.COMPLETE,
            item_key=f"native-binary-{binary.entry.identity.physical_index}",
            reason_codes=tuple(reasons),
            observed=parsed,
            failed=failed,
            skipped=skipped,
        )


def record_file_source_health(
    ctx: AnalysisContext,
    native_inventory: NativeArchiveInventory | None = None,
) -> None:
    """Record current bounded text and Native coverage without changing detectors."""
    inspect_text_sources(ctx.all_text_app_files, ctx.source_health)
    _record_native_binary_health(ctx, native_inventory)
    if native_inventory is not None:
        reconciliation = reconcile_native_inventory(native_inventory, ctx.layout)
        apply_native_inventory_health(ctx, native_inventory, reconciliation)
        return

    inspect_binary_sources(ctx.native_app_files, ctx.source_health)

    included_native = set(ctx.native_app_files)
    for path in sorted(set(ctx.layout.native_libs)):
        if path not in included_native:
            ctx.source_health.record_item(
                "native_strings",
                SourceState.PARTIAL,
                item_key=path,
                reason_codes=("native-item-filtered",),
                coverage_notes=("One or more Native items remain outside current printable-string inspection.",),
                observed=False,
                failed=False,
                skipped=True,
            )


def record_resource_compatibility_scan(
    report: ReportModel,
    out: Output,
    *,
    native_inventory: NativeArchiveInventory,
    native_scan_analysis: AuthoritativeNativeScanAnalysis,
    recovery: RecoveredSources,
    max_evidence: int,
) -> None:
    """Dispatch existing checks with only verified, independent sources."""
    reason = GUARD_REASON
    note = "JADX and Apktool were skipped because output identity is unverified for case-distinct resource names."
    report.tool_runs.extend(
        ToolRun(name=tool, command=[], status="skipped", note=f"[{reason}] {note}")
        for tool in ("jadx", "apktool")
    )
    report.partial_scan = True
    report.source_recovery = recovery.summary()
    warning = f"[{reason}] {note} Existing checks use verified sources where available."
    report.warnings.append(warning)
    out.line(f"[!] {warning}")
    for line in recovery_summary_lines(report.source_recovery):
        out.line(f"    {line}")
    analyze_layout(
        report, recovery.layout, out, max_evidence=max_evidence,
        native_inventory=native_inventory, native_scan_analysis=native_scan_analysis, recovery=recovery,
    )


def _record_recovered_file_health(ctx: AnalysisContext, inventory: NativeArchiveInventory, recovery: RecoveredSources) -> None:
    _record_native_binary_health(ctx, inventory)
    for source_id, reason in (
        ("jadx_source", "recovery-java-production-isolation-unavailable"),
        ("apktool_tree", "recovery-smali-verified-disassembly-unavailable"),
    ):
        ctx.source_health.record_item(
            source_id, SourceState.MISSING, item_key=GUARD_REASON,
            reason_codes=(GUARD_REASON, reason), skipped=True,
        )
    has_resources = bool(ctx.layout.asset_text_files or any(path != ctx.layout.manifest_path for path in ctx.layout.xml_files))
    ctx.source_health.record_item(
        "resource_text", SourceState.PARTIAL if has_resources else SourceState.MISSING,
        item_key=GUARD_REASON, reason_codes=(GUARD_REASON,),
        coverage_notes=("Only a bounded subset of independent resources was available.",),
        observed=False, failed=not has_resources, skipped=True,
    )
    inspect_text_sources([path for path in ctx.all_text_app_files if path != ctx.layout.manifest_path], ctx.source_health)
    if recovery.native_omitted:
        ctx.source_health.record_item(
            "native_strings", SourceState.PARTIAL if ctx.native_app_files else SourceState.MISSING,
            item_key="recovery-native-scope", reason_codes=("recovery-native-scope-incomplete",),
            observed=False, failed=not ctx.native_app_files, skipped=True,
        )
    elif not inventory.total_native_count and inventory.complete:
        apply_native_inventory_health(ctx, inventory, reconcile_native_inventory(inventory, ctx.layout))
    inspect_binary_sources(ctx.native_app_files, ctx.source_health)
    for source_id, unavailable in (
        ("manifest", not ctx.layout.manifest_path),
        ("network_security_config", not ctx.layout.manifest_path or (
            bool(ctx.report.manifest.network_security_config) and recovery.network_path is None
        )),
    ):
        if unavailable:
            ctx.source_health.record_item(
                source_id, SourceState.MISSING, item_key=GUARD_REASON, reason_codes=(GUARD_REASON,), skipped=True,
            )


def analyze_layout(
    report: ReportModel,
    layout: DecompiledLayout,
    out: Output,
    *,
    max_evidence: int,
    native_inventory: NativeArchiveInventory | None = None,
    native_scan_analysis: AuthoritativeNativeScanAnalysis | None = None,
    recovery: RecoveredSources | None = None,
) -> None:
    populate_coverage(report, layout, native_inventory)

    if not layout.manifest_path:
        report.partial_scan = True
        report.warnings.append("AndroidManifest.xml was not found in decompiled outputs.")
        out.c(COLOR_RED_BOLD)
        out.line("[!] AndroidManifest.xml was not found in decompiled outputs.")
        out.c(COLOR_RESET)
    else:
        report.manifest = parse_manifest(Path(layout.manifest_path))
        print_manifest_summary(out, report.manifest)
        report.network_security = (
            parse_network_security_file(report.manifest, recovery.network_path) if recovery is not None
            else parse_network_security(layout, report.manifest)
        )

    out.line("")
    out.c(COLOR_CYAN_BOLD)
    out.line('[+] Structured static review has started')
    out.c(COLOR_RESET)
    out.line("[+] ================================================================")
    out.line(
        f"[+] Coverage: java={report.coverage.java_files}, kotlin={report.coverage.kotlin_files}, smali={report.coverage.smali_files}, "
        f"xml={report.coverage.xml_files}, assets={report.coverage.asset_text_files}, native={report.coverage.native_libs}"
    )

    ctx = AnalysisContext(
        report, layout, out, max_evidence=max_evidence, native_scan_analysis=native_scan_analysis,
        recovered_origins=recovery.origins if recovery is not None else None,
    )
    record_structured_source_health(ctx)
    if recovery is not None and native_inventory is not None:
        _record_recovered_file_health(ctx, native_inventory, recovery)
    else:
        record_tool_source_health(ctx)
        record_file_source_health(ctx, native_inventory)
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
    finalize_migrated_rule_results(ctx)
    ctx.emit_source_results()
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
