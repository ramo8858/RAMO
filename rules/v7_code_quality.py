"""
MASVS V7 - Code Quality and Build Settings rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.core.context import AnalysisContext, evidence_note
from ramo.rules.detectors_resilience import analyze_obfuscation


def run_v7_code_quality_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V7")
    refs = MASVS_REFS["V7"]
    manifest_path = ctx.report.manifest.path or ctx.layout.manifest_path or "AndroidManifest.xml"

    if ctx.report.manifest.debuggable is True:
        ctx.add_finding(
            rule_id="V7-DEBUGGABLE",
            category="V7",
            title="android:debuggable is enabled",
            description="The manifest explicitly enables Android debugging for the shipped application.",
            severity="High",
            confidence="High",
            status="Enabled",
            recommendation="Disable android:debuggable in production artifacts and verify build variants cannot accidentally ship debug settings.",
            references=refs,
            evidences=[evidence_note(manifest_path, 'android:debuggable="true"', source_type="xml")],
            tags=["manifest", "debuggable", "misconfiguration"],
        )

    if ctx.report.manifest.test_only is True:
        ctx.add_finding(
            rule_id="V7-TEST-ONLY",
            category="V7",
            title="android:testOnly is enabled",
            description="The manifest explicitly marks the application as testOnly.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Ensure test-only flags are removed from production deliverables.",
            references=refs,
            evidences=[evidence_note(manifest_path, 'android:testOnly="true"', source_type="xml")],
            tags=["manifest", "test-only", "misconfiguration"],
        )

    obf = analyze_obfuscation(ctx.jvm_app_files)
    if obf is not None and obf.class_count >= 40 and obf.short_name_ratio < 0.04 and obf.average_length >= 8.0:
        obf_path = ctx.layout.sources_root or ctx.layout.jadx_dir or ctx.report.apk_path
        summary = (
            f"[V7-WEAK-OBFUSCATION-HEURISTIC] Heuristic hardening note: class_count={obf.class_count}, "
            f"short_name_ratio={obf.short_name_ratio:.2f}, median_length={obf.median_length:.2f}, "
            f"average_length={obf.average_length:.2f}, examples={','.join(obf.examples) or '<none>'}, path={obf_path}"
        )
        structured_summary = (
            f"[V7-WEAK-OBFUSCATION-HEURISTIC] Heuristic hardening note: class_count={obf.class_count}, "
            f"short_name_ratio={obf.short_name_ratio:.2f}, median_length={obf.median_length:.2f}, "
            f"average_length={obf.average_length:.2f}, examples={','.join(obf.examples) or '<none>'}"
        )
        ctx.add_rule_note(
            "V7-WEAK-OBFUSCATION-HEURISTIC",
            structured_summary,
            legacy_message=summary,
        )
