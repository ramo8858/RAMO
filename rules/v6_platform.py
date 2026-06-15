"""
MASVS V6 - Platform Interaction rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.models import Evidence
from ramo.core.context import AnalysisContext, evidence_note
from ramo.core.decision import is_external_reachable_component
from ramo.search.text import compile_any_regex, search_text_files
from ramo.search.filters import is_library_component_name
from ramo.rules.detectors_platform import find_raw_sql_concat_hits, find_webview_js_interface_hits


def run_v6_platform_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V6")
    refs = MASVS_REFS["V6"]
    manifest = ctx.report.manifest
    manifest_path = manifest.path or ctx.layout.manifest_path or "AndroidManifest.xml"

    deprecated_permissions = {
        "android.permission.GET_TASKS",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.USE_FINGERPRINT",
        "android.permission.RESTART_PACKAGES",
        "android.permission.SET_PREFERRED_APPLICATIONS",
        "android.permission.UNINSTALL_SHORTCUT",
    }
    deprecated_hits = [
        evidence_note(manifest_path, permission, source_type="xml")
        for permission in sorted(set(manifest.permissions))
        if permission in deprecated_permissions
    ]
    if deprecated_hits:
        ctx.add_finding(
            rule_id="V6-DEPRECATED-PERMISSIONS",
            category="V6",
            title="Deprecated or legacy-sensitive permissions declared",
            description="The manifest declares deprecated or legacy-sensitive permissions that should be revisited.",
            severity="Medium",
            confidence="High",
            status="Risky",
            recommendation="Remove unsupported permissions and retain only the minimum permission set required by current functionality.",
            references=refs,
            evidences=deprecated_hits,
            tags=["manifest", "permissions", "review-required"],
        )

    exported_no_permission: list[Evidence] = []
    externally_reachable: list[Evidence] = []
    for component in manifest.components:
        if not component.effective_exported:
            continue
        if component.protection_declared:
            continue
        if component.is_launcher:
            continue
        if is_library_component_name(component.name, app_package=ctx.app_package):
            continue
        # Reduce noise: keep only components that are externally reachable in a meaningful way.
        if component.kind in {"activity", "activity-alias"} and not component.browsable and component.intent_filters <= 0:
            continue
        snippet = (
            f"{component.kind} {component.name} exported={component.effective_exported} "
            f"permission=<none> intent_filters={component.intent_filters} browsable={component.browsable}"
        )
        ev = evidence_note(manifest_path, snippet, source_type="xml")
        exported_no_permission.append(ev)
        if is_external_reachable_component(component):
            externally_reachable.append(ev)
    if exported_no_permission:
        ctx.add_finding(
            rule_id="V6-EXPORTED-COMPONENTS-NO-PERMISSION",
            category="V6",
            title="Externally reachable components without declared protection detected",
            description="The manifest contains exported components that do not declare component-level permission protection. This is a review-required observation, not a proof of exploitable access by itself.",
            severity="Medium",
            confidence="Medium",
            status="Observed",
            recommendation="Review every exported component and add permission checks, signature protection, intent validation, or make the component non-exported when possible.",
            references=refs + ["CWE-926"],
            evidences=exported_no_permission,
            tags=["manifest", "exported", "component", "review-required"],
            evidences_by_group={
                "exported_component": exported_no_permission,
                "external_reachability": externally_reachable,
            },
        )

    custom_scheme_evidences: list[Evidence] = []
    for component in manifest.components:
        if not component.effective_exported or not component.browsable:
            continue
        if is_library_component_name(component.name, app_package=ctx.app_package):
            continue
        risky_schemes = [scheme for scheme in component.schemes if scheme.lower() not in {"http", "https"}]
        if not risky_schemes:
            continue
        detail = f"{component.kind} {component.name} schemes={','.join(sorted(set(risky_schemes)))} browsable={component.browsable} exported={component.effective_exported}"
        custom_scheme_evidences.append(evidence_note(manifest_path, detail, source_type="xml"))
    if custom_scheme_evidences:
        ctx.add_finding(
            rule_id="V6-CUSTOM-URL-SCHEMES",
            category="V6",
            title="Browsable custom URL schemes observed",
            description="Browsable exported components handle custom URL schemes and should be reviewed for hijacking and unsafe parameter handling. This is a manual-review signal, not a confirmed vulnerability by itself.",
            severity="Low",
            confidence="Medium",
            status="Observed",
            recommendation="Validate all deep-link inputs, constrain accepted schemes/actions, and protect sensitive destinations from external invocation.",
            references=refs,
            evidences=custom_scheme_evidences,
            tags=["manifest", "deeplink", "intent-filter", "review-required"],
        )

    sql_concat_hits = find_raw_sql_concat_hits(ctx.jvm_app_files)
    if sql_concat_hits:
        # The detector already enforces sink + concat + tainted-source + no
        # safe marker per logical statement, so each evidence is itself a
        # multi-group match. We declare the three required groups by reusing
        # the same evidence list, which keeps backward compatibility with the
        # existing helper while satisfying the decision profile.
        ctx.add_finding(
            rule_id="V6-RAW-SQL-CONCAT",
            category="V6",
            title="Raw SQL execution with attacker-relevant string concatenation detected",
            description="Developer code appears to construct raw SQL statements using concatenation/String.format near SQL execution sinks and attacker-relevant input markers.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Replace dynamic string-built SQL with parameterized queries and validate all attacker-controlled input paths.",
            references=refs,
            evidences=sql_concat_hits,
            tags=["platform", "sql", "injection", "review-required"],
            evidences_by_group={
                "sql_sink": sql_concat_hits,
                "concat_or_format": sql_concat_hits,
                "tainted_input": sql_concat_hits,
            },
        )

    os_exec_patterns = compile_any_regex([
        r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(",
        r"new\s+ProcessBuilder\s*\(",
        r"Ljava/lang/Runtime;->exec",
    ], ignore_case=True)
    os_exec_hits = search_text_files(ctx.code_app_files, regexes=os_exec_patterns, max_total=120)
    if os_exec_hits:
        ctx.add_finding(
            rule_id="V6-OS-COMMAND-EXEC",
            category="V6",
            title="OS command execution API observed",
            description="Developer-controlled code invokes process/command execution APIs. The security impact depends on whether untrusted input can influence command construction.",
            severity="Medium",
            confidence="High",
            status="Observed",
            recommendation="Review every command execution path and ensure untrusted input cannot influence executable names, arguments, or environment.",
            references=refs,
            evidences=os_exec_hits,
            tags=["platform", "command-exec", "review-required"],
        )

    js_interface_hits = find_webview_js_interface_hits(ctx.jvm_app_files)
    if js_interface_hits:
        groups: dict[str, list[Evidence]] = {"js_enabled": [], "interface_added": [], "remote_loader": []}
        for ev in js_interface_hits:
            groups.setdefault(ev.group or "interface_added", []).append(ev)
        ctx.add_finding(
            rule_id="V6-WEBVIEW-JS-INTERFACE",
            category="V6",
            title="WebView JavaScript interface exposure observed",
            description="JavaScript is enabled and a Java object is exposed to the WebView in the same logical block, or a bridge annotation was found in the same file. This should be reviewed together with the origin of the loaded content.",
            severity="Medium",
            confidence="Medium",
            status="Observed",
            recommendation="Expose the smallest possible interface surface and ensure only trusted content can reach the affected WebView.",
            references=refs,
            evidences=js_interface_hits,
            tags=["platform", "webview", "js-interface", "review-required"],
            evidences_by_group=groups,
        )

    file_access_patterns = compile_any_regex([
        r"setAllowFileAccess\s*\(\s*true\s*\)",
        r"setAllowContentAccess\s*\(\s*true\s*\)",
        r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)",
        r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)",
    ], ignore_case=True)
    file_access_hits = search_text_files(ctx.jvm_app_files, regexes=file_access_patterns, max_total=80)
    if file_access_hits:
        ctx.add_finding(
            rule_id="V6-WEBVIEW-FILE-ACCESS",
            category="V6",
            title="Risky WebView file/content access enabled",
            description="Developer code explicitly enables WebView file/content access settings that broaden local attack surface.",
            severity="Medium",
            confidence="Medium",
            status="Enabled",
            recommendation="Disable unnecessary file/content access and review any local-file use case very carefully.",
            references=refs,
            evidences=file_access_hits,
            tags=["platform", "webview", "file-access", "misconfiguration"],
        )

    webview_debug_patterns = compile_any_regex([
        r"setWebContentsDebuggingEnabled\s*\(\s*true\s*\)",
    ], ignore_case=True)
    webview_debug_hits = search_text_files(ctx.jvm_app_files, regexes=webview_debug_patterns, max_total=40)
    if webview_debug_hits:
        ctx.add_finding(
            rule_id="V6-WEBVIEW-DEBUGGING",
            category="V6",
            title="Remote WebView debugging enabled",
            description="Developer code explicitly enables remote WebView debugging.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Disable WebView debugging in production builds and gate it behind strict build-time controls.",
            references=refs,
            evidences=webview_debug_hits,
            tags=["platform", "webview", "debugging", "misconfiguration"],
        )
