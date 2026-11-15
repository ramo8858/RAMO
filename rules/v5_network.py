"""
MASVS V5 - Network Communication rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.models import Evidence
from ramo.core.context import AnalysisContext, evidence_note
from ramo.search.text import compile_any_regex, search_text_files
from ramo.rules.detectors_network import (
    find_http_url_hits,
    find_permissive_trustmanager_hits,
    find_permissive_hostname_verifier_hits,
    find_webview_ssl_bypass_hits,
    find_sensitive_artifact_files,
)


def run_v5_network_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V5")
    refs = MASVS_REFS["V5"]
    manifest_path = ctx.report.manifest.path or ctx.layout.manifest_path or "AndroidManifest.xml"
    network_model = ctx.report.network_security

    cleartext_config_evidences: list[Evidence] = []
    # On the independent path, a referenced NSC can override the Manifest
    # declaration. Only the verified NSC contributes an app-wide policy claim.
    manifest_policy_available = ctx.recovered_origins is None or not network_model.referenced_in_manifest
    if manifest_policy_available and ctx.report.manifest.uses_cleartext_traffic is True:
        cleartext_config_evidences.append(evidence_note(manifest_path, 'android:usesCleartextTraffic="true"', source_type="xml"))
    if network_model.base_cleartext_permitted is True and network_model.path:
        cleartext_config_evidences.append(evidence_note(network_model.path, 'base-config/root cleartextTrafficPermitted="true"', source_type="xml"))
    if cleartext_config_evidences:
        ctx.add_finding(
            rule_id="V5-CLEARTEXT-TRAFFIC",
            category="V5",
            title="Application-wide cleartext traffic is enabled",
            description="The manifest or the base/root network security configuration explicitly allows cleartext traffic application-wide.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Disable cleartext traffic wherever possible and scope any unavoidable exception to the smallest possible domain set.",
            references=refs,
            evidences=cleartext_config_evidences,
            tags=["network", "cleartext", "misconfiguration"],
            evidences_by_group={"app_wide_cleartext": cleartext_config_evidences},
        )

    if network_model.cleartext_domains and network_model.path:
        scoped_evidences = [evidence_note(network_model.path, f"cleartext domains={','.join(network_model.cleartext_domains)}", source_type="xml")]
        ctx.add_finding(
            rule_id="V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
            category="V5",
            title="Domain-scoped cleartext exceptions observed",
            description="The network security configuration allows cleartext traffic for specific domains rather than globally.",
            severity="Low",
            confidence="Medium",
            status="Observed",
            recommendation="Review whether each cleartext domain exception is necessary and migrate the affected endpoint to HTTPS whenever possible.",
            references=refs,
            evidences=scoped_evidences,
            tags=["network", "cleartext", "review-required"],
            evidences_by_group={"scoped_cleartext": scoped_evidences},
        )

    http_url_hits = find_http_url_hits(ctx.all_text_app_files)
    if http_url_hits:
        ctx.add_finding(
            rule_id="V5-HTTP-URL-LITERALS",
            category="V5",
            title="HTTP URL literals found in network-related code or endpoint configuration",
            description="Developer-owned files contain hard-coded HTTP URLs in network-relevant code/configuration. This is an observation and should be reviewed together with the effective network security policy.",
            severity="Low",
            confidence="Medium",
            status="Observed",
            recommendation="Move endpoints to HTTPS and remove obsolete HTTP literals from shipped code and configuration.",
            references=refs,
            evidences=http_url_hits,
            tags=["network", "http", "review-required"],
            evidences_by_group={"http_url": http_url_hits},
        )

    weak_tls_patterns = compile_any_regex([
        r"SSLContext\.getInstance\s*\(\s*[\"'](?:SSL|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)[\"']\s*\)",
        r"tlsVersions\s*\([^\n]*(?:SSL_3_0|TLS_1_0|TLS_1_1)",
        r"Ljavax/net/ssl/SSLContext;->getInstance.*(?:SSL|SSLv3|TLSv1|TLSv1\.1)",
    ], ignore_case=True)
    weak_tls_hits = search_text_files(ctx.code_app_files, regexes=weak_tls_patterns, max_total=80)
    if weak_tls_hits:
        ctx.add_finding(
            rule_id="V5-WEAK-TLS",
            category="V5",
            title="Weak TLS/SSL protocol configuration detected",
            description="Developer code explicitly requests deprecated SSL/TLS protocol versions.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Restrict protocol negotiation to current TLS versions supported by the platform and backend.",
            references=refs,
            evidences=weak_tls_hits,
            tags=["network", "tls", "legacy"],
        )

    accept_all_hits = find_permissive_trustmanager_hits(ctx.jvm_app_files)
    if accept_all_hits:
        ctx.add_finding(
            rule_id="V5-TRUSTMANAGER-ACCEPT-ALL",
            category="V5",
            title="Permissive TrustManager implementation likely present",
            description="A TrustManager implementation appears to bypass or omit certificate validation in developer-controlled code.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Use default platform validation or a tightly reviewed custom trust model instead of accepting all certificates.",
            references=refs,
            evidences=accept_all_hits,
            tags=["network", "trustmanager", "certificate-validation"],
        )

    hostname_hits = find_permissive_hostname_verifier_hits(ctx.jvm_app_files)
    if hostname_hits:
        ctx.add_finding(
            rule_id="V5-HOSTNAME-VERIFIER-BYPASS",
            category="V5",
            title="Hostname verification bypass likely present",
            description="A HostnameVerifier implementation appears to unconditionally accept the peer host or use a permissive built-in verifier.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Keep default hostname verification or implement a narrowly scoped verifier that rejects unexpected hosts.",
            references=refs,
            evidences=hostname_hits,
            tags=["network", "hostname-verifier", "tls"],
        )

    webview_ssl_hits = find_webview_ssl_bypass_hits(ctx.code_app_files)
    if webview_ssl_hits:
        ctx.add_finding(
            rule_id="V5-WEBVIEW-SSL-BYPASS",
            category="V5",
            title="WebView SSL error bypass likely present",
            description="A WebView SSL error callback appears to invoke proceed() and bypass certificate validation errors.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Do not call proceed() on SSL errors unless the trust model is tightly controlled and explicitly justified.",
            references=refs,
            evidences=webview_ssl_hits,
            tags=["network", "webview", "ssl"],
        )

    if network_model.base_trusts_user_certificates and network_model.path:
        ctx.add_finding(
            rule_id="V5-USER-ADDED-TRUST-ANCHORS",
            category="V5",
            title="User-added certificate authorities are trusted application-wide",
            description="The base/root network security configuration trusts user-installed certificates, which widens the trust base for TLS validation.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Avoid trusting user-added CAs in production unless the threat model explicitly requires it.",
            references=refs,
            evidences=[evidence_note(network_model.path, "base/root trust-anchors include user certificates", source_type="xml")],
            tags=["network", "trust-anchors", "nsc", "misconfiguration"],
        )
    elif network_model.user_certificate_domains and network_model.path:
        scoped_user_ca_evidences = [evidence_note(network_model.path, f"user CA domains={','.join(network_model.user_certificate_domains)}", source_type="xml")]
        ctx.add_finding(
            rule_id="V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
            category="V5",
            title="User-added certificate authorities are trusted for specific domains",
            description="The network security configuration trusts user-installed certificates for a scoped set of domains rather than application-wide.",
            severity="Low",
            confidence="Medium",
            status="Observed",
            recommendation="Review whether trusting user-added CAs is necessary for these domains and document the operational requirement clearly.",
            references=refs,
            evidences=scoped_user_ca_evidences,
            tags=["network", "trust-anchors", "nsc", "review-required"],
            evidences_by_group={"scoped_user_ca": scoped_user_ca_evidences},
        )

    artifact_hits = find_sensitive_artifact_files(ctx.layout)
    if artifact_hits:
        ctx.add_finding(
            rule_id="V5-SENSITIVE-ARTIFACTS-IN-APP",
            category="V5",
            title="Potential keystore/private-key artifacts shipped with the app",
            description="The extracted package contains keystore/private-key-like files that deserve immediate review.",
            severity="Medium",
            confidence="High",
            status="Observed",
            recommendation="Confirm that no private or sensitive key material is packaged inside the client application.",
            references=refs,
            evidences=artifact_hits,
            tags=["network", "keystore", "artifact", "review-required"],
        )
