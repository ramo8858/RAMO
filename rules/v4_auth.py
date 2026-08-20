"""
MASVS V4 - Authentication and Session Management rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.core.context import AnalysisContext
from ramo.search.text import compile_any_regex, search_text_files
from ramo.search.correlation import correlate_group_hits


def run_v4_auth_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V4")
    refs = MASVS_REFS["V4"]

    third_party_cookie_patterns = compile_any_regex([
        r"setAcceptThirdPartyCookies\s*\([^\n]*true",
        r"CookieManager\.setAcceptCookie\s*\(\s*true\s*\)",
    ], ignore_case=True)
    third_party_cookie_hits = search_text_files(ctx.jvm_app_files, regexes=third_party_cookie_patterns, max_total=80)
    if third_party_cookie_hits:
        ctx.add_finding(
            rule_id="V4-THIRD-PARTY-COOKIES",
            category="V4",
            title="Third-party or permissive cookie handling enabled",
            description="Developer code explicitly enables permissive cookie behavior for WebView/session handling.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Review whether third-party cookie support is truly necessary and harden cookie scope/SameSite settings where possible.",
            references=refs,
            evidences=third_party_cookie_hits,
            tags=["auth", "cookies", "session"],
        )

    cookie_groups = {
        "cookie_api": compile_any_regex([
            r"CookieManager\.getInstance\s*\(\)",
            r"\bsetCookie\s*\(",
        ], ignore_case=True),
        "sensitive_cookie": compile_any_regex([
            r"(?i)(?:session|token|auth|authorization|bearer|jwt|jsessionid|refresh[_-]?token)",
        ]),
    }
    cookie_hits = correlate_group_hits(
        ctx.jvm_app_files,
        cookie_groups,
        {"cookie_api", "sensitive_cookie"},
        window=8,
    )
    if cookie_hits:
        ctx.add_finding(
            rule_id="V4-SENSITIVE-COOKIE-MANAGEMENT",
            category="V4",
            title="Sensitive session/token cookie handling observed",
            description="Cookie API usage was correlated with session/token-like identifiers in developer code.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Ensure session cookies are scoped correctly and not exposed across untrusted WebView or third-party contexts.",
            references=refs,
            evidences=cookie_hits,
            tags=["auth", "cookies", "session"],
        )

    save_password_patterns = compile_any_regex([
        r"setSavePassword\s*\(\s*true\s*\)",
    ], ignore_case=True)
    save_password_hits = search_text_files(ctx.jvm_app_files, regexes=save_password_patterns, max_total=40)
    if save_password_hits:
        ctx.add_finding(
            rule_id="V4-WEBVIEW-SAVE-PASSWORD",
            category="V4",
            title="WebView password saving explicitly enabled",
            description="Developer code enables WebView password-saving behavior.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Disable WebView password saving in production authentication flows.",
            references=refs,
            evidences=save_password_hits,
            tags=["auth", "webview", "password"],
        )

    invalidation_false_patterns = compile_any_regex([
        r"setInvalidatedByBiometricEnrollment\s*\(\s*false\s*\)",
    ], ignore_case=True)
    invalidation_false_hits = search_text_files(ctx.jvm_app_files, regexes=invalidation_false_patterns, max_total=40)
    if invalidation_false_hits:
        ctx.add_finding(
            rule_id="V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
            category="V4",
            title="Biometric enrollment invalidation explicitly disabled",
            description="Keys or auth material appear configured not to invalidate when biometric enrollment changes.",
            severity="Low",
            confidence="High",
            status="Enabled",
            recommendation="Confirm that disabling biometric enrollment invalidation is intentional and aligned with the product security model.",
            references=refs,
            evidences=invalidation_false_hits,
            tags=["auth", "biometric", "keystore"],
        )
