"""Stable identity registry for the current RAMO rule surface.

This module intentionally contains identity metadata only. Applicability,
evidence contracts, severity, and detector behavior remain in their existing
rule modules until the later Milestone 5A.3 migration.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class LegacyOutputType(str, Enum):
    FINDING = "FINDING"
    NOTE = "NOTE"


@dataclass(frozen=True)
class RuleIdentity:
    rule_id: str
    title: str
    category: str
    legacy_output_type: LegacyOutputType


def _finding(rule_id: str, title: str, category: str) -> RuleIdentity:
    return RuleIdentity(rule_id, title, category, LegacyOutputType.FINDING)


def _note(rule_id: str, title: str, category: str) -> RuleIdentity:
    return RuleIdentity(rule_id, title, category, LegacyOutputType.NOTE)


RULE_REGISTRY: tuple[RuleIdentity, ...] = (
    _finding("V2-WORLD-READABLE-WRITABLE", "Legacy world-readable/world-writable file mode detected", "V2"),
    _finding("V2-PLAINTEXT-SHARED-PREFS-SENSITIVE", "Sensitive data may be written to plaintext SharedPreferences", "V2"),
    _finding("V2-EXTERNAL-STORAGE-SENSITIVE", "Sensitive data may reach external/shared storage", "V2"),
    _finding("V2-SENSITIVE-LOGGING", "Potential sensitive information written to logs", "V2"),
    _finding("V2-CLIPBOARD-SENSITIVE", "Sensitive value may be copied to the clipboard", "V2"),
    _finding("V2-ALLOW-BACKUP", "android:allowBackup is enabled", "V2"),
    _finding("V2-HARDCODED-SECRETS", "Potential hard-coded secrets detected", "V2"),
    _finding("V3-WEAK-HASH", "Weak hash or MAC primitive detected", "V3"),
    _finding("V3-WEAK-CIPHER", "Weak or legacy cipher mode/configuration detected", "V3"),
    _finding("V3-STATIC-IV-NONCE", "Static IV/nonce material detected", "V3"),
    _finding("V3-HARDCODED-CRYPTO-KEY", "Hard-coded cryptographic key material likely present", "V3"),
    _finding("V3-WEAK-PRNG", "Weak PRNG configuration detected", "V3"),
    _finding("V3-NONCRYPTO-RANDOM-SENSITIVE", "Non-cryptographic randomness may be used in a sensitive context", "V3"),
    _finding("V4-THIRD-PARTY-COOKIES", "Third-party or permissive cookie handling enabled", "V4"),
    _finding("V4-SENSITIVE-COOKIE-MANAGEMENT", "Sensitive session/token cookie handling observed", "V4"),
    _finding("V4-WEBVIEW-SAVE-PASSWORD", "WebView password saving explicitly enabled", "V4"),
    _finding("V4-BIOMETRIC-ENROLLMENT-INVALIDATION", "Biometric enrollment invalidation explicitly disabled", "V4"),
    _finding("V5-CLEARTEXT-TRAFFIC", "Application-wide cleartext traffic is enabled", "V5"),
    _finding("V5-CLEARTEXT-DOMAIN-EXCEPTIONS", "Domain-scoped cleartext exceptions observed", "V5"),
    _finding("V5-HTTP-URL-LITERALS", "HTTP URL literals found in network-related code or endpoint configuration", "V5"),
    _finding("V5-WEAK-TLS", "Weak TLS/SSL protocol configuration detected", "V5"),
    _finding("V5-TRUSTMANAGER-ACCEPT-ALL", "Permissive TrustManager implementation likely present", "V5"),
    _finding("V5-HOSTNAME-VERIFIER-BYPASS", "Hostname verification bypass likely present", "V5"),
    _finding("V5-WEBVIEW-SSL-BYPASS", "WebView SSL error bypass likely present", "V5"),
    _finding("V5-USER-ADDED-TRUST-ANCHORS", "User-added certificate authorities are trusted application-wide", "V5"),
    _finding("V5-USER-ADDED-TRUST-ANCHORS-SCOPED", "User-added certificate authorities are trusted for specific domains", "V5"),
    _finding("V5-SENSITIVE-ARTIFACTS-IN-APP", "Potential keystore/private-key artifacts shipped with the app", "V5"),
    _finding("V6-DEPRECATED-PERMISSIONS", "Deprecated or legacy-sensitive permissions declared", "V6"),
    _finding("V6-EXPORTED-COMPONENTS-NO-PERMISSION", "Externally reachable components without declared protection detected", "V6"),
    _finding("V6-CUSTOM-URL-SCHEMES", "Browsable custom URL schemes observed", "V6"),
    _finding("V6-RAW-SQL-CONCAT", "Raw SQL execution with attacker-relevant string concatenation detected", "V6"),
    _finding("V6-OS-COMMAND-EXEC", "OS command execution API observed", "V6"),
    _finding("V6-WEBVIEW-JS-INTERFACE", "WebView JavaScript interface exposure observed", "V6"),
    _finding("V6-WEBVIEW-FILE-ACCESS", "Risky WebView file/content access enabled", "V6"),
    _finding("V6-WEBVIEW-DEBUGGING", "Remote WebView debugging enabled", "V6"),
    _finding("V7-DEBUGGABLE", "android:debuggable is enabled", "V7"),
    _finding("V7-TEST-ONLY", "android:testOnly is enabled", "V7"),
    _note("V7-WEAK-OBFUSCATION-HEURISTIC", "Heuristic hardening note", "V7"),
    _note("V8-ROOT-DETECTION", "Root-detection logic observed", "V8"),
    _note("V8-ANTI-DEBUG", "Anti-debug logic observed", "V8"),
    _note("V8-INTEGRITY-CHECKS", "Integrity or self-check logic observed", "V8"),
    _note("V8-EMULATOR-DETECTION", "Emulator-detection logic observed", "V8"),
    _note("V8-SAFETYNET-LEGACY", "Legacy SafetyNet references observed without local Play Integrity references", "V8"),
)

RULES_BY_ID: dict[str, RuleIdentity] = {entry.rule_id: entry for entry in RULE_REGISTRY}
RULE_ORDER: dict[str, int] = {
    entry.rule_id: index for index, entry in enumerate(RULE_REGISTRY)
}


def get_rule_identity(rule_id: str) -> RuleIdentity | None:
    return RULES_BY_ID.get(rule_id)
