"""
Global constants shared across the RAMO tool.

Moved from RAMO_V5.py sections:
  [ SECTION: METADATA / CONSTANTS ]
  [ SECTION: ANSI COLORS ]
"""

from __future__ import annotations

import re


# ====================================================================
# [ SECTION: METADATA / CONSTANTS ]
# ====================================================================
TOOL_NAME = "RAMO"
TOOL_TAGLINE = "Review & Automated Metrics Optimizer"
TOOL_VERSION = "1.1"

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}
CONFIDENCE_ORDER = {"High": 3, "Medium": 2, "Low": 1}
STATUS_ORDER = {"Confirmed": 5, "Risky": 4, "Enabled": 3, "Observed": 2, "Missing": 1}
STATUS_COLOR = {
    "Confirmed": "danger",
    "Risky": "danger",
    "Enabled": "warn",
    "Observed": "info",
    "Missing": "muted",
}
CATEGORY_TITLES = {
    "V2": "Data Storage and Privacy",
    "V3": "Cryptography",
    "V4": "Authentication and Session Management",
    "V5": "Network Communication",
    "V6": "Platform Interaction",
    "V7": "Code Quality and Build Settings",
    "V8": "Resilience Against Reverse Engineering",
}
MASVS_REFS = {
    "V2": [
        "OWASP MASVS Storage/Privacy",
        "https://mas.owasp.org/MASVS/05-MASVS-STORAGE/",
        "https://mas.owasp.org/MASVS/12-MASVS-PRIVACY/",
    ],
    "V3": [
        "OWASP MASVS Crypto",
        "https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/",
    ],
    "V4": [
        "OWASP MASVS Auth",
        "https://mas.owasp.org/MASVS/07-MASVS-AUTH/",
    ],
    "V5": [
        "OWASP MASVS Network",
        "https://mas.owasp.org/MASVS/08-MASVS-NETWORK/",
    ],
    "V6": [
        "OWASP MASVS Platform",
        "https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/",
    ],
    "V7": [
        "OWASP MASVS Code",
        "https://mas.owasp.org/MASVS/10-MASVS-CODE/",
    ],
    "V8": [
        "OWASP MASVS Resilience",
        "https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/",
    ],
}


# ====================================================================
# [ SECTION: RULE-SPECIFIC MASTG REFERENCES ]
# ====================================================================
# References are stored in display order. Each title is followed by its URL so
# HTML/TXT reports remain readable while the URL stays directly clickable.
#
# The catalog is intentionally separate from MASVS_REFS:
# - MASTG describes how the specific condition is tested.
# - MASVS describes the higher-level security requirement.
# - Rule-specific MASTG references are prepended to the existing references.
MASTG_CATEGORY_REFS = {
    "V2": [
        "OWASP MASTG — Android Data Storage",
        "https://mas.owasp.org/MASTG/0x05d-Testing-Data-Storage/",
    ],
    "V3": [
        "OWASP MASTG — Android Cryptographic APIs",
        "https://mas.owasp.org/MASTG/0x05e-Testing-Cryptography/",
    ],
    "V4": [
        "OWASP MASTG — Android Local Authentication",
        "https://mas.owasp.org/MASTG/0x05f-Testing-Local-Authentication/",
    ],
    "V5": [
        "OWASP MASTG — Android Network Communication",
        "https://mas.owasp.org/MASTG/0x05g-Testing-Network-Communication/",
    ],
    "V6": [
        "OWASP MASTG — Android Platform APIs",
        "https://mas.owasp.org/MASTG/0x05h-Testing-Platform-Interaction/",
    ],
    "V7": [
        "OWASP MASTG — Android Code Quality and Build Settings",
        "https://mas.owasp.org/MASTG/0x05i-Testing-Code-Quality-and-Build-Settings/",
    ],
    "V8": [
        "OWASP MASTG — Android Anti-Reversing Defenses",
        "https://mas.owasp.org/MASTG/0x05j-Testing-Resiliency-Against-Reverse-Engineering/",
    ],
}

RULE_MASTG_REFS = {
    # V2 — Storage and privacy
    "V2-WORLD-READABLE-WRITABLE": [
        "OWASP MASTG-KNOW-0036 — Shared Preferences",
        "https://mas.owasp.org/MASTG-KNOW-0036/",
    ],
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE": [
        "OWASP MASTG-TEST-0287 — Runtime Storage of Unencrypted Data via the SharedPreferences API",
        "https://mas.owasp.org/MASTG-TEST-0287/",
        "OWASP MASTG-KNOW-0036 — Shared Preferences",
        "https://mas.owasp.org/MASTG-KNOW-0036/",
    ],
    "V2-EXTERNAL-STORAGE-SENSITIVE": [
        "OWASP MASTG-TEST-0202 — References to APIs and Permissions for Accessing External Storage",
        "https://mas.owasp.org/MASTG-TEST-0202/",
        "OWASP MASTG-KNOW-0042 — External Storage",
        "https://mas.owasp.org/MASTG-KNOW-0042/",
    ],
    "V2-SENSITIVE-LOGGING": [
        "OWASP MASTG-TEST-0003 — Testing Logs for Sensitive Data",
        "https://mas.owasp.org/MASTG-TEST-0003/",
        "OWASP MASTG-TEST-0231 — References to Logging APIs",
        "https://mas.owasp.org/MASTG-TEST-0231/",
    ],
    "V2-ALLOW-BACKUP": [
        "OWASP MASTG-TEST-0262 — References to Backup Configurations Not Excluding Sensitive Data",
        "https://mas.owasp.org/MASTG-TEST-0262/",
        "OWASP MASTG-KNOW-0050 — Backups",
        "https://mas.owasp.org/MASTG-KNOW-0050/",
    ],
    "V2-HARDCODED-SECRETS": [
        "OWASP MASTG — Android Data Storage",
        "https://mas.owasp.org/MASTG/0x05d-Testing-Data-Storage/",
        "OWASP MASTG-KNOW-0047 — Cryptographic Key Storage",
        "https://mas.owasp.org/MASTG-KNOW-0047/",
    ],

    # V3 — Cryptography
    "V3-WEAK-HASH": [
        "OWASP MASTG-TEST-0014 — Testing the Configuration of Cryptographic Standard Algorithms",
        "https://mas.owasp.org/MASTG-TEST-0014/",
    ],
    "V3-WEAK-CIPHER": [
        "OWASP MASTG-TEST-0232 — Broken Symmetric Encryption Modes",
        "https://mas.owasp.org/MASTG-TEST-0232/",
        "OWASP MASTG-TEST-0221 — Broken Symmetric Encryption Algorithms",
        "https://mas.owasp.org/MASTG-TEST-0221/",
    ],
    "V3-STATIC-IV-NONCE": [
        "OWASP MASTG-TEST-0309 — References to Reused Initialization Vectors in Symmetric Encryption",
        "https://mas.owasp.org/MASTG-TEST-0309/",
    ],
    "V3-HARDCODED-CRYPTO-KEY": [
        "OWASP MASTG-TEST-0212 — Use of Hardcoded Cryptographic Keys in Code",
        "https://mas.owasp.org/MASTG-TEST-0212/",
    ],
    "V3-WEAK-PRNG": [
        "OWASP MASTG-TEST-0204 — Insecure Random API Usage",
        "https://mas.owasp.org/MASTG-TEST-0204/",
        "OWASP MASTG-KNOW-0013 — Random Number Generation",
        "https://mas.owasp.org/MASTG-KNOW-0013/",
    ],
    "V3-NONCRYPTO-RANDOM-SENSITIVE": [
        "OWASP MASTG-TEST-0204 — Insecure Random API Usage",
        "https://mas.owasp.org/MASTG-TEST-0204/",
        "OWASP MASTG-KNOW-0013 — Random Number Generation",
        "https://mas.owasp.org/MASTG-KNOW-0013/",
    ],

    # V4 — Authentication and session handling
    "V4-THIRD-PARTY-COOKIES": [
        "OWASP MASTG-KNOW-0018 — WebViews",
        "https://mas.owasp.org/MASTG-KNOW-0018/",
    ],
    "V4-SENSITIVE-COOKIE-MANAGEMENT": [
        "OWASP MASTG-KNOW-0018 — WebViews",
        "https://mas.owasp.org/MASTG-KNOW-0018/",
        "OWASP MASTG-TEST-0037 — Testing WebViews Cleanup",
        "https://mas.owasp.org/MASTG-TEST-0037/",
    ],
    "V4-WEBVIEW-SAVE-PASSWORD": [
        "OWASP MASTG-KNOW-0018 — WebViews",
        "https://mas.owasp.org/MASTG-KNOW-0018/",
    ],
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION": [
        "OWASP MASTG-TEST-0328 — References to APIs Detecting Biometric Enrollment Changes",
        "https://mas.owasp.org/MASTG-TEST-0328/",
        "OWASP MASTG-KNOW-0001 — Biometric Authentication",
        "https://mas.owasp.org/MASTG-KNOW-0001/",
    ],

    # V5 — Network communication
    "V5-CLEARTEXT-TRAFFIC": [
        "OWASP MASTG-TEST-0235 — Android App Configurations Allowing Cleartext Traffic",
        "https://mas.owasp.org/MASTG-TEST-0235/",
    ],
    "V5-CLEARTEXT-DOMAIN-EXCEPTIONS": [
        "OWASP MASTG-TEST-0235 — Android App Configurations Allowing Cleartext Traffic",
        "https://mas.owasp.org/MASTG-TEST-0235/",
        "OWASP MASTG-KNOW-0014 — Android Network Security Configuration",
        "https://mas.owasp.org/MASTG-KNOW-0014/",
    ],
    "V5-HTTP-URL-LITERALS": [
        "OWASP MASTG-TEST-0233 — Hardcoded HTTP URLs",
        "https://mas.owasp.org/MASTG-TEST-0233/",
    ],
    "V5-WEAK-TLS": [
        "OWASP MASTG-TEST-0217 — Insecure TLS Protocols Explicitly Allowed in Code",
        "https://mas.owasp.org/MASTG-TEST-0217/",
    ],
    "V5-TRUSTMANAGER-ACCEPT-ALL": [
        "OWASP MASTG-TEST-0282 — Unsafe Custom Trust Evaluation",
        "https://mas.owasp.org/MASTG-TEST-0282/",
    ],
    "V5-HOSTNAME-VERIFIER-BYPASS": [
        "OWASP MASTG-TEST-0283 — Incorrect Implementation of Server Hostname Verification",
        "https://mas.owasp.org/MASTG-TEST-0283/",
    ],
    "V5-WEBVIEW-SSL-BYPASS": [
        "OWASP MASTG-TEST-0284 — Incorrect SSL Error Handling in WebViews",
        "https://mas.owasp.org/MASTG-TEST-0284/",
    ],
    "V5-USER-ADDED-TRUST-ANCHORS": [
        "OWASP MASTG-TEST-0286 — Network Security Configuration Allowing Trust in User-Provided CAs",
        "https://mas.owasp.org/MASTG-TEST-0286/",
        "OWASP MASTG-KNOW-0014 — Android Network Security Configuration",
        "https://mas.owasp.org/MASTG-KNOW-0014/",
    ],
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED": [
        "OWASP MASTG-TEST-0286 — Network Security Configuration Allowing Trust in User-Provided CAs",
        "https://mas.owasp.org/MASTG-TEST-0286/",
        "OWASP MASTG-KNOW-0014 — Android Network Security Configuration",
        "https://mas.owasp.org/MASTG-KNOW-0014/",
    ],
    "V5-SENSITIVE-ARTIFACTS-IN-APP": [
        "OWASP MASTG-KNOW-0047 — Cryptographic Key Storage",
        "https://mas.owasp.org/MASTG-KNOW-0047/",
        "OWASP MASTG-KNOW-0046 — BouncyCastle KeyStore",
        "https://mas.owasp.org/MASTG-KNOW-0046/",
    ],

    # V6 — Platform interaction
    "V6-DEPRECATED-PERMISSIONS": [
        "OWASP MASTG-TEST-0024 — Testing for App Permissions",
        "https://mas.owasp.org/MASTG-TEST-0024/",
        "OWASP MASTG-KNOW-0017 — App Permissions",
        "https://mas.owasp.org/MASTG-KNOW-0017/",
    ],
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION": [
        "OWASP MASTG-TEST-0029 — Testing for Sensitive Functionality Exposure Through IPC",
        "https://mas.owasp.org/MASTG-TEST-0029/",
        "OWASP MASTG-KNOW-0020 — Inter-Process Communication (IPC) Mechanisms",
        "https://mas.owasp.org/MASTG-KNOW-0020/",
    ],
    "V6-CUSTOM-URL-SCHEMES": [
        "OWASP MASTG-TEST-0028 — Testing Deep Links",
        "https://mas.owasp.org/MASTG-TEST-0028/",
        "OWASP MASTG-KNOW-0019 — Deep Links",
        "https://mas.owasp.org/MASTG-KNOW-0019/",
    ],
    "V6-RAW-SQL-CONCAT": [
        "OWASP MASTG-TEST-0025 — Testing for Injection Flaws",
        "https://mas.owasp.org/MASTG-TEST-0025/",
    ],
    "V6-OS-COMMAND-EXEC": [
        "OWASP MASTG-TEST-0025 — Testing for Injection Flaws",
        "https://mas.owasp.org/MASTG-TEST-0025/",
    ],
    "V6-WEBVIEW-JS-INTERFACE": [
        "OWASP MASTG-TEST-0033 — Testing for Java Objects Exposed Through WebViews",
        "https://mas.owasp.org/MASTG-TEST-0033/",
        "OWASP MASTG-TEST-0031 — Testing JavaScript Execution in WebViews",
        "https://mas.owasp.org/MASTG-TEST-0031/",
    ],
    "V6-WEBVIEW-FILE-ACCESS": [
        "OWASP MASTG-TEST-0252 — References to Local File Access in WebViews",
        "https://mas.owasp.org/MASTG-TEST-0252/",
        "OWASP MASTG-TEST-0032 — Testing WebView Protocol Handlers",
        "https://mas.owasp.org/MASTG-TEST-0032/",
    ],
    "V6-WEBVIEW-DEBUGGING": [
        "OWASP MASTG-TEST-0227 — Debugging Enabled for WebViews",
        "https://mas.owasp.org/MASTG-TEST-0227/",
    ],

    # V7 — Code quality and build settings
    "V7-DEBUGGABLE": [
        "OWASP MASTG-TEST-0226 — Debuggable Flag Enabled in the AndroidManifest",
        "https://mas.owasp.org/MASTG-TEST-0226/",
        "OWASP MASTG-KNOW-0007 — Debuggable Apps",
        "https://mas.owasp.org/MASTG-KNOW-0007/",
    ],
}

# Rules whose old generic references contain a known mismatch. Their complete
# reference lists replace the references supplied by the rule module.
RULE_REFERENCE_OVERRIDES = {
    "V2-ALLOW-BACKUP": [
        "OWASP MASTG-TEST-0262 — References to Backup Configurations Not Excluding Sensitive Data",
        "https://mas.owasp.org/MASTG-TEST-0262/",
        "OWASP MASTG-KNOW-0050 — Backups",
        "https://mas.owasp.org/MASTG-KNOW-0050/",
        "OWASP MASVS-STORAGE-2 — Prevent Leakage of Sensitive Data",
        "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/",
    ],
}


def resolve_finding_references(
    rule_id: str,
    category: str,
    references,
) -> list[str]:
    """Return ordered, de-duplicated references for a Finding.

    Order:
      1. Exact MASTG references for the rule, when available.
      2. A category-level MASTG guide when no exact mapping exists.
      3. Existing MASVS/CWE/other references supplied by the rule.

    A small override registry is used only where the old references are known
    to be misleading for the detected condition.
    """
    if rule_id in RULE_REFERENCE_OVERRIDES:
        candidates = list(RULE_REFERENCE_OVERRIDES[rule_id])
    else:
        mastg_refs = RULE_MASTG_REFS.get(rule_id)
        if mastg_refs is None:
            mastg_refs = MASTG_CATEGORY_REFS.get(category, [])
        candidates = list(mastg_refs) + [str(ref) for ref in references if ref]

    resolved: list[str] = []
    seen: set[str] = set()
    for reference in candidates:
        value = str(reference or "").strip()
        if not value:
            continue
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        resolved.append(value)
    return resolved


TEXT_RESOURCE_EXTS = {
    ".xml",
    ".txt",
    ".json",
    ".properties",
    ".prop",
    ".cfg",
    ".conf",
    ".ini",
    ".yml",
    ".yaml",
    ".gradle",
    ".toml",
    ".md",
}
NATIVE_EXTS = {".so"}
BINARY_STRING_RE = re.compile(rb"[\x20-\x7e]{4,}")


# ====================================================================
# [ SECTION: ANSI COLORS ]
# ====================================================================
COLOR_RESET = "\033[0m"
COLOR_RED = "\033[31m"
COLOR_RED_BOLD = "\033[1;31m"
COLOR_BROWN = "\033[33m"
COLOR_BLUE_BOLD = "\033[1;34m"
COLOR_CYAN = "\033[36m"
COLOR_CYAN_BOLD = "\033[1;36m"
COLOR_PURPLE = "\033[1;35m"
COLOR_GREEN = "\033[32m"
COLOR_GREEN_BOLD = "\033[1;32m"
