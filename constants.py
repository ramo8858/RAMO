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
# [ SECTION: OWASP MASVS 2.1 / MASWE / MASTG MAPPING ]
# ====================================================================
# Keep the legacy V2..V8 category keys above for backward compatibility.
# New reporting code should prefer these MASVS 2.1 category identifiers.
MASVS_21_CATEGORY_ORDER = [
    "MASVS-STORAGE",
    "MASVS-CRYPTO",
    "MASVS-AUTH",
    "MASVS-NETWORK",
    "MASVS-PLATFORM",
    "MASVS-CODE",
    "MASVS-RESILIENCE",
    "MASVS-PRIVACY",
]

MASVS_21_CATEGORY_TITLES = {
    "MASVS-STORAGE": "Storage",
    "MASVS-CRYPTO": "Cryptography",
    "MASVS-AUTH": "Authentication and Authorization",
    "MASVS-NETWORK": "Network Communication",
    "MASVS-PLATFORM": "Platform Interaction",
    "MASVS-CODE": "Code Quality",
    "MASVS-RESILIENCE": "Resilience",
    "MASVS-PRIVACY": "Privacy",
}

MASVS_21_CATEGORY_REFS = {
    "MASVS-STORAGE": [
        "OWASP MASVS-STORAGE",
        "https://mas.owasp.org/MASVS/05-MASVS-STORAGE/",
    ],
    "MASVS-CRYPTO": [
        "OWASP MASVS-CRYPTO",
        "https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/",
    ],
    "MASVS-AUTH": [
        "OWASP MASVS-AUTH",
        "https://mas.owasp.org/MASVS/07-MASVS-AUTH/",
    ],
    "MASVS-NETWORK": [
        "OWASP MASVS-NETWORK",
        "https://mas.owasp.org/MASVS/08-MASVS-NETWORK/",
    ],
    "MASVS-PLATFORM": [
        "OWASP MASVS-PLATFORM",
        "https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/",
    ],
    "MASVS-CODE": [
        "OWASP MASVS-CODE",
        "https://mas.owasp.org/MASVS/10-MASVS-CODE/",
    ],
    "MASVS-RESILIENCE": [
        "OWASP MASVS-RESILIENCE",
        "https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/",
    ],
    "MASVS-PRIVACY": [
        "OWASP MASVS-PRIVACY",
        "https://mas.owasp.org/MASVS/12-MASVS-PRIVACY/",
    ],
}

LEGACY_CATEGORY_TO_MASVS_21 = {
    # V2 historically mixed storage and privacy. Rule-level mappings below
    # choose the primary category and may add MASVS-PRIVACY where applicable.
    "V2": ["MASVS-STORAGE", "MASVS-PRIVACY"],
    "V3": ["MASVS-CRYPTO"],
    "V4": ["MASVS-AUTH"],
    "V5": ["MASVS-NETWORK"],
    "V6": ["MASVS-PLATFORM"],
    "V7": ["MASVS-CODE"],
    "V8": ["MASVS-RESILIENCE"],
}

STANDARD_BASE_URLS = {
    "MASVS": "https://mas.owasp.org/MASVS/",
    # MASWE pages currently use both root-level and nested category URLs;
    # prefer STANDARD_URLS exact mappings and use root-level fallback in HTML.
    "MASWE": "https://mas.owasp.org/MASWE/",
    "MASTG": "https://mas.owasp.org/MASTG/",
    "CWE": "https://cwe.mitre.org/data/definitions/",
}

# Explicit URL overrides for identifiers that do not map cleanly from a
# simple base URL. Reporting code can fall back to the base URLs when a
# specific identifier is not present here.
STANDARD_URLS = {
    # MASVS categories.
    "MASVS-STORAGE": "https://mas.owasp.org/MASVS/05-MASVS-STORAGE/",
    "MASVS-CRYPTO": "https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/",
    "MASVS-AUTH": "https://mas.owasp.org/MASVS/07-MASVS-AUTH/",
    "MASVS-NETWORK": "https://mas.owasp.org/MASVS/08-MASVS-NETWORK/",
    "MASVS-PLATFORM": "https://mas.owasp.org/MASVS/09-MASVS-PLATFORM/",
    "MASVS-CODE": "https://mas.owasp.org/MASVS/10-MASVS-CODE/",
    "MASVS-RESILIENCE": "https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/",
    "MASVS-PRIVACY": "https://mas.owasp.org/MASVS/12-MASVS-PRIVACY/",

    # MASVS controls used by current RAMO rules.
    "MASVS-STORAGE-1": "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/",
    "MASVS-STORAGE-2": "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-2/",
    "MASVS-CRYPTO-1": "https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1/",
    "MASVS-CRYPTO-2": "https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-2/",
    "MASVS-AUTH-1": "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-1/",
    "MASVS-AUTH-2": "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-2/",
    "MASVS-NETWORK-1": "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
    "MASVS-NETWORK-2": "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/",
    "MASVS-PLATFORM-1": "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-1/",
    "MASVS-PLATFORM-2": "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-2/",
    "MASVS-PLATFORM-3": "https://mas.owasp.org/MASVS/controls/MASVS-PLATFORM-3/",
    "MASVS-CODE-1": "https://mas.owasp.org/MASVS/controls/MASVS-CODE-1/",
    "MASVS-CODE-2": "https://mas.owasp.org/MASVS/controls/MASVS-CODE-2/",
    "MASVS-CODE-3": "https://mas.owasp.org/MASVS/controls/MASVS-CODE-3/",
    "MASVS-CODE-4": "https://mas.owasp.org/MASVS/controls/MASVS-CODE-4/",
    "MASVS-RESILIENCE-1": "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/",
    "MASVS-RESILIENCE-2": "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/",
    "MASVS-RESILIENCE-3": "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/",
    "MASVS-RESILIENCE-4": "https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/",
    "MASVS-PRIVACY-1": "https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-1/",
    "MASVS-PRIVACY-2": "https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-2/",
    "MASVS-PRIVACY-3": "https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-3/",
    "MASVS-PRIVACY-4": "https://mas.owasp.org/MASVS/controls/MASVS-PRIVACY-4/",

    # Common MASWE IDs referenced by RAMO rules. MASWE is beta and may change;
    # keep this centralized so future updates are low-risk.
    "MASWE-0001": "https://mas.owasp.org/MASWE-0001/",
    "MASWE-0002": "https://mas.owasp.org/MASWE-0002/",
    "MASWE-0003": "https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0003/",
    "MASWE-0004": "https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0004/",
    "MASWE-0005": "https://mas.owasp.org/MASWE-0005/",
    "MASWE-0006": "https://mas.owasp.org/MASWE-0006/",
    "MASWE-0007": "https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0007/",
    "MASWE-0014": "https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0014/",
    "MASWE-0021": "https://mas.owasp.org/MASWE-0021/",
    "MASWE-0023": "https://mas.owasp.org/MASWE-0023/",
    "MASWE-0045": "https://mas.owasp.org/MASWE-0045/",
    "MASWE-0050": "https://mas.owasp.org/MASWE-0050/",
    "MASWE-0052": "https://mas.owasp.org/MASWE-0052/",
    "MASWE-0058": "https://mas.owasp.org/MASWE-0058/",
    "MASWE-0062": "https://mas.owasp.org/MASWE-0062/",
    "MASWE-0063": "https://mas.owasp.org/MASWE-0063/",
    "MASWE-0064": "https://mas.owasp.org/MASWE-0064/",
    "MASWE-0065": "https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0065/",
    "MASWE-0067": "https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0067/",
    "MASWE-0068": "https://mas.owasp.org/MASWE-0068/",
    "MASWE-0069": "https://mas.owasp.org/MASWE-0069/",
    "MASWE-0070": "https://mas.owasp.org/MASWE/MASVS-PLATFORM/MASWE-0070/",
    "MASWE-0071": "https://mas.owasp.org/MASWE-0071/",
    "MASWE-0080": "https://mas.owasp.org/MASWE-0080/",
    "MASWE-0086": "https://mas.owasp.org/MASWE-0086/",
    "MASWE-0089": "https://mas.owasp.org/MASWE-0089/",
    "MASWE-0094": "https://mas.owasp.org/MASWE-0094/",
    "MASWE-0097": "https://mas.owasp.org/MASWE-0097/",
    "MASWE-0098": "https://mas.owasp.org/MASWE-0098/",
    "MASWE-0099": "https://mas.owasp.org/MASWE-0099/",
    "MASWE-0101": "https://mas.owasp.org/MASWE-0101/",
    "MASWE-0103": "https://mas.owasp.org/MASWE-0103/",
    "MASWE-0107": "https://mas.owasp.org/MASWE-0107/",
    "MASWE-0118": "https://mas.owasp.org/MASWE-0118/",
    "MASWE-0119": "https://mas.owasp.org/MASWE-0119/",

    "MASTG-TEST-0217": "https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0217/",
    "MASTG-TEST-0221": "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0221/",
    "MASTG-TEST-0232": "https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0232/",
}

# Rule-level standard mappings. The legacy rule_id remains unchanged for
# compatibility with decision profiles and historical reports. New report
# renderers should use standard_category/standards for display.
RULE_STANDARDS = {
    # V2 - Storage / Privacy.
    "V2-WORLD-READABLE-WRITABLE": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-2"],
            "MASWE": ["MASWE-0002"],
            "MASTG": [],
            "CWE": ["CWE-732"],
        },
    },
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-1"],
            "MASWE": ["MASWE-0007"],
            "MASTG": ["MASTG-DEMO-0059"],
            "CWE": ["CWE-312"],
        },
    },
    "V2-EXTERNAL-STORAGE-SENSITIVE": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-1", "MASVS-STORAGE-2"],
            "MASWE": ["MASWE-0007"],
            "MASTG": ["MASTG-DEMO-0005"],
            "CWE": ["CWE-922"],
        },
    },
    "V2-SENSITIVE-LOGGING": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-2", "MASVS-PRIVACY-1"],
            "MASWE": ["MASWE-0001"],
            "MASTG": ["MASTG-DEMO-0006"],
            "CWE": ["CWE-532"],
        },
    },
    "V2-CLIPBOARD-SENSITIVE": {
        "standard_category": "MASVS-PRIVACY",
        "standards": {
            "MASVS": ["MASVS-PRIVACY-1", "MASVS-PLATFORM-1"],
            "MASWE": ["MASWE-0065"],
            "MASTG": [],
            "CWE": ["CWE-200"],
        },
    },
    "V2-ALLOW-BACKUP": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-2", "MASVS-PRIVACY-1"],
            "MASWE": ["MASWE-0003", "MASWE-0004", "MASWE-0080"],
            "MASTG": ["MASTG-DEMO-0020", "MASTG-DEMO-0034", "MASTG-DEMO-0035"],
            "CWE": ["CWE-921"],
        },
    },
    "V2-HARDCODED-SECRETS": {
        "standard_category": "MASVS-STORAGE",
        "standards": {
            "MASVS": ["MASVS-STORAGE-1"],
            "MASWE": ["MASWE-0004"],
            "MASTG": [],
            "CWE": ["CWE-798"],
        },
    },

    # V3 - Cryptography.
    "V3-WEAK-HASH": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-1"], "MASWE": ["MASWE-0021"], "MASTG": [], "CWE": ["CWE-327", "CWE-328"]},
    },
    "V3-WEAK-CIPHER": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-1"], "MASWE": ["MASWE-0007"], "MASTG": ["MASTG-TEST-0221", "MASTG-TEST-0232"], "CWE": ["CWE-327"]},
    },
    "V3-STATIC-IV-NONCE": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-1"], "MASWE": [], "MASTG": [], "CWE": ["CWE-329"]},
    },
    "V3-HARDCODED-CRYPTO-KEY": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-2"], "MASWE": ["MASWE-0014"], "MASTG": ["MASTG-TEST-0212", "MASTG-TEST-0214"], "CWE": ["CWE-321", "CWE-798"]},
    },
    "V3-WEAK-PRNG": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-1"], "MASWE": [], "MASTG": ["MASTG-DEMO-0007"], "CWE": ["CWE-338"]},
    },
    "V3-NONCRYPTO-RANDOM-SENSITIVE": {
        "standard_category": "MASVS-CRYPTO",
        "standards": {"MASVS": ["MASVS-CRYPTO-1"], "MASWE": [], "MASTG": ["MASTG-DEMO-0007", "MASTG-DEMO-0008"], "CWE": ["CWE-338"]},
    },

    # V4 - Authentication / Session.
    "V4-THIRD-PARTY-COOKIES": {
        "standard_category": "MASVS-AUTH",
        "standards": {"MASVS": ["MASVS-AUTH-1", "MASVS-PRIVACY-1"], "MASWE": [], "MASTG": [], "CWE": []},
    },
    "V4-SENSITIVE-COOKIE-MANAGEMENT": {
        "standard_category": "MASVS-AUTH",
        "standards": {"MASVS": ["MASVS-AUTH-1"], "MASWE": [], "MASTG": [], "CWE": ["CWE-614"]},
    },
    "V4-WEBVIEW-SAVE-PASSWORD": {
        "standard_category": "MASVS-AUTH",
        "standards": {"MASVS": ["MASVS-AUTH-1", "MASVS-PLATFORM-2"], "MASWE": [], "MASTG": [], "CWE": ["CWE-522"]},
    },
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION": {
        "standard_category": "MASVS-AUTH",
        "standards": {"MASVS": ["MASVS-AUTH-2"], "MASWE": ["MASWE-0045"], "MASTG": ["MASTG-DEMO-0091"], "CWE": []},
    },

    # V5 - Network.
    "V5-CLEARTEXT-TRAFFIC": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1"], "MASWE": ["MASWE-0050"], "MASTG": [], "CWE": ["CWE-319"]},
    },
    "V5-CLEARTEXT-DOMAIN-EXCEPTIONS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1"], "MASWE": ["MASWE-0050"], "MASTG": [], "CWE": ["CWE-319"]},
    },
    "V5-HTTP-URL-LITERALS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1"], "MASWE": ["MASWE-0050"], "MASTG": [], "CWE": ["CWE-319"]},
    },
    "V5-WEAK-TLS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1"], "MASWE": [], "MASTG": ["MASTG-TEST-0217"], "CWE": ["CWE-327"]},
    },
    "V5-TRUSTMANAGER-ACCEPT-ALL": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1", "MASVS-NETWORK-2"], "MASWE": ["MASWE-0052"], "MASTG": ["MASTG-DEMO-0054"], "CWE": ["CWE-295"]},
    },
    "V5-HOSTNAME-VERIFIER-BYPASS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1", "MASVS-NETWORK-2"], "MASWE": ["MASWE-0052"], "MASTG": ["MASTG-DEMO-0048", "MASTG-DEMO-0055"], "CWE": ["CWE-297"]},
    },
    "V5-WEBVIEW-SSL-BYPASS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-1", "MASVS-NETWORK-2"], "MASWE": ["MASWE-0052"], "MASTG": ["MASTG-DEMO-0056"], "CWE": ["CWE-295"]},
    },
    "V5-USER-ADDED-TRUST-ANCHORS": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-2"], "MASWE": ["MASWE-0052"], "MASTG": ["MASTG-DEMO-0057"], "CWE": ["CWE-295"]},
    },
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED": {
        "standard_category": "MASVS-NETWORK",
        "standards": {"MASVS": ["MASVS-NETWORK-2"], "MASWE": ["MASWE-0052"], "MASTG": ["MASTG-DEMO-0057"], "CWE": ["CWE-295"]},
    },
    "V5-SENSITIVE-ARTIFACTS-IN-APP": {
        "standard_category": "MASVS-STORAGE",
        "standards": {"MASVS": ["MASVS-STORAGE-2", "MASVS-CRYPTO-2"], "MASWE": ["MASWE-0014"], "MASTG": ["MASTG-TEST-0214"], "CWE": ["CWE-798"]},
    },

    # V6 - Platform / Code interaction.
    "V6-DEPRECATED-PERMISSIONS": {
        "standard_category": "MASVS-PRIVACY",
        "standards": {"MASVS": ["MASVS-PRIVACY-1", "MASVS-PLATFORM-1"], "MASWE": [], "MASTG": ["MASTG-DEMO-0033"], "CWE": []},
    },
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION": {
        "standard_category": "MASVS-PLATFORM",
        "standards": {"MASVS": ["MASVS-PLATFORM-1"], "MASWE": ["MASWE-0119", "MASWE-0062", "MASWE-0063", "MASWE-0064"], "MASTG": ["MASTG-DEMO-0120", "MASTG-DEMO-0128", "MASTG-DEMO-0129", "MASTG-DEMO-0130"], "CWE": ["CWE-926"]},
    },
    "V6-CUSTOM-URL-SCHEMES": {
        "standard_category": "MASVS-PLATFORM",
        "standards": {"MASVS": ["MASVS-PLATFORM-1"], "MASWE": ["MASWE-0058"], "MASTG": [], "CWE": ["CWE-939"]},
    },
    "V6-RAW-SQL-CONCAT": {
        "standard_category": "MASVS-CODE",
        "standards": {"MASVS": ["MASVS-CODE-4"], "MASWE": ["MASWE-0086"], "MASTG": ["MASTG-DEMO-0102"], "CWE": ["CWE-89"]},
    },
    "V6-OS-COMMAND-EXEC": {
        "standard_category": "MASVS-CODE",
        "standards": {"MASVS": ["MASVS-CODE-4"], "MASWE": [], "MASTG": [], "CWE": ["CWE-78"]},
    },
    "V6-WEBVIEW-JS-INTERFACE": {
        "standard_category": "MASVS-PLATFORM",
        "standards": {"MASVS": ["MASVS-PLATFORM-2"], "MASWE": ["MASWE-0068", "MASWE-0070", "MASWE-0071"], "MASTG": ["MASTG-DEMO-0097"], "CWE": ["CWE-749"]},
    },
    "V6-WEBVIEW-FILE-ACCESS": {
        "standard_category": "MASVS-PLATFORM",
        "standards": {"MASVS": ["MASVS-PLATFORM-2"], "MASWE": ["MASWE-0069"], "MASTG": ["MASTG-DEMO-0029", "MASTG-DEMO-0031", "MASTG-DEMO-0032"], "CWE": ["CWE-200"]},
    },
    "V6-WEBVIEW-DEBUGGING": {
        "standard_category": "MASVS-CODE",
        "standards": {"MASVS": ["MASVS-CODE-2", "MASVS-RESILIENCE-4"], "MASWE": ["MASWE-0067", "MASWE-0101"], "MASTG": ["MASTG-DEMO-0040"], "CWE": ["CWE-489"]},
    },

    # V7 - Code quality / build settings.
    "V7-DEBUGGABLE": {
        "standard_category": "MASVS-RESILIENCE",
        "standards": {"MASVS": ["MASVS-RESILIENCE-4", "MASVS-CODE-2"], "MASWE": ["MASWE-0067"], "MASTG": ["MASTG-DEMO-0040", "MASTG-BEST-0007"], "CWE": ["CWE-489"]},
    },
    "V7-TEST-ONLY": {
        "standard_category": "MASVS-CODE",
        "standards": {"MASVS": ["MASVS-CODE-2", "MASVS-RESILIENCE-3"], "MASWE": ["MASWE-0094"], "MASTG": [], "CWE": ["CWE-489"]},
    },
    "V7-WEAK-OBFUSCATION-HEURISTIC": {
        "standard_category": "MASVS-RESILIENCE",
        "standards": {"MASVS": ["MASVS-RESILIENCE-3"], "MASWE": ["MASWE-0089"], "MASTG": [], "CWE": []},
    },
}


def standards_for_rule(rule_id: str, fallback_category: str = "") -> dict[str, object]:
    """Return standards metadata for a RAMO rule without mutating constants.

    This helper is intentionally lightweight so future phases can call it from
    AnalysisContext.add_finding without duplicating fallback logic.
    """
    meta = RULE_STANDARDS.get(rule_id)
    if meta:
        return {
            "standard_category": str(meta.get("standard_category") or fallback_category),
            "standards": {
                key: list(values)
                for key, values in dict(meta.get("standards") or {}).items()
            },
        }

    fallback_categories = LEGACY_CATEGORY_TO_MASVS_21.get(fallback_category, [])
    standard_category = fallback_categories[0] if fallback_categories else fallback_category
    return {
        "standard_category": standard_category,
        "standards": {"MASVS": list(fallback_categories), "MASWE": [], "MASTG": [], "CWE": []},
    }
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
