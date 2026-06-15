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
