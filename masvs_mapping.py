from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping


MASVS_STANDARD_NAME = "OWASP MASVS"
MASVS_STANDARD_VERSION = "2.1.0"

VALID_MASVS_GROUP_IDS = (
    "MASVS-STORAGE",
    "MASVS-CRYPTO",
    "MASVS-AUTH",
    "MASVS-NETWORK",
    "MASVS-PLATFORM",
    "MASVS-CODE",
    "MASVS-RESILIENCE",
    "MASVS-PRIVACY",
)

VALID_MASVS_CONTROL_IDS = (
    "MASVS-STORAGE-1",
    "MASVS-STORAGE-2",
    "MASVS-CRYPTO-1",
    "MASVS-CRYPTO-2",
    "MASVS-AUTH-1",
    "MASVS-AUTH-2",
    "MASVS-AUTH-3",
    "MASVS-NETWORK-1",
    "MASVS-NETWORK-2",
    "MASVS-PLATFORM-1",
    "MASVS-PLATFORM-2",
    "MASVS-PLATFORM-3",
    "MASVS-CODE-1",
    "MASVS-CODE-2",
    "MASVS-CODE-3",
    "MASVS-CODE-4",
    "MASVS-RESILIENCE-1",
    "MASVS-RESILIENCE-2",
    "MASVS-RESILIENCE-3",
    "MASVS-RESILIENCE-4",
    "MASVS-PRIVACY-1",
    "MASVS-PRIVACY-2",
    "MASVS-PRIVACY-3",
    "MASVS-PRIVACY-4",
)

VALID_MAPPING_STRENGTHS = (
    "direct",
    "partial",
    "contextual",
    "unmapped",
)

VALID_AUTOMATION_SCOPES = (
    "static-confirmable",
    "static-indicator-only",
    "requires-manual-validation",
    "requires-dynamic-validation",
)


@dataclass(frozen=True, slots=True)
class FindingStandardMapping:
    rule_id: str
    legacy_category: str
    masvs_groups: tuple[str, ...] = ()
    masvs_controls: tuple[str, ...] = ()
    maswe_refs: tuple[str, ...] = ()
    mastg_tests: tuple[str, ...] = ()
    cwe_refs: tuple[str, ...] = ()
    mapping_strength: str = ""
    automation_scope: str = ""
    artifact_type: str = field(default="finding", init=False)


@dataclass(frozen=True, slots=True)
class NoteStandardMapping:
    note_id: str
    legacy_category: str
    related_masvs_controls: tuple[str, ...] = ()
    maswe_refs: tuple[str, ...] = ()
    mastg_tests: tuple[str, ...] = ()
    artifact_type: str = field(default="note", init=False)


def _finding(
    rule_id: str,
    legacy_category: str,
    masvs_groups: tuple[str, ...],
    masvs_controls: tuple[str, ...],
    maswe_refs: tuple[str, ...],
    mastg_tests: tuple[str, ...],
    cwe_refs: tuple[str, ...],
    mapping_strength: str,
    automation_scope: str,
) -> FindingStandardMapping:
    return FindingStandardMapping(
        rule_id=rule_id,
        legacy_category=legacy_category,
        masvs_groups=masvs_groups,
        masvs_controls=masvs_controls,
        maswe_refs=maswe_refs,
        mastg_tests=mastg_tests,
        cwe_refs=cwe_refs,
        mapping_strength=mapping_strength,
        automation_scope=automation_scope,
    )


def _note(
    note_id: str,
    legacy_category: str,
    related_masvs_controls: tuple[str, ...],
    maswe_refs: tuple[str, ...] = (),
    mastg_tests: tuple[str, ...] = (),
) -> NoteStandardMapping:
    return NoteStandardMapping(
        note_id=note_id,
        legacy_category=legacy_category,
        related_masvs_controls=related_masvs_controls,
        maswe_refs=maswe_refs,
        mastg_tests=mastg_tests,
    )


_FINDING_STANDARD_MAPPING_RECORDS = (
    _finding(
        "V2-WORLD-READABLE-WRITABLE",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-1",),
        (),
        (),
        ("CWE-732",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-1", "MASVS-STORAGE-2"),
        (),
        (),
        ("CWE-312",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V2-EXTERNAL-STORAGE-SENSITIVE",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-1",),
        (),
        (),
        ("CWE-312", "CWE-732"),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V2-SENSITIVE-LOGGING",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-2",),
        ("MASWE-0001",),
        ("MASTG-TEST-0203",),
        ("CWE-532",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V2-CLIPBOARD-SENSITIVE",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-2",),
        (),
        (),
        (),
        "contextual",
        "static-indicator-only",
    ),
    _finding(
        "V2-ALLOW-BACKUP",
        "V2",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-2",),
        ("MASWE-0004",),
        ("MASTG-TEST-0216",),
        ("CWE-312",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V2-HARDCODED-SECRETS",
        "V2",
        ("MASVS-STORAGE", "MASVS-AUTH"),
        ("MASVS-STORAGE-1", "MASVS-AUTH-1"),
        ("MASWE-0005",),
        (),
        ("CWE-798", "CWE-259"),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V3-WEAK-HASH",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-1",),
        ("MASWE-0021",),
        (),
        ("CWE-327",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V3-WEAK-CIPHER",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-1",),
        (),
        (),
        ("CWE-327",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V3-STATIC-IV-NONCE",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-1",),
        ("MASWE-0022",),
        (),
        ("CWE-329", "CWE-330"),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V3-HARDCODED-CRYPTO-KEY",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-2",),
        ("MASWE-0014",),
        ("MASTG-TEST-0212",),
        ("CWE-321",),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V3-WEAK-PRNG",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-1",),
        ("MASWE-0027",),
        (),
        ("CWE-338",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V3-NONCRYPTO-RANDOM-SENSITIVE",
        "V3",
        ("MASVS-CRYPTO",),
        ("MASVS-CRYPTO-1",),
        ("MASWE-0027",),
        (),
        ("CWE-338",),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V4-THIRD-PARTY-COOKIES",
        "V4",
        ("MASVS-PLATFORM", "MASVS-AUTH"),
        ("MASVS-PLATFORM-2", "MASVS-AUTH-1"),
        (),
        (),
        (),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V4-SENSITIVE-COOKIE-MANAGEMENT",
        "V4",
        ("MASVS-AUTH",),
        ("MASVS-AUTH-1",),
        (),
        (),
        (),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V4-WEBVIEW-SAVE-PASSWORD",
        "V4",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-2",),
        (),
        (),
        ("CWE-522",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
        "V4",
        ("MASVS-AUTH",),
        ("MASVS-AUTH-2",),
        ("MASWE-0046",),
        ("MASTG-TEST-0328",),
        (),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V5-CLEARTEXT-TRAFFIC",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        ("MASWE-0050",),
        ("MASTG-TEST-0235",),
        ("CWE-319",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        ("MASWE-0050",),
        (),
        ("CWE-319",),
        "partial",
        "requires-manual-validation",
    ),
    _finding(
        "V5-HTTP-URL-LITERALS",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        (),
        (),
        (),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V5-WEAK-TLS",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        (),
        (),
        ("CWE-326",),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V5-TRUSTMANAGER-ACCEPT-ALL",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        ("MASWE-0052",),
        (),
        ("CWE-295", "CWE-296"),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V5-HOSTNAME-VERIFIER-BYPASS",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        ("MASWE-0052",),
        (),
        ("CWE-297",),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V5-WEBVIEW-SSL-BYPASS",
        "V5",
        ("MASVS-NETWORK", "MASVS-PLATFORM"),
        ("MASVS-NETWORK-1", "MASVS-PLATFORM-2"),
        ("MASWE-0052",),
        (),
        ("CWE-295",),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V5-USER-ADDED-TRUST-ANCHORS",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        (),
        ("MASTG-TEST-0286",),
        ("CWE-295",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
        "V5",
        ("MASVS-NETWORK",),
        ("MASVS-NETWORK-1",),
        (),
        (),
        (),
        "partial",
        "requires-manual-validation",
    ),
    _finding(
        "V5-SENSITIVE-ARTIFACTS-IN-APP",
        "V5",
        ("MASVS-STORAGE",),
        ("MASVS-STORAGE-1",),
        (),
        (),
        (),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V6-DEPRECATED-PERMISSIONS",
        "V6",
        (),
        (),
        (),
        (),
        (),
        "unmapped",
        "requires-manual-validation",
    ),
    _finding(
        "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
        "V6",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-1",),
        ("MASWE-0059",),
        (),
        ("CWE-926",),
        "partial",
        "requires-manual-validation",
    ),
    _finding(
        "V6-CUSTOM-URL-SCHEMES",
        "V6",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-1",),
        ("MASWE-0058",),
        (),
        ("CWE-939",),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V6-RAW-SQL-CONCAT",
        "V6",
        ("MASVS-CODE",),
        ("MASVS-CODE-4",),
        ("MASWE-0086",),
        ("MASTG-TEST-0339",),
        ("CWE-89",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V6-OS-COMMAND-EXEC",
        "V6",
        ("MASVS-CODE",),
        ("MASVS-CODE-4",),
        (),
        (),
        ("CWE-78",),
        "contextual",
        "requires-manual-validation",
    ),
    _finding(
        "V6-WEBVIEW-JS-INTERFACE",
        "V6",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-2",),
        ("MASWE-0068",),
        ("MASTG-TEST-0334",),
        ("CWE-749",),
        "partial",
        "static-indicator-only",
    ),
    _finding(
        "V6-WEBVIEW-FILE-ACCESS",
        "V6",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-2",),
        ("MASWE-0069",),
        ("MASTG-TEST-0252", "MASTG-TEST-0253"),
        ("CWE-200",),
        "partial",
        "static-confirmable",
    ),
    _finding(
        "V6-WEBVIEW-DEBUGGING",
        "V6",
        ("MASVS-PLATFORM",),
        ("MASVS-PLATFORM-2",),
        ("MASWE-0074",),
        ("MASTG-TEST-0227",),
        (),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V7-DEBUGGABLE",
        "V7",
        ("MASVS-RESILIENCE",),
        ("MASVS-RESILIENCE-4",),
        ("MASWE-0067",),
        ("MASTG-TEST-0226",),
        ("CWE-489",),
        "direct",
        "static-confirmable",
    ),
    _finding(
        "V7-TEST-ONLY",
        "V7",
        (),
        (),
        (),
        (),
        (),
        "unmapped",
        "static-confirmable",
    ),
)

FINDING_STANDARD_MAPPINGS: Mapping[str, FindingStandardMapping] = MappingProxyType(
    {record.rule_id: record for record in _FINDING_STANDARD_MAPPING_RECORDS}
)

_NOTE_STANDARD_MAPPING_RECORDS = (
    _note(
        "V7-WEAK-OBFUSCATION-HEURISTIC",
        "V7",
        ("MASVS-RESILIENCE-3",),
        ("MASWE-0089",),
        ("MASTG-TEST-0093",),
    ),
    _note(
        "V8-ROOT-DETECTION",
        "V8",
        ("MASVS-RESILIENCE-1",),
    ),
    _note(
        "V8-ANTI-DEBUG",
        "V8",
        ("MASVS-RESILIENCE-4",),
    ),
    _note(
        "V8-INTEGRITY-CHECKS",
        "V8",
        ("MASVS-RESILIENCE-2",),
    ),
    _note(
        "V8-EMULATOR-DETECTION",
        "V8",
        ("MASVS-RESILIENCE-4",),
    ),
    _note(
        "V8-SAFETYNET-LEGACY",
        "V8",
        ("MASVS-RESILIENCE-1", "MASVS-RESILIENCE-2"),
    ),
)

NOTE_STANDARD_MAPPINGS: Mapping[str, NoteStandardMapping] = MappingProxyType(
    {record.note_id: record for record in _NOTE_STANDARD_MAPPING_RECORDS}
)


def get_finding_standard_mapping(rule_id: str) -> FindingStandardMapping | None:
    return FINDING_STANDARD_MAPPINGS.get(rule_id)


def get_note_standard_mapping(note_id: str) -> NoteStandardMapping | None:
    return NOTE_STANDARD_MAPPINGS.get(note_id)
