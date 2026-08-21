from __future__ import annotations

import re
import unittest

from ramo.rules.registry import LegacyOutputType, RULE_ORDER, RULE_REGISTRY, RULES_BY_ID


EXPECTED_RULE_IDS = (
    "V2-WORLD-READABLE-WRITABLE",
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
    "V2-EXTERNAL-STORAGE-SENSITIVE",
    "V2-SENSITIVE-LOGGING",
    "V2-CLIPBOARD-SENSITIVE",
    "V2-ALLOW-BACKUP",
    "V2-HARDCODED-SECRETS",
    "V3-WEAK-HASH",
    "V3-WEAK-CIPHER",
    "V3-STATIC-IV-NONCE",
    "V3-HARDCODED-CRYPTO-KEY",
    "V3-WEAK-PRNG",
    "V3-NONCRYPTO-RANDOM-SENSITIVE",
    "V4-THIRD-PARTY-COOKIES",
    "V4-SENSITIVE-COOKIE-MANAGEMENT",
    "V4-WEBVIEW-SAVE-PASSWORD",
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
    "V5-CLEARTEXT-TRAFFIC",
    "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
    "V5-HTTP-URL-LITERALS",
    "V5-WEAK-TLS",
    "V5-TRUSTMANAGER-ACCEPT-ALL",
    "V5-HOSTNAME-VERIFIER-BYPASS",
    "V5-WEBVIEW-SSL-BYPASS",
    "V5-USER-ADDED-TRUST-ANCHORS",
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
    "V5-SENSITIVE-ARTIFACTS-IN-APP",
    "V6-DEPRECATED-PERMISSIONS",
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
    "V6-CUSTOM-URL-SCHEMES",
    "V6-RAW-SQL-CONCAT",
    "V6-OS-COMMAND-EXEC",
    "V6-WEBVIEW-JS-INTERFACE",
    "V6-WEBVIEW-FILE-ACCESS",
    "V6-WEBVIEW-DEBUGGING",
    "V7-DEBUGGABLE",
    "V7-TEST-ONLY",
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ROOT-DETECTION",
    "V8-ANTI-DEBUG",
    "V8-INTEGRITY-CHECKS",
    "V8-EMULATOR-DETECTION",
    "V8-SAFETYNET-LEGACY",
)


class RuleRegistryTests(unittest.TestCase):
    def test_registry_has_exactly_43_unique_ids(self) -> None:
        ids = [entry.rule_id for entry in RULE_REGISTRY]
        self.assertEqual(len(ids), 43)
        self.assertEqual(len(set(ids)), 43)
        self.assertEqual(len(RULES_BY_ID), 43)

    def test_registry_matches_inspected_current_rule_order(self) -> None:
        self.assertEqual(tuple(entry.rule_id for entry in RULE_REGISTRY), EXPECTED_RULE_IDS)
        self.assertEqual(tuple(RULES_BY_ID), EXPECTED_RULE_IDS)
        self.assertEqual(tuple(sorted(RULE_ORDER, key=RULE_ORDER.get)), EXPECTED_RULE_IDS)

    def test_registry_entries_are_valid_and_complete(self) -> None:
        pattern = re.compile(r"V[2-8]-[A-Z0-9]+(?:-[A-Z0-9]+)*\Z")
        for entry in RULE_REGISTRY:
            with self.subTest(rule_id=entry.rule_id):
                self.assertRegex(entry.rule_id, pattern)
                self.assertEqual(entry.category, entry.rule_id[:2])
                self.assertTrue(entry.title.strip())
                self.assertIn(entry.legacy_output_type, tuple(LegacyOutputType))

    def test_legacy_output_split_is_37_findings_and_6_notes(self) -> None:
        findings = sum(entry.legacy_output_type is LegacyOutputType.FINDING for entry in RULE_REGISTRY)
        notes = sum(entry.legacy_output_type is LegacyOutputType.NOTE for entry in RULE_REGISTRY)
        self.assertEqual((findings, notes), (37, 6))


if __name__ == "__main__":
    unittest.main()
