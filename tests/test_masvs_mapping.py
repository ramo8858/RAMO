import importlib
import io
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import FrozenInstanceError
from unittest import mock


MODULE_NAME = "ramo.masvs_mapping"

EXPECTED_FINDING_IDS = {
    "V2-ALLOW-BACKUP",
    "V2-CLIPBOARD-SENSITIVE",
    "V2-EXTERNAL-STORAGE-SENSITIVE",
    "V2-HARDCODED-SECRETS",
    "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
    "V2-SENSITIVE-LOGGING",
    "V2-WORLD-READABLE-WRITABLE",
    "V3-HARDCODED-CRYPTO-KEY",
    "V3-NONCRYPTO-RANDOM-SENSITIVE",
    "V3-STATIC-IV-NONCE",
    "V3-WEAK-CIPHER",
    "V3-WEAK-HASH",
    "V3-WEAK-PRNG",
    "V4-BIOMETRIC-ENROLLMENT-INVALIDATION",
    "V4-SENSITIVE-COOKIE-MANAGEMENT",
    "V4-THIRD-PARTY-COOKIES",
    "V4-WEBVIEW-SAVE-PASSWORD",
    "V5-CLEARTEXT-DOMAIN-EXCEPTIONS",
    "V5-CLEARTEXT-TRAFFIC",
    "V5-HOSTNAME-VERIFIER-BYPASS",
    "V5-HTTP-URL-LITERALS",
    "V5-SENSITIVE-ARTIFACTS-IN-APP",
    "V5-TRUSTMANAGER-ACCEPT-ALL",
    "V5-USER-ADDED-TRUST-ANCHORS",
    "V5-USER-ADDED-TRUST-ANCHORS-SCOPED",
    "V5-WEAK-TLS",
    "V5-WEBVIEW-SSL-BYPASS",
    "V6-CUSTOM-URL-SCHEMES",
    "V6-DEPRECATED-PERMISSIONS",
    "V6-EXPORTED-COMPONENTS-NO-PERMISSION",
    "V6-OS-COMMAND-EXEC",
    "V6-RAW-SQL-CONCAT",
    "V6-WEBVIEW-DEBUGGING",
    "V6-WEBVIEW-FILE-ACCESS",
    "V6-WEBVIEW-JS-INTERFACE",
    "V7-DEBUGGABLE",
    "V7-TEST-ONLY",
}

EXPECTED_NOTE_IDS = {
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ANTI-DEBUG",
    "V8-EMULATOR-DETECTION",
    "V8-INTEGRITY-CHECKS",
    "V8-ROOT-DETECTION",
    "V8-SAFETYNET-LEGACY",
}

EXPECTED_GROUP_IDS = {
    "MASVS-STORAGE",
    "MASVS-CRYPTO",
    "MASVS-AUTH",
    "MASVS-NETWORK",
    "MASVS-PLATFORM",
    "MASVS-CODE",
    "MASVS-RESILIENCE",
    "MASVS-PRIVACY",
}

EXPECTED_CONTROL_IDS = {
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
}

EXPECTED_UNMAPPED_IDS = {
    "V6-DEPRECATED-PERMISSIONS",
    "V7-TEST-ONLY",
}

EXPECTED_MAPPING_STRENGTH_COUNTS = {
    "direct": 8,
    "partial": 19,
    "contextual": 8,
    "unmapped": 2,
}


def mapping_module():
    return importlib.import_module(MODULE_NAME)


def active_maswe_ids(module):
    return {
        ref
        for record in (
            *module.FINDING_STANDARD_MAPPINGS.values(),
            *module.NOTE_STANDARD_MAPPINGS.values(),
        )
        for ref in record.maswe_refs
    }


def active_mastg_ids(module):
    return {
        ref
        for record in (
            *module.FINDING_STANDARD_MAPPINGS.values(),
            *module.NOTE_STANDARD_MAPPINGS.values(),
        )
        for ref in record.mastg_tests
    }


class TestMasvsMappingRegistry(unittest.TestCase):
    def test_01_importing_and_reloading_module_has_no_side_effects(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch("builtins.print") as print_mock,
            mock.patch("subprocess.run") as subprocess_run,
            mock.patch("subprocess.Popen") as subprocess_popen,
            mock.patch("pathlib.Path.write_text") as write_text,
            mock.patch("pathlib.Path.write_bytes") as write_bytes,
            mock.patch("pathlib.Path.mkdir") as mkdir,
            mock.patch("pathlib.Path.touch") as touch,
            mock.patch("os.mkdir") as os_mkdir,
            mock.patch("os.makedirs") as os_makedirs,
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            module = importlib.import_module(MODULE_NAME)

            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            print_mock.assert_not_called()
            subprocess_run.assert_not_called()
            subprocess_popen.assert_not_called()
            write_text.assert_not_called()
            write_bytes.assert_not_called()
            mkdir.assert_not_called()
            touch.assert_not_called()
            os_mkdir.assert_not_called()
            os_makedirs.assert_not_called()

            for patched in (
                print_mock,
                subprocess_run,
                subprocess_popen,
                write_text,
                write_bytes,
                mkdir,
                touch,
                os_mkdir,
                os_makedirs,
            ):
                patched.reset_mock()
            stdout.truncate(0)
            stdout.seek(0)
            stderr.truncate(0)
            stderr.seek(0)

            importlib.reload(module)

            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "")
            print_mock.assert_not_called()
            subprocess_run.assert_not_called()
            subprocess_popen.assert_not_called()
            write_text.assert_not_called()
            write_bytes.assert_not_called()
            mkdir.assert_not_called()
            touch.assert_not_called()
            os_mkdir.assert_not_called()
            os_makedirs.assert_not_called()

    def test_standard_version_and_valid_identifier_sets_are_exact(self):
        module = mapping_module()

        self.assertEqual(module.MASVS_STANDARD_NAME, "OWASP MASVS")
        self.assertEqual(module.MASVS_STANDARD_VERSION, "2.1.0")
        self.assertEqual(set(module.VALID_MASVS_GROUP_IDS), EXPECTED_GROUP_IDS)
        self.assertEqual(len(module.VALID_MASVS_GROUP_IDS), 8)
        self.assertEqual(set(module.VALID_MASVS_CONTROL_IDS), EXPECTED_CONTROL_IDS)
        self.assertEqual(len(module.VALID_MASVS_CONTROL_IDS), 24)
        self.assertEqual(
            set(module.VALID_MAPPING_STRENGTHS),
            {"direct", "partial", "contextual", "unmapped"},
        )
        self.assertEqual(
            set(module.VALID_AUTOMATION_SCOPES),
            {
                "static-confirmable",
                "static-indicator-only",
                "requires-manual-validation",
                "requires-dynamic-validation",
            },
        )

    def test_registry_counts_and_exact_id_sets_are_preserved(self):
        module = mapping_module()

        self.assertEqual(len(module.FINDING_STANDARD_MAPPINGS), 37)
        self.assertEqual(len(module.NOTE_STANDARD_MAPPINGS), 6)
        self.assertEqual(set(module.FINDING_STANDARD_MAPPINGS), EXPECTED_FINDING_IDS)
        self.assertEqual(set(module.NOTE_STANDARD_MAPPINGS), EXPECTED_NOTE_IDS)
        self.assertEqual(set(module.FINDING_STANDARD_MAPPINGS) & set(module.NOTE_STANDARD_MAPPINGS), set())
        self.assertTrue(EXPECTED_NOTE_IDS.isdisjoint(module.FINDING_STANDARD_MAPPINGS))
        self.assertTrue(EXPECTED_FINDING_IDS.isdisjoint(module.NOTE_STANDARD_MAPPINGS))

    def test_registry_keys_artifact_types_categories_and_tuple_fields_are_valid(self):
        module = mapping_module()

        for key, record in module.FINDING_STANDARD_MAPPINGS.items():
            with self.subTest(rule_id=key):
                self.assertEqual(key, record.rule_id)
                self.assertEqual(record.artifact_type, "finding")
                self.assertEqual(record.legacy_category, record.rule_id.split("-", 1)[0])
                for field_name in (
                    "masvs_groups",
                    "masvs_controls",
                    "maswe_refs",
                    "mastg_tests",
                    "cwe_refs",
                ):
                    self.assertIsInstance(getattr(record, field_name), tuple)

        for key, record in module.NOTE_STANDARD_MAPPINGS.items():
            with self.subTest(note_id=key):
                self.assertEqual(key, record.note_id)
                self.assertEqual(record.artifact_type, "note")
                self.assertEqual(record.legacy_category, record.note_id.split("-", 1)[0])
                for field_name in ("related_masvs_controls", "maswe_refs", "mastg_tests"):
                    self.assertIsInstance(getattr(record, field_name), tuple)

    def test_all_mapped_identifiers_and_status_fields_are_valid(self):
        module = mapping_module()
        valid_groups = set(module.VALID_MASVS_GROUP_IDS)
        valid_controls = set(module.VALID_MASVS_CONTROL_IDS)
        valid_strengths = set(module.VALID_MAPPING_STRENGTHS)
        valid_scopes = set(module.VALID_AUTOMATION_SCOPES)

        for record in module.FINDING_STANDARD_MAPPINGS.values():
            with self.subTest(rule_id=record.rule_id):
                self.assertTrue(set(record.masvs_groups) <= valid_groups)
                self.assertTrue(set(record.masvs_controls) <= valid_controls)
                self.assertIn(record.mapping_strength, valid_strengths)
                self.assertIn(record.automation_scope, valid_scopes)

        for record in module.NOTE_STANDARD_MAPPINGS.values():
            with self.subTest(note_id=record.note_id):
                self.assertTrue(set(record.related_masvs_controls) <= valid_controls)

    def test_registries_and_records_are_immutable(self):
        module = mapping_module()
        finding = module.FINDING_STANDARD_MAPPINGS["V3-HARDCODED-CRYPTO-KEY"]
        note = module.NOTE_STANDARD_MAPPINGS["V8-ROOT-DETECTION"]

        with self.assertRaises(TypeError):
            module.FINDING_STANDARD_MAPPINGS["NEW-RULE"] = finding
        with self.assertRaises(TypeError):
            module.NOTE_STANDARD_MAPPINGS["NEW-NOTE"] = note
        with self.assertRaises(FrozenInstanceError):
            finding.rule_id = "MUTATED"
        with self.assertRaises(FrozenInstanceError):
            note.note_id = "MUTATED"

    def test_mapping_strength_totals_and_unmapped_behavior_are_exact(self):
        module = mapping_module()
        counts = Counter(record.mapping_strength for record in module.FINDING_STANDARD_MAPPINGS.values())
        unmapped_ids = {
            record.rule_id
            for record in module.FINDING_STANDARD_MAPPINGS.values()
            if record.mapping_strength == "unmapped"
        }

        self.assertEqual(dict(counts), EXPECTED_MAPPING_STRENGTH_COUNTS)
        self.assertEqual(unmapped_ids, EXPECTED_UNMAPPED_IDS)
        for record in module.FINDING_STANDARD_MAPPINGS.values():
            with self.subTest(rule_id=record.rule_id):
                if record.mapping_strength == "unmapped":
                    self.assertEqual(record.masvs_groups, ())
                    self.assertEqual(record.masvs_controls, ())
                else:
                    self.assertGreaterEqual(len(record.masvs_groups), 1)
                    self.assertGreaterEqual(len(record.masvs_controls), 1)

    def test_active_reference_counts_and_deprecated_maswe_are_exact(self):
        module = mapping_module()
        all_maswe_refs = active_maswe_ids(module)
        all_mastg_refs = active_mastg_ids(module)

        self.assertEqual(len(all_maswe_refs), 18)
        self.assertEqual(len(all_mastg_refs), 13)
        self.assertNotIn("MASWE-0013", all_maswe_refs)

    def test_required_special_case_mappings_are_preserved(self):
        module = mapping_module()
        crypto_key = module.FINDING_STANDARD_MAPPINGS["V3-HARDCODED-CRYPTO-KEY"]
        webview_debug = module.FINDING_STANDARD_MAPPINGS["V6-WEBVIEW-DEBUGGING"]
        debuggable = module.FINDING_STANDARD_MAPPINGS["V7-DEBUGGABLE"]
        sensitive_artifacts = module.FINDING_STANDARD_MAPPINGS["V5-SENSITIVE-ARTIFACTS-IN-APP"]
        deprecated_permissions = module.FINDING_STANDARD_MAPPINGS["V6-DEPRECATED-PERMISSIONS"]

        self.assertIn("MASVS-CRYPTO-2", crypto_key.masvs_controls)
        self.assertIn("MASWE-0014", crypto_key.maswe_refs)
        self.assertIn("MASTG-TEST-0212", crypto_key.mastg_tests)
        self.assertIn("CWE-321", crypto_key.cwe_refs)
        self.assertEqual(crypto_key.mapping_strength, "direct")
        self.assertEqual(crypto_key.automation_scope, "static-confirmable")

        self.assertIn("MASVS-PLATFORM-2", webview_debug.masvs_controls)
        self.assertIn("MASWE-0074", webview_debug.maswe_refs)
        self.assertIn("MASTG-TEST-0227", webview_debug.mastg_tests)
        self.assertEqual(webview_debug.mapping_strength, "direct")
        self.assertEqual(webview_debug.automation_scope, "static-confirmable")
        self.assertNotIn("MASVS-RESILIENCE-4", webview_debug.masvs_controls)

        self.assertIn("MASVS-RESILIENCE-4", debuggable.masvs_controls)
        self.assertIn("MASWE-0067", debuggable.maswe_refs)
        self.assertIn("MASTG-TEST-0226", debuggable.mastg_tests)
        self.assertEqual(debuggable.mapping_strength, "direct")
        self.assertEqual(debuggable.automation_scope, "static-confirmable")
        self.assertNotIn("MASVS-CODE-4", debuggable.masvs_controls)

        self.assertEqual(sensitive_artifacts.mapping_strength, "contextual")
        self.assertEqual(sensitive_artifacts.masvs_controls, ("MASVS-STORAGE-1",))
        self.assertNotIn("MASVS-CODE-4", sensitive_artifacts.masvs_controls)

        self.assertEqual(deprecated_permissions.mapping_strength, "unmapped")
        self.assertEqual(deprecated_permissions.masvs_groups, ())
        self.assertEqual(deprecated_permissions.masvs_controls, ())
        self.assertNotIn("MASVS-CODE-1", deprecated_permissions.masvs_controls)

    def test_v8_ids_exist_only_as_notes(self):
        module = mapping_module()
        v8_note_ids = {note_id for note_id in module.NOTE_STANDARD_MAPPINGS if note_id.startswith("V8-")}

        self.assertEqual(
            v8_note_ids,
            {
                "V8-ANTI-DEBUG",
                "V8-EMULATOR-DETECTION",
                "V8-INTEGRITY-CHECKS",
                "V8-ROOT-DETECTION",
                "V8-SAFETYNET-LEGACY",
            },
        )
        self.assertFalse(any(rule_id.startswith("V8-") for rule_id in module.FINDING_STANDARD_MAPPINGS))

    def test_lookup_helpers_return_registered_objects_or_none(self):
        module = mapping_module()

        self.assertIs(
            module.get_finding_standard_mapping("V7-DEBUGGABLE"),
            module.FINDING_STANDARD_MAPPINGS["V7-DEBUGGABLE"],
        )
        self.assertIs(
            module.get_note_standard_mapping("V8-ROOT-DETECTION"),
            module.NOTE_STANDARD_MAPPINGS["V8-ROOT-DETECTION"],
        )
        self.assertIsNone(module.get_finding_standard_mapping("UNKNOWN-RULE"))
        self.assertIsNone(module.get_note_standard_mapping("UNKNOWN-NOTE"))


if __name__ == "__main__":
    unittest.main()
