from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from ramo.core.context import AnalysisContext
from ramo.core.rule_finalization import finalize_migrated_rule_results
from ramo.models import CheckOutcome, DecompiledLayout, Evidence, ManifestModel, ReportModel, SourceState
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.rules import api_operands
from ramo.rules.v2_storage import run_v2_storage_rules
from ramo.rules.v3_crypto import run_v3_crypto_rules
from ramo.rules.v5_network import run_v5_network_rules
from ramo.scanner import build_evidence_viewer_html


CIPHER = "V3-WEAK-CIPHER"
TLS = "V5-WEAK-TLS"
SECRETS = "V2-HARDCODED-SECRETS"
GOOGLE_KEY = "AIza" + "aB3zM6tQ9rL4sZ0yX5nK2pC7vD8fE1wHjNq"
GITHUB_TOKEN = "ghu_" + "D8nMs6k2Fg4Hq9Rv7Wt3Zx5Y"
OAUTH_SECRET = "GOCSPX-" + "L4zMn8Tq6Za2Cv5Wr9Bg7Pk3"
STRIPE_SECRET = "sk_test_" + "Nq6Zd3Me9Wx8Cn4Pr7Hg"
AWS_ID = "AKIA" + "XH93JV2YNZ7PGH64"
GENERIC_VALUE = "Ab2Dq5Fg8Zt1Nu6Jv9Pk"


class DetectionAccuracyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = 0

    def _scan(self, source, *, suffix="java", filename=None, source_states=None):
        self.case += 1
        path = self.root / str(self.case) / (filename or f"Screen.{suffix}")
        path.parent.mkdir()
        if suffix == "so":
            path.write_bytes(b"\x00" + source.encode() + b"\x00")
        elif isinstance(source, bytes):
            path.write_bytes(source)
        else:
            path.write_text(source, encoding="utf-8")
        layout = DecompiledLayout()
        getattr(layout, {"java": "java_files", "kt": "kotlin_files", "smali": "smali_files",
                         "json": "asset_text_files", "xml": "xml_files", "so": "native_libs"}[suffix]).append(str(path))
        report = ReportModel(
            tool_name="RAMO", tool_tagline="Static review", tool_version="fixture", apk_path="fixture.apk",
            apk_name="fixture.apk", output_base=str(self.root), started_at="2026-11-16T00:00:00Z",
            manifest=ManifestModel(package="com.acme.android"),
        )
        txt = path.with_suffix(".txt")
        output = Output(enable_color=False, txt_path=txt)
        ctx = AnalysisContext(report, layout, output)
        console = io.StringIO()
        try:
            for item in ("manifest", "jadx_source", "apktool_tree", "resource_text", "native_strings"):
                state = (source_states or {}).get(item, SourceState.COMPLETE)
                reasons = () if state is SourceState.COMPLETE else ("fixture-source-state",)
                ctx.source_health.record_item(item, state, item_key=item, reason_codes=reasons)
            with redirect_stdout(console):
                run_v2_storage_rules(ctx)
                run_v3_crypto_rules(ctx)
                run_v5_network_rules(ctx)
                finalize_migrated_rule_results(ctx)
                ctx.emit_source_results()
                ctx.emit_check_results()
        finally:
            output.close()
        return report, path, txt.read_text(encoding="utf-8"), console.getvalue()

    def _assert_outcome(self, result, rule_id, expected, *, source_type=None):
        report = result[0]
        check = next(row for row in report.check_results if row.rule_id == rule_id)
        self.assertEqual(check.outcome, expected)
        found = [item for item in report.findings if item.rule_id == rule_id]
        self.assertEqual(len(found), check.finding_count)
        if source_type:
            self.assertEqual({ev.source_type for ev in found[0].evidences}, {source_type})
        return check

    @staticmethod
    def _smali(body):
        return ".class public Lcom/fixture/Screen;\n.super Ljava/lang/Object;\n" + (
            ".method public static configure()V\n.locals 2\n" + body + "\nreturn-void\n.end method\n"
        )

    @staticmethod
    def _invoke(owner, registers="v0", provider=False):
        params = "Ljava/lang/String;" * (2 if provider else 1)
        return f"invoke-static {{{registers}}}, L{owner};->getInstance({params})L{owner};"

    def test_java_modern_and_context_dependent_ciphers(self):
        for name in ("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding", "AES", "DESIGN/CBC/NoPadding",
                     "AES/ECBExtra/NoPadding", "RC4x", "DES/made-up/NoPadding", "RSA/ECB/PKCS1Padding"):
            with self.subTest(name=name):
                result = self._scan(f'import javax.crypto.Cipher;\nclass Screen {{ void use() {{ Cipher.getInstance("{name}"); }} }}')
                self._assert_outcome(result, CIPHER, CheckOutcome.UNKNOWN)

    def test_java_exact_obsolete_cipher_requests(self):
        for name in ("aEs / eCb / PKCS5Padding", "DES/CBC/PKCS5Padding", "DESede", "RC4", "Blowfish", "RC2"):
            with self.subTest(name=name):
                result = self._scan(f'class Screen {{ void use() {{ javax.crypto.Cipher.getInstance("{name}", provider); }} }}')
                self._assert_outcome(result, CIPHER, CheckOutcome.FAIL, source_type="java")

    def test_java_exact_owner_and_literal_attribution(self):
        for body in (
            'Cipher.getInstance("DES");',
            'lookalike.Cipher.getInstance("DES");',
            'javax.crypto.Cipher.getInstance("DES" + tail);',
            'javax.crypto.Cipher.getInstance(mode, "DES");',
            'javax.crypto.Cipher.getInstance("DES", provider, extra);',
            'String value = "Cipher.getInstance(\'DES\')";',
            'int x = 0; // javax.crypto.Cipher.getInstance("DES");',
            '/* start\njavax.crypto.Cipher.getInstance("DES");\nend */',
            'String value = """\njavax.crypto.Cipher.getInstance("DES");\n""";',
            'import static\nother.Fields.javax;\njavax.crypto.Cipher.getInstance("DES");',
        ):
            with self.subTest(body=body):
                self._assert_outcome(self._scan(body), CIPHER, CheckOutcome.UNKNOWN)
        shadowed = 'import javax.crypto.Cipher;\nclass Screen { void use(Factory Cipher) { Cipher.getInstance("DES"); } }'
        self._assert_outcome(self._scan(shadowed), CIPHER, CheckOutcome.UNKNOWN)
        self._assert_outcome(self._scan('import other.javax;\njavax.crypto.Cipher.getInstance("DES");'),
                             CIPHER, CheckOutcome.UNKNOWN)

    def test_kotlin_direct_and_multiline_calls(self):
        positive = 'import javax.crypto.Cipher\nfun run() { val label = "$name"\n Cipher.getInstance(\n"DES"\n) }'
        self._assert_outcome(self._scan(positive, suffix="kt"), CIPHER, CheckOutcome.FAIL, source_type="kotlin")
        inert = 'import javax.crypto.Cipher\nfun run() { val label = """Cipher.getInstance("DES")""" }'
        self._assert_outcome(self._scan(inert, suffix="kt"), CIPHER, CheckOutcome.UNKNOWN)
        shadowed = 'import javax.crypto.Cipher\nfun run(factory: Factory) { val `Cipher` = factory; Cipher.getInstance("DES") }'
        self._assert_outcome(self._scan(shadowed, suffix="kt"), CIPHER, CheckOutcome.UNKNOWN)

    def test_jvm_budget_leaves_the_negative_unproven(self):
        with patch.object(api_operands, "_MAX_JVM_TOKENS", 4):
            check = self._assert_outcome(self._scan('javax.crypto.Cipher.getInstance("DES");'),
                                         CIPHER, CheckOutcome.UNKNOWN)
        self.assertEqual(check.reason_code, "semantic-negative-not-provable")

    def test_source_boundaries_and_invalid_encoding_cannot_manufacture_operands(self):
        for source in (
            'int i = 0; // diagnostic\u2028javax.crypto.Cipher.getInstance("DES");',
            b'javax.crypto.Ci\xffpher.getInstance("DES");',
        ):
            self._assert_outcome(self._scan(source), CIPHER, CheckOutcome.UNKNOWN)
        call = self._invoke("javax/net/ssl/SSLContext")
        body = self._smali(f'# debug\u2028const-string v0, "TLSv1"\n{call}')
        self._assert_outcome(self._scan(body, suffix="smali"), TLS, CheckOutcome.UNKNOWN)

    def test_smali_cipher_exact_first_register(self):
        owner = "javax/crypto/Cipher"
        for name, expected in (("AES/GCM/NoPadding", CheckOutcome.UNKNOWN),
                               ("AES/CBC/PKCS5Padding", CheckOutcome.UNKNOWN),
                               ("DESede/CBC/PKCS5Padding", CheckOutcome.FAIL)):
            with self.subTest(name=name):
                body = f'const-string/jumbo v0, "{name}"\n.line 12\n{self._invoke(owner)}'
                self._assert_outcome(self._scan(self._smali(body), suffix="smali"), CIPHER, expected,
                                     source_type="smali" if expected is CheckOutcome.FAIL else None)

    def test_java_modern_and_obsolete_tls(self):
        for protocol, expected in (("TLSv1.2", CheckOutcome.UNKNOWN), ("TLSv1.3", CheckOutcome.UNKNOWN),
                                   ("TLSv1.10", CheckOutcome.UNKNOWN), ("SSL", CheckOutcome.UNKNOWN),
                                   ("SSLv3", CheckOutcome.FAIL),
                                   ("TLSv1", CheckOutcome.FAIL), ("TLSv1.1", CheckOutcome.FAIL)):
            with self.subTest(protocol=protocol):
                source = f'import javax.net.ssl.SSLContext;\nclass Screen {{ void use() {{ SSLContext.getInstance("{protocol}", p); }} }}'
                self._assert_outcome(self._scan(source), TLS, expected,
                                     source_type="java" if expected is CheckOutcome.FAIL else None)
        for example in ('// javax.net.ssl.SSLContext.getInstance("TLSv1");',
                        'javax.net.ssl.SSLContext.getInstance(protocol);',
                        '''String help = "SSLContext.getInstance('TLSv1')";'''):
            self._assert_outcome(self._scan(example), TLS, CheckOutcome.UNKNOWN)

    def test_java_okhttp_requires_attributable_builder_and_enum(self):
        valid = ('import okhttp3.ConnectionSpec;\nimport okhttp3.TlsVersion;\n'
                 'class Screen { void use() { new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)'
                 '.tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_1); } }')
        self._assert_outcome(self._scan(valid), TLS, CheckOutcome.FAIL, source_type="java")
        for invalid in (
            'config.tlsVersions(TlsVersion.TLS_1_1);', valid.replace('TLS_1_1', 'TLS_1_10'),
            valid.replace('import okhttp3.TlsVersion;', 'import other.TlsVersion;'),
            'String value = "tlsVersions(TlsVersion.TLS_1_1)";',
        ):
            with self.subTest(invalid=invalid):
                self._assert_outcome(self._scan(invalid), TLS, CheckOutcome.UNKNOWN)

    def test_smali_tls_uses_exact_literal_and_call_signature(self):
        owner = "javax/net/ssl/SSLContext"
        for protocol, expected in (("TLSv1.2", CheckOutcome.UNKNOWN), ("TLSv1.3", CheckOutcome.UNKNOWN),
                                   ("TLSv1.1", CheckOutcome.FAIL)):
            with self.subTest(protocol=protocol):
                body = f'const-string v0, "{protocol}"\n{self._invoke(owner, "v0, v1", provider=True)}'
                self._assert_outcome(self._scan(self._smali(body), suffix="smali"), TLS, expected,
                                     source_type="smali" if expected is CheckOutcome.FAIL else None)
        call = self._invoke(owner, "v0 .. v1", provider=True).replace("invoke-static", "invoke-static/range")
        call = call.replace("Ljava/lang/String;Ljava/lang/String;", "Ljava/lang/String;Ljava/security/Provider;")
        body = self._smali(f'const-string v0, "TLSv1.1"\n{call}')
        self._assert_outcome(self._scan(body, suffix="smali"), TLS, CheckOutcome.FAIL, source_type="smali")
        malformed = body.replace("v0 .. v1", "v0 .. v2")
        self._assert_outcome(self._scan(malformed, suffix="smali"), TLS, CheckOutcome.UNKNOWN)

    def test_smali_label_wrong_register_method_boundary_and_comments(self):
        invoke = self._invoke("javax/net/ssl/SSLContext")
        for body in (
            invoke + ' # TLSv1.3', invoke + ' # TLSv1.1',
            f'const-string v1, "TLSv1"\n{invoke}', f'const-string v0, "TLSv1"\n:join\n{invoke}',
            f'const-string v0, "TLSv1"\nmove-object v0, v1\n{invoke}',
            f'const-string v0, "TLSv1"\n.end method\n.method other()V\n{invoke}',
            f'const-string v0, "TLSv1"\n{invoke.replace("invoke-static", "invoke-virtual")}',
            f'const-string v0, "TLSv1"\n{invoke.replace("(Ljava/lang/String;)", "(Ljava/lang/Object;)")}',
            f'const-string v0, "TLSv1"\n{invoke.replace("v0", "v0, v1")}',
        ):
            with self.subTest(body=body):
                self._assert_outcome(self._scan(self._smali(body), suffix="smali"), TLS, CheckOutcome.UNKNOWN)

    @staticmethod
    def _firebase_json(package="com.acme.android"):
        return {
            "project_info": {"project_number": "1234567890", "project_id": "ramo-fixture"},
            "client": [{
                "client_info": {
                    "mobilesdk_app_id": "1:1234567890:android:73a60c4b5fa8b49c",
                    "android_client_info": {"package_name": package},
                },
                "api_key": [{"current_key": GOOGLE_KEY}],
            }],
        }

    def _assert_masked_google_candidate(self, result):
        self._assert_outcome(result, SECRETS, CheckOutcome.REVIEW)
        report, path, txt, console = result
        public = report_to_dict(report)
        finding = next(item for item in public["findings"] if item["rule_id"] == SECRETS)
        self.assertEqual((finding["status"], finding["severity"], finding["confidence"]), ("Observed", "Low", "Medium"))
        for output in (str(public), txt, console, build_html_report(report, []), build_evidence_viewer_html(report, str(path))):
            self.assertFalse(GOOGLE_KEY in output, "raw Google API key leaked")
            self.assertIn("redacted:api-key", output)

    def test_google_key_with_attributable_unknown_context_is_review_only(self):
        for suffix, fixture in (("java", f'String apiKey = "{GOOGLE_KEY}";'),
                                ("json", json.dumps({"api_key": GOOGLE_KEY})),
                                ("xml", f'<resources><string name="google_api_key">{GOOGLE_KEY}</string></resources>')):
            with self.subTest(suffix=suffix):
                self._assert_masked_google_candidate(self._scan(fixture, suffix=suffix))

    def test_google_key_without_attributable_use_remains_masked(self):
        for suffix, fixture in (("java", f'String label = "{GOOGLE_KEY}";'), ("so", GOOGLE_KEY)):
            with self.subTest(suffix=suffix):
                result = self._scan(fixture, suffix=suffix)
                self._assert_outcome(result, SECRETS, CheckOutcome.UNKNOWN)
                if suffix == "java":
                    self.assertNotIn(GOOGLE_KEY, build_evidence_viewer_html(result[0], str(result[1])))

    def test_google_key_cannot_confirm_a_credential_signature_inside_its_value(self):
        overlapping = "AIza" + "z" * (34 - len(GITHUB_TOKEN)) + "-" + GITHUB_TOKEN
        source = f'String apiKey = "{overlapping}";'
        result = self._scan(source)
        self._assert_outcome(result, SECRETS, CheckOutcome.REVIEW)
        self.assertNotIn(overlapping, build_evidence_viewer_html(result[0], str(result[1])))
        self._assert_outcome(self._scan(overlapping, suffix="so"), SECRETS, CheckOutcome.UNKNOWN)
        self._assert_outcome(self._scan(overlapping + " " + GITHUB_TOKEN, suffix="so"), SECRETS, CheckOutcome.FAIL)

    def test_verified_firebase_configuration_is_excluded_and_masked(self):
        resource = (
            '<resources>\n<string name="google_app_id" translatable="false">1:1234567890:android:73a60c4b5fa8b49c</string>\n'
            f'<string translatable="false" name="google_api_key">{GOOGLE_KEY}</string>\n'
            f'<string name="google_crash_reporting_api_key">{GOOGLE_KEY}</string>\n</resources>'
        )
        for suffix, filename, raw in (("json", "google-services.json", json.dumps(self._firebase_json(), indent=2)),
                                      ("xml", "values.xml", resource)):
            result = self._scan(raw, suffix=suffix, filename=filename)
            self._assert_outcome(result, SECRETS, CheckOutcome.UNKNOWN)
            view = build_evidence_viewer_html(result[0], str(result[1]))
            self.assertNotIn(GOOGLE_KEY, view)
            self.assertIn("redacted:api-key", view)

    def test_firebase_name_partial_structure_and_reused_value_do_not_exempt(self):
        shape = self._firebase_json()
        repeated = dict(shape, other={"api_key": GOOGLE_KEY})
        malformed = json.dumps(shape).replace('"project_id":', '"project_number": "222", "project_id":')
        encoded = json.dumps(repeated).replace(f'"current_key": "{GOOGLE_KEY}', f'"current_key": "\\u0041{GOOGLE_KEY[1:]}')
        for filename, raw in (
            ("google-services.json", json.dumps({"current_key": GOOGLE_KEY})),
            ("google-services.json", json.dumps(self._firebase_json("com.another.android"))),
            ("settings.json", json.dumps(shape)),
            ("google-services.json", json.dumps(repeated, indent=2)),
            ("google-services.json", malformed),
            ("google-services.json", encoded),
        ):
            self._assert_masked_google_candidate(self._scan(raw, suffix="json", filename=filename))

    def test_structural_metadata_survives_and_evidence_is_still_redacted(self):
        source = f'privateKey.value = "{GENERIC_VALUE}";\npassword = "UNKNOWN";'
        result = self._scan(source, source_states={"apktool_tree": SourceState.MISSING})
        report, path, txt, console = result
        payload = report_to_dict(report)
        method = "V4-WEBVIEW-SAVE-PASSWORD"
        check = next(row for row in payload["check_results"] if row["rule_id"] == method)
        self.assertEqual((check["outcome"], check["confidence"]), ("UNKNOWN", "Medium"))
        self.assertEqual(len(payload["check_results"]), 43)
        finding = next(row for row in payload["findings"] if row["rule_id"] == SECRETS)
        self.assertEqual((finding["severity"], finding["confidence"], finding["status"]), ("Low", "Medium", "Observed"))
        state = next(row for row in payload["source_results"] if row["source_id"] == "apktool_tree")
        self.assertEqual(state["state"], "MISSING")
        for output in (console, txt):
            self.assertIn(f"{method}: UNKNOWN | Confidence: Medium", output)
            self.assertIn("apktool_tree: MISSING", output)
            self.assertIn("Severity: Low | Confidence: Medium | Status: Observed", output)
        html = build_html_report(report, [])
        self.assertIn(f"<code>{method}</code>", html)
        self.assertIn("'badge info'>UNKNOWN</span>", html)
        self.assertIn("MISSING", html)
        viewer = build_evidence_viewer_html(report, str(path))
        self.assertIn("id='L1'", viewer)
        self.assertIn("id='L2'", viewer)
        self.assertIn("redacted:password", viewer)
        for output in (str(payload), html, txt, console, viewer):
            self.assertFalse(GENERIC_VALUE in output, "compound credential value leaked")

    def test_sensitive_tokens_still_report_and_are_masked_on_all_public_surfaces(self):
        for material in (GITHUB_TOKEN, OAUTH_SECRET, STRIPE_SECRET):
            with self.subTest(family=material.split("_")[0][:8]):
                fixture = f'class Screen {{ String config = "{GOOGLE_KEY}"; String material = "{material}"; }}'
                result = self._scan(fixture)
                self._assert_outcome(result, SECRETS, CheckOutcome.FAIL, source_type="java")
                report, path, txt, printed = result
                payload = report_to_dict(report)
                rows = (json.dumps(payload), txt, printed, build_html_report(report, []),
                        build_evidence_viewer_html(report, str(path)))
                for row in rows:
                    self.assertFalse(material in row or GOOGLE_KEY in row, "raw credential or client key leaked")
                finding = next(item for item in payload["findings"] if item["rule_id"] == SECRETS)
                self.assertEqual((finding["status"], finding["confidence"]), ("Confirmed", "High"))
                self.assertIn("redacted:", finding["evidences"][0]["snippet"])
                self.assertEqual(finding["standards"]["MASWE"], ["MASWE-0004"])
                self.assertEqual(path.read_text(encoding="utf-8"), fixture)

    def test_identifier_and_generic_assignment_are_scoped_review(self):
        for suffix, source, material in (("so", AWS_ID, AWS_ID),
                                         ("java", f'String privateKey = "{GENERIC_VALUE}";', GENERIC_VALUE),
                                         ("java", f'privateKey.value = "{GENERIC_VALUE}";', GENERIC_VALUE),
                                         ("java", f'String privateKey$delegate = "{GENERIC_VALUE}";', GENERIC_VALUE)):
            with self.subTest(suffix=suffix, case=self.case):
                result = self._scan(source, suffix=suffix)
                self._assert_outcome(result, SECRETS, CheckOutcome.REVIEW)
                report, path, txt, printed = result
                public = report_to_dict(report)
                item = next(row for row in public["findings"] if row["rule_id"] == SECRETS)
                self.assertEqual((item["status"], item["severity"], item["confidence"]), ("Observed", "Low", "Medium"))
                for surface in (str(public), txt, printed, build_html_report(report, []),
                                build_evidence_viewer_html(report, str(path))):
                    self.assertFalse(material in surface, "raw identifier or generic credential leaked")

    def test_suppressed_strong_credential_cannot_promote_accepted_generic_value(self):
        report = self._scan("")[0]
        ctx = AnalysisContext(report, DecompiledLayout(), Output(enable_color=False))
        strong = Evidence("src/test/Fixture.java", 1, GITHUB_TOKEN, "java")
        generic = Evidence("src/acme/production/Screen.java", 2, f"clientSecret={GENERIC_VALUE}", "java")
        with redirect_stdout(io.StringIO()):
            item = ctx.add_finding(
                rule_id=SECRETS, category="V2", title="Secret fixture", description="Fixture.",
                severity="High", confidence="High", status="Risky", recommendation="Review.",
                references=[], evidences=[strong, generic], evidences_by_group={"secret_value": [strong, generic]},
            )
        self.assertEqual((item.status, item.severity, item.confidence), ("Observed", "Low", "Medium"))
        self.assertEqual(item.evidences, [generic])

    def test_partial_and_missing_sources_are_not_pass_and_keep_verified_positive(self):
        states = {"jadx_source": SourceState.PARTIAL, "apktool_tree": SourceState.MISSING}
        source = 'javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");\njavax.net.ssl.SSLContext.getInstance("TLSv1");'
        result = self._scan(source, source_states=states)
        for rule in (CIPHER, SECRETS):
            row = self._assert_outcome(result, rule, CheckOutcome.UNKNOWN)
            self.assertEqual(row.reason_code, "required-source-incomplete")
        row = self._assert_outcome(result, TLS, CheckOutcome.FAIL, source_type="java")
        self.assertEqual(row.available_sources, ())
        self.assertIn("Required source apktool_tree is MISSING.", row.coverage_notes)


if __name__ == "__main__":
    unittest.main()
