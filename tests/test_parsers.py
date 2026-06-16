import unittest
import tempfile
from pathlib import Path
from ramo.models import ManifestModel, DecompiledLayout, NetworkSecurityModel
from ramo.parsers.manifest import parse_manifest
from ramo.parsers.network_security import parse_network_security

class TestParsers(unittest.TestCase):

    def parse_manifest_xml(self, xml_content: str) -> ManifestModel:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            xml_file = d / "AndroidManifest.xml"
            xml_file.write_text(xml_content, encoding="utf-8")
            return parse_manifest(xml_file)

    def parse_nsc_xml(self, xml_content: str, manifest_ref="nsc") -> NetworkSecurityModel:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            res_xml = d / "res" / "xml"
            res_xml.mkdir(parents=True)
            xml_file = res_xml / f"{manifest_ref}.xml"
            xml_file.write_text(xml_content, encoding="utf-8")

            layout = DecompiledLayout(apktool_dir=str(d))
            manifest = ManifestModel(network_security_config=manifest_ref)
            return parse_network_security(layout, manifest)

    # --- Manifest parser tests ---

    def test_manifest_basic_metadata(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.app"
            android:versionName="1.0"
            android:versionCode="1"
            android:compileSdkVersion="30">
            <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30" />
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        self.assertEqual(model.package, "com.example.app")
        self.assertEqual(model.version_name, "1.0")
        self.assertEqual(model.version_code, "1")
        self.assertEqual(model.compile_sdk, "30")
        self.assertEqual(model.min_sdk, "21")
        self.assertEqual(model.target_sdk, "30")

    def test_manifest_application_flags(self):
        xml_true = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application android:allowBackup="true" android:debuggable="true" android:testOnly="true" android:usesCleartextTraffic="true" />
        </manifest>
        """
        xml_false = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application android:allowBackup="false" android:debuggable="false" android:testOnly="false" android:usesCleartextTraffic="false" />
        </manifest>
        """
        model_true = self.parse_manifest_xml(xml_true)
        self.assertTrue(model_true.allow_backup)
        self.assertTrue(model_true.debuggable)
        self.assertTrue(model_true.test_only)
        self.assertTrue(model_true.uses_cleartext_traffic)

        model_false = self.parse_manifest_xml(xml_false)
        self.assertFalse(model_false.allow_backup)
        self.assertFalse(model_false.debuggable)
        self.assertFalse(model_false.test_only)
        self.assertFalse(model_false.uses_cleartext_traffic)

    def test_manifest_permissions(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <uses-permission android:name="android.permission.INTERNET" />
            <uses-permission android:name="android.permission.CAMERA" />
            <uses-permission android:name="android.permission.INTERNET" />
            <permission android:name="com.test.CUSTOM" />
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        self.assertEqual(model.permissions, ["android.permission.CAMERA", "android.permission.INTERNET", "com.test.CUSTOM"])

    def test_manifest_components(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application>
                <activity android:name=".MainActivity" android:exported="true" android:permission="p1">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <category android:name="android.intent.category.LAUNCHER" />
                    </intent-filter>
                </activity>
                <service android:name=".MyService">
                    <intent-filter>
                        <action android:name="com.test.SERVICE" />
                        <category android:name="android.intent.category.BROWSABLE" />
                        <data android:scheme="http" android:host="example.com" />
                    </intent-filter>
                </service>
                <receiver android:name=".MyReceiver" android:exported="false" />
                <provider android:name=".MyProvider" />
            </application>
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        self.assertEqual(len(model.components), 4)

        act = model.components[0]
        self.assertEqual(act.kind, "activity")
        self.assertEqual(act.name, ".MainActivity")
        self.assertEqual(act.exported, True)
        self.assertEqual(act.effective_exported, True)
        self.assertEqual(act.permission, "p1")
        self.assertEqual(act.intent_filters, 1)
        self.assertEqual(act.actions, ["android.intent.action.MAIN"])
        self.assertEqual(act.categories, ["android.intent.category.LAUNCHER"])
        self.assertTrue(act.is_launcher)
        self.assertFalse(act.browsable)

        svc = model.components[1]
        self.assertEqual(svc.kind, "service")
        self.assertTrue(svc.browsable)
        self.assertEqual(svc.schemes, ["http"])
        self.assertEqual(svc.authorities, ["example.com"])

        rec = model.components[2]
        self.assertEqual(rec.kind, "receiver")
        self.assertEqual(rec.exported, False)

        prov = model.components[3]
        self.assertEqual(prov.kind, "provider")

    def test_manifest_effective_exported(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <uses-sdk android:targetSdkVersion="16" />
            <application>
                <activity android:name=".ExplicitTrue" android:exported="true" />
                <activity android:name=".ExplicitFalse" android:exported="false" />
                <activity android:name=".NoExpWithFilters">
                    <intent-filter><action android:name="a" /></intent-filter>
                </activity>
                <activity android:name=".NoExpNoFilters" />

                <provider android:name=".ProvSdk16NoFilters" />
            </application>
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        comps = {c.name: c for c in model.components}
        self.assertTrue(comps[".ExplicitTrue"].effective_exported)
        self.assertFalse(comps[".ExplicitFalse"].effective_exported)
        self.assertTrue(comps[".NoExpWithFilters"].effective_exported)
        self.assertFalse(comps[".NoExpNoFilters"].effective_exported)
        self.assertIsNone(comps[".ProvSdk16NoFilters"].effective_exported)

        xml2 = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <uses-sdk android:targetSdkVersion="17" />
            <application>
                <provider android:name=".ProvSdk17" />
            </application>
        </manifest>
        """
        model2 = self.parse_manifest_xml(xml2)
        self.assertFalse(model2.components[0].effective_exported)

    def test_manifest_namespaces_and_component_names(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application>
                <activity android:name="com.test.Full" />
                <activity android:name=".Dot" />
                <activity android:name="Short" />
            </application>
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        names = [c.name for c in model.components]
        self.assertEqual(names, ["com.test.Full", ".Dot", "Short"])

    def test_manifest_missing_optional_attributes(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <manifest package="com.test">
            <application></application>
        </manifest>
        """
        model = self.parse_manifest_xml(xml)
        self.assertIsNone(model.allow_backup)
        self.assertIsNone(model.debuggable)
        self.assertIsNone(model.test_only)
        self.assertIsNone(model.uses_cleartext_traffic)
        self.assertEqual(model.network_security_config, "")
        self.assertEqual(len(model.components), 0)

    def test_manifest_network_security_config_reference_normalization(self):
        xml1 = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application android:networkSecurityConfig="@xml/network_security_config" />
        </manifest>
        """
        xml2 = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test">
            <application android:networkSecurityConfig="custom_config" />
        </manifest>
        """
        with self.subTest("normalized_reference"):
            model1 = self.parse_manifest_xml(xml1)
            self.assertEqual(model1.network_security_config, "network_security_config")

        with self.subTest("plain_value"):
            model2 = self.parse_manifest_xml(xml2)
            self.assertEqual(model2.network_security_config, "custom_config")

    def test_manifest_malformed_xml(self):
        xml = "not xml"
        model = self.parse_manifest_xml(xml)
        self.assertTrue(model.parse_error.startswith("failed to parse XML"))

    # --- Network Security Config parser tests ---

    def test_network_security_base_user_trust_is_app_wide(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config>
                <trust-anchors>
                    <certificates src="user" />
                </trust-anchors>
            </base-config>
            <domain-config>
                <domain>example.com</domain>
            </domain-config>
        </network-security-config>
        """
        model = self.parse_nsc_xml(xml)
        self.assertTrue(model.base_trusts_user_certificates)
        self.assertTrue(model.trusts_user_certificates)
        self.assertEqual(model.user_certificate_domains, [])
        self.assertEqual(model.trust_anchors, ["user"])

        item = model.domain_configs[0]
        self.assertEqual(item["domains"], ["example.com"])
        self.assertEqual(item["trust_anchors"], [])
        self.assertFalse(item["trusts_user_certificates"])

    def test_network_security_missing_configuration(self):
        layout = DecompiledLayout()
        manifest = ManifestModel(network_security_config="")
        model = parse_network_security(layout, manifest)
        self.assertFalse(model.referenced_in_manifest)
        self.assertEqual(model.path, "")
        self.assertFalse(model.exists)

        manifest.network_security_config = "network_security_config"
        model2 = parse_network_security(layout, manifest)
        self.assertTrue(model2.referenced_in_manifest)
        self.assertEqual(model2.path, "@xml/network_security_config")
        self.assertFalse(model2.exists)

    def test_network_security_base_config_cleartext(self):
        xml_true = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config cleartextTrafficPermitted="true" />
        </network-security-config>
        """
        xml_false = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config cleartextTrafficPermitted="false" />
        </network-security-config>
        """
        model_true = self.parse_nsc_xml(xml_true)
        self.assertTrue(model_true.base_cleartext_permitted)
        self.assertTrue(model_true.cleartext_permitted)

        model_false = self.parse_nsc_xml(xml_false)
        self.assertFalse(model_false.base_cleartext_permitted)
        self.assertFalse(model_false.cleartext_permitted)

    def test_network_security_domain_config_cleartext(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <domain-config cleartextTrafficPermitted="true">
                <domain includeSubdomains="true">example.com</domain>
                <domain>test.com</domain>
            </domain-config>
            <domain-config cleartextTrafficPermitted="false">
                <domain>secure.com</domain>
            </domain-config>
        </network-security-config>
        """
        model = self.parse_nsc_xml(xml)
        self.assertEqual(len(model.domain_configs), 2)
        self.assertEqual(model.domain_configs[0]["domains"], ["example.com", "test.com"])
        self.assertEqual(model.domain_configs[0]["cleartext_permitted"], True)
        self.assertEqual(model.cleartext_domains, ["example.com", "test.com"])

    def test_network_security_trust_anchors(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <base-config>
                <trust-anchors>
                    <certificates src="system" />
                </trust-anchors>
            </base-config>
            <domain-config>
                <domain>custom.com</domain>
                <trust-anchors>
                    <certificates src="user" />
                    <certificates src="@raw/custom_cert" />
                </trust-anchors>
            </domain-config>
        </network-security-config>
        """
        model = self.parse_nsc_xml(xml)
        self.assertFalse(model.base_trusts_user_certificates)
        self.assertFalse(model.trusts_user_certificates)
        self.assertEqual(model.trust_anchors, ["@raw/custom_cert", "system", "user"])
        self.assertEqual(model.user_certificate_domains, ["custom.com"])

    def test_network_security_pin_configuration(self):
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
            <domain-config>
                <domain>example.com</domain>
                <pin-set expiration="2024-01-01">
                    <pin digest="SHA-256">abcd</pin>
                    <pin digest="SHA-256">efgh</pin>
                </pin-set>
            </domain-config>
        </network-security-config>
        """
        model = self.parse_nsc_xml(xml)
        self.assertTrue(model.pins_present)
        self.assertEqual(model.pin_count, 2)

    def test_network_security_malformed_xml(self):
        xml = "not xml"
        model = self.parse_nsc_xml(xml)
        self.assertTrue(model.parse_error.startswith("failed to parse XML"))
