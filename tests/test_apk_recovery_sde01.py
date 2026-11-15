"""Independent source recovery and existing-rule integration for colliding APKs."""

import json
import struct
import zipfile
from html import escape
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ramo import scanner
from ramo.core.check_results import check_execution_line
from ramo.core.ingestion import ApkPreflightError
from ramo.core.dex_integrity import DexError
from ramo.core import apk_recovery
from ramo.models import CheckOutcome, CheckResult
from ramo.parsers.android_resources import AndroidResourceError, decode_xml, resolve_xml_id
from ramo.rules.registry import RULE_REGISTRY
from ramo.tests import test_case_sensitive_resources as rc, test_native_authoritative_6b6b as fixtures
from ramo.tests.test_dex_1 import _dex


_ANDROID = "http://schemas.android.com/apk/res/android"
_RESOURCE_ID = 0x7F010000
_NONE = 0xFFFFFFFF
_COLLISION = (
    ("res/raw/Payload.xml", b"<key>AKIA5R4Q8E2V6Y3T9U7I</key>"),
    ("res/raw/payload.xml", b"<key>AKIA9U7I5R4Q8E2V6Y3T</key>"),
)
_NATIVE_SECRET = b"AKIA3PL9K5M8F2C6T4WD"
_ASSET_SECRET = b"AKIA6Y3T9U7I5R4Q8E2V"


def _chunk(kind, header=b"", data=b""):
    data += bytes(-len(data) % 4)
    return struct.pack("<HHI", kind, 8 + len(header), 8 + len(header) + len(data)) + header + data


def _pool(names, *, utf8=True):
    data = b""
    offsets = []
    for name in names:
        offsets.append(len(data))
        if utf8:
            encoded = name.encode("utf-8")
            data += bytes([len(name), len(encoded)]) + encoded + b"\0"
        else:
            data += struct.pack("<H", len(name)) + name.encode("utf-16-le") + b"\0\0"
    return _chunk(1, struct.pack("<5I", len(names), 0, 0x100 if utf8 else 0, 28 + 4 * len(names), 0),
                  b"".join(struct.pack("<I", offset) for offset in offsets) + data)


def _node(kind, payload):
    return _chunk(kind, struct.pack("<II", 1, _NONE), payload)


def _manifest(*, debuggable=True, id_mismatch=False, utf8=True):
    names = [
        "manifest", "package", "com.fixture.app", "android", _ANDROID, "application", "debuggable",
        "allowBackup", "networkSecurityConfig", "service", "exported", "name", ".ExposedService", "testOnly",
    ]
    resource_ids = {
        "debuggable": 0x0101000F if not id_mismatch else 0x01010010, "allowBackup": 0x01010280,
        "networkSecurityConfig": 0x01010527, "exported": 0x01010010, "name": 0x01010003,
        "testOnly": 0x01010272,
    }

    def start(tag, attributes=()):
        attrs = b"".join(struct.pack("<IIIHBBI", names.index(_ANDROID) if namespace else _NONE,
                                     names.index(name), _NONE, 8, 0, kind, value)
                         for namespace, name, kind, value in attributes)
        return _node(0x102, struct.pack("<II6H", _NONE, names.index(tag), 20, 20, len(attributes), 0, 0, 0) + attrs)

    def end(tag):
        return _node(0x103, struct.pack("<II", _NONE, names.index(tag)))

    namespace = struct.pack("<II", names.index("android"), names.index(_ANDROID))
    data = _pool(names, utf8=utf8) + _chunk(0x180, data=b"".join(
        struct.pack("<I", resource_ids.get(name, 0)) for name in names
    ))
    data += _node(0x100, namespace)
    data += start("manifest", ((False, "package", 3, 2),))
    data += start("application", ((True, "debuggable", 0x12, int(debuggable)), (True, "testOnly", 0x12, 0),
                                  (True, "allowBackup", 0x12, 1), (True, "networkSecurityConfig", 1, _RESOURCE_ID)))
    data += start("service", ((True, "exported", 0x12, 1), (True, "name", 3, 12))) + end("service")
    return _chunk(3, data=data + end("application") + end("manifest") + _node(0x101, namespace))


def _table(paths, *, compact=False, index_style=0, default=True):
    names, keys = _pool(["xml"]), _pool(["network_policy"])
    package_header = struct.pack("<I", 0x7F) + bytes(256) + struct.pack("<5I", 288, 0, 288 + len(names), 0, 0)
    variants = []
    for index in range(len(paths)):
        index_bytes = bytes(4)  # Entry zero at the start of the table for every supported index encoding.
        config = struct.pack("<II", 8, 0 if not index and default else index + 1)
        header = struct.pack("<BBHII", 1, index_style, 0, 1, 8 + 12 + len(config) + len(index_bytes)) + config
        value = (struct.pack("<HHI", 0, 0x308, index) if compact else
                 struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, 3, index))
        variants.append(_chunk(0x201, header, index_bytes + value))
    return _chunk(2, struct.pack("<I", 1), _pool(paths) + _chunk(0x200, package_header, names + keys + b"".join(variants)))


def _network_xml():
    def start(name, attrs=b""):
        return _node(0x102, struct.pack("<II6H", _NONE, name, 20, 20, int(bool(attrs)), 0, 0, 0) + attrs)

    def end(name):
        return _node(0x103, struct.pack("<II", _NONE, name))

    policy = struct.pack("<IIIHBBI", _NONE, 2, _NONE, 8, 0, 0x12, _NONE)
    nodes = start(0) + start(1, policy) + end(1) + end(0)
    return _chunk(3, data=_pool(["network-security-config", "base-config", "cleartextTrafficPermitted"]) + nodes)


class IndependentRecoveryTests(fixtures.NativeProductionFixture):
    def _apk(self, manifest, *members):
        apk = self.root / "synthetic.apk"
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("AndroidManifest.xml", manifest)
            for name, raw in (*_COLLISION, *members):
                archive.writestr(name, raw)
        return apk

    def _scan(self, apk):
        (ok, txt, html, report), terminal = rc.CaseResourceScannerTests.scan_with_blocked_tools(
            self, apk, tool_behavior=AssertionError("unsafe archive extractor invoked"),
        )
        self.assertTrue(ok)
        return json.loads(report.read_text(encoding="utf-8")), txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), terminal

    def test_binary_manifest_and_numeric_network_config_feed_existing_rules(self):
        nsc = _network_xml()
        apk = self._apk(_manifest(), ("res/x1.xml", nsc), ("resources.arsc", _table(["res/x1.xml"], compact=True)),
                        ("classes.dex", _dex()), ("assets/config.json", b'{"key":"' + _ASSET_SECRET + b'"}'),
                        (fixtures.LIB, fixtures.ELF + b"\0" + _NATIVE_SECRET + b"\0"))
        original = apk.read_bytes()
        report, txt, html, terminal = self._scan(apk)
        self.assertEqual(apk.read_bytes(), original)
        recovered = report["source_recovery"]
        self.assertEqual((recovered["collision_groups"], recovered["colliding_members"], recovered["dex_verified"]),
                         (1, 2, 1))
        self.assertTrue(recovered["manifest_recovered"] and recovered["network_config_recovered"])
        self.assertTrue(report["manifest"]["debuggable"] and report["manifest"]["allow_backup"])
        self.assertTrue(report["network_security"]["base_cleartext_permitted"])
        checks = {row["rule_id"]: row for row in report["check_results"]}
        self.assertEqual(set(checks), {rule.rule_id for rule in RULE_REGISTRY})
        for rule in ("V7-DEBUGGABLE", "V2-ALLOW-BACKUP", "V5-CLEARTEXT-TRAFFIC", "V6-EXPORTED-COMPONENTS-NO-PERMISSION"):
            self.assertIn(checks[rule]["outcome"], ("FAIL", "REVIEW"), rule)
        self.assertEqual(checks["V7-TEST-ONLY"]["outcome"], "PASS")
        for rule in ("V3-WEAK-CIPHER", "V2-PLAINTEXT-SHARED-PREFS-SENSITIVE", "V5-WEAK-TLS", "V6-WEBVIEW-DEBUGGING"):
            self.assertEqual(checks[rule]["outcome"], "UNKNOWN")
        finding = next(row for row in report["findings"] if row["rule_id"] == "V2-HARDCODED-SECRETS")
        self.assertEqual({row["apk_entry_ordinal"] for row in finding["evidences"]}, {6, 7})
        native = next(row for row in finding["evidences"] if row["source_type"] == "native")
        self.assertIsNone(native["line_no"])
        self.assertEqual(native["byte_offset"], len(fixtures.ELF) + 1)
        line = check_execution_line([CheckResult(row["rule_id"], CheckOutcome(row["outcome"]), row["confidence"],
                                                row["reason_code"]) for row in report["check_results"]])
        self.assertIn(line, txt)
        self.assertIn(escape(line), html)
        for hidden in (_NATIVE_SECRET.decode(), _ASSET_SECRET.decode(), str(self.workspace_parent), "Payload.xml"):
            self.assertNotIn(hidden, str(report) + txt + html + terminal)

    def test_ambiguous_network_mapping_does_not_treat_manifest_policy_as_effective(self):
        manifest = (f'<manifest xmlns:android="{_ANDROID}" package="com.fixture.app"><application '
                    'android:debuggable="false" android:usesCleartextTraffic="true" '
                    'android:networkSecurityConfig="@0x7f010000"/></manifest>').encode()
        nsc = b'<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>'
        apk = self._apk(manifest, ("resources.arsc", _table(["res/a.xml", "res/b.xml"])), ("res/a.xml", nsc))
        report, *_ = self._scan(apk)
        self.assertTrue(report["manifest"]["uses_cleartext_traffic"])
        self.assertFalse(report["source_recovery"]["network_config_recovered"])
        self.assertEqual(report["findings"], [])
        checks = {row["rule_id"]: row["outcome"] for row in report["check_results"]}
        self.assertEqual(checks["V5-CLEARTEXT-TRAFFIC"], "UNKNOWN")
        self.assertEqual(checks["V7-DEBUGGABLE"], "PASS")

    def test_corrupted_manifest_leaves_verified_resource_and_unavailable_checks(self):
        manifest = b'<manifest package="com.fixture.app"><application/></manifest>'
        apk = self._apk(manifest, ("assets/config.json", b'{"key":"' + _ASSET_SECRET + b'"}'))
        apk.write_bytes(apk.read_bytes().replace(b"com.fixture.app", b"com.fixture.bad", 1))
        report, *_ = self._scan(apk)
        self.assertFalse(report["source_recovery"]["manifest_recovered"])
        self.assertIn("recovery-manifest-unavailable", report["source_recovery"]["reason_codes"])
        self.assertEqual([row["rule_id"] for row in report["findings"]], ["V2-HARDCODED-SECRETS"])
        self.assertEqual(next(row for row in report["check_results"] if row["rule_id"] == "V7-DEBUGGABLE")["outcome"], "UNKNOWN")

    def test_malformed_archive_rejected_before_recovery(self):
        apk = self._apk(fixtures.MANIFEST, ("../outside", b"data"))
        with patch.object(scanner, "recover_independent_sources") as recover, self.assertRaises(ApkPreflightError):
            self._scan(apk)
        recover.assert_not_called()

    def test_failed_snapshot_recheck_withholds_all_provisional_members(self):
        apk = self._apk(_manifest(), ("assets/config.json", b'{"key":"' + _ASSET_SECRET + b'"}'))
        check = apk_recovery._MemberReader.verify_snapshot
        validations = 0

        def mutate(reader):
            nonlocal validations
            validations += 1
            if validations == 2:
                raise DexError("dex-snapshot-changed")
            check(reader)

        with patch.object(apk_recovery._MemberReader, "verify_snapshot", mutate):
            report, *_ = self._scan(apk)
        self.assertEqual(report["findings"], [])
        self.assertIn("recovery-archive-unavailable", report["source_recovery"]["reason_codes"])
        self.assertFalse(report["source_recovery"]["manifest_recovered"])

    def test_native_string_limit_is_reported_and_other_checks_still_run(self):
        apk = self._apk(fixtures.MANIFEST, (fixtures.LIB, fixtures.ELF + b"\0ascii\0" + _NATIVE_SECRET))
        with patch.object(apk_recovery, "_NATIVE_STRING_COUNT", 1):
            report, *_ = self._scan(apk)
        self.assertEqual(report["source_recovery"]["native_inputs_omitted"], 1)
        self.assertEqual(report["findings"], [])
        self.assertEqual(len(report["check_results"]), 43)

    def test_timing_starts_before_native_work(self):
        apk = self._apk(fixtures.MANIFEST)
        native = scanner.analyze_authoritative_native
        clock = Mock(side_effect=[100.0, 106.0])

        def observe(*args, **kwargs):
            self.assertEqual(clock.call_count, 1)
            return native(*args, **kwargs)

        with (patch.object(scanner, "time", SimpleNamespace(monotonic=clock)),
              patch.object(scanner, "analyze_authoritative_native", side_effect=observe)):
            report, txt, *_ = self._scan(apk)
        self.assertEqual(report["duration_seconds"], 6.0)
        self.assertIn("Total duration: 6.00 seconds", txt)

    def test_axml_and_arsc_reject_malformed_or_ambiguous_evidence(self):
        self.assertEqual(decode_xml(_manifest(utf8=False), expected_root="manifest").tag, "manifest")
        for raw in (_manifest(id_mismatch=True), _manifest()[:-4], b'<!DOCTYPE manifest><manifest/>',
                    b'<?xml version="1.0" encoding="iso-8859-1"?><manifest/>'):
            with self.subTest(raw_size=len(raw)), self.assertRaises(AndroidResourceError):
                decode_xml(raw, expected_root="manifest")
        for style in (0, 1, 2):
            self.assertEqual(resolve_xml_id(_table(["res/a.xml"], index_style=style), _RESOURCE_ID), "res/a.xml")
        for raw in (_table(["res/a.xml", "res/b.xml"]), _table(["res/a.xml"], default=False), _table(["res/a.xml"])[:-1]):
            with self.assertRaises(AndroidResourceError):
                resolve_xml_id(raw, _RESOURCE_ID)
