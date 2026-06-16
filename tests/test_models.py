import unittest
from ramo.models import (
    Evidence, Finding, ToolRun, Coverage, ManifestComponent, ManifestModel,
    NetworkSecurityModel, DecompiledLayout, ReportModel, RuleDecisionProfile, DecisionResult
)
from ramo.reporting.json_reporter import report_to_dict

class TestModels(unittest.TestCase):
    def test_finding_defaults_and_properties(self):
        f = Finding(
            rule_id="R1", category="CAT", title="T", description="D",
            severity="High", confidence="High", status="Open", source_type="java",
            recommendation="R", references=["ref1"]
        )
        self.assertEqual(f.evidences, [])
        self.assertEqual(f.tags, [])
        self.assertEqual(f.evidence_count_total, 0)
        self.assertEqual(f.truncated_evidence_count, 0)
        self.assertEqual(f.decision_reason, "")
        self.assertEqual(f.suppressed_count, 0)
        self.assertEqual(f.evidence_groups, {})

        ev1 = Evidence(path="a.txt", line_no=1, snippet="foo", source_type="java")
        ev2 = Evidence(path="a.txt", line_no=2, snippet="bar", source_type="java")
        ev3 = Evidence(path="b.txt", line_no=1, snippet="baz", source_type="java")
        f.evidences.extend([ev1, ev2, ev3])
        self.assertEqual(f.file_count, 2)

    def test_mutable_default_isolation(self):
        # Finding
        f1 = Finding(rule_id="R1", category="C", title="T", description="D", severity="High", confidence="High", status="Open", source_type="java", recommendation="R", references=[])
        f2 = Finding(rule_id="R2", category="C", title="T", description="D", severity="High", confidence="High", status="Open", source_type="java", recommendation="R", references=[])
        f1.evidences.append(Evidence(path="x", line_no=1, snippet="x", source_type="xml"))
        f1.tags.append("tag")
        f1.evidence_groups["grp"] = 1
        self.assertEqual(len(f2.evidences), 0)
        self.assertEqual(len(f2.tags), 0)
        self.assertEqual(len(f2.evidence_groups), 0)

        # ToolRun
        tr1 = ToolRun(name="t1", command=["cmd"], status="ok")
        tr2 = ToolRun(name="t2", command=["cmd"], status="ok")
        tr1.output_tail.append("log")
        self.assertEqual(len(tr2.output_tail), 0)

        # ManifestComponent
        mc1 = ManifestComponent(kind="activity", name="A1", exported=True, effective_exported=True, permission="", intent_filters=0)
        mc2 = ManifestComponent(kind="activity", name="A2", exported=True, effective_exported=True, permission="", intent_filters=0)
        mc1.schemes.append("http")
        mc1.actions.append("action1")
        mc1.categories.append("cat1")
        self.assertEqual(len(mc2.schemes), 0)
        self.assertEqual(len(mc2.actions), 0)
        self.assertEqual(len(mc2.categories), 0)

        # ManifestModel
        mm1 = ManifestModel()
        mm2 = ManifestModel()
        mm1.permissions.append("perm1")
        mm1.components.append(mc1)
        self.assertEqual(len(mm2.permissions), 0)
        self.assertEqual(len(mm2.components), 0)

        # NetworkSecurityModel
        nsm1 = NetworkSecurityModel()
        nsm2 = NetworkSecurityModel()
        nsm1.trust_anchors.append("anchor")
        nsm1.cleartext_domains.append("domain")
        nsm1.domain_configs.append({"k": "v"})
        self.assertEqual(len(nsm2.trust_anchors), 0)
        self.assertEqual(len(nsm2.cleartext_domains), 0)
        self.assertEqual(len(nsm2.domain_configs), 0)

        # DecompiledLayout
        dl1 = DecompiledLayout()
        dl2 = DecompiledLayout()
        dl1.java_files.append("A.java")
        self.assertEqual(len(dl2.java_files), 0)

        # ReportModel
        rm1 = ReportModel(tool_name="T", tool_tagline="L", tool_version="V", apk_path="P", apk_name="A", output_base="O", started_at="S")
        rm2 = ReportModel(tool_name="T", tool_tagline="L", tool_version="V", apk_path="P", apk_name="A", output_base="O", started_at="S")
        rm1.warnings.append("w")
        rm1.notes.append("n")
        rm1.findings.append(f1)
        rm1.coverage.java_files = 10
        self.assertEqual(len(rm2.warnings), 0)
        self.assertEqual(len(rm2.notes), 0)
        self.assertEqual(len(rm2.findings), 0)
        self.assertEqual(rm2.coverage.java_files, 0)

        # RuleDecisionProfile
        rdp1 = RuleDecisionProfile(rule_id="R1")
        rdp2 = RuleDecisionProfile(rule_id="R2")
        rdp1.group_weights["grp"] = 5
        self.assertEqual(len(rdp2.group_weights), 0)

        # DecisionResult
        dr1 = DecisionResult(should_emit=True, severity="H", confidence="H", status="S", reason="R", selected_evidences=[], suppressed_by=[], review_required=True)
        dr2 = DecisionResult(should_emit=True, severity="H", confidence="H", status="S", reason="R", selected_evidences=[], suppressed_by=[], review_required=True)
        dr1.evidence_groups["grp"] = 2
        self.assertEqual(len(dr2.evidence_groups), 0)

    def test_current_model_properties(self):
        # Evidence
        ev_with_line = Evidence(path="a.txt", line_no=10, snippet="foo", source_type="java")
        ev_no_line = Evidence(path="b.txt", line_no=None, snippet="bar", source_type="java")
        self.assertEqual(ev_with_line.grep_like(), "a.txt:10:foo")
        self.assertEqual(ev_no_line.grep_like(), "b.txt: bar")

        # ManifestComponent
        mc_prot_true1 = ManifestComponent(kind="activity", name="A", exported=True, effective_exported=True, permission="p1", intent_filters=0)
        mc_prot_true2 = ManifestComponent(kind="activity", name="B", exported=True, effective_exported=True, permission="", intent_filters=0, read_permission="r1")
        mc_prot_false = ManifestComponent(kind="activity", name="C", exported=True, effective_exported=True, permission="", intent_filters=0)
        self.assertTrue(mc_prot_true1.protection_declared)
        self.assertTrue(mc_prot_true2.protection_declared)
        self.assertFalse(mc_prot_false.protection_declared)

        mc_launcher = ManifestComponent(kind="activity", name="D", exported=True, effective_exported=True, permission="", intent_filters=1, actions=["android.intent.action.MAIN"], categories=["android.intent.category.LAUNCHER"])
        mc_not_launcher = ManifestComponent(kind="activity", name="E", exported=True, effective_exported=True, permission="", intent_filters=1, actions=["android.intent.action.MAIN"])
        self.assertTrue(mc_launcher.is_launcher)
        self.assertFalse(mc_not_launcher.is_launcher)

        # ManifestModel
        mc1 = ManifestComponent(kind="activity", name="A1", exported=True, effective_exported=True, permission="", intent_filters=0)
        mc2 = ManifestComponent(kind="service", name="S1", exported=False, effective_exported=False, permission="", intent_filters=0)
        mc3 = ManifestComponent(kind="activity", name="A2", exported=True, effective_exported=True, permission="", intent_filters=0)
        mm = ManifestModel(components=[mc1, mc2, mc3])
        counts = mm.exported_counts
        self.assertEqual(counts.get("activity"), 2)
        self.assertEqual(counts.get("service"), 0)
        self.assertEqual(counts.get("receiver"), 0)

    def test_strengthened_serialization_fixture(self):
        ev = Evidence(path="a.txt", line_no=1, snippet="foo", source_type="java", group="test_group")
        
        f = Finding(
            rule_id="RULE-1", category="Security", title="Test Finding", description="Desc",
            severity="High", confidence="High", status="Confirmed", source_type="xml",
            recommendation="Fix it", references=["url1", "url2"], evidences=[ev],
            tags=["tagA", "tagB"], evidence_count_total=5, truncated_evidence_count=2,
            decision_reason="Because reasons", suppressed_count=1, evidence_groups={"test_group": 1}
        )
        
        tr = ToolRun(name="jadx", command=["jadx"], status="ok", exit_code=0, duration_seconds=1.5, output_tail=["line1", "line2"], note="tool note")
        cov = Coverage(java_files=10)
        mc = ManifestComponent(kind="activity", name="Main", exported=True, effective_exported=True, permission="", intent_filters=1)
        mm = ManifestModel(package="com.example.app", components=[mc])
        nsm = NetworkSecurityModel(exists=True, cleartext_permitted=False)
        
        rm = ReportModel(
            tool_name="RAMO", tool_tagline="Test", tool_version="1.0",
            apk_path="/path", apk_name="app.apk", output_base="/out",
            started_at="2024-01-01T00:00:00Z", finished_at="2024-01-01T00:01:00Z",
            duration_seconds=60.0, apk_size_mb=12.5, md5="abcd1234abcd1234abcd1234abcd1234",
            sha256="efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678",
            partial_scan=True, warnings=["Warn1"], notes=["Note1"],
            tool_runs=[tr], coverage=cov, manifest=mm, network_security=nsm,
            findings=[f]
        )
        
        d = report_to_dict(rm)
        
        # Test ReportModel fields
        self.assertEqual(d["finished_at"], "2024-01-01T00:01:00Z")
        self.assertEqual(d["duration_seconds"], 60.0)
        self.assertEqual(d["apk_size_mb"], 12.5)
        self.assertEqual(d["md5"], "abcd1234abcd1234abcd1234abcd1234")
        self.assertEqual(d["sha256"], "efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678efgh5678")
        self.assertEqual(d["partial_scan"], True)
        self.assertEqual(d["warnings"], ["Warn1"])
        self.assertEqual(d["notes"], ["Note1"])
        
        # Test ToolRun fields
        self.assertEqual(d["tool_runs"][0]["output_tail"], ["line1", "line2"])
        self.assertEqual(d["tool_runs"][0]["note"], "tool note")
        
        # Test Finding fields
        finding_dict = d["findings"][0]
        self.assertEqual(finding_dict["rule_id"], "RULE-1")
        self.assertEqual(finding_dict["category"], "Security")
        self.assertEqual(finding_dict["source_type"], "xml")
        self.assertIsInstance(finding_dict["references"], list)
        self.assertEqual(finding_dict["references"], ["url1", "url2"])
        self.assertEqual(finding_dict["tags"], ["tagA", "tagB"])
        self.assertEqual(finding_dict["evidence_count_total"], 5)
        self.assertEqual(finding_dict["truncated_evidence_count"], 2)
        self.assertEqual(finding_dict["decision_reason"], "Because reasons")
        self.assertEqual(finding_dict["suppressed_count"], 1)
        self.assertEqual(finding_dict["evidence_groups"], {"test_group": 1})
        
        # Test Evidence fields
        self.assertEqual(finding_dict["evidences"][0]["group"], "test_group")
        
        # Test nested objects are dicts/lists
        self.assertIsInstance(d["coverage"], dict)
        self.assertIsInstance(d["manifest"], dict)
        self.assertIsInstance(d["manifest"]["components"], list)
        self.assertIsInstance(d["network_security"], dict)
