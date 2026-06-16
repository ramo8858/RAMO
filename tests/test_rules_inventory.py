import ast
import importlib
import unittest
from pathlib import Path
from unittest import mock


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
RULES_ROOT = PACKAGE_ROOT / "rules"
CORE_CONTEXT_PATH = PACKAGE_ROOT / "core" / "context.py"
ORCHESTRATION_PATH = PACKAGE_ROOT / "orchestration.py"

EXPECTED_RULE_MODULES = (
    "ramo.rules",
    "ramo.rules.detectors_crypto",
    "ramo.rules.detectors_network",
    "ramo.rules.detectors_platform",
    "ramo.rules.detectors_resilience",
    "ramo.rules.detectors_shared",
    "ramo.rules.detectors_storage",
    "ramo.rules.v2_storage",
    "ramo.rules.v3_crypto",
    "ramo.rules.v4_auth",
    "ramo.rules.v5_network",
    "ramo.rules.v6_platform",
    "ramo.rules.v7_code_quality",
    "ramo.rules.v8_resilience",
)

EXPECTED_FINDING_RULE_IDS = {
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

EXPECTED_NOTE_IDENTIFIERS = {
    "V7-WEAK-OBFUSCATION-HEURISTIC",
    "V8-ANTI-DEBUG",
    "V8-EMULATOR-DETECTION",
    "V8-INTEGRITY-CHECKS",
    "V8-ROOT-DETECTION",
    "V8-SAFETYNET-LEGACY",
}

EXPECTED_DYNAMIC_NOTE_FORMATS = {
    "ramo.core.context:[{rule_id}]",
    "ramo.rules.v8_resilience:[{rule_id}]",
}

EXPECTED_RUNNER_ORDER = (
    "run_v2_storage_rules",
    "run_v3_crypto_rules",
    "run_v4_auth_rules",
    "run_v5_network_rules",
    "run_v6_platform_rules",
    "run_v7_code_quality_rules",
    "run_v8_resilience_rules",
)


def _python_rule_paths():
    return sorted(RULES_ROOT.glob("*.py"))


def _module_name(path):
    relative = path.relative_to(PACKAGE_ROOT).with_suffix("")
    parts = list(relative.parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return "ramo"
    return "ramo." + ".".join(parts)


def _parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _call_name(node):
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _looks_like_rule_identifier(value):
    return len(value) > 3 and value[0] == "V" and value[1].isdigit() and value[2] == "-"


def _bracketed_rule_identifier(value):
    if not value.startswith("["):
        return None
    closing = value.find("]")
    if closing == -1:
        return None
    candidate = value[1:closing]
    if _looks_like_rule_identifier(candidate):
        return candidate
    return None


def _dynamic_bracket_format(expr):
    if not isinstance(expr, ast.JoinedStr) or len(expr.values) < 3:
        return None
    first, second, third = expr.values[0], expr.values[1], expr.values[2]
    if not (
        isinstance(first, ast.Constant)
        and first.value == "["
        and isinstance(second, ast.FormattedValue)
        and isinstance(third, ast.Constant)
        and isinstance(third.value, str)
        and third.value.startswith("]")
    ):
        return None
    if isinstance(second.value, ast.Name):
        return "[{" + second.value.id + "}]"
    return "[{dynamic}]"


def _note_ids_from_expr(expr):
    found = set()
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        note_id = _bracketed_rule_identifier(expr.value)
        if note_id:
            found.add(note_id)
    elif isinstance(expr, ast.JoinedStr):
        for value in expr.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                note_id = _bracketed_rule_identifier(value.value)
                if note_id:
                    found.add(note_id)
    return found


def _function_assignments(function):
    assignments = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            assignments[node.target.id] = node.value
    return assignments


def _functions_containing_add_note(tree):
    names = set()
    for function in ast.walk(tree):
        if isinstance(function, ast.FunctionDef):
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and _call_name(node) == "add_note":
                    names.add(function.name)
                    break
    return names


def _extract_finding_owners():
    owners = {}
    dynamic = []
    for path in _python_rule_paths():
        module_name = _module_name(path)
        for node in ast.walk(_parse(path)):
            if not isinstance(node, ast.Call) or _call_name(node) != "add_finding":
                continue
            rule_keyword = None
            for keyword in node.keywords:
                if keyword.arg == "rule_id":
                    rule_keyword = keyword.value
                    break
            if isinstance(rule_keyword, ast.Constant) and isinstance(rule_keyword.value, str):
                owners.setdefault(rule_keyword.value, []).append(module_name)
            else:
                dynamic.append(module_name)
    return owners, dynamic


def _extract_note_inventory():
    note_ids = set()
    dynamic_formats = set()
    unresolved = []
    for path in [CORE_CONTEXT_PATH] + _python_rule_paths():
        module_name = _module_name(path)
        tree = _parse(path)
        helper_names = _functions_containing_add_note(tree)

        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef):
                continue
            assignments = _function_assignments(function)
            for node in ast.walk(function):
                if not isinstance(node, ast.Call):
                    continue

                call_name = _call_name(node)
                if call_name == "add_note" and node.args:
                    expr = node.args[0]
                    if isinstance(expr, ast.Name) and expr.id in assignments:
                        expr = assignments[expr.id]
                    found_note_ids = _note_ids_from_expr(expr)
                    note_ids.update(found_note_ids)
                    dynamic = _dynamic_bracket_format(expr)
                    if dynamic:
                        dynamic_formats.add(f"{module_name}:{dynamic}")
                    if not found_note_ids and dynamic is None:
                        unresolved.append(
                            {
                                "module": module_name,
                                "function": function.name,
                                "line": node.lineno,
                                "expression_type": type(expr).__name__,
                            }
                        )

                if call_name in helper_names and node.args:
                    first_arg = node.args[0]
                    if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                        if _looks_like_rule_identifier(first_arg.value):
                            note_ids.add(first_arg.value)
                        else:
                            unresolved.append(
                                {
                                    "module": module_name,
                                    "function": function.name,
                                    "line": node.lineno,
                                    "expression_type": type(first_arg).__name__,
                                }
                            )
                    else:
                        unresolved.append(
                            {
                                "module": module_name,
                                "function": function.name,
                                "line": node.lineno,
                                "expression_type": type(first_arg).__name__,
                            }
                        )

    return note_ids, dynamic_formats, unresolved


def _extract_runner_call_order():
    tree = _parse(ORCHESTRATION_PATH)
    for function in tree.body:
        if isinstance(function, ast.FunctionDef) and function.name == "analyze_layout":
            calls = []

            class RunnerCallVisitor(ast.NodeVisitor):
                def visit_Call(self, node):
                    name = _call_name(node)
                    if name.startswith("run_v") and name.endswith("_rules"):
                        calls.append(name)
                    self.generic_visit(node)

            visitor = RunnerCallVisitor()
            for statement in function.body:
                visitor.visit(statement)
            return tuple(calls)
    return ()


class TestRulesInventory(unittest.TestCase):
    def test_01_rules_package_python_modules_match_expected_inventory(self):
        discovered_modules = tuple(sorted(_module_name(path) for path in _python_rule_paths()))
        self.assertEqual(discovered_modules, EXPECTED_RULE_MODULES)

    def test_02_rule_module_reloads_do_not_trigger_external_work(self):
        with (
            mock.patch("subprocess.run") as subprocess_run,
            mock.patch("subprocess.Popen") as subprocess_popen,
            mock.patch("urllib.request.urlopen") as urlopen,
            mock.patch("socket.create_connection") as create_connection,
            mock.patch("pathlib.Path.write_text") as path_write_text,
            mock.patch("pathlib.Path.mkdir") as path_mkdir,
            mock.patch("ramo.core.commands.run_command") as run_command,
        ):
            def reset_external_work_mocks():
                subprocess_run.reset_mock()
                subprocess_popen.reset_mock()
                urlopen.reset_mock()
                create_connection.reset_mock()
                path_write_text.reset_mock()
                path_mkdir.reset_mock()
                run_command.reset_mock()

            def assert_no_external_work():
                subprocess_run.assert_not_called()
                subprocess_popen.assert_not_called()
                urlopen.assert_not_called()
                create_connection.assert_not_called()
                path_write_text.assert_not_called()
                path_mkdir.assert_not_called()
                run_command.assert_not_called()

            for module_name in EXPECTED_RULE_MODULES:
                with self.subTest(module=module_name):
                    reset_external_work_mocks()
                    module = importlib.import_module(module_name)
                    assert_no_external_work()

                    reset_external_work_mocks()
                    importlib.reload(module)
                    assert_no_external_work()

    def test_03_finding_rule_id_inventory_is_exact(self):
        owners, dynamic = _extract_finding_owners()
        self.assertEqual(set(owners), EXPECTED_FINDING_RULE_IDS)
        self.assertEqual(dynamic, [])

    def test_04_finding_rule_ids_have_single_production_owner(self):
        owners, _ = _extract_finding_owners()
        duplicates = {
            rule_id: modules
            for rule_id, modules in owners.items()
            if len(modules) != 1
        }
        self.assertEqual(duplicates, {})

    def test_05_note_identifier_inventory_and_dynamic_formats_are_exact(self):
        note_ids, dynamic_formats, unresolved = _extract_note_inventory()
        self.assertEqual(note_ids, EXPECTED_NOTE_IDENTIFIERS)
        self.assertEqual(dynamic_formats, EXPECTED_DYNAMIC_NOTE_FORMATS)
        self.assertEqual(unresolved, [])

    def test_06_static_finding_and_note_identifiers_are_disjoint(self):
        note_ids, _, _ = _extract_note_inventory()
        self.assertEqual(EXPECTED_FINDING_RULE_IDS & note_ids, set())

    def test_07_rule_runner_wiring_order_calls_each_runner_once(self):
        self.assertEqual(_extract_runner_call_order(), EXPECTED_RUNNER_ORDER)

        orchestration = importlib.import_module("ramo.orchestration")
        models = importlib.import_module("ramo.models")
        report = models.ReportModel(
            tool_name="RAMO",
            tool_tagline="Test",
            tool_version="test",
            apk_path="app.apk",
            apk_name="app.apk",
            output_base="out",
            started_at="2026-06-16T00:00:00Z",
        )
        layout = models.DecompiledLayout()
        out = mock.Mock()
        call_order = []

        def record(name):
            def _runner(ctx):
                call_order.append(name)
            return _runner

        with (
            mock.patch.object(orchestration, "parse_manifest") as parse_manifest,
            mock.patch.object(orchestration, "parse_network_security") as parse_network_security,
            mock.patch("subprocess.run") as subprocess_run,
            mock.patch("subprocess.Popen") as subprocess_popen,
            mock.patch("ramo.core.commands.run_command") as run_command,
            mock.patch.object(orchestration, "run_v2_storage_rules", side_effect=record("run_v2_storage_rules")) as run_v2,
            mock.patch.object(orchestration, "run_v3_crypto_rules", side_effect=record("run_v3_crypto_rules")) as run_v3,
            mock.patch.object(orchestration, "run_v4_auth_rules", side_effect=record("run_v4_auth_rules")) as run_v4,
            mock.patch.object(orchestration, "run_v5_network_rules", side_effect=record("run_v5_network_rules")) as run_v5,
            mock.patch.object(orchestration, "run_v6_platform_rules", side_effect=record("run_v6_platform_rules")) as run_v6,
            mock.patch.object(orchestration, "run_v7_code_quality_rules", side_effect=record("run_v7_code_quality_rules")) as run_v7,
            mock.patch.object(orchestration, "run_v8_resilience_rules", side_effect=record("run_v8_resilience_rules")) as run_v8,
        ):
            orchestration.analyze_layout(report, layout, out, max_evidence=1)

            self.assertEqual(tuple(call_order), EXPECTED_RUNNER_ORDER)
            for runner in (run_v2, run_v3, run_v4, run_v5, run_v6, run_v7, run_v8):
                runner.assert_called_once()
            parse_manifest.assert_not_called()
            parse_network_security.assert_not_called()
            subprocess_run.assert_not_called()
            subprocess_popen.assert_not_called()
            run_command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
