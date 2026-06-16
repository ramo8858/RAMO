import unittest
import importlib
import argparse
from unittest.mock import patch
from contextlib import redirect_stderr
import io

class TestCliImports(unittest.TestCase):
    def test_package_imports_via_importlib(self):
        modules = [
            "ramo",
            "ramo.constants",
            "ramo.models",
            "ramo.cli",
            "ramo.scanner",
            "ramo.orchestration",
            "ramo.core.context",
            "ramo.core.decision",
            "ramo.reporting.json_reporter",
            "ramo.reporting.html_reporter"
        ]
        for module_name in modules:
            with self.subTest(module=module_name):
                try:
                    importlib.import_module(module_name)
                except ImportError as e:
                    self.fail(f"Failed to import {module_name}: {e}")

    @patch("ramo.cli.main")
    def test_entrypoint_module(self, mock_main):
        try:
            main_mod = importlib.import_module("ramo.__main__")
            self.assertTrue(hasattr(main_mod, "main"))
            self.assertTrue(callable(main_mod.main))
            # Verify importing __main__ did not call cli.main()
            mock_main.assert_not_called()
        except ImportError as e:
            self.fail(f"Entrypoint module import failed: {e}")

    def test_argument_parser_single_apk(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        args = parser.parse_args(["-p", "dummy.apk"])
        self.assertEqual(args.apk_path, "dummy.apk")
        self.assertIsNone(args.apk_dir)

    def test_argument_parser_multi_dir(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        args = parser.parse_args(["-m", "dummy_dir"])
        self.assertEqual(args.apk_dir, "dummy_dir")
        self.assertIsNone(args.apk_path)

    def test_argument_parser_defaults(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        args = parser.parse_args(["-p", "dummy.apk"])
        self.assertFalse(args.log)
        self.assertFalse(args.no_color)
        self.assertEqual(args.timeout, 1800)
        self.assertEqual(args.max_evidence, 200)
        self.assertFalse(args.skip_apktool)
        self.assertIsInstance(args.out, str)
        self.assertTrue(len(args.out) > 0)

    def test_argument_parser_explicit_options(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        args = parser.parse_args([
            "-p", "foo",
            "-l",
            "--out", "output-dir",
            "--no-color",
            "--timeout", "123",
            "--max-evidence", "0",
            "--skip-apktool"
        ])
        self.assertTrue(args.log)
        self.assertEqual(args.out, "output-dir")
        self.assertTrue(args.no_color)
        self.assertEqual(args.timeout, 123)
        self.assertEqual(args.max_evidence, 0)
        self.assertTrue(args.skip_apktool)

    def test_argument_parser_missing_input(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args([])

    def test_argument_parser_mutually_exclusive(self):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args(["-p", "a", "-m", "b"])

    @patch("ramo.cli.is_linux")
    @patch("ramo.cli.tool_exists")
    @patch("ramo.cli.scan_apk")
    def test_no_execution_side_effects(self, mock_scan, mock_tool, mock_linux):
        import ramo.cli
        parser = ramo.cli.build_arg_parser()
        parser.parse_args(["-p", "dummy.apk"])
        mock_scan.assert_not_called()
        mock_tool.assert_not_called()
        mock_linux.assert_not_called()
