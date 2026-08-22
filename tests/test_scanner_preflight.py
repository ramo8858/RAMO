from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from ramo.core.ingestion import (
    DEFAULT_APK_PREFLIGHT_LIMITS,
    ApkPreflightError,
    ApkSnapshotError,
)
from ramo.models import DecompiledLayout, ToolRun
from ramo.scanner import scan_apk
from ramo.tests.runtime_fakes import TestRuntimeContainment


class ScannerPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write_valid_apk(self, name: str = "synthetic.apk") -> Path:
        apk = self.root / name
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("AndroidManifest.xml", b"<manifest package='synthetic' />")
        return apk

    def scan(self, apk: Path, *, skip_apktool: bool = False, **kwargs):
        return scan_apk(
            apk,
            enable_log=False,
            out_base=self.root / "out",
            no_color=True,
            timeout_seconds=30,
            max_evidence=10,
            skip_apktool=skip_apktool,
            runtime_containment=kwargs.pop(
                "runtime_containment",
                TestRuntimeContainment(),
            ),
            **kwargs,
        )

    def test_failed_preflight_blocks_jadx_and_apktool_for_all_scanner_modes(self) -> None:
        invalid_apk = self.root / "invalid.apk"
        invalid_apk.write_bytes(b"not a ZIP")

        for skip_apktool in (False, True):
            with self.subTest(skip_apktool=skip_apktool):
                with (
                    patch("ramo.scanner.run_command") as run_command,
                    patch("ramo.scanner.tool_exists") as tool_exists,
                ):
                    with self.assertRaises(ApkPreflightError) as raised:
                        self.scan(invalid_apk, skip_apktool=skip_apktool)

                self.assertEqual(raised.exception.result.reason_code, "invalid-zip")
                run_command.assert_not_called()
                tool_exists.assert_not_called()

    def test_scanner_passes_overridden_size_limit_to_capture_before_preflight(self) -> None:
        apk = self.write_valid_apk("limit.apk")
        limits = replace(
            DEFAULT_APK_PREFLIGHT_LIMITS,
            max_apk_size_bytes=apk.stat().st_size - 1,
        )

        with (
            patch("ramo.scanner.preflight_apk") as preflight,
            patch("ramo.scanner.run_command") as run_command,
        ):
            with self.assertRaises(ApkSnapshotError) as raised:
                self.scan(apk, preflight_limits=limits)

        self.assertEqual(raised.exception.reason_code, "snapshot-source-size-limit")
        preflight.assert_not_called()
        run_command.assert_not_called()

    def test_successful_preflight_permits_only_mocked_external_tool_calls(self) -> None:
        apk = self.write_valid_apk()
        successful_run = ToolRun(
            name="synthetic tool",
            command=[],
            status="success",
            exit_code=0,
        )
        layout = DecompiledLayout(java_files=[str(self.root / "Synthetic.java")])

        with (
            patch("ramo.scanner.run_command", return_value=successful_run) as run_command,
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout", return_value=layout),
            patch("ramo.scanner.analyze_layout"),
        ):
            with redirect_stdout(io.StringIO()):
                ok, txt_path, html_path, json_path = self.scan(apk)

        self.assertTrue(ok)
        self.assertIsNone(txt_path)
        self.assertIsNone(html_path)
        self.assertIsNone(json_path)
        self.assertEqual(run_command.call_count, 2)
        commands = [call.kwargs["cmd"][0] for call in run_command.call_args_list]
        self.assertEqual(commands, ["jadx", "apktool"])


if __name__ == "__main__":
    unittest.main()
