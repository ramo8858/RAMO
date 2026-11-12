from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import ramo.models as report_models
import ramo.scanner as scanner_module
from ramo.core.ingestion import (
    DEFAULT_APK_PREFLIGHT_LIMITS,
    ApkPreflightError,
    ApkPreflightResult,
    ApkSnapshotError,
    capture_apk_snapshot,
    preflight_apk,
)
from ramo.models import DecompiledLayout, ToolRun
from ramo.scanner import scan_apk
from ramo.tests.runtime_fakes import TestRuntimeContainment


_REAL_CAPTURE = capture_apk_snapshot
_REAL_PREFLIGHT = preflight_apk
_REAL_FILE_SIZE_MB = scanner_module.file_size_mb
_REAL_HASH_FILE = scanner_module.hash_file
_REAL_NATIVE_ANALYSIS = scanner_module.analyze_authoritative_native


class ApkSnapshotProductionIdentity1BTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.workspace_parent = self.root / "workspace-parent"
        self.workspace_parent.mkdir()
        self.output_root = self.root / "reports"
        self.apk = self.write_apk("Original App.apk", b"synthetic-manifest")

    def write_apk(self, name: str, manifest: bytes) -> Path:
        apk = self.root / name
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("AndroidManifest.xml", manifest)
        return apk

    def scan(
        self,
        apk: Path | None = None,
        *,
        enable_log: bool = False,
        skip_apktool: bool = False,
    ):
        return scan_apk(
            apk or self.apk,
            enable_log=enable_log,
            out_base=self.output_root,
            no_color=True,
            timeout_seconds=30,
            max_evidence=10,
            skip_apktool=skip_apktool,
            workspace_parent=self.workspace_parent,
            runtime_containment=TestRuntimeContainment(),
        )

    def run_success(
        self,
        *,
        apk: Path | None = None,
        enable_log: bool = False,
        skip_apktool: bool = False,
        after_capture=None,
    ) -> tuple[dict[str, object], str, tuple[object, ...]]:
        selected_apk = apk or self.apk
        events: list[str] = []
        observed: dict[str, object] = {
            "capture_calls": [],
            "preflight_paths": [],
            "size_paths": [],
            "hash_calls": [],
            "commands": [],
            "workspace_roots": [],
        }

        def recording_capture(source, destination, *, max_apk_size_bytes):
            events.append("capture")
            source_path = Path(source)
            destination_path = Path(destination)
            observed["capture_calls"].append(
                (source_path, destination_path, max_apk_size_bytes)
            )
            observed["workspace_roots"].append(destination_path.parents[1])
            self.assertTrue(destination_path.parent.is_dir())
            _REAL_CAPTURE(
                source_path,
                destination_path,
                max_apk_size_bytes=max_apk_size_bytes,
            )
            if after_capture is not None:
                after_capture(source_path, destination_path)

        def recording_preflight(path, *, limits, native_policy):
            events.append("preflight")
            observed["preflight_paths"].append(Path(path))
            return _REAL_PREFLIGHT(path, limits=limits, native_policy=native_policy)

        def recording_size(path):
            events.append("size")
            observed["size_paths"].append(Path(path))
            return _REAL_FILE_SIZE_MB(Path(path))

        def recording_native_analysis(snapshot, inventory, destination):
            events.append("native-analysis")
            observed["native_snapshot"] = snapshot
            result = _REAL_NATIVE_ANALYSIS(snapshot, inventory, destination)
            observed["native_analysis"] = result
            return result

        def recording_hash(path, algo):
            events.append(f"hash:{algo}")
            observed["hash_calls"].append((Path(path), algo))
            return _REAL_HASH_FILE(Path(path), algo)

        def fake_run_command(
            out,
            *,
            cmd,
            what,
            timeout_seconds,
            cwd=None,
            resource_limits=None,
            runtime_containment=None,
        ):
            del timeout_seconds, resource_limits, runtime_containment
            events.append(f"tool:{cmd[0]}")
            observed["commands"].append((list(cmd), Path(cwd)))
            out.line(f"    $ {' '.join(cmd)}")
            return ToolRun(
                name=what,
                command=list(cmd),
                status="success",
                exit_code=0,
            )

        def fake_collect_layout(jadx_dir, apktool_dir):
            events.append("collect")
            del apktool_dir
            return DecompiledLayout(
                java_files=[str(Path(jadx_dir) / "sources" / "Synthetic.java")]
            )

        def fake_analyze(report, layout, out, *, max_evidence, native_inventory, native_scan_analysis):
            del layout, out, max_evidence, native_inventory
            events.append("analyze")
            observed["report"] = report
            observed["layout_native_analysis"] = native_scan_analysis

        terminal = io.StringIO()
        with (
            patch("ramo.scanner.capture_apk_snapshot", side_effect=recording_capture),
            patch("ramo.scanner.preflight_apk", side_effect=recording_preflight),
            patch("ramo.scanner.analyze_authoritative_native", side_effect=recording_native_analysis),
            patch("ramo.scanner.file_size_mb", side_effect=recording_size),
            patch("ramo.scanner.hash_file", side_effect=recording_hash),
            patch("ramo.scanner.run_command", side_effect=fake_run_command),
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout", side_effect=fake_collect_layout),
            patch("ramo.scanner.analyze_layout", side_effect=fake_analyze),
            redirect_stdout(terminal),
        ):
            result = self.scan(
                selected_apk,
                enable_log=enable_log,
                skip_apktool=skip_apktool,
            )

        observed["events"] = events
        return observed, terminal.getvalue(), result

    # Order and source use

    def test_workspace_exists_before_capture(self) -> None:
        observed, _, _ = self.run_success()
        capture = observed["capture_calls"][0]
        self.assertTrue(capture[1].parent.name == "input")

    def test_capture_occurs_before_preflight(self) -> None:
        observed, _, _ = self.run_success()
        events = observed["events"]
        self.assertLess(events.index("capture"), events.index("preflight"))

    def test_preflight_occurs_before_hashes_and_tools(self) -> None:
        observed, _, _ = self.run_success()
        events = observed["events"]
        preflight_index = events.index("preflight")
        for later in ("size", "hash:md5", "hash:sha256", "tool:jadx", "tool:apktool"):
            self.assertLess(preflight_index, events.index(later))

    def test_analyzer_remains_after_both_tool_gates(self) -> None:
        observed, _, _ = self.run_success()
        events = observed["events"]
        self.assertLess(events.index("tool:jadx"), events.index("analyze"))
        self.assertLess(events.index("tool:apktool"), events.index("analyze"))

    def test_capture_receives_original_host_path_exactly_once(self) -> None:
        observed, _, _ = self.run_success()
        calls = observed["capture_calls"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], self.apk)
        self.assertEqual(
            calls[0][2],
            DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes,
        )

    def test_capture_destination_is_exact_input_source_apk(self) -> None:
        observed, _, _ = self.run_success()
        destination = observed["capture_calls"][0][1]
        self.assertEqual(destination.name, "source.apk")
        self.assertEqual(destination.parent.name, "input")

    def test_preflight_receives_only_authoritative_snapshot(self) -> None:
        observed, _, _ = self.run_success()
        destination = observed["capture_calls"][0][1]
        self.assertEqual(observed["preflight_paths"], [destination])
        self.assertNotEqual(destination, self.apk)

    def test_size_md5_and_sha256_receive_only_snapshot(self) -> None:
        observed, _, _ = self.run_success()
        destination = observed["capture_calls"][0][1]
        self.assertEqual(observed["size_paths"], [destination])
        self.assertEqual(
            observed["hash_calls"],
            [(destination, "md5"), (destination, "sha256")],
        )

    def test_jadx_and_apktool_receive_only_snapshot(self) -> None:
        observed, _, _ = self.run_success()
        destination = observed["capture_calls"][0][1]
        commands = [entry[0] for entry in observed["commands"]]
        self.assertEqual(commands[0][0], "jadx")
        self.assertEqual(Path(commands[0][2]), destination)
        self.assertEqual(commands[1][0], "apktool")
        self.assertEqual(Path(commands[1][3]), destination)
        self.assertNotIn(str(self.apk), commands[0])
        self.assertNotIn(str(self.apk), commands[1])

    def test_skipped_apktool_command_records_snapshot_path(self) -> None:
        observed, _, _ = self.run_success(skip_apktool=True)
        report = observed["report"]
        destination = observed["capture_calls"][0][1]
        apktool_run = next(run for run in report.tool_runs if run.name == "apktool")
        self.assertEqual(Path(apktool_run.command[-1]), destination)

    def test_original_path_can_disappear_after_capture_without_affecting_scan(self) -> None:
        def remove_original(source, destination):
            del destination
            source.unlink()

        observed, _, result = self.run_success(after_capture=remove_original)
        self.assertTrue(result[0])
        self.assertFalse(self.apk.exists())
        destination = observed["capture_calls"][0][1]
        self.assertEqual(observed["preflight_paths"], [destination])

    # Failure gates and cleanup

    def test_capture_failure_blocks_preflight_tools_and_analyzer(self) -> None:
        observed: dict[str, Path] = {}

        def fail_capture(source, destination, *, max_apk_size_bytes):
            del source, max_apk_size_bytes
            observed["destination"] = Path(destination)
            observed["root"] = Path(destination).parents[1]
            raise ApkSnapshotError("synthetic-capture-failure", "Synthetic failure.")

        with (
            patch("ramo.scanner.capture_apk_snapshot", side_effect=fail_capture),
            patch("ramo.scanner.preflight_apk") as preflight,
            patch("ramo.scanner.run_command") as run_command,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ApkSnapshotError):
                self.scan(enable_log=True)

        preflight.assert_not_called()
        run_command.assert_not_called()
        analyze.assert_not_called()
        self.assertFalse(observed["root"].exists())
        self.assertFalse(observed["destination"].exists())
        self.assertFalse(list(self.output_root.glob("RAMO_*")))

    def test_preflight_failure_blocks_tools_and_analyzer_and_cleans_workspace(self) -> None:
        observed: dict[str, Path] = {}

        def recording_capture(source, destination, *, max_apk_size_bytes):
            observed["destination"] = Path(destination)
            observed["root"] = Path(destination).parents[1]
            _REAL_CAPTURE(
                Path(source),
                Path(destination),
                max_apk_size_bytes=max_apk_size_bytes,
            )

        failed = ApkPreflightResult(
            ok=False,
            reason_code="invalid-zip",
            message="Synthetic invalid ZIP.",
        )
        with (
            patch("ramo.scanner.capture_apk_snapshot", side_effect=recording_capture),
            patch("ramo.scanner.preflight_apk", return_value=failed) as preflight,
            patch("ramo.scanner.run_command") as run_command,
            patch("ramo.scanner.analyze_layout") as analyze,
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaises(ApkPreflightError):
                self.scan(enable_log=True)

        preflight.assert_called_once_with(
            observed["destination"],
            limits=DEFAULT_APK_PREFLIGHT_LIMITS,
            native_policy=scanner_module.DEFAULT_NATIVE_INVENTORY_POLICY,
        )
        run_command.assert_not_called()
        analyze.assert_not_called()
        self.assertFalse(observed["root"].exists())
        self.assertFalse(observed["destination"].exists())
        self.assertFalse(list(self.output_root.glob("RAMO_*")))

    def test_success_cleanup_removes_authoritative_snapshot(self) -> None:
        observed, _, result = self.run_success()
        destination = observed["capture_calls"][0][1]
        workspace_root = observed["workspace_roots"][0]
        self.assertTrue(result[0])
        self.assertFalse(destination.exists())
        self.assertFalse(workspace_root.exists())

    def test_analysis_exception_still_removes_snapshot(self) -> None:
        observed: dict[str, Path] = {}

        def recording_capture(source, destination, *, max_apk_size_bytes):
            observed["destination"] = Path(destination)
            observed["root"] = Path(destination).parents[1]
            _REAL_CAPTURE(
                Path(source),
                Path(destination),
                max_apk_size_bytes=max_apk_size_bytes,
            )

        successful_run = ToolRun(
            name="synthetic",
            command=[],
            status="success",
            exit_code=0,
        )
        layout = DecompiledLayout(java_files=["Synthetic.java"])
        with (
            patch("ramo.scanner.capture_apk_snapshot", side_effect=recording_capture),
            patch("ramo.scanner.run_command", return_value=successful_run),
            patch("ramo.scanner.tool_exists", return_value=True),
            patch("ramo.scanner.collect_layout", return_value=layout),
            patch(
                "ramo.scanner.analyze_layout",
                side_effect=RuntimeError("synthetic analysis failure"),
            ),
            redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(RuntimeError, "synthetic analysis failure"):
                self.scan()

        self.assertFalse(observed["destination"].exists())
        self.assertFalse(observed["root"].exists())

    # Presentation identity, hashes, and privacy

    def test_report_keeps_original_path_and_filename_identity(self) -> None:
        observed, terminal, _ = self.run_success()
        report = observed["report"]
        self.assertEqual(report.apk_path, str(self.apk))
        self.assertEqual(report.apk_name, self.apk.name)
        self.assertIn(self.apk.name, terminal)

    def test_report_filenames_remain_based_on_original_slug(self) -> None:
        _, _, result = self.run_success(enable_log=True)
        for report_path in result[1:]:
            self.assertIsNotNone(report_path)
            self.assertTrue(report_path.name.startswith("RAMO_Original_App_"))

    def test_reported_hashes_and_size_survive_host_mutation_after_capture(self) -> None:
        original_bytes = self.apk.read_bytes()
        expected_md5 = hashlib.md5(original_bytes).hexdigest()
        expected_sha256 = hashlib.sha256(original_bytes).hexdigest()

        def mutate_original(source, destination):
            del destination
            source.write_bytes(b"mutated-host-after-capture")

        observed, _, _ = self.run_success(after_capture=mutate_original)
        report = observed["report"]
        self.assertEqual(report.md5, expected_md5)
        self.assertEqual(report.sha256, expected_sha256)
        self.assertEqual(report.apk_size_mb, len(original_bytes) / (1024.0 * 1024.0))
        self.assertNotEqual(self.apk.read_bytes(), original_bytes)

    def test_private_snapshot_path_is_absent_from_console_and_reports(self) -> None:
        observed, terminal, result = self.run_success(enable_log=True)
        destination = observed["capture_calls"][0][1]
        workspace_root = observed["workspace_roots"][0]
        rendered = terminal
        for report_path in result[1:]:
            rendered += report_path.read_text(encoding="utf-8")

        self.assertNotIn(str(destination), rendered)
        self.assertNotIn(destination.as_posix(), rendered)
        self.assertNotIn(str(workspace_root), rendered)
        self.assertNotIn(workspace_root.as_posix(), rendered)
        self.assertNotIn("ramo-scan-", rendered)
        self.assertIn("workspace-artifact", rendered)

    def test_json_tool_commands_are_sanitized_workspace_artifacts(self) -> None:
        observed, _, result = self.run_success(enable_log=True)
        destination = observed["capture_calls"][0][1]
        json_path = result[3]
        public = json.loads(json_path.read_text(encoding="utf-8"))
        commands = [run["command"] for run in public["tool_runs"]]
        flattened = json.dumps(commands)
        self.assertNotIn(str(destination), flattened)
        self.assertNotIn("source.apk", flattened)
        self.assertIn("workspace-artifact", flattened)

    def test_report_schema_has_no_snapshot_field(self) -> None:
        fields = set(report_models.ReportModel.__dataclass_fields__)
        self.assertFalse({field for field in fields if "snapshot" in field})

    # Scope

    def test_native_coordinator_still_has_no_production_caller(self) -> None:
        scanner_source = Path(scanner_module.__file__).read_text(encoding="utf-8")
        orchestration_source = (
            Path(scanner_module.__file__).parent / "orchestration.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("analyze_reconciled_native", scanner_source)
        self.assertNotIn("analyze_reconciled_native", orchestration_source)

    def test_native_analysis_uses_preflight_snapshot_before_tools(self) -> None:
        observed, _, _ = self.run_success()
        events = observed["events"]
        self.assertEqual(observed["preflight_paths"], [observed["native_snapshot"]])
        self.assertLess(events.index("preflight"), events.index("native-analysis"))
        for tool in ("tool:jadx", "tool:apktool"):
            self.assertLess(events.index("native-analysis"), events.index(tool))
        self.assertIs(observed["native_analysis"], observed["layout_native_analysis"])

    def test_native_models_and_elf_have_no_snapshot_dependency(self) -> None:
        project = Path(scanner_module.__file__).parent
        for relative in ("native/models.py", "native/elf.py"):
            source = (project / relative).read_text(encoding="utf-8")
            self.assertNotIn("authoritative_apk", source)
            self.assertNotIn("capture_apk_snapshot", source)

    def test_sourcehealth_contract_has_no_snapshot_dependency(self) -> None:
        source = (
            Path(scanner_module.__file__).parent / "core" / "source_health.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("authoritative_apk", source)
        self.assertNotIn("capture_apk_snapshot", source)


if __name__ == "__main__":
    unittest.main()
