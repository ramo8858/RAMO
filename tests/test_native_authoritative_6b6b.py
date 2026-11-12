from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import ramo.native.analysis as native
import ramo.orchestration as orchestration
import ramo.scanner as scanner
from ramo.core.ingestion import ApkPreflightError, capture_apk_snapshot, preflight_apk
from ramo.models import SourceState, ToolRun
from ramo.native.elf import PN_XNUM, parse_elf_fd
from ramo.native.hardening import PT_GNU_STACK
from ramo.native.materialization import (
    NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES,
    NATIVE_MATERIALIZATION_READ_CHUNK_BYTES,
    NativeMaterializationError,
    materialize_native_payload,
)
from ramo.native.models import (
    DEFAULT_ELF_PARSER_POLICY,
    MIB,
    ElfFeatureState,
    ElfParseResult,
    ElfParseStatus,
    FlutterPackagingState,
    NativeIntegrationPolicy,
    NativeInventoryPolicy,
)
from ramo.tests.runtime_fakes import TestRuntimeContainment
from ramo.tests.test_elf_build_id_6b3c import note_fixture, note_record
from ramo.tests.test_elf_parser_6b2 import build_elf, pack_program_header


MANIFEST = b'<manifest package="com.example.synthetic"><application /></manifest>'
LIB = "lib/arm64-v8a/libsample.so"
ELF = build_elf(
    header_overrides={"e_type": 3, "e_machine": 183},
    program_headers=(pack_program_header(64, "little", p_type=PT_GNU_STACK, p_flags=6),),
)


class NativeProductionFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.workspace_parent = self.root / "private-workspaces"
        self.workspace_parent.mkdir()
        self.reports = self.root / "reports"

    def apk(self, *entries, compression=zipfile.ZIP_STORED):
        apk = self.root / "synthetic.apk"
        with zipfile.ZipFile(apk, "w", compression=compression) as archive:
            archive.writestr("AndroidManifest.xml", MANIFEST)
            for name, content in entries:
                archive.writestr(name, content)
        return apk

    def inventory(self, apk):
        result = preflight_apk(apk)
        self.assertTrue(result.ok, result)
        return result.native_inventory

    def scan(self, apk, *, extracted=(), log=False, tool_status="success", **options):
        self.commands = []
        self.context = None
        self.console = io.StringIO()
        real_record_health = orchestration.record_file_source_health

        def record_health(ctx, inventory):
            self.context = ctx
            real_record_health(ctx, inventory)

        def run_tool(out, *, cmd, what, cwd, **kwargs):
            self.commands.append(cmd)
            self.assertEqual(sorted(p.name for p in (Path(cwd) / "input").iterdir()), ["source.apk"])
            target = Path(cmd[-1])
            if cmd[0] == "jadx":
                target = target / "resources"
            target.mkdir(exist_ok=True)
            (target / "AndroidManifest.xml").write_bytes(MANIFEST)
            if cmd[0] == "apktool":
                for logical_path, data in extracted:
                    dest = target / logical_path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
            return ToolRun(what, list(cmd), tool_status, 0 if tool_status == "success" else 1)

        with (
            patch.object(scanner, "run_command", side_effect=run_tool),
            patch.object(scanner, "tool_exists", return_value=True),
            patch.object(orchestration, "record_file_source_health", side_effect=record_health),
            redirect_stdout(self.console),
        ):
            return scanner.scan_apk(
                apk,
                enable_log=log,
                out_base=self.reports,
                no_color=True,
                timeout_seconds=30,
                max_evidence=10,
                skip_apktool=False,
                workspace_parent=self.workspace_parent,
                runtime_containment=TestRuntimeContainment(),
                **options,
            )

    def binary_health(self):
        return self.context.source_health.result("native_binary")

    def binaries(self):
        return self.context.native_scan_analysis.binaries


class AuthoritativeNativeProductionTests(NativeProductionFixture):
    def test_snapshot_ordinal_descriptor_and_hardening_precede_tools(self):
        apk = self.apk(("assets/marker.txt", b"before native"), (LIB, ELF))
        active = []
        calls = []

        def capture_then_replace(source, destination, **options):
            capture_apk_snapshot(source, destination, **options)
            source.write_bytes(b"The original now differs from the snapshot.")

        @contextmanager
        def observe_materialization(snapshot, entry, destination):
            self.assertEqual(self.commands, [])
            self.assertEqual(snapshot, destination / "source.apk")
            self.assertNotEqual(snapshot, apk)
            self.assertEqual(entry.identity.physical_index, 2)
            with materialize_native_payload(snapshot, entry, destination) as payload:
                fd = payload.file_descriptor
                active.append(fd)
                yield payload
                self.assertEqual(os.fstat(fd).st_size, len(ELF))
            active.pop()
            with self.assertRaises(OSError):
                os.fstat(fd)
            self.assertEqual(list(destination.iterdir()), [snapshot])

        def observe_parse(fd, *, policy):
            self.assertEqual(self.commands, [])
            self.assertEqual(active, [fd])
            calls.append(fd)
            return parse_elf_fd(fd, policy=policy)

        with (
            patch.object(scanner, "capture_apk_snapshot", side_effect=capture_then_replace),
            patch.object(native, "materialize_native_payload", side_effect=observe_materialization),
            patch.object(native, "parse_elf_fd", side_effect=observe_parse),
            patch.object(native, "parse_elf", side_effect=AssertionError("Unexpected path parser")),
        ):
            ok, *_ = self.scan(apk, extracted=((LIB, b"x" * len(ELF)),))

        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        self.assertEqual([cmd[0] for cmd in self.commands], ["jadx", "apktool"])
        binary, = self.binaries()
        self.assertEqual(binary.entry.identity.physical_index, 2)
        self.assertIs(binary.parse_result.status, ElfParseStatus.PARSED)
        self.assertIs(binary.hardening.non_executable_stack.state, ElfFeatureState.PRESENT)
        self.assertEqual(self.binary_health().state, SourceState.COMPLETE)
        self.assertEqual(self.context.source_state("native_strings"), SourceState.COMPLETE)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_multiple_flutter_libraries_are_analyzed_even_when_tools_fail(self):
        apk = self.apk(("lib/arm64-v8a/libflutter.so", ELF), ("lib/arm64-v8a/libapp.so", ELF))
        self.scan(apk, tool_status="failed")
        result = self.context.native_scan_analysis
        self.assertEqual([b.entry.filename for b in result.binaries], ["libflutter.so", "libapp.so"])
        self.assertTrue(all(b.parse_result.status is ElfParseStatus.PARSED for b in result.binaries))
        self.assertIs(result.flutter_packaging.state, FlutterPackagingState.DETECTED)
        pair, = result.flutter_packaging.abis
        self.assertEqual(pair.abi, "arm64-v8a")
        self.assertTrue(pair.has_complete_pair)
        self.assertEqual(self.binary_health().observed_items, 2)
        self.assertEqual(self.binary_health().state, SourceState.COMPLETE)
        self.assertEqual(self.context.source_state("native_strings"), SourceState.MISSING)

    def test_verified_empty_inventory_has_explicit_coverage(self):
        with patch.object(native, "materialize_native_payload") as materialize:
            self.scan(self.apk(), extracted=((LIB, ELF),))
        materialize.assert_not_called()
        self.assertEqual(self.binaries(), ())
        self.assertIs(self.context.native_scan_analysis.flutter_packaging.state, FlutterPackagingState.ABSENT)
        self.assertEqual(self.binary_health().state, SourceState.COMPLETE)
        self.assertIn("no Native libraries", self.binary_health().coverage_notes[0])
        self.assertEqual(self.context.source_state("native_strings"), SourceState.PARTIAL)

    def test_failed_preflight_blocks_native_analysis_and_tools(self):
        apk = self.apk(("../escape.so", ELF))
        with patch.object(scanner, "analyze_authoritative_native") as analyze:
            with self.assertRaises(ApkPreflightError):
                self.scan(apk, log=True)
        analyze.assert_not_called()
        self.assertEqual(self.commands, [])
        self.assertFalse(self.reports.exists())

    def test_native_health_changes_without_serializing_internal_analysis_or_rule_changes(self):
        def run(data):
            ok, txt, html, report = self.scan(self.apk((LIB, data)), log=True, extracted=((LIB, ELF),))
            self.assertTrue(ok)
            parsed = json.loads(report.read_text(encoding="utf-8"))
            for artifact in (txt.read_text(encoding="utf-8"), html.read_text(encoding="utf-8"), json.dumps(parsed)):
                self.assertNotIn(str(self.workspace_parent), artifact)
                self.assertNotIn("native-payload-", artifact)
                self.assertNotIn("native_scan_analysis", artifact)
            return parsed

        good = run(ELF)
        bad = run(b"x" * len(ELF))
        self.assertEqual(set(good), set(bad))
        for key in ("findings", "check_results"):
            self.assertEqual(good[key], bad[key])
        good_sources = {source["source_id"]: source for source in good["source_results"]}
        bad_sources = {source["source_id"]: source for source in bad["source_results"]}
        self.assertEqual(good_sources.pop("native_binary")["state"], "COMPLETE")
        self.assertEqual(bad_sources.pop("native_binary")["state"], "PARTIAL")
        self.assertEqual(good_sources, bad_sources)


class AuthoritativeNativeFailureTests(NativeProductionFixture):
    def test_parser_failures_are_isolated_and_hardening_only_runs_for_parsed_elf(self):
        apk = self.apk(
            ("lib/a/not-elf.so", b"text" * 16),
            ("lib/a/truncated.so", ELF[:32]),
            ("lib/a/unsupported.so", build_elf(header_overrides={"e_phnum": PN_XNUM})),
            (LIB, ELF),
        )
        with patch.object(native, "evaluate_elf_hardening", wraps=native.evaluate_elf_hardening) as hardening:
            self.scan(apk)
        outcomes = self.binaries()
        self.assertEqual([b.parse_result.reason_code for b in outcomes[:2]], ["elf-invalid-magic", "elf-truncated-header"])
        self.assertIs(outcomes[2].parse_result.status, ElfParseStatus.UNSUPPORTED)
        self.assertTrue(all(b.hardening is None for b in outcomes[:3]))
        hardening.assert_called_once_with(outcomes[3].parse_result)
        health = self.binary_health()
        self.assertEqual((health.state, health.observed_items, health.failed_items), (SourceState.PARTIAL, 1, 3))
        self.assertEqual(health.reason_codes, ("native-elf-malformed", "native-elf-unsupported"))

    def test_partial_build_id_is_not_hidden_by_structural_parse_success(self):
        elf = note_fixture((note_record(descriptor=b"x" * 129),))
        self.scan(self.apk((LIB, elf)))
        binary, = self.binaries()
        self.assertIs(binary.parse_result.status, ElfParseStatus.PARSED)
        self.assertIsNotNone(binary.hardening)
        self.assertEqual(self.binary_health().state, SourceState.PARTIAL)
        self.assertEqual(self.binary_health().reason_codes, ("native-elf-build-id-incomplete",))

    def test_descriptor_setup_io_error_has_unknown_size_and_failed_coverage(self):
        error = ElfParseResult(ElfParseStatus.IO_ERROR, "elf-io-error", 0, 0)
        with patch.object(native, "parse_elf_fd", return_value=error):
            self.scan(self.apk((LIB, ELF)))
        binary, = self.binaries()
        self.assertEqual(binary.parse_result, error)
        self.assertIsNone(binary.hardening)
        health = self.binary_health()
        self.assertEqual((health.state, health.failed_items), (SourceState.PARTIAL, 1))
        self.assertEqual(health.reason_codes, ("native-elf-io-error",))

    def test_corrupt_deflate_and_stored_crc_failure_preserve_symbolic_reason(self):
        for compression, replacement in ((zipfile.ZIP_DEFLATED, 0x07), (zipfile.ZIP_STORED, 0x00)):
            with self.subTest(compression=compression):
                apk = self.apk((LIB, ELF), ("lib/a/healthy.so", ELF), compression=compression)
                entry = self.inventory(apk).retained_entries[0]
                data = bytearray(apk.read_bytes())
                local = entry.identity.local_header_offset
                name_size = int.from_bytes(data[local + 26:local + 28], "little")
                extra_size = int.from_bytes(data[local + 28:local + 30], "little")
                data[local + 30 + name_size + extra_size] = replacement
                apk.write_bytes(data)
                self.scan(apk)
                failed, healthy = self.binaries()
                self.assertEqual(failed.reason_code, "native-materialization-crc-mismatch")
                self.assertIsNone(failed.parse_result)
                self.assertIs(healthy.parse_result.status, ElfParseStatus.PARSED)
                self.assertEqual(self.binary_health().state, SourceState.PARTIAL)
                self.assertIn("native-materialization-trust-failed", self.binary_health().reason_codes)

    def test_snapshot_metadata_mismatch_after_preflight_is_not_parsed(self):
        def changed_snapshot(path, **options):
            result = preflight_apk(path, **options)
            identity = result.native_inventory.retained_entries[0].identity
            with path.open("r+b") as handle:
                handle.seek(identity.central_directory_offset + 16)
                handle.write((identity.crc32 ^ 1).to_bytes(4, "little"))
            return result

        with (
            patch.object(scanner, "preflight_apk", side_effect=changed_snapshot),
            patch.object(native, "parse_elf_fd") as parse,
        ):
            self.scan(self.apk((LIB, ELF)))
        parse.assert_not_called()
        binary, = self.binaries()
        self.assertEqual(binary.reason_code, "native-materialization-central-record-mismatch")
        self.assertEqual((self.binary_health().state, self.binary_health().failed_items), (SourceState.PARTIAL, 1))

    def test_unexpected_parser_runtime_error_escapes_and_materializer_closes_fd(self):
        problem = RuntimeError("unexpected parser fault")
        descriptors = []

        def fail(fd, *, policy):
            self.assertEqual(os.fstat(fd).st_size, len(ELF))
            descriptors.append(fd)
            raise problem

        with patch.object(native, "parse_elf_fd", side_effect=fail):
            with self.assertRaises(RuntimeError) as raised:
                self.scan(self.apk((LIB, ELF)))
        self.assertIs(raised.exception, problem)
        fd, = descriptors
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(self.commands, [])
        self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_cleanup_failure_preserves_parser_result_and_read_accounting(self):
        @contextmanager
        def fail_on_exit(*args):
            with materialize_native_payload(*args) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", "Synthetic cleanup failure.")

        with patch.object(native, "materialize_native_payload", side_effect=fail_on_exit):
            self.scan(self.apk((LIB, ELF)))
        binary, = self.binaries()
        self.assertEqual(binary.reason_code, "native-materialization-cleanup-failed")
        self.assertIs(binary.parse_result.status, ElfParseStatus.PARSED)
        self.assertEqual(self.context.native_scan_analysis.total_elf_bytes_read, binary.parse_result.bytes_read)
        self.assertEqual(self.binary_health().state, SourceState.PARTIAL)


class AuthoritativeNativeBudgetTests(NativeProductionFixture):
    def test_eight_full_invocations_ninth_never_materialized(self):
        apk = self.apk(*((f"lib/a/{index}.so", ELF) for index in range(9)))
        with (
            patch.object(native, "materialize_native_payload", wraps=materialize_native_payload) as materialize,
            patch.object(native, "parse_elf_fd", wraps=parse_elf_fd) as parse,
        ):
            self.scan(apk)
        self.assertEqual((materialize.call_count, parse.call_count), (8, 8))
        self.assertEqual(self.binaries()[-1].reason_code, "native-elf-result-limit")
        self.assertEqual(self.context.native_scan_analysis.total_elf_bytes_read, 8 * len(ELF))
        self.assertEqual((self.binary_health().state, self.binary_health().skipped_items), (SourceState.PARTIAL, 1))

    def test_aggregate_exhaustion_in_physical_order(self):
        apk = self.apk(*((f"lib/a/{index}.so", build_elf()) for index in range(3)))
        snapshot = self.root / "snapshot.apk"
        capture_apk_snapshot(apk, snapshot)
        inventory = self.inventory(snapshot)
        shuffled = replace(inventory, retained_entries=tuple(reversed(inventory.retained_entries)))
        with patch.object(native, "materialize_native_payload", wraps=materialize_native_payload) as materialize:
            result = native.analyze_authoritative_native(
                snapshot, shuffled, self.root,
                policy=NativeIntegrationPolicy(8, 128),
                elf_policy=replace(DEFAULT_ELF_PARSER_POLICY, max_single_read=64, max_total_read_bytes=64),
            )
        self.assertEqual([b.entry.identity.physical_index for b in result.binaries], [1, 2, 3])
        self.assertEqual(result.total_elf_bytes_read, 128)
        self.assertEqual(result.binaries[-1].reason_code, "native-elf-read-budget")
        self.assertEqual(materialize.call_count, 2)

    def test_default_aggregate_ceiling_charges_full_usage_before_another_materialization(self):
        def exhaust_allowance(fd, *, policy):
            self.assertEqual(policy.max_total_read_bytes, 64 * MIB)
            result = parse_elf_fd(fd, policy=policy)
            return replace(result, bytes_read=policy.max_total_read_bytes)

        apk = self.apk(*((f"lib/a/{index}.so", ELF) for index in range(5)))
        with (
            patch.object(native, "materialize_native_payload", wraps=materialize_native_payload) as materialize,
            patch.object(native, "parse_elf_fd", side_effect=exhaust_allowance),
        ):
            self.scan(apk)
        self.assertEqual(materialize.call_count, 4)
        self.assertEqual(self.context.native_scan_analysis.total_elf_bytes_read, 256 * MIB)
        self.assertEqual(self.binary_health().reason_codes, ("native-elf-read-budget",))

    def test_oversized_entry_is_skipped_before_materialization_or_parser(self):
        apk = self.apk((LIB, ELF))
        inventory = self.inventory(apk)
        entry, = inventory.retained_entries
        self.assertEqual(NATIVE_MATERIALIZATION_MAX_UNCOMPRESSED_BYTES, 128 * MIB)
        self.assertEqual(NATIVE_MATERIALIZATION_READ_CHUNK_BYTES, MIB)
        self.assertEqual(DEFAULT_ELF_PARSER_POLICY.max_file_size, 128 * MIB)
        for size in (128 * MIB, 128 * MIB + 1):
            with self.subTest(size=size):
                declared = replace(entry, uncompressed_size=size, identity=replace(entry.identity, uncompressed_size=size))
                fixture = replace(inventory, retained_entries=(declared,), total_declared_native_bytes=size)
                failure = NativeMaterializationError("native-materialization-io-error", "Synthetic failure.")
                with (
                    patch.object(native, "materialize_native_payload", side_effect=failure) as materialize,
                    patch.object(native, "parse_elf_fd") as parse,
                ):
                    result = native.analyze_authoritative_native(apk, fixture, self.root)
                parse.assert_not_called()
                if size == 128 * MIB:
                    materialize.assert_called_once_with(apk, declared, self.root)
                    self.assertEqual(result.binaries[0].reason_code, "native-materialization-io-error")
                else:
                    materialize.assert_not_called()
                    self.assertEqual(result.binaries[0].reason_code, "native-materialization-oversized")

    def test_per_invocation_read_limit_is_reported_and_partial_bytes_are_charged(self):
        def bounded(snapshot, inventory, destination):
            return native.analyze_authoritative_native(
                snapshot, inventory, destination,
                elf_policy=replace(DEFAULT_ELF_PARSER_POLICY, max_single_read=48, max_total_read_bytes=63),
            )

        with patch.object(scanner, "analyze_authoritative_native", side_effect=bounded):
            self.scan(self.apk((LIB, ELF)))
        binary, = self.binaries()
        self.assertEqual(binary.parse_result.reason_code, "elf-read-budget")
        self.assertEqual(self.context.native_scan_analysis.total_elf_bytes_read, 16)
        health = self.binary_health()
        self.assertEqual((health.state, health.skipped_items), (SourceState.PARTIAL, 1))
        self.assertEqual(health.reason_codes, ("native-elf-budget-exceeded",))

    def test_invalid_parser_read_accounting_propagates_after_cleanup(self):
        def invalid_read_count(fd, *, policy):
            result = parse_elf_fd(fd, policy=policy)
            return replace(result, bytes_read=policy.max_total_read_bytes + 1)

        with patch.object(native, "parse_elf_fd", side_effect=invalid_read_count):
            with self.assertRaisesRegex(RuntimeError, "byte accounting"):
                self.scan(self.apk((LIB, ELF)))
        self.assertEqual(self.commands, [])
        self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_inventory_truncation_cannot_claim_complete(self):
        self.scan(
            self.apk((LIB, ELF), ("lib/a/second.so", ELF)),
            native_inventory_policy=NativeInventoryPolicy(1, len(ELF)),
        )
        health = self.binary_health()
        self.assertEqual((health.state, health.observed_items, health.skipped_items), (SourceState.PARTIAL, 1, 1))
        self.assertEqual(health.reason_codes, (
            "native-inventory-byte-limit", "native-inventory-entry-limit", "native-inventory-incomplete",
        ))


if __name__ == "__main__":
    unittest.main()
