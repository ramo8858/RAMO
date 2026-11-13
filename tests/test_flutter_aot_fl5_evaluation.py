"""Synthetic tests of the private evaluator, separate from release acceptance."""

from __future__ import annotations

import hashlib
import io
import json
import os
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest.mock import patch

from ramo.core.workspace import temporary_scan_workspace
from ramo.native.flutter_aot_compat import DartAotStatus
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.tests import evaluate_flutter_aot_fl5 as evaluation
from ramo.tests.test_flutter_aot_compat_fl4 import LEGACY, OFFSETS, SECRET, VERSION, _data, _features, _fixture
from ramo.tests.test_flutter_evidence_fl1 import APP, app_elf
from ramo.tests.test_flutter_fl2 import _FlutterFixture


class FlutterAotEvaluationTests(_FlutterFixture):
    def evaluate(self, apk):
        def workspace():
            return temporary_scan_workspace(parent=self.workspace_parent)

        with patch.object(evaluation, "temporary_scan_workspace", side_effect=workspace):
            report = evaluation.evaluate_fixture(apk, "arm64-v8a")
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return report

    def test_synthetic_candidate_records_both_digests_and_exact_offsets(self):
        image = _fixture()
        apk = self.apk((APP, image))
        original = apk.read_bytes()
        result = self.evaluate(apk)
        self.assertEqual(result["apk_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["libapp_sha256"], hashlib.sha256(image).hexdigest())
        self.assertEqual(result["probe_status"], DartAotStatus.CANDIDATE_UNVERIFIED.value)
        self.assertEqual(result["identity"]["physical_index"], 1)
        self.assertEqual(result["elf"], {
            "status": "parsed", "reason_code": "elf-parsed", "class_bits": 64,
            "machine": 183, "endianness": "little", "type": 3,
        })
        self.assertEqual([row["file_offset"] for row in result["regions"]], list(OFFSETS))
        self.assertEqual(len(result["snapshot_symbols"]), 4)
        self.assertEqual(result["format_ids"], {"vm-data": VERSION.decode(), "isolate-data": VERSION.decode()})
        self.assertEqual(result, self.evaluate(apk))
        self.assertEqual(apk.read_bytes(), original)
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertNotIn(SECRET.decode(), json.dumps(result))

    def test_negative_control_has_no_regions_or_inferred_release(self):
        other_format = b"a" * 32
        header = _data(_features(), version=other_format)
        image = _fixture(vm=header, isolate=header)
        result = self.evaluate(self.apk((APP, image)))
        self.assertEqual(result["probe_status"], DartAotStatus.UNKNOWN.value)
        self.assertEqual(result["probe_reason_code"], "aot-snapshot-version-unknown")
        self.assertEqual((result["regions"], result["format_ids"], result["profile"]), ([], {}, None))
        self.assertEqual(len(result["snapshot_symbols"]), 4)
        self.assertNotIn(other_format.decode(), json.dumps(result))

    def test_stripped_symbols_and_incompatible_machine_keep_symbolic_status(self):
        for image, reason in (
            (app_elf(), "aot-dynamic-symbols-unavailable"),
            (_fixture(machine=62), "aot-elf-abi-unsupported"),
        ):
            with self.subTest(reason=reason):
                result = self.evaluate(self.apk((APP, image)))
                self.assertEqual(result["probe_reason_code"], reason)
                self.assertEqual(result["regions"], [])

    def test_conflicting_symbols_preserve_unknown_and_bound_ledger_rows(self):
        image = _fixture(names=(LEGACY[0],) * 20)
        result = self.evaluate(self.apk((APP, image)))
        self.assertEqual((result["probe_status"], result["probe_reason_code"]),
                         (DartAotStatus.UNKNOWN.value, "aot-snapshot-symbol-conflict"))
        self.assertEqual(result["regions"], [])
        self.assertEqual(len(result["snapshot_symbols"]), 16)
        self.assertEqual(result["snapshot_symbols_omitted"], 4)

    def test_missing_and_noncanonical_abi_entries_are_rejected(self):
        for apk_entries, reason in (
            ((), "evaluation-exact-abi-entry-required"),
            ((("lib//arm64-v8a/libapp.so", _fixture()),), "aot-descriptor-unverified"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.evaluate(self.apk(*apk_entries))

    def test_hash_is_bounded_and_rejects_short_or_growing_input(self):
        for contents, size, limit, reason in (
            (b"abcd", 4, 3, "evaluation-hash-size-limit"),
            (b"ab", 4, 4, "evaluation-hash-short-read"),
            (b"abcde", 4, 4, "evaluation-hash-size-changed"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                evaluation._sha256(io.BytesIO(contents), size, limit)

    def test_snapshot_or_payload_mutation_aborts_before_publication(self):
        apk = self.apk((APP, _fixture()))
        probe = evaluation.probe_authoritative_dart_aot
        parse = evaluation.parse_elf_fd

        def mutate_snapshot(snapshot, *args):
            result = probe(snapshot, *args)
            with snapshot.open("ab") as handle:
                handle.write(b"!")
            return result

        def mutate_payload(fd, **kwargs):
            result = parse(fd, **kwargs)
            os.lseek(fd, result.file_size - 1, os.SEEK_SET)
            os.write(fd, b"!")
            os.ftruncate(fd, result.file_size + 1)
            return result

        for target, effect, reason in (
            ("probe_authoritative_dart_aot", mutate_snapshot, "evaluation-snapshot-changed"),
            ("parse_elf_fd", mutate_payload, "evaluation-hash-size-changed"),
        ):
            with (self.subTest(reason=reason), patch.object(evaluation, target, side_effect=effect),
                  self.assertRaisesRegex(ValueError, reason)):
                self.evaluate(apk)
            self.assertEqual(list(self.workspace_parent.iterdir()), [])

    def test_cleanup_failure_is_path_free_and_writes_no_ledger(self):
        apk = self.apk((APP, _fixture()))

        @contextmanager
        def fail_after_cleanup(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        with (patch.object(evaluation, "materialize_native_payload", side_effect=fail_after_cleanup),
              patch.object(evaluation.sys, "platform", "linux"),
              redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error):
            code = evaluation.main([str(apk), "--abi", "arm64-v8a"])
        self.assertEqual(code, 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(error.getvalue().strip(), "native-materialization-cleanup-failed")
