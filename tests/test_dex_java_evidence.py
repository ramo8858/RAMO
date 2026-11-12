"""Synthetic DEX/JADX handoff tests; native descriptor traversal runs on POSIX."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import unittest
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ramo.core import dex_jadx, java_evidence, jadx_output
from ramo.core.dex_class_inventory import JadxAssessmentError
from ramo.core.dex_integrity import DexError
from ramo.models import ToolRun
from ramo.tests.evaluate_dex_jadx import _summary
from ramo.tests.runtime_fakes import TestRuntimeContainment
from ramo.tests.test_dex_1 import DexFixture
from ramo.tests.test_dex_2 import class_dex


_GOOD = "package safe; class Good {}\n"
_NEXT = "package next; class Other {}\n"
_FAKE = r'''
import hashlib
import json
import sys
from pathlib import Path

plans, *args = sys.argv[1:]
if args == ["--version"]:
    print("1.5.5")
    sys.exit(0)
assert "--no-res" in args and sys.stdin.read() == ""
staged = Path(args[-1])
assert staged.name == "payload.dex"
exit_code, files = json.loads(plans)[hashlib.sha256(staged.read_bytes()).hexdigest()]
out = Path(args[args.index("--output-dir") + 1]) / "sources"
for relative, text in files:
    path = out / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("{WORKSPACE}", str(Path.cwd())).encode("utf-8"))
if exit_code:
    print("ERROR - finished with errors, count: 1", file=sys.stderr)
sys.exit(exit_code)
'''


class _WindowsDescriptorModel:
    """Exercise checks and transactions on Windows; never used by the evaluator itself."""

    O_DIRECTORY = 1 << 27
    O_NONBLOCK = 0

    def __init__(self):
        self.directories = {}
        self.files = {}
        self.next_fd = -1

    def open(self, name, flags, *, dir_fd=None):
        path = Path(name) if dir_fd is None else self.directories[dir_fd] / name
        if flags & self.O_DIRECTORY:
            if not stat.S_ISDIR(path.lstat().st_mode):
                raise NotADirectoryError(path)
            fd = self.next_fd
            self.next_fd -= 1
            self.directories[fd] = path
            return fd
        if not stat.S_ISREG(path.lstat().st_mode):
            raise OSError(path)
        fd = os.open(path, flags)
        self.files[fd] = path
        return fd

    def close(self, fd):
        if fd < 0:
            del self.directories[fd]
        else:
            del self.files[fd]
            os.close(fd)

    def fstat(self, fd):
        if fd < 0:
            return self.directories[fd].lstat()
        opened = os.fstat(fd)
        named = self.files[fd].lstat()
        # Windows pathname and descriptor ctime can describe different events.
        # The model uses the same stat view for both when the inode matches.
        return named if (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino) else opened

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert not follow_symlinks
        return (self.directories[dir_fd] / name).lstat()


class _DexJavaEvidenceFixture(DexFixture):
    def setUp(self):
        super().setUp()
        self.script = self.root / "synthetic-jadx.py"
        self.script.write_text(_FAKE, encoding="utf-8")
        self.launches = []
        self.plans = {}
        self.dex = class_dex("Lsafe/Good;")
        self.write_apk(("classes.dex", self.dex))
        self.add_plan(self.dex, [("safe/Good.java", _GOOD)])

    def add_plan(self, dex, files, *, exit_code=0):
        self.plans[hashlib.sha256(dex).hexdigest()] = (exit_code, files)

    @contextmanager
    def fake_jadx(self, *, handoff: bool):
        real_popen = subprocess.Popen

        def start(command, **kwargs):
            self.assertEqual(Path(command[0]), Path(sys.executable).resolve())
            if os.name == "nt" and "SystemRoot" in os.environ:
                kwargs["env"] = {**kwargs["env"], "SystemRoot": os.environ["SystemRoot"]}
            self.launches.append(Path(kwargs["cwd"]))
            return real_popen([command[0], str(self.script), json.dumps(self.plans), *command[1:]], **kwargs)

        with ExitStack() as stack:
            stack.enter_context(patch.object(dex_jadx, "_resolve_jadx", return_value=Path(sys.executable).resolve()))
            stack.enter_context(patch.object(dex_jadx, "create_runtime_containment", return_value=TestRuntimeContainment()))
            stack.enter_context(patch.object(subprocess, "Popen", side_effect=start))
            if handoff and os.name == "nt":
                model = _WindowsDescriptorModel()
                stack.callback(self.assertEqual, model.directories, {})
                stack.callback(self.assertEqual, model.files, {})
                stack.enter_context(patch.object(java_evidence, "os", model))
                stack.enter_context(patch.object(java_evidence, "_supports_evidence_reading", return_value=True))
                stack.enter_context(patch.object(dex_jadx, "_supports_evidence_reading", return_value=True))
            yield

    def run_fake(self, consumer=None, *, limits=dex_jadx.JadxLimits()):
        with self.fake_jadx(handoff=consumer is not None):
            if consumer is None:
                return dex_jadx.evaluate_dex_jadx(self.apk, trusted_offline_environment=True, limits=limits)
            return dex_jadx._evaluate_dex_jadx_with_evidence(
                self.apk, consumer, trusted_offline_environment=True, limits=limits,
            )

    def output(self, name="safe/Good.java"):
        return self.launches[-1] / "jadx" / "sources" / name


class DexJavaEvidenceTests(_DexJavaEvidenceFixture):
    def assert_failure(self, pair, reason):
        evaluation, handoff = pair
        self.assertEqual((handoff.status, handoff.reason, handoff.values), ("failed", reason, ()))
        self.assertIn(reason, evaluation.reasons)
        self.assertNotIn(str(self.root), repr(pair))
        for workspace in self.launches:
            self.assertNotIn(str(workspace), repr(pair))
        return evaluation

    def test_exact_ledger_and_opaque_handoff_preserve_raw_bytes_and_provenance(self):
        self.write_apk(("assets/synthetic.txt", b"not a DEX"), ("classes.dex", self.dex))
        self.add_plan(self.dex, [("safe/Good.java", _GOOD + "// private {WORKSPACE}\n")], exit_code=3)
        consume = dex_jadx._consume_evidence
        held = []

        def inspect(ledger, *args, **kwargs):
            entry, = ledger.files
            self.assertEqual(ledger.dex.ordinal, 1)
            self.assertEqual(ledger.dex.name, "classes.dex")
            self.assertGreater(ledger.dex.central_offset, ledger.dex.local_offset)
            self.assertEqual(ledger.dex_digest, hashlib.sha256(self.dex).digest())
            self.assertEqual(entry.parts, ("safe", "Good.java"))
            self.assertEqual(entry.target, entry.parts)
            expected = self.output().read_bytes()
            self.assertEqual(entry.metadata.st_size, len(expected))
            self.assertEqual(entry.digest, hashlib.sha256(expected).digest())
            return consume(ledger, *args, **kwargs)

        def consumer(items):
            held.append(items)
            identity, data = next(items)
            self.assertEqual(identity, (1, 1))
            self.assertEqual(data, self.output().read_bytes())
            self.assertIn(str(self.launches[-1]).encode(), data)
            return len(data)

        with patch.object(dex_jadx, "_consume_evidence", side_effect=inspect):
            evaluation, handoff = self.run_fake(consumer)
        run, = evaluation.runs
        self.assertEqual((run.exit_code, run.coverage), (3, "partial"))
        self.assertEqual(handoff, ("committed", "ok", ((1, run.output.accepted_java_bytes),)))
        self.assertTrue(run.workspace_path_removed)
        self.assertTrue(all(not workspace.exists() for workspace in self.launches))
        self.assertEqual(list(held[0]), [])
        for payload in (asdict(evaluation), _summary(evaluation)):
            serialized = json.dumps(payload)
            for marker in ("fingerprint", "Good.java", "class Good", "ramo-scan-", "WORKSPACE"):
                self.assertNotIn(marker, serialized)

    def test_quarantine_and_exclusions_share_the_original_acceptance_predicate(self):
        files = [
            ("m0/A.java", "package m0; class A {}"),
            ("M0/sub/B.java", "package M0.sub; class B {}"),
            ("leaf/A.java", "package leaf; class A {}"),
            ("leaf/a.java", "package leaf; class a {}"),
            ("\u00e9/X.java", "package \u00e9; class X {}"),
            ("e\u0301/Y.java", "package e\u0301; class Y {}"),
            ("ambig/Only.java", "package ambig; class Only {}"),
            ("safe/Bad.java", "package safe; class Bad {"),
            ("safe/NoDeclaration.java", "package safe; // no declaration"),
            ("safe/Warning.java", "package safe; class Warning { /* JADX WARN: partial */ }"),
            ("safe/Error.java", "package safe; class Error { /* JADX ERROR: failed */ }"),
            ("safe/Unmapped.java", "package safe; class Unmapped {}"),
            ("safe/Zed.java", "package safe; class Zed {}"),
            ("safe/Good.java", _GOOD),
        ]
        targets = [f"L{name.removesuffix('.java')};" for name, _ in files if "Unmapped" not in name]
        targets.extend(("Lsafe/Missing;", "Lambig/only;"))
        self.dex = class_dex(*targets)
        self.write_apk(("classes.dex", self.dex))
        # Project conflicting physical names on Windows; accepted names stay real.
        replacements = {"m0": "m0-lower", "M0": "m0-upper", "a.java": "case-lower.java"} if os.name == "nt" else {}
        aliases = {physical: logical for logical, physical in replacements.items()}
        files = [("/".join(replacements.get(part, part) for part in name.split("/")), data) for name, data in files]
        self.add_plan(self.dex, files, exit_code=3)
        original_scan = os.scandir
        original_inspect = jadx_output.inspect_java_output
        results = []

        @contextmanager
        def projected_scan(path):
            with original_scan(path) as entries:
                projected = [SimpleNamespace(name=aliases.get(entry.name, entry.name), path=entry.path) for entry in entries]
            yield iter(reversed(projected) if reverse else projected)

        def inspect(*args, **kwargs):
            with patch.object(jadx_output.os, "scandir", projected_scan):
                return original_inspect(*args, **kwargs)

        def consumer(items):
            self.assertEqual(list(items), [((0, 1), _GOOD.encode()), ((0, 2), b"package safe; class Zed {}")])
            return 2

        for reverse in (False, True):
            with ExitStack() as patches:
                patches.enter_context(patch.object(dex_jadx, "inspect_java_output", side_effect=inspect))
                if os.name == "nt":
                    patches.enter_context(patch.object(dex_jadx, "_supports_distinct_names", return_value=True))
                evaluation, handoff = self.run_fake(consumer)
            run, = evaluation.runs
            self.assertEqual(handoff, ("committed", "ok", ((0, 2),)))
            self.assertEqual(run.reason, "java-output-quarantined")
            self.assertEqual(run.output.quarantined_java_files, 6)
            self.assertEqual(run.output.source_ambiguous_java_files, 3)
            self.assertEqual(run.output.incomplete_files, 2)
            self.assertEqual(run.output.missing_paths, 2)
            self.assertEqual((run.output.warning_files, run.output.error_files, run.output.unmapped_declarations), (1, 1, 1))
            results.append(run.output)
        self.assertEqual(*results)

    def test_zero_exit_without_output_never_opens_consumer(self):
        self.add_plan(self.dex, [])
        evaluation = self.assert_failure(
            self.run_fake(lambda _: self.fail("called with empty output")), "java-output-missing",
        )
        run, = evaluation.runs
        self.assertEqual((run.exit_code, run.reason), (0, "java-output-missing"))

    def test_no_consumer_does_not_construct_a_ledger_or_use_reader(self):
        with (
            patch.object(dex_jadx, "_AcceptedLedger", side_effect=AssertionError("constructed")),
            patch.object(dex_jadx, "_consume_evidence", side_effect=AssertionError("called")),
        ):
            run, = self.run_fake().runs
        self.assertEqual((run.status, run.reason, run.output.accepted_java_files), ("exited-zero", "java-emission-unverified", 1))

    def test_missing_platform_capabilities_fail_before_opening_apk(self):
        with (
            patch.object(dex_jadx, "_supports_evidence_reading", return_value=False),
            patch.object(dex_jadx, "materialize_apk_dex", side_effect=AssertionError("opened")),
        ):
            result = dex_jadx._evaluate_dex_jadx_with_evidence(self.apk, lambda _: 0, trusted_offline_environment=True)
        self.assert_failure(result, "java-evidence-platform-unsupported")
        if os.name == "nt":
            self.assertFalse(java_evidence._supports_evidence_reading())

    def test_missing_environment_opt_in_fails_before_opening_apk(self):
        with patch.object(dex_jadx, "materialize_apk_dex", side_effect=AssertionError("opened")):
            result = dex_jadx._evaluate_dex_jadx_with_evidence(self.apk, lambda _: 0)
        self.assert_failure(result, "trusted-evaluation-environment-required")

    def test_mutation_and_same_size_replacement_fail_closed(self):
        for mutation in ("different-size", "same-size", "replacement", "directory"):
            def consumer(items):
                file = self.output()
                if mutation == "directory":
                    file.parent.rename(file.parent.with_name("previous"))
                    file.parent.mkdir()
                elif mutation == "replacement":
                    file.rename(file.with_name("previous.java"))
                content = _GOOD.encode() if mutation in ("directory", "replacement") else _GOOD.replace("Good", "Fake").encode()
                file.write_bytes(content + (b" " if mutation == "different-size" else b""))
                return sum(1 for _ in items)

            with self.subTest(mutation=mutation):
                evaluation = self.assert_failure(self.run_fake(consumer), "java-evidence-identity-changed")
                self.assertTrue(evaluation.runs[0].workspace_path_removed)

    def test_digest_is_independently_checked_and_read_error_cannot_be_swallowed(self):
        def consumer(items):
            self.output().write_bytes(_GOOD.replace("Good", "Fake").encode())
            with patch.object(java_evidence, "_modification_metadata_matches", return_value=True):
                with self.assertRaisesRegex(java_evidence._EvidenceError, "java-evidence-digest-mismatch"):
                    next(items)
                self.assertEqual(list(items), [])
            return 0

        self.assert_failure(self.run_fake(consumer), "java-evidence-digest-mismatch")

    def test_replacement_after_last_delivery_invalidates_transaction(self):
        delivered = []

        def consumer(items):
            self.assertEqual(len(list(items)), 1)
            delivered.append(True)
            self.output().write_bytes(b"changed after delivery")
            return 1

        self.assert_failure(self.run_fake(consumer), "java-evidence-identity-changed")
        self.assertEqual(delivered, [True])

    def test_symlink_and_hardlink_replacements_are_rejected(self):
        target = self.root / "unrelated.java"
        target.write_bytes(_GOOD.encode())
        probe = self.root / "link-probe"
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                make_link = Path.symlink_to if kind == "symlink" else Path.hardlink_to
                try:
                    make_link(probe, target)
                except OSError:
                    if kind == "symlink" and os.name == "nt":
                        self.skipTest("The Windows host cannot create a symbolic link.")
                    raise
                probe.unlink()

                def consumer(items):
                    path = self.output()
                    path.unlink()
                    make_link(path, target)
                    return sum(1 for _ in items)

                self.assert_failure(self.run_fake(consumer), "java-evidence-identity-changed")
                self.assertEqual(target.read_bytes(), _GOOD.encode())

    @unittest.skipUnless(java_evidence._supports_evidence_reading(), "requires native descriptor-relative opens")
    def test_symlink_inserted_after_leaf_stat_is_rejected_at_open(self):
        target = self.root / "unrelated.java"
        target.write_bytes(_GOOD.encode())
        open_file = os.open
        attempted = []

        def consumer(items):
            file = self.output()

            def replace_before_open(name, flags, *args, **kwargs):
                if name == file.name:
                    self.assertTrue(flags & os.O_NOFOLLOW)
                    self.assertIsNotNone(kwargs.get("dir_fd"))
                    file.unlink()
                    file.symlink_to(target)
                    attempted.append(True)
                return open_file(name, flags, *args, **kwargs)

            with patch.object(java_evidence.os, "open", side_effect=replace_before_open):
                return sum(1 for _ in items)

        self.assert_failure(self.run_fake(consumer), "java-evidence-identity-changed")
        self.assertEqual(attempted, [True])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a POSIX FIFO")
    def test_special_file_replacement_is_rejected(self):
        def consumer(items):
            file = self.output()
            file.unlink()
            os.mkfifo(file)
            return sum(1 for _ in items)

        self.assert_failure(self.run_fake(consumer), "java-evidence-identity-changed")

    def two_dex(self):
        other = class_dex("Lnext/Other;")
        self.write_apk(("classes.dex", self.dex), ("classes2.dex", other))
        self.add_plan(other, [("next/Other.java", _NEXT)])
        return other

    def assert_second_dex_failure(self, reason, **options):
        delivered = []

        def consumer(items):
            identity, data = next(items)
            self.assertEqual(data, _GOOD.encode())
            delivered.append(identity.dex_ordinal)
            return 7

        evaluation = self.assert_failure(self.run_fake(consumer, **options), reason)
        first, second = evaluation.runs
        self.assertEqual(first.output.accepted_java_files, 1)
        self.assertEqual(delivered, [0])
        self.assertTrue(first.workspace_path_removed)
        self.assertEqual(second.reason, reason)
        return second

    def test_second_dex_execution_failure_rolls_back_earlier_evidence(self):
        other = self.two_dex()
        real_invoke = dex_jadx._invoke
        for exit_code, started, status, reason in (
            (-11, True, "crashed", "jadx-crash"),
            (None, False, "execution-rejected", "jadx-execution-failed"),
        ):
            def invoke(command, *args):
                if command[-1].endswith("payload.dex") and Path(command[-1]).read_bytes() == other:
                    failure = ToolRun(name="DEX-only JADX", command=[], status="failed", exit_code=exit_code)
                    return failure, b"", started
                return real_invoke(command, *args)

            with self.subTest(reason=reason), patch.object(dex_jadx, "_invoke", side_effect=invoke):
                second = self.assert_second_dex_failure(reason)
                self.assertEqual((second.status, second.coverage), (status, "unavailable"))
                self.assertTrue(second.workspace_path_removed)
                legacy = self.run_fake()
                self.assertEqual((legacy.status, legacy.reasons, legacy.usable_output_dex), ("assessed", (), 1))
                self.assertEqual((legacy.runs[1].status, legacy.runs[1].reason), (status, reason))

    def test_second_dex_class_inventory_read_failure_rolls_back(self):
        other = self.two_dex()
        real_read = dex_jadx.read_class_targets

        def read_targets(handle, budget):
            if handle.read() == other:
                raise OSError(f"private inventory path: {self.root}")
            return real_read(handle, budget)

        with patch.object(dex_jadx, "read_class_targets", side_effect=read_targets):
            second = self.assert_second_dex_failure("dex-class-read-failed")
        self.assertEqual((second.dex_status, second.status), ("materialized", "not-invoked"))

    def test_second_dex_payload_integrity_failure_rolls_back(self):
        other = bytearray(class_dex("Lnext/Other;"))
        other[12] ^= 1  # ZIP CRC remains valid; the DEX header digest does not.
        self.write_apk(("classes.dex", self.dex), ("classes2.dex", bytes(other)))
        second = self.assert_second_dex_failure("dex-sha1-mismatch")
        self.assertEqual((second.dex_status, second.status), ("rejected", "not-invoked"))

    def test_second_dex_without_usable_java_rolls_back(self):
        other = self.two_dex()
        for files, reason in (
            ([], "java-output-missing"),
            ([("next/Other.java", "package next; class Other {")], "java-output-no-verified-files"),
        ):
            with self.subTest(reason=reason):
                self.add_plan(other, files)
                second = self.assert_second_dex_failure(reason)
                self.assertEqual((second.dex_status, second.exit_code, second.output.accepted_java_files), ("materialized", 0, 0))

    def test_second_dex_workspace_rejection_rolls_back(self):
        other = self.two_dex()
        self.add_plan(other, [("next/private.txt", "unexpected synthetic output")])
        second = self.assert_second_dex_failure("java-output-file-invalid")
        self.assertEqual(second.coverage, "rejected")
        self.assertTrue(second.workspace_path_removed)

    def test_benign_absence_is_limited_to_no_canonical_dex_or_verified_empty_dex(self):
        empty = class_dex()
        for entries, status, run_reasons in (
            (("assets/synthetic.txt", b"resources only"), "no-canonical-dex", []),
            (("classes.dex", empty), "not-invoked", ["dex-no-class-definitions"]),
        ):
            with self.subTest(status=status):
                self.write_apk(entries)
                evaluation, handoff = self.run_fake(lambda _: self.fail("called for absent Java"))
                self.assertEqual(handoff, ("no-evidence", "java-evidence-unavailable", ()))
                self.assertEqual(evaluation.status, status)
                self.assertEqual([run.reason for run in evaluation.runs], run_reasons)
                self.assertEqual(self.launches, [])

        self.write_apk(("classes.dex", self.dex), ("classes2.dex", empty))
        evaluation, handoff = self.run_fake(lambda items: sum(1 for _ in items))
        self.assertEqual(handoff, ("committed", "ok", ((0, 1),)))
        self.assertEqual(evaluation.runs[1].reason, "dex-no-class-definitions")
        self.assertEqual(len(self.launches), 2)

    def test_consumer_exception_after_partial_iteration_rolls_back_entire_batch(self):
        # Add a second file to DEX 2, so the consumer fails before exhausting it.
        other = class_dex("Lnext/Other;", "Lnext/Spare;")
        self.write_apk(("classes.dex", self.dex), ("classes2.dex", other))
        self.add_plan(other, [("next/Other.java", _NEXT), ("next/Spare.java", "package next; class Spare {}")])
        held = []

        def consumer(items):
            held.append(items)
            identity, _ = next(items)
            if identity.dex_ordinal == 1:
                raise ValueError(f"private details: {self.output()} {_NEXT}")
            return 7

        with redirect_stdout(io.StringIO()) as console, redirect_stderr(io.StringIO()) as errors:
            evaluation = self.assert_failure(self.run_fake(consumer), "java-evidence-consumer-failed")
        self.assertEqual([run.workspace_path_removed for run in evaluation.runs], [True, True])
        self.assertEqual([list(items) for items in held], [[], []])
        self.assertEqual((console.getvalue(), errors.getvalue()), ("", ""))
        self.assertNotIn(_NEXT, repr(evaluation))

    def test_unconsumed_or_unbounded_consumer_results_are_rejected(self):
        def invalid(items):
            list(items)
            return b"private raw value"

        for consumer, reason in (
            (lambda _: 0, "java-evidence-consumer-incomplete"),
            (invalid, "java-evidence-consumer-result-invalid"),
        ):
            with self.subTest(reason=reason):
                evaluation = self.assert_failure(self.run_fake(consumer), reason)
                self.assertNotIn("private raw value", repr(evaluation))

    def test_cumulative_read_budget_and_per_dex_budget(self):
        self.two_dex()
        real_consume = dex_jadx._consume_evidence
        for max_files, max_bytes, max_dex_bytes in ((1, 4096, 4096), (2, len(_GOOD), 4096), (2, 4096, len(_GOOD) - 1)):
            seen = []
            read_budget = jadx_output.JavaBudget(max_files, max_bytes)

            def cap(ledger, workspace, roots, consumer, batch_budget, *, max_bytes, deadline):
                seen.append(batch_budget)
                return real_consume(ledger, workspace, roots, consumer, read_budget, max_bytes=max_dex_bytes, deadline=deadline)

            with self.subTest(max_files=max_files, max_bytes=max_bytes, max_dex_bytes=max_dex_bytes):
                with patch.object(dex_jadx, "_consume_evidence", side_effect=cap):
                    self.assert_failure(self.run_fake(lambda items: sum(1 for _ in items)), "java-evidence-budget")
                self.assertIs(seen[0], seen[-1])
                self.assertEqual(len(seen), 2 if max_dex_bytes == 4096 else 1)

    def test_existing_output_budget_failure_also_rolls_back_earlier_evidence(self):
        self.two_dex()
        second = self.assert_second_dex_failure("java-output-budget", limits=dex_jadx.JadxLimits(max_java_files=1))
        self.assertEqual(second.status, "not-invoked")

    def test_expired_read_deadline_rejects_without_calling_consumer(self):
        real_consume = dex_jadx._consume_evidence

        def expire(*args, **kwargs):
            return real_consume(*args, **{**kwargs, "deadline": -1.0})

        with patch.object(dex_jadx, "_consume_evidence", side_effect=expire):
            self.assert_failure(self.run_fake(lambda _: self.fail("called")), "java-evidence-timeout")

    def test_multi_dex_commit_preserves_partial_recovery_and_waits_for_cleanup(self):
        other = self.two_dex()
        self.add_plan(other, [("next/Other.java", _NEXT)], exit_code=3)
        real_materialize = dex_jadx.materialize_apk_dex
        real_result = dex_jadx._HandoffTransaction.result
        events = []

        @contextmanager
        def track_materialization(apk):
            with real_materialize(apk) as batch:
                yield batch
                self.assertTrue(all(not workspace.exists() for workspace in self.launches))
            events.append("materialization-closed")

        def result(transaction):
            self.assertEqual(events, [0, 1, "materialization-closed"])
            return real_result(transaction)

        def consumer(items):
            identity, data = next(items)
            self.assertEqual(data, (_GOOD, _NEXT)[identity.dex_ordinal].encode())
            events.append(identity.dex_ordinal)
            return identity.dex_ordinal

        with (
            patch.object(dex_jadx, "materialize_apk_dex", track_materialization),
            patch.object(dex_jadx._HandoffTransaction, "result", result),
        ):
            evaluation, handoff = self.run_fake(consumer)
        self.assertEqual(handoff, ("committed", "ok", ((0, 0), (1, 1))))
        self.assertTrue(all(run.workspace_path_removed for run in evaluation.runs))
        self.assertEqual((evaluation.runs[1].exit_code, evaluation.runs[1].coverage), (3, "partial"))

    def test_second_dex_cleanup_error_after_consumption_rolls_back(self):
        self.two_dex()
        original_workspace = dex_jadx.temporary_scan_workspace
        for error, reason in (
            (OSError(f"private cleanup error for {self.root}"), "java-evidence-cleanup-failed"),
            (JadxAssessmentError("workspace-directory-replaced"), "workspace-directory-replaced"),
        ):
            self.launches.clear()
            delivered = []

            @contextmanager
            def cleanup_error():
                with original_workspace() as workspace:
                    yield workspace
                if len(self.launches) == 3:
                    raise error

            def consumer(items):
                identity, _ = next(items)
                delivered.append(identity.dex_ordinal)
                return 1

            with self.subTest(reason=reason), patch.object(dex_jadx, "temporary_scan_workspace", cleanup_error):
                evaluation = self.assert_failure(self.run_fake(consumer), reason)
                self.assertEqual(delivered, [0, 1])
                self.assertEqual([run.workspace_path_removed for run in evaluation.runs], [True, True])

    def test_decompilation_or_probe_workspace_left_on_disk_rolls_back(self):
        original_workspace = dex_jadx.temporary_scan_workspace
        for skip_probe_cleanup in (False, True):
            self.launches.clear()
            with self.subTest(probe=skip_probe_cleanup), ExitStack() as retained:
                @contextmanager
                def cleanup_missing():
                    if bool(self.launches) != skip_probe_cleanup:
                        yield retained.enter_context(original_workspace())
                    else:
                        with original_workspace() as workspace:
                            yield workspace

                with patch.object(dex_jadx, "temporary_scan_workspace", cleanup_missing):
                    evaluation = self.assert_failure(
                        self.run_fake(lambda items: sum(1 for _ in items)), "java-evidence-cleanup-failed",
                    )
                self.assertEqual(len(self.launches), 1 if skip_probe_cleanup else 2)
                self.assertIs(evaluation.runs[0].workspace_path_removed, None if skip_probe_cleanup else False)

    def test_dex_materialization_cleanup_error_rolls_back(self):
        original_materialize = dex_jadx.materialize_apk_dex

        @contextmanager
        def cleanup_error(apk):
            with original_materialize(apk) as batch:
                yield batch
            raise DexError("dex-cleanup-failed")

        with patch.object(dex_jadx, "materialize_apk_dex", cleanup_error):
            self.assert_failure(self.run_fake(lambda items: sum(1 for _ in items)), "dex-cleanup-failed")
