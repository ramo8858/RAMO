"""Synthetic descriptor and fake JADX tests for the internal DEX-only path."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ramo.core import dex_class_inventory, dex_jadx, jadx_output
from ramo.core.dex_class_inventory import (
    ClassBudget, DestinationAliases, JadxAssessmentError, PathClaims, count_source_aliases, read_class_targets,
)
from ramo.core.runtime_containment import RuntimeContainmentPolicy, RuntimeFailure
from ramo.core.resource_limits import audit_workspace
from ramo.core.workspace import temporary_scan_workspace
from ramo.tests.evaluate_dex_jadx import _repeat_comparison, _summary
from ramo.tests.runtime_fakes import DirectProcessTestMonitor, TestRuntimeContainment
from ramo.tests.test_dex_1 import DexFixture, _dex, _seal


def class_dex(*descriptors: str, version: bytes = b"037") -> bytes:
    if not descriptors:
        return _dex(version)
    count = len(descriptors)
    strings = 112
    types = strings + 4 * count
    classes = types + 4 * count
    data_start = classes + 32 * count
    result = bytearray(data_start)
    result[:8] = b"dex\n" + version + b"\0"
    struct.pack_into("<II", result, 36, 112, 0x12345678)
    struct.pack_into("<4I", result, 56, count, strings, count, types)
    struct.pack_into("<2I", result, 96, count, classes)
    for index, descriptor in enumerate(descriptors):
        struct.pack_into("<I", result, strings + 4 * index, len(result))
        struct.pack_into("<I", result, types + 4 * index, index)
        struct.pack_into("<8I", result, classes + 32 * index, index, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, 0, 0)
        units = descriptor.encode("utf-16-le")
        encoded = "".join(chr(unit[0]) for unit in struct.iter_unpack("<H", units))
        length = len(encoded)
        assert length < 128
        result.append(length)
        result.extend(encoded.encode("utf-8", errors="surrogatepass"))
        result.append(0)
    result.extend(b"\0" * (-len(result) % 4))
    struct.pack_into("<I", result, 52, len(result))
    items = ((0, 1, 0), (1, count, strings), (2, count, types),
             (6, count, classes), (0x2002, count, data_start), (0x1000, 1, len(result)))
    result.extend(struct.pack("<I", len(items)))
    for item_type, count, offset in items:
        result.extend(struct.pack("<HHII", item_type, 0, count, offset))
    struct.pack_into("<I", result, 32, len(result))
    struct.pack_into("<II", result, 104, len(result) - data_start, data_start)
    return _seal(result)


_FAKE_JADX = r'''
import os
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

mode, *args = sys.argv[1:]
if mode.startswith("jvm-temp-"):
    jvm = dict(option[2:].split("=", 1) for option in shlex.split(os.environ["JAVA_TOOL_OPTIONS"])
               if option.startswith("-D"))
    home = Path(jvm["user.home"])
    jvm_tmp = Path(jvm["java.io.tmpdir"])
    assert home.is_absolute() and jvm_tmp.is_absolute()
    assert home == Path.cwd() / "tool" == Path(os.environ["HOME"]) == Path(os.environ["TMPDIR"])
    assert jvm_tmp == home / "tmp" == Path(os.environ["JADX_TMP_DIR"])
    assert Path(os.environ["JADX_CONFIG_DIR"]) == home / "config"
    assert Path(os.environ["JADX_CACHE_DIR"]) == home / "cache"
    if os.name == "posix":
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in (home, jvm_tmp))
    created = tempfile.mkdtemp(prefix="jadx-instance-", dir=jvm_tmp)
    print("synthetic JVM temporary directory: " + created, file=sys.stderr)
if args == ["--version"]:
    print("1.5.4" if mode == "unsupported-tool" else "1.5.5")
    sys.exit(0)

assert "--no-res" in args and args[-1].endswith("payload.dex")
assert "RAMO_JADX_TEST_SECRET" not in os.environ
assert sys.stdin.read() == ""
input_path = Path(args[-1])
payload = input_path.read_bytes()
assert payload.startswith(b"dex\n")
out = Path(args[args.index("--output-dir") + 1]) / "sources"
pkg = out / "pkg"

def java(name, text):
    path = out / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")

def good_java():
    java("safe/Good.java", "package safe; class Good {}\n")

base = "package pkg; public class A { String x = \"{ class Fake }\"; }\n"
if mode == "jvm-temp-failure":
    sys.exit(1)
elif mode == "jvm-temp-replaced":
    jvm_tmp.rename(jvm_tmp.with_name("original-tmp"))
    jvm_tmp.mkdir(mode=0o700)
elif mode == "timeout":
    time.sleep(30)
elif mode == "crash":
    os.kill(os.getpid(), signal.SIGTERM)
elif mode == "descendant":
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    time.sleep(30)
elif mode == "busy":
    while True:
        pass
elif mode == "memory":
    data = bytearray(64 * 1024 * 1024)
    time.sleep(30)
elif mode == "no-output":
    sys.exit(0)
elif mode == "nonzero-empty":
    sys.exit(3)
elif mode == "nonzero":
    java("pkg/A.java", base)
    print("WARN - confidential class or path", file=sys.stderr)
    print("ERROR - finished with errors, count: 14", file=sys.stderr)
    sys.exit(3)
elif mode == "log-limit":
    print("PRIVATE" * 20000)
elif mode == "output-limit":
    java("pkg/A.java", base)
    java("pkg/B.java", "package pkg; public class B {}")
elif mode == "large-output":
    java("pkg/A.java", base + (" " * 5000))
elif mode == "large-file":
    java("pkg/A.java", base + (" " * (5 * 1024 * 1024)))
elif mode == "unexpected-file":
    java("pkg/data.txt", "private")
elif mode == "unexpected-resource":
    (out.parent / "resources" / "decoded.xml").write_text("not permitted")
elif mode == "empty-directory":
    (out / "stray").mkdir()
elif mode == "escape":
    java("../../escaped.txt", "escaped from output root")
elif mode == "symlink":
    pkg.mkdir()
    (pkg / "A.java").symlink_to(input_path)
elif mode == "hardlink":
    pkg.mkdir()
    target = Path("tool") / "hardlink-target"
    target.write_text(base, encoding="utf-8")
    os.link(target, pkg / "A.java")
elif mode == "duplicate-output":
    java("pkg/A.java", base)
    java("pkg/B.java", base)
elif mode == "ambiguous-file":
    java("pkg/A.java", base + "class B {}\n")
elif mode == "unicode-output":
    java("pkg/\u00e9.java", "package pkg; class X {}")
    java("pkg/e\u0301.java", "package pkg; class Y {}")
elif mode == "unicode-declarations":
    java("pkg/First.java", "package pkg; class \u00e9 {}")
    java("pkg/Second.java", r"package pkg; class e\u0301 {}")
elif mode == "case-declarations":
    java("pkg/First.java", "package pkg; class A {}")
    java("pkg/Second.java", "package pkg; class a {}")
elif mode == "case-package-declarations":
    java("pkg/First.java", "package Pkg; class A {}")
    java("pkg/Second.java", "package pkg; class B {}")
elif mode == "mismatched-declaration":
    java("pkg/A.java", "package pkg; class B {}")
elif mode == "unexpected-rename":
    java("pkg/Replacement.java", "package pkg; class Replacement {}")
elif mode == "salvage-mixed":
    good_java()
    java("pkg/\u00e9.java", "package pkg; class \u00e9 {}")
    java("pkg/e\u0301.java/Child.java", "class Child {}")
elif mode == "salvage-declarations":
    good_java()
    java("pkg/Left.java", "package pkg; class A {}")
    java("pkg/Right.java", "package pkg; class a {}")
elif mode == "salvage-duplicate":
    good_java()
    java("pkg/A.java", base)
    java("pkg/Other.java", base)
elif mode == "salvage-incomplete":
    good_java()
    java("pkg/A.java", "package pkg; class A { /* JADX ERROR: missing")
elif mode in ("salvage-nfc", "salvage-hardlink", "salvage-symlink", "salvage-oversized"):
    good_java()
    java("\u00e9/A.java", "package \u00e9; class A {}")
    java("e\u0301/B.java", "package e\u0301; class B {}")
    java("e\u0301/C.java", "package e\u0301; class C {}")
    java("safe/Unmapped.java", "package safe; class Unmapped {}")
    if mode == "salvage-hardlink":
        cache = Path("tool") / "cache-target"
        cache.write_text("synthetic cache")
        os.link(cache, Path("tool") / "cache-link")
    elif mode == "salvage-symlink":
        (out / "\u00e9" / "Link.java").symlink_to(input_path)
    elif mode == "salvage-oversized":
        java("\u00e9/Large.java", " " * (5 * 1024 * 1024))
    print("ERROR - finished with errors, count: 14", file=sys.stderr)
    sys.exit(3)
elif mode.startswith("repair-"):
    assert args[args.index("--rename-flags") + 1] == "all"
    assert "--fs-case-sensitive" not in args
    if mode == "repair-package":
        java("Pkg/A.java", "package Pkg; class A {}")
        java("p001pkg/B.java", "package p001pkg; class B {}")
    elif mode == "repair-unicode":
        java("pkg/\u00e9.java", "package pkg; class \u00e9 {}")
        java("pkg/Renamed.java", "package pkg; class Renamed {}")
    else:
        java("pkg/A.java", base)
        java("pkg/C0000a.java", "package pkg; class C0000a {}")
    good_java()
    if mode == "repair-nonzero":
        print("ERROR - finished with errors, count: 1", file=sys.stderr)
        sys.exit(3)
elif mode == "isolated-case":
    name = "a" if b"Lpkg/a;" in payload else "A"
    java(f"pkg/{name}.java", f"package pkg; class {name} {{}}")
elif mode in ("overwrite", "salvage-overwrite"):
    java("pkg/A.java", "package pkg; public class B {}")
    java("pkg/A.java", base)
    if mode == "salvage-overwrite":
        good_java()
elif mode == "merge":
    java("pkg/A.java", base)
elif mode == "partial":
    java("pkg/A.java", "package pkg; class A { /* JADX WARN: test */ /* JADX ERROR: missing")
elif mode == "tamper-input":
    input_path.chmod(0o600)
    input_path.write_bytes(b"x" * len(payload))
    java("pkg/A.java", base)
elif mode.startswith("variation-"):
    java("pkg/A.java", base + "// " + mode + "\n")
else:
    name = "B" if b"Lpkg/B;" in payload else "A"
    java(f"pkg/{name}.java", base.replace("class A", f"class {name}"))
'''


class ClassIdentityTests(unittest.TestCase):
    def test_resolves_class_defs_and_mutf8_supplementary_pair(self):
        data = class_dex("Lpkg/A;", "Lother/\U00010400;")
        targets = read_class_targets(io.BytesIO(data), ClassBudget())
        self.assertEqual(targets, (("pkg", "A.java"), ("other", "\U00010400.java")))

    def test_descriptor_traversal_and_reserved_names(self):
        for name in ("L../A;", "Lpkg\\evil/A;", "Lpkg/CON;", "Lpkg/A. ;", "Lpkg//A;"):
            with self.subTest(name=name), self.assertRaises(JadxAssessmentError):
                read_class_targets(io.BytesIO(class_dex(name)), ClassBudget())

    def test_out_of_range_reference_and_failed_attempt_reservation(self):
        data = bytearray(class_dex("Lpkg/A;"))
        class_offset = struct.unpack_from("<I", data, 100)[0]
        struct.pack_into("<I", data, class_offset, 9)
        budget = ClassBudget(1)
        with self.assertRaisesRegex(JadxAssessmentError, "dex-class-metadata-invalid"):
            read_class_targets(io.BytesIO(data), budget)
        with self.assertRaisesRegex(JadxAssessmentError, "dex-class-count-limit"):
            read_class_targets(io.BytesIO(class_dex("Lpkg/B;")), budget)

    def test_folded_directories_and_file_directory_prefix_collide(self):
        for first, second, reason in (
            (("pkg", "A.java"), ("pkg", "a.java"), "destination-alias"),
            (("pkg", "A.java"), ("PKG", "B.java"), "destination-alias"),
            (("pkg", "A.java"), ("pkg", "a.java", "B.java"), "destination-file-directory-conflict"),
            (("pkg", "é.java"), ("pkg", "e\u0301.java"), "destination-alias"),
        ):
            with self.subTest(first=first, second=second):
                claims = PathClaims()
                claims.add(first)
                with self.assertRaisesRegex(JadxAssessmentError, reason):
                    claims.add(second)

    def test_alias_groups_deduplicate_repeated_file_and_directory_encounters(self):
        targets = (
            ("Pkg", "AA.java"), ("pkg", "aa.java"), ("PKG", "Aa.java"),
            ("pkg", "B.java"), ("PKG", "C.java"),
            ("Pkg", "é.java"), ("pkg", "e\u0301.java"),
            ("Pkg", "Sub", "D.java"), ("pkg", "Sub", "E.java"),
        )
        expected = DestinationAliases(filename_groups=2, directory_groups=2)
        self.assertEqual(count_source_aliases(targets), expected)
        self.assertEqual(count_source_aliases(reversed(targets)), expected)

    def test_source_aliases_do_not_hide_exact_duplicates_or_file_directory_conflicts(self):
        with self.assertRaisesRegex(JadxAssessmentError, "^duplicate-class-identity$"):
            count_source_aliases((("A.java",), ("a.java",), ("a.java",)))
        for prefix in ("A.java", "a.java"):
            targets = (("A.java",), (prefix, "B.java"))
            for ordering in (targets, reversed(targets)):
                with self.assertRaisesRegex(JadxAssessmentError, "^destination-file-directory-conflict$"):
                    count_source_aliases(ordering)

    def test_alias_accounting_caps_normalized_prefixes_and_exact_files(self):
        with patch.object(dex_class_inventory, "_MAX_CLAIMS", 2):
            self.assertEqual(count_source_aliases((("pkg", "AA.java"), ("pkg", "aa.java"))).total, 1)
            with self.assertRaisesRegex(JadxAssessmentError, "^identity-budget$"):
                count_source_aliases((("pkg", "AA.java"), ("pkg", "aa.java"), ("pkg", "Aa.java")))
            with self.assertRaisesRegex(JadxAssessmentError, "^identity-budget$"):
                count_source_aliases((("pkg", "sub", "A.java"),))

    def test_filesystem_probe_cleans_up_and_checks_both_alias_kinds(self):
        mkdir = Path.mkdir
        for alias in ("caseprobe", "e\u0301", None):
            with self.subTest(alias=alias), tempfile.TemporaryDirectory() as root:
                def create(path, *args, **kwargs):
                    if path.name == alias:
                        raise FileExistsError()
                    return mkdir(path, *args, **kwargs)

                with patch.object(Path, "mkdir", create):
                    supported = dex_jadx._supports_distinct_names(Path(root))
                if alias is not None:
                    self.assertFalse(supported)
                self.assertEqual(list(Path(root).iterdir()), [])


class JavaOutputSelectionTests(unittest.TestCase):
    def test_case_alias_quarantine_covers_both_subtrees_and_is_order_independent(self):
        # Project distinct physical names onto a case-sensitive view so the
        # same collision test runs on an NTFS directory that folds names.
        files = (
            ("m0-lower/A.java", "m0/A.java", "package m0; class A {}"),
            ("m0-lower/sub/B.java", "m0/sub/B.java", "package m0.sub; class B {}"),
            ("m0-upper/C.java", "M0/C.java", "package M0; class C {}"),
            ("m0-upper/sub/D.java", "M0/sub/D.java", "package M0.sub; class D {}"),
            ("leaf/First.java", "leaf/A.java", "package leaf; class A {}"),
            ("leaf/Second.java", "leaf/a.java", "package leaf; class a {}"),
            ("other/Related.java", "other/Related.java", "package m0; class Related {}"),
            ("safe/Good.java", "safe/Good.java", "package safe; class Good {}"),
        )
        aliases = {"m0-lower": "m0", "m0-upper": "M0", "First.java": "A.java", "Second.java": "a.java"}
        scandir = os.scandir
        with tempfile.TemporaryDirectory() as directory:
            sources = Path(directory)
            for physical, _, content in files:
                path = sources / physical
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content.encode("utf-8"))
            audit_workspace(sources, reject_hard_links=True)

            @contextmanager
            def projected_scan(path):
                with scandir(path) as entries:
                    projected = [
                        SimpleNamespace(name=aliases.get(entry.name, entry.name), path=entry.path)
                        for entry in entries
                    ]
                yield iter(reversed(projected) if reverse else projected)

            summaries = []
            targets = tuple(tuple(logical.split("/")) for _, logical, _ in files)
            for reverse in (False, True):
                with patch.object(jadx_output.os, "scandir", projected_scan):
                    summaries.append(jadx_output.inspect_java_output(
                        sources, targets, jadx_output.JavaBudget(20, 4096), max_bytes=4096,
                    ))
        first, second = summaries
        self.assertEqual(first, second)
        self.assertEqual((first.actual_path_alias_groups, first.declaration_alias_groups), (3, 3))
        self.assertEqual((first.quarantined_java_files, first.mismatched_declarations), (7, 1))
        self.assertEqual((first.accepted_java_files, first.unaccepted_expected_paths), (1, 7))
        self.assertEqual(first.accepted_java_bytes, len(files[-1][2].encode("utf-8")))


class DexJadxTests(DexFixture):
    def setUp(self):
        super().setUp()
        self.script = self.root / "fake-jadx.py"
        self.script.write_text(_FAKE_JADX, encoding="utf-8")
        self.class_a = class_dex("Lpkg/A;")
        self.class_b = class_dex("Lpkg/B;", version=b"039")
        self.launches = []
        self.write_apk(("classes.dex", self.class_a))

    def run_fake(self, mode="success", *, limits=dex_jadx.JadxLimits(), backends=()):
        real_popen = subprocess.Popen
        choices = iter(backends)

        def start(command, **options):
            self.assertEqual(Path(command[0]), Path(sys.executable).resolve())
            self.assertNotIn(str(self.apk), command)
            self.assertNotIn("RAMO_JADX_TEST_SECRET", options["env"])
            if os.name == "nt" and "SystemRoot" in os.environ:
                options["env"] = {**options["env"], "SystemRoot": os.environ["SystemRoot"]}
            staged = Path(command[-1]).read_bytes() if command[-1].endswith(".dex") else None
            self.launches.append((Path(options["cwd"]), tuple(command[1:]), staged))
            return real_popen([sys.executable, str(self.script), mode, *command[1:]], **options)

        try:
            with ExitStack() as stack:
                stack.enter_context(patch.object(dex_jadx, "_resolve_jadx", return_value=Path(sys.executable).resolve()))
                stack.enter_context(patch.object(subprocess, "Popen", side_effect=start))
                stack.enter_context(patch.dict(os.environ, {"RAMO_JADX_TEST_SECRET": "confidential-host-value"}))
                stack.enter_context(patch.object(
                    dex_jadx, "create_runtime_containment", side_effect=lambda **_: next(choices, TestRuntimeContainment()),
                ))
                return dex_jadx.evaluate_dex_jadx(self.apk, trusted_offline_environment=True, limits=limits)
        finally:
            for workspace, _, _ in self.launches:
                self.assertFalse(workspace.exists())

    def test_no_execution_without_explicit_environment(self):
        with patch.object(dex_jadx, "materialize_apk_dex", side_effect=AssertionError("opened")):
            result = dex_jadx.evaluate_dex_jadx(self.apk)
        self.assertEqual(result.reasons, ("trusted-evaluation-environment-required",))

    def test_jvm_directories_work_for_probe_and_decompilation_with_spaces(self):
        parent = self.root / "workspace with spaces"
        parent.mkdir()
        for mode, expected_status in (
            ("jvm-temp-success", "exited-zero"),
            ("jvm-temp-failure", "exited-without-output"),
        ):
            with self.subTest(mode=mode), redirect_stdout(io.StringIO()) as console:
                self.launches.clear()
                with patch.object(dex_jadx, "temporary_scan_workspace", lambda: temporary_scan_workspace(parent=parent)):
                    result = self.run_fake(mode)
                run, = result.runs
                self.assertEqual(result.jadx_version, "1.5.5")
                self.assertEqual(run.status, expected_status)
                self.assertTrue(run.workspace_path_removed)
                self.assertEqual(len(self.launches), 2)
                self.assertEqual(list(parent.iterdir()), [])
                self.assertEqual(console.getvalue(), "")
                self.assertNotIn(str(parent), str(_summary(result)))
                self.assertNotIn("jadx-instance-", str(_summary(result)))

    def test_jvm_temporary_directory_replacement_is_rejected(self):
        run, = self.run_fake("jvm-temp-replaced").runs
        self.assertEqual((run.status, run.reason), ("output-rejected", "workspace-directory-replaced"))
        self.assertTrue(run.workspace_path_removed)

    def test_exact_verified_bytes_and_clean_output_remains_unverified(self):
        result = self.run_fake()
        self.assertEqual((result.expected_dex, result.verified_dex, result.submitted_dex), (1, 1, 1))
        self.assertEqual(result.jadx_version, "1.5.5")
        self.assertEqual(self.launches[0][1], ("--version",))
        self.assertEqual(self.launches[1][2], self.class_a)
        self.assertIn("--no-res", self.launches[1][1])
        run, = result.runs
        self.assertEqual((run.ordinal, run.dex_version, run.dex_size), (0, "037", len(self.class_a)))
        self.assertEqual((run.status, run.coverage), ("exited-zero", "unverified"))
        self.assertEqual((run.output.files, run.output.matching_declarations), (1, 1))
        self.assertTrue(run.workspace_path_removed)
        self.assertGreater(run.duration_seconds, 0)

    def test_multidex_numeric_order_identity_and_independent_output(self):
        self.write_apk(
            ("classes10.dex", self.class_b), ("classes.dex", self.class_a), ("res/A.xml", b"A"), ("res/a.xml", b"a"),
        )
        result = self.run_fake()
        self.assertEqual(result.reasons, ("dex-numbering-gap",))
        self.assertEqual([run.ordinal for run in result.runs], [1, 0])
        self.assertEqual([run.dex_version for run in result.runs], ["037", "039"])
        self.assertEqual([item[2] for item in self.launches[1:]], [self.class_a, self.class_b])
        self.assertEqual(len({item[0] for item in self.launches}), 3)
        self.assertEqual(result.usable_output_dex, 2)

    def test_invalid_unsupported_and_skipped_dex_do_not_reach_jadx(self):
        for payload, reason in ((b"invalid", "dex-invalid-magic"), (_dex(b"041"), "dex-unsupported-version")):
            with self.subTest(reason=reason):
                self.write_apk(("classes.dex", payload), ("classes2.dex", self.class_b))
                self.launches.clear()
                result = self.run_fake()
                self.assertEqual(result.verified_dex, 1)
                self.assertEqual(result.runs[0].reason, reason)
                self.assertEqual([item[2] for item in self.launches], [None, self.class_b])

    def test_no_dex_rejected_archive_and_ambiguous_dex_batch(self):
        for entries, status in (
            ((("assets/extra.dex", self.class_a),), "no-canonical-dex"),
            ((("../classes.dex", self.class_a),), "dex-batch-rejected"),
            ((("Classes.dex", self.class_a),), "dex-batch-rejected"),
        ):
            with self.subTest(status=status):
                self.write_apk(*entries)
                self.assertEqual(self.run_fake().status, status)
                self.assertEqual(self.launches, [])

    def test_unavailable_and_unsupported_tool(self):
        with patch.object(dex_jadx.shutil, "which", return_value=None):
            result = dex_jadx.evaluate_dex_jadx(self.apk, trusted_offline_environment=True)
        self.assertEqual(result.reasons, ("jadx-unavailable",))
        self.assertEqual(result.submitted_dex, 0)
        result = self.run_fake("unsupported-tool")
        self.assertEqual(result.jadx_version, "1.5.4")
        self.assertEqual(result.reasons, ("jadx-version-unsupported",))
        self.assertEqual(len(self.launches), 1)

    def test_verified_dex_with_no_classes_does_not_launch_tool(self):
        self.write_apk(("classes.dex", _dex()))
        result = self.run_fake()
        self.assertEqual((result.expected_dex, result.verified_dex, result.submitted_dex), (1, 1, 0))
        self.assertEqual(result.runs[0].reason, "dex-no-class-definitions")
        self.assertEqual(self.launches, [])

    def test_exact_duplicates_block_all_launches_even_among_aliases(self):
        for entries in (
            (("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;", "Lpkg/a;")),),
            (("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;")), ("classes2.dex", class_dex("Lpkg/a;"))),
        ):
            with self.subTest(dex_files=len(entries)):
                self.write_apk(*entries)
                result = self.run_fake()
                self.assertEqual(result.reasons, ("duplicate-class-identity",))
                self.assertEqual(result.verified_dex, len(entries))
                self.assertIsNone(result.source_aliases)
                self.assertEqual(self.launches, [])

    def test_cross_dex_aliases_are_counted_and_outputs_stay_isolated(self):
        lower = class_dex("Lpkg/a;")
        self.write_apk(("classes2.dex", lower), ("classes.dex", self.class_a))
        with patch.object(dex_jadx, "_supports_distinct_names", side_effect=AssertionError("unneeded probe")):
            result = self.run_fake("isolated-case")
        self.assertEqual(result.source_aliases, DestinationAliases(1, 0))
        self.assertEqual([run.source_aliases.total for run in result.runs], [0, 0])
        self.assertEqual([run.name_repair_enabled for run in result.runs], [False, False])
        self.assertEqual([run.output.matching_declarations for run in result.runs], [1, 1])
        self.assertEqual([args[args.index("--rename-flags") + 1] for _, args, _ in self.launches[1:]], ["none", "none"])
        self.assertEqual([item[2] for item in self.launches[1:]], [self.class_a, lower])
        self.assertNotEqual(self.launches[1][0], self.launches[2][0])

    def test_repaired_case_package_and_unicode_aliases_preserve_original_dex(self):
        for mode, descriptors, aliases in (
            ("repair-case", ("Lpkg/A;", "Lpkg/a;"), DestinationAliases(1, 0)),
            ("repair-package", ("LPkg/A;", "Lpkg/B;"), DestinationAliases(0, 1)),
            ("repair-unicode", ("Lpkg/é;", "Lpkg/e\u0301;"), DestinationAliases(1, 0)),
        ):
            with self.subTest(mode=mode), patch.object(dex_jadx, "_supports_distinct_names", return_value=True):
                payload = class_dex(*descriptors, "Lsafe/Good;")
                self.write_apk(("classes.dex", payload))
                apk_before = hashlib.sha256(self.apk.read_bytes()).digest()
                self.launches.clear()
                result = self.run_fake(mode)
                run, = result.runs
                self.assertTrue(run.submitted and run.name_repair_enabled and run.workspace_path_removed)
                self.assertEqual((run.status, run.coverage), ("exited-zero", "partial"))
                self.assertEqual(result.source_aliases, aliases)
                self.assertEqual(run.source_aliases, aliases)
                self.assertEqual(run.output.files, 3)
                self.assertEqual(run.output.matching_declarations, 2)
                self.assertEqual(run.output.unmapped_declarations, 1)
                self.assertEqual(run.output.missing_paths, 1)
                self.assertEqual(run.output.accepted_java_files, 2 if mode == "repair-package" else 1)
                self.assertEqual(hashlib.sha256(self.launches[1][2]).digest(), hashlib.sha256(payload).digest())
                self.assertEqual(hashlib.sha256(self.apk.read_bytes()).digest(), apk_before)
                self.assertEqual(_summary(result)["source_aliases"], {
                    "filename_groups": aliases.filename_groups, "directory_groups": aliases.directory_groups,
                })

    def test_alias_recovery_refuses_filesystem_that_merges_names(self):
        self.write_apk(("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;")))
        with patch.object(dex_jadx, "_supports_distinct_names", return_value=False):
            result = self.run_fake("repair-case")
        run, = result.runs
        self.assertEqual((run.status, run.reason), ("not-invoked", "jadx-output-filesystem-aliases"))
        self.assertEqual(run.source_aliases.filename_groups, 1)
        self.assertFalse(run.submitted or run.name_repair_enabled)
        self.assertTrue(run.workspace_path_removed)
        self.assertEqual([args for _, args, _ in self.launches], [("--version",)])

    def test_actual_collisions_reject_runs_without_a_safe_subset(self):
        self.write_apk(("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;")))
        for mode in ("unicode-output", "case-declarations", "case-package-declarations", "unicode-declarations"):
            with self.subTest(mode=mode), patch.object(dex_jadx, "_supports_distinct_names", return_value=True):
                run, = self.run_fake(mode).runs
                self.assertTrue(run.name_repair_enabled)
                self.assertEqual((run.coverage, run.reason), ("rejected", "destination-alias"))
                self.assertEqual(run.output.quarantined_java_files, 2)
                self.assertEqual(run.output.accepted_java_files, 0)

    def test_renaming_mode_keeps_nonzero_with_output_and_zero_with_missing_output_partial(self):
        self.write_apk(("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;", "Lsafe/Good;")))
        with patch.object(dex_jadx, "_supports_distinct_names", return_value=True):
            nonzero, = self.run_fake("repair-nonzero").runs
            zero, = self.run_fake("salvage-overwrite").runs
        self.assertEqual((nonzero.status, nonzero.coverage, nonzero.output.files), ("exited-with-output", "partial", 3))
        self.assertEqual((zero.status, zero.coverage, zero.output.missing_paths), ("exited-zero", "partial", 1))
        self.assertEqual((zero.output.source_ambiguous_java_files, zero.output.accepted_java_files), (1, 1))

    def test_unexpected_rename_is_unmapped_and_declaration_mismatch_is_rejected(self):
        renamed, = self.run_fake("unexpected-rename").runs
        self.assertFalse(renamed.name_repair_enabled)
        self.assertEqual((renamed.status, renamed.output.unmapped_declarations), ("exited-without-usable-output", 1))
        self.assertEqual((renamed.output.matching_declarations, renamed.output.missing_paths), (0, 1))
        mismatched, = self.run_fake("mismatched-declaration").runs
        self.assertEqual((mismatched.coverage, mismatched.reason), ("rejected", "java-output-declaration-mismatch"))

    def test_partial_nfc_recovery_keeps_only_attributable_java_after_exit_three(self):
        self.write_apk(("classes.dex", class_dex("Lé/A;", "Le\u0301/B;", "Le\u0301/C;", "Lsafe/Good;")))
        before = hashlib.sha256(self.apk.read_bytes()).digest()
        with patch.object(dex_jadx, "_supports_distinct_names", return_value=True):
            result = self.run_fake("salvage-nfc")
        run, = result.runs
        self.assertEqual((run.exit_code, run.reported_errors, run.coverage), (3, 14, "partial"))
        self.assertEqual(run.reason, "java-output-quarantined")
        self.assertEqual(run.source_aliases, DestinationAliases(0, 1))
        output = run.output
        self.assertEqual((output.actual_path_alias_groups, output.declaration_alias_groups), (1, 1))
        self.assertEqual((output.files, output.quarantined_java_files, output.accepted_java_files), (5, 3, 1))
        self.assertEqual((output.excluded_java_files, output.unmapped_declarations), (4, 1))
        self.assertEqual((output.missing_paths, output.unaccepted_expected_paths), (0, 3))
        self.assertEqual(result.usable_output_dex, 1)
        self.assertEqual(hashlib.sha256(self.apk.read_bytes()).digest(), before)
        self.assertTrue(run.workspace_path_removed)
        summary = str(_summary(result))
        for text in (str(self.root), "Good.java", "Unmapped.java", "é", "_fingerprint"):
            self.assertNotIn(text, summary)

    def test_declaration_collisions_and_incomplete_files_leave_independent_java(self):
        self.write_apk(("classes.dex", class_dex("Lsafe/Good;", "Lpkg/A;")))
        for mode, alias_groups, quarantine, incomplete in (
            ("salvage-declarations", 1, 2, 0), ("salvage-incomplete", 0, 0, 1),
        ):
            with self.subTest(mode=mode):
                run, = self.run_fake(mode).runs
                self.assertEqual((run.status, run.coverage), ("exited-zero", "partial"))
                self.assertEqual(run.output.actual_path_alias_groups, 0)
                self.assertEqual(run.output.declaration_alias_groups, alias_groups)
                self.assertEqual(run.output.quarantined_java_files, quarantine)
                self.assertEqual(run.output.incomplete_files, incomplete)
                self.assertEqual(run.output.accepted_java_files, 1)

    def test_surviving_case_alias_without_unique_source_is_not_usable(self):
        self.write_apk(("classes.dex", class_dex("Lpkg/A;", "Lpkg/a;")))
        with patch.object(dex_jadx, "_supports_distinct_names", return_value=True):
            result = self.run_fake("merge")
        run, = result.runs
        self.assertEqual((run.status, run.reason), ("exited-without-usable-output", "java-output-no-verified-files"))
        self.assertEqual((run.output.source_ambiguous_java_files, run.output.accepted_java_files), (1, 0))
        self.assertEqual((result.clean_exits, result.usable_output_dex), (1, 0))

    def test_fatal_tree_or_budget_issue_blocks_partial_recovery(self):
        self.write_apk(("classes.dex", class_dex("Lsafe/Good;")))
        for mode, limits, reason in (
            ("salvage-mixed", dex_jadx.JadxLimits(), "destination-file-directory-conflict"),
            ("salvage-duplicate", dex_jadx.JadxLimits(), "duplicate-class-identity"),
            ("salvage-hardlink", dex_jadx.JadxLimits(), "workspace-hard-link"),
            ("salvage-oversized", dex_jadx.JadxLimits(), "workspace-file-size-limit"),
            ("salvage-nfc", dex_jadx.JadxLimits(max_java_files=1), "java-output-budget"),
            ("salvage-nfc", dex_jadx.JadxLimits(max_java_bytes=50), "java-output-budget"),
        ):
            with self.subTest(mode=mode, reason=reason):
                result = self.run_fake(mode, limits=limits)
                run, = result.runs
                self.assertEqual(run.reason, reason)
                self.assertIsNone(run.output)
                self.assertEqual(result.usable_output_dex, 0)
                self.assertTrue(run.workspace_path_removed)

    def test_nonzero_with_useful_output_and_without_output(self):
        result = self.run_fake("nonzero")
        run, = result.runs
        self.assertEqual((run.exit_code, run.reported_errors, run.log_warnings), (3, 14, 1))
        self.assertEqual((run.status, run.coverage), ("exited-with-output", "partial"))
        self.assertEqual(result.usable_output_dex, 1)
        self.assertEqual(result.failed_submissions, 1)
        run, = self.run_fake("nonzero-empty").runs
        self.assertEqual((run.status, run.output.files), ("exited-without-output", 0))

    def test_timeout_and_crash_discard_output(self):
        run, = self.run_fake("timeout", limits=dex_jadx.JadxLimits(timeout_seconds=1)).runs
        self.assertEqual((run.status, run.output), ("timed-out", None))
        if os.name == "posix":
            run, = self.run_fake("crash").runs
            self.assertEqual((run.status, run.output), ("crashed", None))

    def test_monitor_memory_cpu_and_descendant_failures(self):
        for reason in ("runtime-memory-limit", "runtime-cpu-limit", "runtime-process-limit", "runtime-descendant-leak"):
            with self.subTest(reason=reason):
                monitor = DirectProcessTestMonitor(check_failure=RuntimeFailure(reason, str(self.root)))
                backend = TestRuntimeContainment(monitor=monitor)
                run, = self.run_fake("timeout", backends=(TestRuntimeContainment(), backend)).runs
                self.assertEqual(run.reason, reason)
                self.assertEqual(run.coverage, "rejected")
                self.assertIsNone(run.output)
                self.assertTrue(monitor.terminated and monitor.reaped)

    def test_cancellation_terminates_tool_and_removes_workspaces(self):
        monitor = DirectProcessTestMonitor(check_exception=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.run_fake("timeout", backends=(TestRuntimeContainment(), TestRuntimeContainment(monitor=monitor)))
        self.assertTrue(monitor.terminated and monitor.reaped)

    def test_output_and_logs_budgets(self):
        for mode, limits, reason in (
            ("log-limit", dex_jadx.JadxLimits(max_log_bytes=100), "tool-output-limit"),
            ("output-limit", dex_jadx.JadxLimits(max_java_files=1), "java-output-budget"),
            ("large-output", dex_jadx.JadxLimits(max_java_bytes=100), "java-output-budget"),
            ("large-file", dex_jadx.JadxLimits(), "workspace-file-size-limit"),
            ("output-limit", dex_jadx.JadxLimits(max_workspace_entries=8), "workspace-entry-limit"),
        ):
            with self.subTest(mode=mode, reason=reason):
                run, = self.run_fake(mode, limits=limits).runs
                self.assertEqual((run.status, run.reason), ("budget-exceeded", reason))
                self.assertIsNone(run.output)

    def test_batch_java_budget_and_wall_clock_budget(self):
        self.write_apk(("classes.dex", self.class_a), ("classes2.dex", self.class_b))
        result = self.run_fake(limits=dex_jadx.JadxLimits(max_java_files=1))
        self.assertEqual(result.submitted_dex, 1)
        self.assertEqual(result.runs[1].reason, "java-output-budget")
        self.launches.clear()
        result = self.run_fake(limits=dex_jadx.JadxLimits(batch_timeout_seconds=1))
        self.assertEqual(result.submitted_dex, 0)
        self.assertEqual(result.runs[0].reason, "jadx-batch-timeout")

    def test_postrun_layout_and_input_tamper_rejected(self):
        for mode, reason in (
            ("escape", "workspace-unexpected-destination"),
            ("unexpected-file", "java-output-file-invalid"),
            ("unexpected-resource", "workspace-unexpected-destination"),
            ("empty-directory", "java-output-unexpected-directory"),
            ("hardlink", "workspace-hard-link"),
            ("tamper-input", "dex-staged-input-changed"),
        ):
            with self.subTest(mode=mode):
                run, = self.run_fake(mode).runs
                self.assertEqual((run.status, run.reason), ("output-rejected", reason))

    def test_symlink_output_is_rejected_and_target_untouched(self):
        probe = self.root / "probe"
        try:
            probe.symlink_to(self.apk)
        except OSError:
            self.skipTest("Symbolic links are unavailable on this host.")
        before = self.apk.read_bytes()
        for mode in ("symlink", "salvage-symlink"):
            with self.subTest(mode=mode):
                run, = self.run_fake(mode).runs
                self.assertEqual((run.status, run.reason), ("output-rejected", "workspace-symlink"))
                self.assertIsNone(run.output)
                self.assertTrue(run.workspace_path_removed)
        self.assertEqual(self.apk.read_bytes(), before)

    def test_duplicate_ambiguous_and_unicode_output_destinations(self):
        for mode, reason in (
            ("duplicate-output", "duplicate-class-identity"),
            ("ambiguous-file", "java-ambiguous-declarations"),
            ("unicode-output", "destination-alias"),
        ):
            with self.subTest(mode=mode):
                run, = self.run_fake(mode).runs
                self.assertEqual((run.coverage, run.reason), ("rejected", reason))

    def test_overwrite_is_unverifiable_and_missing_class_after_merge_is_partial(self):
        run, = self.run_fake("overwrite").runs
        self.assertEqual((run.coverage, run.reason), ("unverified", "java-emission-unverified"))
        self.write_apk(("classes.dex", class_dex("Lpkg/A;", "Lpkg/B;")))
        run, = self.run_fake("merge").runs
        self.assertEqual(run.coverage, "partial")
        self.assertEqual((run.output.expected_paths, run.output.missing_paths), (2, 1))

    def test_markers_partial_file_and_misleading_zero_exit(self):
        run, = self.run_fake("partial").runs
        self.assertEqual((run.exit_code, run.status), (0, "exited-without-usable-output"))
        self.assertEqual((run.output.incomplete_files, run.output.warning_files, run.output.error_files), (1, 1, 1))
        run, = self.run_fake("no-output").runs
        self.assertEqual((run.status, run.reason), ("exited-without-output", "java-output-missing"))
        self.assertEqual(run.output.missing_paths, 1)

    def test_determinism_and_privacy(self):
        with redirect_stdout(io.StringIO()) as console:
            first = self.run_fake("variation-first")
            repeated = self.run_fake("variation-first")
            changed = self.run_fake("variation-other")
            result = self.run_fake("nonzero")
        self.assertEqual(console.getvalue(), "")
        self.assertEqual(_repeat_comparison(first, repeated), {0: True})
        self.assertEqual(_repeat_comparison(first, changed), {0: False})
        serialized = str(_summary(result))
        for text in (str(self.root), "private-original.apk", "confidential", "A.java", "_fingerprint"):
            self.assertNotIn(text, serialized)

    @unittest.skipUnless(sys.platform == "linux", "Real Linux process groups require Kali.")
    def test_live_linux_group_timeout_cpu_and_memory(self):
        def backend(**limits):
            return dex_jadx.create_runtime_containment(
                policy=RuntimeContainmentPolicy(
                    min_free_space_bytes=0, process_sample_interval_seconds=0.02, **limits,
                ),
            )

        for mode, reason, policy in (
            ("descendant", "jadx-timeout", {}),
            ("busy", "runtime-cpu-limit", {"max_group_cpu_seconds": 0.1}),
            ("memory", "runtime-memory-limit", {"max_group_rss_bytes": 32 * 1024 * 1024}),
        ):
            with self.subTest(mode=mode):
                run, = self.run_fake(
                    mode, limits=dex_jadx.JadxLimits(timeout_seconds=2),
                    backends=(backend(), backend(**policy)),
                ).runs
                self.assertEqual(run.reason, reason)
                self.assertIsNone(run.output)


class JadxJvmEnvironmentTests(unittest.TestCase):
    def test_jvm_creates_temporary_directory_using_the_quoted_options(self):
        java = shutil.which("java")
        if java is None:
            self.skipTest("A JDK is required for the synthetic JVM probe.")
        executable = Path(java).resolve()
        if not executable.with_name("javac" + executable.suffix).is_file():
            self.skipTest("A JDK is required for the synthetic JVM probe.")
        with tempfile.TemporaryDirectory() as root:
            name = "JVM path with spaces and 'quotes'"
            if os.name == "posix":
                name += ' and "double quotes"'
            parent = Path(root) / name
            parent.mkdir()
            with temporary_scan_workspace(parent=parent) as workspace:
                dex_jadx._workspace_dirs(workspace, sources=False)
                source = workspace.root / "TempProbe.java"
                source.write_text(
                    "import java.nio.file.*;\n"
                    "class TempProbe {\n"
                    "  public static void main(String[] args) throws Exception {\n"
                    '    Path home = Path.of(System.getProperty("user.home"));\n'
                    '    Path tmp = Path.of(System.getProperty("java.io.tmpdir"));\n'
                    '    if (!home.isAbsolute() || !home.equals(Path.of(System.getenv("HOME")))\n'
                    '        || !tmp.isAbsolute() || !tmp.equals(Path.of(System.getenv("JADX_TMP_DIR")))\n'
                    "        || !Files.isDirectory(home) || !Files.isDirectory(tmp)) {\n"
                    '      throw new IllegalStateException("Unexpected JVM directory");\n'
                    "    }\n"
                    '    if (!Files.createTempDirectory("jadx-instance-").getParent().equals(tmp)) {\n'
                    '      throw new IllegalStateException("Unexpected temporary directory");\n'
                    "    }\n"
                    "  }\n"
                    "}\n",
                    encoding="utf-8",
                )
                env = dex_jadx._environment(workspace.root)
                if os.name == "nt" and "SystemRoot" in os.environ:
                    env["SystemRoot"] = os.environ["SystemRoot"]
                run = subprocess.run(
                    [str(executable), str(source)], cwd=workspace.root, env=env,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                )
                self.assertEqual(run.returncode, 0, "Synthetic JVM temporary directory probe failed.")
                self.assertTrue(any(
                    child.is_dir() and child.name.startswith("jadx-instance-")
                    for child in (workspace.root / "tool" / "tmp").iterdir()
                ))
            self.assertEqual(list(parent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
