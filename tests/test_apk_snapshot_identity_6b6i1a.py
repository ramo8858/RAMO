from __future__ import annotations

import inspect
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import ramo.core.ingestion as ingestion_module
from ramo.core.ingestion import (
    APK_SNAPSHOT_COPY_CHUNK_BYTES,
    DEFAULT_APK_PREFLIGHT_LIMITS,
    ApkSnapshotError,
    capture_apk_snapshot,
)
from ramo.core.workspace import temporary_scan_workspace


_REAL_LSTAT = os.lstat
_REAL_OPEN = os.open
_REAL_READ = os.read
_REAL_WRITE = os.write
_REAL_FSTAT = os.fstat
_REAL_CLOSE = os.close


def _stat_like(value: object, **changes: object) -> SimpleNamespace:
    fields = (
        "st_mode",
        "st_size",
        "st_dev",
        "st_ino",
        "st_mtime_ns",
        "st_ctime_ns",
        "st_mtime",
        "st_ctime",
    )
    values = {field: getattr(value, field, None) for field in fields}
    values.update(changes)
    return SimpleNamespace(**values)


class ApkSnapshotIdentity1ATests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.input_dir = self.root / "input"
        self.input_dir.mkdir()
        self.source = self.root / "host.apk"
        self.source.write_bytes(b"synthetic-apk-bytes")
        self.destination = self.input_dir / "source.apk"

    def assert_snapshot_error(self, reason_code: str, call) -> ApkSnapshotError:
        with self.assertRaises(ApkSnapshotError) as raised:
            call()
        self.assertEqual(raised.exception.reason_code, reason_code)
        return raised.exception

    def capture(self, **kwargs) -> None:
        capture_apk_snapshot(self.source, self.destination, **kwargs)

    def source_lstat_override(self, source_stat: object):
        def fake_lstat(path):
            if Path(path) == self.source:
                return source_stat
            return _REAL_LSTAT(path)

        return patch("ramo.core.ingestion.os.lstat", side_effect=fake_lstat)

    # Policy

    def test_policy_default_matches_approved_apk_limit(self) -> None:
        default = inspect.signature(capture_apk_snapshot).parameters[
            "max_apk_size_bytes"
        ].default
        self.assertEqual(
            default,
            DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes,
        )

    def test_policy_rejects_bool_limit(self) -> None:
        self.assert_snapshot_error(
            "invalid-snapshot-limit",
            lambda: self.capture(max_apk_size_bytes=True),
        )

    def test_policy_rejects_zero_limit(self) -> None:
        self.assert_snapshot_error(
            "invalid-snapshot-limit",
            lambda: self.capture(max_apk_size_bytes=0),
        )

    def test_policy_rejects_negative_limit(self) -> None:
        self.assert_snapshot_error(
            "invalid-snapshot-limit",
            lambda: self.capture(max_apk_size_bytes=-1),
        )

    def test_policy_rejects_non_integer_limit(self) -> None:
        self.assert_snapshot_error(
            "invalid-snapshot-limit",
            lambda: self.capture(max_apk_size_bytes=1.5),
        )

    def test_policy_rejects_string_limit(self) -> None:
        self.assert_snapshot_error(
            "invalid-snapshot-limit",
            lambda: self.capture(max_apk_size_bytes="1024"),  # type: ignore[arg-type]
        )

    # Source gate

    def test_source_missing_file_is_rejected(self) -> None:
        self.source.unlink()
        error = self.assert_snapshot_error(
            "snapshot-source-not-regular-apk",
            self.capture,
        )
        self.assertNotIn(str(self.source), str(error))

    def test_source_directory_is_rejected(self) -> None:
        directory = self.root / "directory.apk"
        directory.mkdir()
        self.assert_snapshot_error(
            "snapshot-source-not-regular-apk",
            lambda: capture_apk_snapshot(directory, self.destination),
        )

    def test_source_symlink_is_rejected_where_supported(self) -> None:
        link = self.root / "link.apk"
        try:
            link.symlink_to(self.source)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {type(exc).__name__}")
        self.assert_snapshot_error(
            "snapshot-source-symlink",
            lambda: capture_apk_snapshot(link, self.destination),
        )

    def test_source_wrong_suffix_is_rejected(self) -> None:
        wrong = self.root / "host.zip"
        wrong.write_bytes(b"synthetic")
        self.assert_snapshot_error(
            "snapshot-source-not-regular-apk",
            lambda: capture_apk_snapshot(wrong, self.destination),
        )

    def test_source_uppercase_apk_suffix_is_accepted(self) -> None:
        uppercase = self.root / "HOST.APK"
        uppercase.write_bytes(b"uppercase")
        capture_apk_snapshot(uppercase, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"uppercase")

    def test_source_exact_size_limit_is_accepted(self) -> None:
        self.capture(max_apk_size_bytes=self.source.stat().st_size)
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())

    def test_source_limit_plus_one_is_rejected(self) -> None:
        self.assert_snapshot_error(
            "snapshot-source-size-limit",
            lambda: self.capture(max_apk_size_bytes=self.source.stat().st_size - 1),
        )

    def test_source_zero_byte_apk_is_accepted(self) -> None:
        self.source.write_bytes(b"")
        self.capture(max_apk_size_bytes=1)
        self.assertEqual(self.destination.read_bytes(), b"")

    def test_source_expanduser_is_applied(self) -> None:
        expanded = self.root / "expanded.apk"
        expanded.write_bytes(b"expanded")
        with patch("ramo.core.ingestion.Path.expanduser", return_value=expanded) as expand:
            capture_apk_snapshot(Path("~/host.apk"), self.destination)
        expand.assert_called_once_with()
        self.assertEqual(self.destination.read_bytes(), b"expanded")

    def test_source_negative_lstat_size_is_rejected(self) -> None:
        fake = _stat_like(_REAL_LSTAT(self.source), st_size=-1)
        with self.source_lstat_override(fake):
            self.assert_snapshot_error("snapshot-source-size-limit", self.capture)

    def test_source_lstat_failure_does_not_create_destination(self) -> None:
        self.source.unlink()
        self.assert_snapshot_error("snapshot-source-not-regular-apk", self.capture)
        self.assertFalse(self.destination.exists())

    # Descriptor identity

    def test_descriptor_source_is_opened_exactly_once(self) -> None:
        source_open_count = 0

        def recording_open(path, flags, mode=0o777):
            nonlocal source_open_count
            if Path(path) == self.source:
                source_open_count += 1
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.core.ingestion.os.open", side_effect=recording_open):
            self.capture()
        self.assertEqual(source_open_count, 1)

    def test_descriptor_non_regular_fstat_is_rejected(self) -> None:
        fake = _stat_like(_REAL_LSTAT(self.source), st_mode=stat.S_IFDIR | 0o700)
        with patch("ramo.core.ingestion.os.fstat", return_value=fake):
            self.assert_snapshot_error(
                "snapshot-source-not-regular-apk",
                self.capture,
            )

    def test_descriptor_inode_mismatch_is_rejected(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        fake = _stat_like(path_stat, st_ino=path_stat.st_ino + 1 or 1)
        with patch("ramo.core.ingestion.os.fstat", return_value=fake):
            self.assert_snapshot_error(
                "snapshot-source-identity-changed",
                self.capture,
            )

    def test_descriptor_device_mismatch_is_rejected(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        fake = _stat_like(path_stat, st_dev=path_stat.st_dev + 1)
        with patch("ramo.core.ingestion.os.fstat", return_value=fake):
            self.assert_snapshot_error(
                "snapshot-source-identity-changed",
                self.capture,
            )

    def test_descriptor_size_mismatch_is_rejected(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        fake = _stat_like(path_stat, st_size=path_stat.st_size - 1)
        with patch("ramo.core.ingestion.os.fstat", return_value=fake):
            self.assert_snapshot_error("snapshot-source-size-changed", self.capture)

    def test_descriptor_size_over_limit_is_rejected(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        fake_path = _stat_like(path_stat, st_size=4)
        fake_open = _stat_like(path_stat, st_size=6)
        with (
            self.source_lstat_override(fake_path),
            patch("ramo.core.ingestion.os.fstat", return_value=fake_open),
        ):
            self.assert_snapshot_error(
                "snapshot-source-size-limit",
                lambda: self.capture(max_apk_size_bytes=5),
            )

    def test_descriptor_zero_inode_is_treated_as_unavailable(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        fake_path = _stat_like(path_stat, st_ino=0)
        with self.source_lstat_override(fake_path):
            self.capture()
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())

    def test_descriptor_source_path_is_not_reopened_during_copy(self) -> None:
        with patch.object(Path, "open", side_effect=AssertionError("path reopened")):
            self.capture()
        self.assertTrue(self.destination.is_file())

    def test_descriptor_source_open_uses_nofollow_where_available(self) -> None:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not nofollow:
            self.skipTest("O_NOFOLLOW is unavailable")
        calls: list[tuple[Path, int]] = []

        def recording_open(path, flags, mode=0o777):
            calls.append((Path(path), flags))
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.core.ingestion.os.open", side_effect=recording_open):
            self.capture()
        source_flags = next(flags for path, flags in calls if path == self.source)
        self.assertTrue(source_flags & nofollow)

    def test_descriptor_source_open_uses_cloexec_where_available(self) -> None:
        cloexec = getattr(os, "O_CLOEXEC", 0)
        if not cloexec:
            self.skipTest("O_CLOEXEC is unavailable")
        self.assertTrue(ingestion_module._snapshot_open_flags(writing=False) & cloexec)

    def test_descriptor_source_open_is_read_only(self) -> None:
        flags = ingestion_module._snapshot_open_flags(writing=False)
        self.assertFalse(flags & os.O_WRONLY)
        self.assertFalse(flags & os.O_RDWR)

    def test_descriptor_uses_binary_mode_where_available(self) -> None:
        binary = getattr(os, "O_BINARY", 0)
        if not binary:
            self.skipTest("O_BINARY is unavailable")
        self.assertTrue(ingestion_module._snapshot_open_flags(writing=False) & binary)
        self.assertTrue(ingestion_module._snapshot_open_flags(writing=True) & binary)

    def test_descriptor_initial_fstat_failure_is_safe(self) -> None:
        with patch("ramo.core.ingestion.os.fstat", side_effect=OSError("synthetic")):
            error = self.assert_snapshot_error("snapshot-source-stat-failed", self.capture)
        self.assertNotIn("synthetic", str(error))
        self.assertFalse(self.destination.exists())

    # Destination

    def test_destination_creation_uses_exclusive_flag(self) -> None:
        flags = ingestion_module._snapshot_open_flags(writing=True)
        self.assertTrue(flags & os.O_CREAT)
        self.assertTrue(flags & os.O_EXCL)

    def test_destination_existing_regular_file_is_rejected(self) -> None:
        self.destination.write_bytes(b"sentinel")
        self.assert_snapshot_error("snapshot-destination-create-failed", self.capture)
        self.assertEqual(self.destination.read_bytes(), b"sentinel")

    def test_destination_existing_symlink_is_rejected_where_supported(self) -> None:
        sentinel = self.input_dir / "sentinel"
        sentinel.write_bytes(b"sentinel")
        try:
            self.destination.symlink_to(sentinel)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {type(exc).__name__}")
        self.assert_snapshot_error("snapshot-destination-create-failed", self.capture)
        self.assertEqual(sentinel.read_bytes(), b"sentinel")

    def test_destination_missing_parent_is_rejected(self) -> None:
        destination = self.root / "missing" / "source.apk"
        self.assert_snapshot_error(
            "snapshot-destination-parent-invalid",
            lambda: capture_apk_snapshot(self.source, destination),
        )

    def test_destination_file_parent_is_rejected(self) -> None:
        parent = self.root / "not-directory"
        parent.write_bytes(b"file")
        self.assert_snapshot_error(
            "snapshot-destination-parent-invalid",
            lambda: capture_apk_snapshot(self.source, parent / "source.apk"),
        )

    def test_destination_symlink_parent_is_rejected_where_supported(self) -> None:
        real_parent = self.root / "real-parent"
        real_parent.mkdir()
        link_parent = self.root / "link-parent"
        try:
            link_parent.symlink_to(real_parent, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {type(exc).__name__}")
        self.assert_snapshot_error(
            "snapshot-destination-parent-invalid",
            lambda: capture_apk_snapshot(self.source, link_parent / "source.apk"),
        )

    @unittest.skipUnless(os.name == "posix", "POSIX permission semantics")
    def test_destination_mode_is_restrictive_on_posix(self) -> None:
        self.capture()
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)

    def test_destination_creation_requests_mode_0600(self) -> None:
        modes: list[int] = []

        def recording_open(path, flags, mode=0o777):
            if Path(path) == self.destination:
                modes.append(mode)
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.core.ingestion.os.open", side_effect=recording_open):
            self.capture()
        self.assertEqual(modes, [0o600])

    def test_destination_open_uses_cloexec_where_available(self) -> None:
        cloexec = getattr(os, "O_CLOEXEC", 0)
        if not cloexec:
            self.skipTest("O_CLOEXEC is unavailable")
        self.assertTrue(ingestion_module._snapshot_open_flags(writing=True) & cloexec)

    def test_destination_open_uses_nofollow_where_available(self) -> None:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not nofollow:
            self.skipTest("O_NOFOLLOW is unavailable")
        self.assertTrue(ingestion_module._snapshot_open_flags(writing=True) & nofollow)

    def test_destination_is_created_at_exact_supplied_path(self) -> None:
        opened_paths: list[Path] = []

        def recording_open(path, flags, mode=0o777):
            opened_paths.append(Path(path))
            return _REAL_OPEN(path, flags, mode)

        with patch("ramo.core.ingestion.os.open", side_effect=recording_open):
            self.capture()
        self.assertEqual(opened_paths, [self.source, self.destination])
        self.assertEqual(self.destination.parent, self.input_dir)

    def test_destination_cannot_alias_existing_source(self) -> None:
        self.assert_snapshot_error(
            "snapshot-destination-create-failed",
            lambda: capture_apk_snapshot(self.source, self.source),
        )
        self.assertEqual(self.source.read_bytes(), b"synthetic-apk-bytes")

    # Bounded I/O

    def test_bounded_reads_never_exceed_chunk_size(self) -> None:
        requests: list[int] = []

        def recording_read(fd, size):
            requests.append(size)
            return _REAL_READ(fd, size)

        with patch("ramo.core.ingestion.os.read", side_effect=recording_read):
            self.capture()
        self.assertTrue(requests)
        self.assertTrue(all(0 < size <= APK_SNAPSHOT_COPY_CHUNK_BYTES for size in requests))

    def test_bounded_reads_include_one_byte_overflow_probe(self) -> None:
        requests: list[int] = []

        def recording_read(fd, size):
            requests.append(size)
            return _REAL_READ(fd, size)

        with patch("ramo.core.ingestion.os.read", side_effect=recording_read):
            self.capture()
        self.assertEqual(requests[-1], 1)

    def test_bounded_copy_does_not_use_path_read_bytes(self) -> None:
        with patch.object(Path, "read_bytes", side_effect=AssertionError("whole read")):
            self.capture()
        self.assertTrue(self.destination.is_file())

    def test_bounded_copy_one_byte_file(self) -> None:
        self.source.write_bytes(b"x")
        self.capture(max_apk_size_bytes=1)
        self.assertEqual(self.destination.read_bytes(), b"x")

    def test_bounded_copy_multi_chunk_file(self) -> None:
        content = b"x" * (APK_SNAPSHOT_COPY_CHUNK_BYTES + 17)
        self.source.write_bytes(content)
        self.capture(max_apk_size_bytes=len(content))
        self.assertEqual(self.destination.stat().st_size, len(content))
        self.assertEqual(self.destination.read_bytes(), content)

    def test_bounded_copy_preserves_exact_bytes(self) -> None:
        content = bytes(range(256)) * 32
        self.source.write_bytes(content)
        self.capture(max_apk_size_bytes=len(content))
        self.assertEqual(self.destination.read_bytes(), content)

    def test_bounded_copy_detects_premature_eof(self) -> None:
        with patch("ramo.core.ingestion.os.read", return_value=b""):
            self.assert_snapshot_error("snapshot-premature-eof", self.capture)
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_detects_growth_with_overflow_byte(self) -> None:
        path_stat = _REAL_LSTAT(self.source)
        smaller = _stat_like(path_stat, st_size=path_stat.st_size - 1)
        with (
            self.source_lstat_override(smaller),
            patch("ramo.core.ingestion.os.fstat", return_value=smaller),
        ):
            self.assert_snapshot_error("snapshot-source-grew", self.capture)
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_rejects_oversized_read_result_before_write(self) -> None:
        self.source.write_bytes(b"x")
        with (
            patch("ramo.core.ingestion.os.read", return_value=b"xx"),
            patch("ramo.core.ingestion.os.write") as write,
        ):
            self.assert_snapshot_error(
                "snapshot-source-size-limit",
                lambda: self.capture(max_apk_size_bytes=1),
            )
        write.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_handles_partial_writes(self) -> None:
        def partial_write(fd, content):
            return _REAL_WRITE(fd, content[:3])

        with patch("ramo.core.ingestion.os.write", side_effect=partial_write):
            self.capture()
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())

    def test_bounded_copy_rejects_zero_length_write(self) -> None:
        with patch("ramo.core.ingestion.os.write", return_value=0):
            self.assert_snapshot_error("snapshot-write-failed", self.capture)
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_read_error_is_safe(self) -> None:
        with patch("ramo.core.ingestion.os.read", side_effect=OSError("host path")):
            error = self.assert_snapshot_error("snapshot-read-failed", self.capture)
        self.assertNotIn("host path", str(error))
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_write_error_is_safe(self) -> None:
        with patch("ramo.core.ingestion.os.write", side_effect=OSError("host path")):
            error = self.assert_snapshot_error("snapshot-write-failed", self.capture)
        self.assertNotIn("host path", str(error))
        self.assertFalse(self.destination.exists())

    def test_bounded_copy_fsyncs_destination_once(self) -> None:
        with patch("ramo.core.ingestion.os.fsync", wraps=os.fsync) as fsync:
            self.capture()
        fsync.assert_called_once()

    # Mutation checks

    def mutation_stats(self, **final_changes: object) -> tuple[object, object]:
        initial = _stat_like(_REAL_LSTAT(self.source))
        final = _stat_like(initial, **final_changes)
        return initial, final

    def test_mutation_post_copy_size_change_is_rejected(self) -> None:
        initial, final = self.mutation_stats(st_size=self.source.stat().st_size + 1)
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)
        self.assertFalse(self.destination.exists())

    def test_mutation_post_copy_inode_change_is_rejected(self) -> None:
        initial = _stat_like(_REAL_LSTAT(self.source), st_ino=100)
        final = _stat_like(initial, st_ino=101)
        path_stat = _stat_like(initial, st_ino=100)
        with (
            self.source_lstat_override(path_stat),
            patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]),
        ):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_post_copy_device_change_is_rejected(self) -> None:
        initial = _stat_like(_REAL_LSTAT(self.source), st_dev=100)
        final = _stat_like(initial, st_dev=101)
        path_stat = _stat_like(initial, st_dev=100)
        with (
            self.source_lstat_override(path_stat),
            patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]),
        ):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_post_copy_mtime_ns_change_is_rejected(self) -> None:
        initial, final = self.mutation_stats(
            st_mtime_ns=_REAL_LSTAT(self.source).st_mtime_ns + 1
        )
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_post_copy_ctime_ns_change_is_rejected(self) -> None:
        initial, final = self.mutation_stats(
            st_ctime_ns=_REAL_LSTAT(self.source).st_ctime_ns + 1
        )
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_fallback_mtime_change_is_rejected(self) -> None:
        base = _REAL_LSTAT(self.source)
        initial = SimpleNamespace(
            st_mode=base.st_mode,
            st_size=base.st_size,
            st_dev=base.st_dev,
            st_ino=base.st_ino,
            st_mtime=1.0,
            st_ctime=2.0,
        )
        final = SimpleNamespace(**vars(initial))
        final.st_mtime = 1.5
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_fallback_ctime_change_is_rejected(self) -> None:
        base = _REAL_LSTAT(self.source)
        initial = SimpleNamespace(
            st_mode=base.st_mode,
            st_size=base.st_size,
            st_dev=base.st_dev,
            st_ino=base.st_ino,
            st_mtime=1.0,
            st_ctime=2.0,
        )
        final = SimpleNamespace(**vars(initial))
        final.st_ctime = 2.5
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_post_copy_non_regular_descriptor_is_rejected(self) -> None:
        initial, final = self.mutation_stats(st_mode=stat.S_IFDIR | 0o700)
        with patch("ramo.core.ingestion.os.fstat", side_effect=[initial, final]):
            self.assert_snapshot_error("snapshot-source-mutated", self.capture)

    def test_mutation_absent_timestamp_fields_are_portable(self) -> None:
        base = _REAL_LSTAT(self.source)
        portable = SimpleNamespace(
            st_mode=base.st_mode,
            st_size=base.st_size,
            st_dev=base.st_dev,
            st_ino=base.st_ino,
        )
        with patch("ramo.core.ingestion.os.fstat", side_effect=[portable, portable]):
            self.capture()
        self.assertTrue(self.destination.is_file())

    # Failure atomicity

    def test_failure_read_removes_partial_destination(self) -> None:
        with patch("ramo.core.ingestion.os.read", side_effect=OSError("synthetic")):
            self.assert_snapshot_error("snapshot-read-failed", self.capture)
        self.assertFalse(self.destination.exists())

    def test_failure_write_removes_partial_destination(self) -> None:
        with patch("ramo.core.ingestion.os.write", side_effect=OSError("synthetic")):
            self.assert_snapshot_error("snapshot-write-failed", self.capture)
        self.assertFalse(self.destination.exists())

    def test_failure_fsync_removes_complete_but_uncommitted_destination(self) -> None:
        with patch("ramo.core.ingestion.os.fsync", side_effect=OSError("synthetic")):
            self.assert_snapshot_error("snapshot-sync-failed", self.capture)
        self.assertFalse(self.destination.exists())

    def test_failure_post_copy_fstat_removes_destination(self) -> None:
        initial = _REAL_LSTAT(self.source)
        with patch(
            "ramo.core.ingestion.os.fstat",
            side_effect=[initial, OSError("synthetic")],
        ):
            self.assert_snapshot_error("snapshot-source-stat-failed", self.capture)
        self.assertFalse(self.destination.exists())

    def test_failure_unexpected_exception_propagates_after_cleanup(self) -> None:
        with patch(
            "ramo.core.ingestion.os.read",
            side_effect=RuntimeError("programming failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "programming failure"):
                self.capture()
        self.assertFalse(self.destination.exists())

    def test_failure_destination_create_does_not_change_source(self) -> None:
        original = self.source.read_bytes()
        self.destination.write_bytes(b"existing")
        self.assert_snapshot_error("snapshot-destination-create-failed", self.capture)
        self.assertEqual(self.source.read_bytes(), original)

    def test_failure_never_unlinks_source(self) -> None:
        unlinked: list[Path] = []

        def recording_unlink(path):
            unlinked.append(Path(path))
            return os.remove(path)

        with (
            patch("ramo.core.ingestion.os.read", side_effect=OSError("synthetic")),
            patch("ramo.core.ingestion.os.unlink", side_effect=recording_unlink),
        ):
            self.assert_snapshot_error("snapshot-read-failed", self.capture)
        self.assertEqual(unlinked, [self.destination])
        self.assertTrue(self.source.is_file())

    def test_failure_destination_close_removes_destination(self) -> None:
        destination_fd: list[int] = []
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            if Path(path) == self.destination:
                destination_fd.append(fd)
            return fd

        def failing_close(fd):
            close_attempts.append(fd)
            if destination_fd and fd == destination_fd[0]:
                _REAL_CLOSE(fd)
                raise OSError("synthetic")
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=failing_close),
        ):
            self.assert_snapshot_error("snapshot-close-failed", self.capture)
        self.assertEqual(close_attempts.count(destination_fd[0]), 1)
        self.assertFalse(self.destination.exists())

    def test_failure_source_close_removes_destination(self) -> None:
        source_fd: list[int] = []
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            if Path(path) == self.source:
                source_fd.append(fd)
            return fd

        def failing_close(fd):
            close_attempts.append(fd)
            if source_fd and fd == source_fd[0]:
                _REAL_CLOSE(fd)
                raise OSError("synthetic")
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=failing_close),
        ):
            self.assert_snapshot_error("snapshot-close-failed", self.capture)
        self.assertEqual(close_attempts.count(source_fd[0]), 1)
        self.assertFalse(self.destination.exists())

    def test_success_closes_each_descriptor_exactly_once(self) -> None:
        opened: dict[Path, int] = {}
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            opened[Path(path)] = fd
            return fd

        def recording_close(fd):
            close_attempts.append(fd)
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=recording_close),
        ):
            self.capture()

        self.assertEqual(close_attempts.count(opened[self.source]), 1)
        self.assertEqual(close_attempts.count(opened[self.destination]), 1)

    def test_read_failure_closes_each_owned_descriptor_exactly_once(self) -> None:
        opened: dict[Path, int] = {}
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            opened[Path(path)] = fd
            return fd

        def recording_close(fd):
            close_attempts.append(fd)
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=recording_close),
            patch("ramo.core.ingestion.os.read", side_effect=OSError("synthetic")),
        ):
            self.assert_snapshot_error("snapshot-read-failed", self.capture)

        self.assertEqual(close_attempts.count(opened[self.source]), 1)
        self.assertEqual(close_attempts.count(opened[self.destination]), 1)

    def test_write_failure_closes_each_owned_descriptor_exactly_once(self) -> None:
        opened: dict[Path, int] = {}
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            opened[Path(path)] = fd
            return fd

        def recording_close(fd):
            close_attempts.append(fd)
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=recording_close),
            patch("ramo.core.ingestion.os.write", side_effect=OSError("synthetic")),
        ):
            self.assert_snapshot_error("snapshot-write-failed", self.capture)

        self.assertEqual(close_attempts.count(opened[self.source]), 1)
        self.assertEqual(close_attempts.count(opened[self.destination]), 1)

    def test_fsync_failure_closes_each_owned_descriptor_exactly_once(self) -> None:
        opened: dict[Path, int] = {}
        close_attempts: list[int] = []

        def recording_open(path, flags, mode=0o777):
            fd = _REAL_OPEN(path, flags, mode)
            opened[Path(path)] = fd
            return fd

        def recording_close(fd):
            close_attempts.append(fd)
            return _REAL_CLOSE(fd)

        with (
            patch("ramo.core.ingestion.os.open", side_effect=recording_open),
            patch("ramo.core.ingestion.os.close", side_effect=recording_close),
            patch("ramo.core.ingestion.os.fsync", side_effect=OSError("synthetic")),
        ):
            self.assert_snapshot_error("snapshot-sync-failed", self.capture)

        self.assertEqual(close_attempts.count(opened[self.source]), 1)
        self.assertEqual(close_attempts.count(opened[self.destination]), 1)

    def test_unexpected_read_error_remains_primary_when_unlink_fails(self) -> None:
        primary = RuntimeError("programming read failure")
        private_path = str(self.destination)
        with (
            patch("ramo.core.ingestion.os.read", side_effect=primary),
            patch(
                "ramo.core.ingestion.os.unlink",
                side_effect=OSError(private_path),
            ),
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.capture()

        self.assertIs(raised.exception, primary)
        diagnostic = "\n".join(
            [str(raised.exception), *getattr(raised.exception, "__notes__", ())]
        )
        self.assertIn("cleanup also failed", diagnostic)
        self.assertNotIn(private_path, diagnostic)

    def test_unexpected_write_error_remains_primary_when_unlink_fails(self) -> None:
        primary = RuntimeError("programming write failure")
        private_path = str(self.destination)
        with (
            patch("ramo.core.ingestion.os.write", side_effect=primary),
            patch(
                "ramo.core.ingestion.os.unlink",
                side_effect=OSError(private_path),
            ),
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.capture()

        self.assertIs(raised.exception, primary)
        diagnostic = "\n".join(
            [str(raised.exception), *getattr(raised.exception, "__notes__", ())]
        )
        self.assertIn("cleanup also failed", diagnostic)
        self.assertNotIn(private_path, diagnostic)

    def test_expected_snapshot_error_yields_safe_cleanup_failure(self) -> None:
        private_path = str(self.destination)
        with (
            patch("ramo.core.ingestion.os.read", side_effect=OSError("synthetic")),
            patch(
                "ramo.core.ingestion.os.unlink",
                side_effect=OSError(private_path),
            ),
        ):
            error = self.assert_snapshot_error("snapshot-cleanup-failed", self.capture)

        self.assertIsInstance(error.__cause__, ApkSnapshotError)
        self.assertEqual(error.__cause__.reason_code, "snapshot-read-failed")
        self.assertNotIn(private_path, str(error))
        self.assertNotIn(private_path, str(error.__cause__))

    def test_cleanup_failure_diagnostic_never_exposes_physical_path(self) -> None:
        private_path = str(self.destination)
        with (
            patch("ramo.core.ingestion.os.read", side_effect=OSError(private_path)),
            patch(
                "ramo.core.ingestion.os.unlink",
                side_effect=OSError(private_path),
            ),
        ):
            error = self.assert_snapshot_error("snapshot-cleanup-failed", self.capture)

        diagnostic = "\n".join((str(error), str(error.__cause__)))
        self.assertNotIn(private_path, diagnostic)

    def test_failure_source_content_and_metadata_are_not_modified(self) -> None:
        before_content = self.source.read_bytes()
        before_stat = self.source.stat()
        self.capture()
        after_stat = self.source.stat()
        self.assertEqual(self.source.read_bytes(), before_content)
        self.assertEqual(after_stat.st_size, before_stat.st_size)
        self.assertEqual(after_stat.st_mtime_ns, before_stat.st_mtime_ns)

    # Workspace

    def test_workspace_input_directory_exists(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            self.assertTrue(workspace.input_dir.is_dir())

    def test_workspace_input_directory_is_inside_root(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            self.assertEqual(workspace.input_dir.parent, workspace.root)
            self.assertIn(workspace.root, workspace.input_dir.parents)

    def test_workspace_input_is_separate_from_tool_directories(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            self.assertEqual(
                len({workspace.input_dir, workspace.jadx_dir, workspace.apktool_dir}),
                3,
            )

    def test_workspace_children_have_exact_owned_names(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            self.assertEqual(
                {child.name for child in workspace.root.iterdir()},
                {"input", "jadx", "apktool"},
            )

    def test_workspace_cleanup_removes_snapshot(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            snapshot = workspace.input_dir / "source.apk"
            capture_apk_snapshot(self.source, snapshot)
            workspace_root = workspace.root
            self.assertTrue(snapshot.is_file())
        self.assertFalse(workspace_root.exists())
        self.assertFalse(snapshot.exists())

    def test_workspace_cleanup_preserves_caller_parent(self) -> None:
        with temporary_scan_workspace(parent=self.root) as workspace:
            workspace_root = workspace.root
        self.assertFalse(workspace_root.exists())
        self.assertTrue(self.root.is_dir())

    def test_workspace_instances_have_unique_input_directories(self) -> None:
        with temporary_scan_workspace(parent=self.root) as first:
            first_input = first.input_dir
        with temporary_scan_workspace(parent=self.root) as second:
            second_input = second.input_dir
        self.assertNotEqual(first_input, second_input)

    # Scope regressions

    def scanner_source(self) -> str:
        return (Path(__file__).resolve().parents[1] / "scanner.py").read_text(
            encoding="utf-8"
        )

    def test_scope_scanner_calls_approved_snapshot_helper(self) -> None:
        source = self.scanner_source()
        self.assertIn("capture_apk_snapshot(", source)
        self.assertIn("original_apk_path,\n                authoritative_apk,", source)

    def test_scope_workspace_capture_and_preflight_order_is_production_safe(self) -> None:
        source = self.scanner_source()
        self.assertLess(
            source.index("with temporary_scan_workspace("),
            source.index("capture_apk_snapshot(\n                original_apk_path"),
        )
        self.assertLess(
            source.index("capture_apk_snapshot(\n                original_apk_path"),
            source.index("preflight = preflight_apk("),
        )

    def test_scope_jadx_receives_authoritative_snapshot_path(self) -> None:
        self.assertIn(
            'cmd=["jadx", "--deobf", str(authoritative_apk), "-d", str(jadx_dir)]',
            self.scanner_source(),
        )

    def test_scope_apktool_receives_authoritative_snapshot_path(self) -> None:
        self.assertIn(
            'cmd=["apktool", "d", "-f", str(authoritative_apk), "-o", str(apktool_dir)]',
            self.scanner_source(),
        )

    def test_scope_report_path_still_uses_original_apk_path(self) -> None:
        self.assertIn("apk_path=str(original_apk_path)", self.scanner_source())

    def test_scope_helper_performs_no_zip_preflight(self) -> None:
        helper_source = inspect.getsource(capture_apk_snapshot)
        self.assertNotIn("zipfile", helper_source)
        self.assertNotIn("preflight_apk", helper_source)

    def test_scope_helper_adds_no_content_hash(self) -> None:
        helper_source = inspect.getsource(capture_apk_snapshot).lower()
        self.assertNotIn("sha256", helper_source)
        self.assertNotIn("hashlib", helper_source)

    def test_scope_helper_uses_no_bulk_copy_or_mapping_primitive(self) -> None:
        helper_source = inspect.getsource(ingestion_module)
        self.assertNotIn("shutil.copyfile", helper_source)
        self.assertNotIn("mmap", helper_source)

    def test_scope_report_model_has_no_snapshot_field(self) -> None:
        source = (Path(__file__).resolve().parents[1] / "models.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("apk_snapshot", source)

    def test_scope_source_health_has_no_snapshot_dependency(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "core" / "source_health.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("capture_apk_snapshot", source)

    def test_scope_native_coordinator_has_no_snapshot_dependency(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "native" / "analysis.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("capture_apk_snapshot", source)

    def test_scope_native_models_have_no_snapshot_dependency(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "native" / "models.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("capture_apk_snapshot", source)

    def test_scope_orchestration_has_no_snapshot_dependency(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "orchestration.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("capture_apk_snapshot", source)


if __name__ == "__main__":
    unittest.main()
