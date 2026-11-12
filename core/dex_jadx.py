"""Internal evaluation of bounded DEX-only JADX runs on a trusted Kali host."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import stat
import tempfile
import time
import zlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import BinaryIO, Iterator, Literal, NamedTuple

from ramo.core.commands import PrivateCommandCapture, run_command
from ramo.core.dex_class_inventory import (
    ClassBudget,
    DestinationAliases,
    JadxAssessmentError,
    count_source_aliases,
    read_class_targets,
)
from ramo.core.dex_integrity import DEX_CHUNK_BYTES, DexError
from ramo.core.dex_materialization import DexBatch, DexOutcome, materialize_apk_dex
from ramo.core.ingestion import (
    _meaningful_identity_matches,
    _modification_metadata_matches,
    _snapshot_open_flags,
)
from ramo.core.jadx_output import JavaBudget, JavaOutput, inspect_java_output
from ramo.core.java_evidence import (
    _AcceptedLedger,
    _EvidenceConsumer,
    _EvidenceError,
    _consume_evidence,
    _supports_evidence_reading,
)
from ramo.core.resource_limits import (
    MIB,
    RESOURCE_LIMIT_REASON_CODES,
    WORKSPACE_AUDIT_ERROR,
    WORKSPACE_HARD_LINK,
    WORKSPACE_SPECIAL_FILE,
    WORKSPACE_SYMLINK,
    ResourceLimitError,
    ResourceLimits,
    _is_link_like,
    audit_workspace,
)
from ramo.core.runtime_containment import (
    RUNTIME_CONTAINMENT_UNAVAILABLE,
    RUNTIME_DESCENDANT_LEAK,
    RUNTIME_MONITOR_ERROR,
    RUNTIME_REASON_CODES,
    RuntimeContainmentError,
    RuntimeContainmentPolicy,
    create_runtime_containment,
)
from ramo.core.workspace import ScanWorkspace, temporary_scan_workspace
from ramo.models import ToolRun
from ramo.output import Output


_SUPPORTED_JADX_VERSION = "1.5.5"
_VERSION_LINE = re.compile(rb"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}")
_ERROR_TOTAL = re.compile(rb"(?im)(?:^|(?<=\r))[ \t]*ERROR[ \t]*-[ \t]*finished with errors, count:[ \t]*([0-9]{1,9})[ \t]*\r?$")
_LOG_WARNING = re.compile(rb"(?m)(?:^|(?<=\r))[ \t]*WARN[ \t]*-")
_LOG_ERROR = re.compile(rb"(?m)(?:^|(?<=\r))[ \t]*ERROR[ \t]*-")
_VERSION_TIMEOUT = 10
_WORKSPACE_OVERHEAD = 8 * MIB
_MAX_JAVA_BYTES_PER_DEX = 128 * MIB
_RUNTIME_POLICY = RuntimeContainmentPolicy(
    max_process_group_processes=32, max_group_cpu_seconds=300.0,
)
_FATAL_MONITOR_REASONS = {RUNTIME_CONTAINMENT_UNAVAILABLE, RUNTIME_MONITOR_ERROR, RUNTIME_DESCENDANT_LEAK}
_WORKSPACE_INVALID = {WORKSPACE_SYMLINK, WORKSPACE_HARD_LINK, WORKSPACE_SPECIAL_FILE, WORKSPACE_AUDIT_ERROR}
_BUDGET_REASONS = (RESOURCE_LIMIT_REASON_CODES - _WORKSPACE_INVALID) | (
    RUNTIME_REASON_CODES - _FATAL_MONITOR_REASONS
)
_NO_CLASS_DEFINITIONS = "dex-no-class-definitions"


@dataclass(frozen=True)
class JadxLimits:
    timeout_seconds: int = 120
    batch_timeout_seconds: int = 600
    max_log_bytes: int = MIB
    max_workspace_entries: int = 24_000
    max_java_files: int = 16_000
    max_java_bytes: int = 256 * MIB

    def __post_init__(self) -> None:
        for value, ceiling in (
            (self.timeout_seconds, 300),
            (self.batch_timeout_seconds, 600),
            (self.max_log_bytes, MIB),
            (self.max_workspace_entries, 24_000),
            (self.max_java_files, 16_000),
            (self.max_java_bytes, 256 * MIB),
        ):
            if type(value) is not int or not 0 < value <= ceiling:
                raise ValueError("jadx-invalid-limit")


@dataclass(frozen=True)
class JadxDexRun:
    ordinal: int
    central_directory_offset: int
    local_header_offset: int
    dex_name: str
    dex_version: str | None
    dex_size: int
    dex_status: str
    status: str
    reason: str
    submitted: bool = False
    exit_code: int | None = None
    duration_seconds: float | None = None
    reported_errors: int | None = None
    log_warnings: int | None = None
    log_errors: int | None = None
    output: JavaOutput | None = None
    coverage: Literal["unavailable", "unverified", "partial", "rejected"] = "unavailable"
    workspace_path_removed: bool | None = None
    source_aliases: DestinationAliases | None = None
    name_repair_enabled: bool = False


@dataclass(frozen=True)
class DexJadxResult:
    status: str
    reasons: tuple[str, ...] = ()
    expected_dex: int = 0
    verified_dex: int = 0
    jadx_version: str | None = None
    runs: tuple[JadxDexRun, ...] = ()
    source_aliases: DestinationAliases | None = None

    @property
    def submitted_dex(self) -> int:
        return sum(run.submitted for run in self.runs)

    @property
    def clean_exits(self) -> int:
        return sum(run.submitted and run.exit_code == 0 for run in self.runs)

    @property
    def failed_submissions(self) -> int:
        return self.submitted_dex - self.clean_exits

    @property
    def usable_output_dex(self) -> int:
        return sum(run.output is not None and run.output.accepted_java_files > 0 for run in self.runs)


class _SilentOutput(Output):
    """Command runner diagnostics stay private, including on early failures."""

    def line(self, text: str = "") -> None:
        pass

    def redact_argv(self, argv) -> list[str]:
        return []

    def external_text(self, text: str) -> str:
        return ""


@dataclass(frozen=True)
class _DexSubmission:
    targets: tuple[tuple[str, ...], ...]
    sha256: bytes


class _HandoffResult(NamedTuple):
    status: Literal["committed", "no-evidence", "failed"]
    reason: str
    values: tuple[tuple[int, int], ...] = ()


class _HandoffTransaction:
    def __init__(self, consumer: _EvidenceConsumer, limits: JadxLimits) -> None:
        self.consumer = consumer
        self.budget = JavaBudget(limits.max_java_files, limits.max_java_bytes)
        self.pending: list[tuple[int, int]] = []
        self.failure: str | None = None

    def reject(self, reason: str) -> None:
        self.pending.clear()
        self.failure = reason

    def last_staged_for(self, ordinal: int) -> bool:
        return bool(self.pending and self.pending[-1][0] == ordinal)

    def result(self) -> _HandoffResult:
        if self.failure is not None:
            return _HandoffResult("failed", self.failure)
        if not self.pending:
            return _HandoffResult("no-evidence", "java-evidence-unavailable")
        return _HandoffResult("committed", "ok", tuple(self.pending))


def _resolve_jadx(executable: Path | None) -> Path | None:
    if executable is not None and not executable.is_absolute():
        return None
    found = shutil.which("jadx" if executable is None else str(executable))
    if found is None:
        return None
    candidate = Path(found)
    if not candidate.is_absolute():
        return None
    return candidate.resolve(strict=True)


def _quote_jvm_path(path: Path) -> str:
    # HotSpot concatenates quoted segments and treats backslashes literally.
    return "'\"'".join(f'"{part}"' for part in str(path).split('"'))


def _environment(root: Path) -> dict[str, str]:
    tool_state = root / "tool"
    tool_tmp = tool_state / "tmp"
    return {
        "PATH": os.defpath,
        "LANG": "C.UTF-8",
        "HOME": str(tool_state),
        "TMPDIR": str(tool_state),
        "JADX_CONFIG_DIR": str(tool_state / "config"),
        "JADX_CACHE_DIR": str(tool_state / "cache"),
        "JADX_TMP_DIR": str(tool_tmp),
        "JAVA_TOOL_OPTIONS": (
            f"-Xmx1536m -XX:ActiveProcessorCount=2 "
            f"-Duser.home={_quote_jvm_path(tool_state)} -Djava.io.tmpdir={_quote_jvm_path(tool_tmp)}"
        ),
    }


def _invoke(
    command: list[str], root: Path, timeout: int, limits: ResourceLimits,
) -> tuple[ToolRun, bytes, bool]:
    try:
        containment = create_runtime_containment(policy=_RUNTIME_POLICY)
    except RuntimeContainmentError as error:
        return ToolRun(
            name="DEX-only JADX", command=[], status="resource-limit", note=error.failure.reason_code,
        ), b"", False
    with io.BytesIO() as log:
        capture = PrivateCommandCapture(log, _environment(root))
        run = run_command(
            _SilentOutput(enable_color=False), cmd=command, what="DEX-only JADX",
            timeout_seconds=timeout, cwd=root, resource_limits=limits,
            runtime_containment=containment,
            private_capture=capture,
        )
        return run, log.getvalue(), capture.started


def _workspace_dirs(workspace: ScanWorkspace, *, sources: bool) -> dict[Path, os.stat_result]:
    tool_state = workspace.root / "tool"
    tool_state.mkdir(mode=0o700)
    tool_tmp = tool_state / "tmp"
    tool_tmp.mkdir(mode=0o700)
    directories = [workspace.root, workspace.input_dir, workspace.jadx_dir, workspace.apktool_dir, tool_state, tool_tmp]
    if sources:
        # JADX 1.5.5 prepares both directories even with --no-res.
        for name in ("sources", "resources"):
            child = workspace.jadx_dir / name
            child.mkdir()
            directories.append(child)
    return {directory: directory.lstat() for directory in directories}


def _require_names(directory: Path, expected: set[str]) -> None:
    with os.scandir(directory) as children:
        if {entry.name for entry in children} != expected:
            raise JadxAssessmentError("workspace-unexpected-destination")


def _check_workspace(
    workspace: ScanWorkspace, originals: dict[Path, os.stat_result], limits: ResourceLimits,
    *, has_input: bool,
) -> dict[Path, os.stat_result]:
    verified = {}
    for directory, original in originals.items():
        current = directory.lstat()
        if (
            _is_link_like(current) or not stat.S_ISDIR(current.st_mode)
            or not _meaningful_identity_matches(original, current)
            or current.st_uid != original.st_uid or stat.S_IMODE(current.st_mode) != stat.S_IMODE(original.st_mode)
        ):
            raise JadxAssessmentError("workspace-directory-replaced")
        verified[directory] = current
    audit_workspace(workspace.root, limits, reject_hard_links=True)
    _require_names(workspace.root, {workspace.input_dir.name, workspace.jadx_dir.name, workspace.apktool_dir.name, "tool"})
    _require_names(workspace.input_dir, {"payload.dex"} if has_input else set())
    _require_names(workspace.apktool_dir, set())
    _require_names(workspace.jadx_dir, {"sources", "resources"} if has_input else set())
    if has_input:
        _require_names(workspace.jadx_dir / "resources", set())
    return verified


def _resource_limits(limits: JadxLimits, *, input_size: int, remaining_java_bytes: int) -> ResourceLimits:
    return ResourceLimits(
        max_tool_output_bytes=limits.max_log_bytes,
        max_tool_output_tail_bytes=0,
        max_workspace_entries=limits.max_workspace_entries,
        max_workspace_bytes=input_size + min(_MAX_JAVA_BYTES_PER_DEX, remaining_java_bytes) + _WORKSPACE_OVERHEAD,
        max_single_workspace_file_bytes=max(input_size, 4 * MIB),
    )


def _workspace_removed(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def _probe(executable: Path, limits: JadxLimits, *, verify_cleanup: bool = False) -> tuple[str | None, str]:
    resource_limits = _resource_limits(limits, input_size=0, remaining_java_bytes=0)
    with temporary_scan_workspace() as workspace:
        originals = _workspace_dirs(workspace, sources=False)
        run, log, _ = _invoke([str(executable), "--version"], workspace.root,
                              min(_VERSION_TIMEOUT, limits.batch_timeout_seconds), resource_limits)
        if run.status != "success":
            return None, _run_reason(run)
        _check_workspace(workspace, originals, resource_limits, has_input=False)
    if verify_cleanup and not _workspace_removed(workspace.root):
        return None, "java-evidence-cleanup-failed"
    lines = [line for line in log.splitlines() if _VERSION_LINE.fullmatch(line.strip())]
    if len(lines) != 1:
        return None, "jadx-version-unavailable"
    version = lines[0].strip().decode("ascii")
    if version != _SUPPORTED_JADX_VERSION:
        return version, "jadx-version-unsupported"
    return version, "ok"


def _payload_chunks(handle: BinaryIO, size: int, *, reason: str) -> Iterator[bytes]:
    handle.seek(0)
    while size:
        chunk = handle.read(min(DEX_CHUNK_BYTES, size))
        if not chunk:
            raise JadxAssessmentError(reason)
        size -= len(chunk)
        yield chunk
    if handle.read(1):
        raise JadxAssessmentError(reason)


def _stage_input(entry: DexOutcome, target: Path, expected: bytes) -> os.stat_result:
    with io.FileIO(entry.file_descriptor, "r", closefd=False) as source:
        fd = os.open(target, _snapshot_open_flags(writing=True), 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as output:
                digest = hashlib.sha256()
                crc = 0
                for chunk in _payload_chunks(
                    source, entry.identity.uncompressed_size, reason="dex-staging-integrity",
                ):
                    output.write(chunk)
                    digest.update(chunk)
                    crc = zlib.crc32(chunk, crc)
                if digest.digest() != expected or crc != entry.identity.crc32:
                    raise JadxAssessmentError("dex-staging-integrity")
            if os.name == "posix":
                os.fchmod(fd, 0o400)
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != entry.identity.uncompressed_size:
                raise JadxAssessmentError("dex-staging-integrity")
            return metadata
        finally:
            os.close(fd)


def _check_input(target: Path, original: os.stat_result, expected: bytes) -> None:
    flags = _snapshot_open_flags(writing=False) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(target, flags)
    try:
        current = os.fstat(fd)
        if (
            not stat.S_ISREG(current.st_mode) or _is_link_like(current) or current.st_nlink != 1
            or current.st_size != original.st_size or not _meaningful_identity_matches(original, current)
            or current.st_uid != original.st_uid or stat.S_IMODE(current.st_mode) != stat.S_IMODE(original.st_mode)
        ):
            raise JadxAssessmentError("dex-staged-input-changed")
        digest = hashlib.sha256()
        with io.FileIO(fd, "r", closefd=False) as handle:
            for chunk in _payload_chunks(handle, original.st_size, reason="dex-staged-input-changed"):
                digest.update(chunk)
        if digest.digest() != expected or not _modification_metadata_matches(current, os.fstat(fd)):
            raise JadxAssessmentError("dex-staged-input-changed")
    finally:
        os.close(fd)


def _supports_distinct_names(sources: Path) -> bool:
    """Probe the actual private output volume before permitting aliased inputs."""
    names = ("CaseProbe", "caseprobe", "\u00e9", "e\u0301")
    with tempfile.TemporaryDirectory(dir=sources, prefix=".name-probe-") as temporary:
        directory = Path(temporary)
        try:
            for name in names:
                (directory / name).mkdir()
        except FileExistsError:
            return False
        with os.scandir(directory) as entries:
            return {entry.name for entry in entries} == set(names)


def _command(executable: Path, workspace: ScanWorkspace, staged: Path, *, repair_names: bool) -> list[str]:
    return [
        str(executable), "--config", "none", "--no-res", "--threads-count", "1",
        "--rename-flags", "all" if repair_names else "none", "--no-inline-anonymous", "--no-inline-methods",
        "--no-move-inner-classes", "--no-inline-kotlin-lambda", "--mappings-mode", "ignore",
        "--deobf-cfg-file-mode", "ignore", "--use-source-name-as-class-name-alias", "never",
        "--log-level", "info",
        "--output-dir", str(workspace.jadx_dir), str(staged),
    ]


def _run_reason(run: ToolRun) -> str:
    if run.status == "resource-limit":
        reason = run.note.partition(":")[0]
        return reason if reason in RESOURCE_LIMIT_REASON_CODES | RUNTIME_REASON_CODES else RUNTIME_MONITOR_ERROR
    if run.status == "timeout":
        return "jadx-timeout"
    if run.exit_code is not None and run.exit_code < 0:
        return "jadx-crash"
    if run.note or run.exit_code is None:
        return "jadx-execution-failed"
    return "ok" if run.status == "success" else "jadx-nonzero-exit"


def _outcome(entry: DexOutcome, status: str, reason: str, **evidence) -> JadxDexRun:
    identity = entry.identity
    return JadxDexRun(
        ordinal=identity.ordinal, central_directory_offset=identity.central_offset,
        local_header_offset=identity.local_offset, dex_name=identity.name, dex_version=entry.version,
        dex_size=identity.uncompressed_size, dex_status=entry.status, status=status, reason=reason,
        **evidence,
    )


def _one_dex(
    executable: Path, entry: DexOutcome, submission: _DexSubmission,
    aliases: DestinationAliases,
    deadline: float, limits: JadxLimits, budget: JavaBudget,
    handoff: _HandoffTransaction | None = None,
) -> JadxDexRun:
    evidence = {}
    repair_names = aliases.total > 0
    resource_limits = _resource_limits(
        limits, input_size=entry.identity.uncompressed_size, remaining_java_bytes=budget.remaining_bytes,
    )
    workspace = None
    consumer_value = None
    body_completed = cleanup_failed = cleanup_complete = False
    try:
        with temporary_scan_workspace() as workspace:
            originals = _workspace_dirs(workspace, sources=True)
            sources = workspace.jadx_dir / "sources"
            if repair_names and not _supports_distinct_names(sources):
                raise JadxAssessmentError("jadx-output-filesystem-aliases")
            staged = workspace.input_dir / "payload.dex"
            metadata = _stage_input(entry, staged, submission.sha256)
            _check_input(staged, metadata, submission.sha256)
            timeout = min(limits.timeout_seconds, int(deadline - time.monotonic()))
            if timeout <= 0:
                raise JadxAssessmentError("jadx-batch-timeout")
            run, log, started = _invoke(
                _command(executable, workspace, staged, repair_names=repair_names),
                workspace.root, timeout, resource_limits,
            )
            totals = set(_ERROR_TOTAL.findall(log))
            reported = int(next(iter(totals))) if len(totals) == 1 and run.status in {"success", "failed"} else None
            evidence = {
                "submitted": started, "exit_code": run.exit_code, "duration_seconds": run.duration_seconds,
                "reported_errors": reported, "log_warnings": len(_LOG_WARNING.findall(log)),
                "log_errors": len(_LOG_ERROR.findall(log)),
                "name_repair_enabled": started and repair_names,
            }
            reason = _run_reason(run)
            if reason not in {"ok", "jadx-nonzero-exit"}:
                if reason in _WORKSPACE_INVALID:
                    status = "output-rejected"
                else:
                    status = {
                        "jadx-timeout": "timed-out", "jadx-crash": "crashed",
                    }.get(reason, "budget-exceeded" if reason in _BUDGET_REASONS else "execution-rejected")
                coverage = "rejected" if run.status == "resource-limit" else "unavailable"
                outcome = _outcome(entry, status, reason, coverage=coverage, **evidence)
            else:
                verified = _check_workspace(workspace, originals, resource_limits, has_input=True)
                _check_input(staged, metadata, submission.sha256)
                ledger = _AcceptedLedger(entry.identity, submission.sha256) if handoff is not None else None
                output = inspect_java_output(
                    sources, submission.targets, budget, max_bytes=_MAX_JAVA_BYTES_PER_DEX, ledger=ledger,
                )
                outcome = _assess_exit(entry, output, reason, evidence)
                if handoff is not None and ledger is not None and output.accepted_java_files:
                    roots = tuple((path.name, verified[path]) for path in (workspace.root, workspace.jadx_dir, sources))
                    consumer_value = _consume_evidence(
                        ledger, workspace.root, roots, handoff.consumer, handoff.budget,
                        max_bytes=_MAX_JAVA_BYTES_PER_DEX, deadline=deadline,
                    )
            body_completed = True
    except _EvidenceError as error:
        outcome = _outcome(entry, "evidence-handoff-failed", str(error), coverage="rejected", **evidence)
    except ResourceLimitError as error:
        reason = error.result.reason_code
        status = "budget-exceeded" if reason in _BUDGET_REASONS else "output-rejected"
        outcome = _outcome(entry, status, reason, coverage="rejected", **evidence)
    except JadxAssessmentError as error:
        reason = str(error)
        if reason in {"jadx-batch-timeout", "jadx-output-filesystem-aliases"}:
            outcome = _outcome(entry, "not-invoked", reason)
        else:
            status = "budget-exceeded" if reason in {"java-output-budget", "identity-budget"} else "output-rejected"
            outcome = _outcome(entry, status, reason, coverage="rejected", **evidence)
    except (OSError, RuntimeError):
        cleanup_failed = body_completed
        outcome = _outcome(entry, "io-failed", "jadx-private-io-failed", coverage="rejected", **evidence)
    else:
        cleanup_complete = True
    removed = _workspace_removed(workspace.root) if workspace is not None else None
    if handoff is not None:
        if cleanup_failed or removed is False:
            outcome = _outcome(
                entry, "evidence-handoff-failed", "java-evidence-cleanup-failed", coverage="rejected", **evidence,
            )
        elif cleanup_complete and removed is True and consumer_value is not None:
            handoff.pending.append((entry.identity.ordinal, consumer_value))
    return replace(outcome, workspace_path_removed=removed)


def _assess_exit(entry: DexOutcome, output: JavaOutput, reason: str, evidence: dict) -> JadxDexRun:
    nonzero = evidence["exit_code"] != 0
    if not output.files:
        return _outcome(
            entry, "exited-without-output", reason if nonzero else "java-output-missing",
            output=output, **evidence,
        )
    if not output.accepted_java_files:
        if output.actual_path_alias_groups or output.declaration_alias_groups:
            return _outcome(entry, "output-rejected", "destination-alias", output=output, coverage="rejected", **evidence)
        if output.mismatched_declarations:
            return _outcome(
                entry, "output-rejected", "java-output-declaration-mismatch",
                output=output, coverage="rejected", **evidence,
            )
        return _outcome(
            entry, "exited-without-usable-output", "java-output-no-verified-files", output=output, **evidence,
        )

    status = "exited-with-output" if nonzero else "exited-zero"
    partial = (
        nonzero or evidence["reported_errors"]
        or evidence["log_errors"] or evidence["log_warnings"]
        or evidence["name_repair_enabled"]
        or output.excluded_java_files or output.unaccepted_expected_paths
    )
    if output.quarantined_java_files:
        reason = "java-output-quarantined"
    elif reason == "ok":
        reason = "java-output-partial" if partial else "java-emission-unverified"
    return _outcome(
        entry, status, reason, output=output, coverage="partial" if partial else "unverified", **evidence,
    )


def _prepare_submissions(batch: DexBatch) -> dict[int, _DexSubmission | str]:
    inventories = {}
    budget = ClassBudget()
    for entry in batch.entries:
        if entry.status != "materialized":
            continue
        try:
            with io.FileIO(entry.file_descriptor, "r", closefd=False) as handle:
                targets = read_class_targets(handle, budget)
                if not targets:
                    inventories[entry.identity.ordinal] = _NO_CLASS_DEFINITIONS
                    continue
                digest = hashlib.sha256()
                for chunk in _payload_chunks(
                    handle, entry.identity.uncompressed_size, reason="dex-class-read-failed",
                ):
                    digest.update(chunk)
            inventories[entry.identity.ordinal] = _DexSubmission(targets, digest.digest())
        except JadxAssessmentError as error:
            inventories[entry.identity.ordinal] = str(error)
        except OSError:
            inventories[entry.identity.ordinal] = "dex-class-read-failed"
    return inventories


def _evaluate(
    batch: DexBatch, executable: Path | None, limits: JadxLimits,
    handoff: _HandoffTransaction | None = None,
) -> DexJadxResult:
    reasons = batch.reason_codes
    expected = batch.canonical_count
    verified = sum(entry.status == "materialized" for entry in batch.entries)
    if not batch.entries:
        status = "dex-batch-rejected" if expected or batch.alias_count else "no-canonical-dex"
        if handoff is not None and status == "dex-batch-rejected":
            handoff.reject(reasons[0] if reasons else status)
        return DexJadxResult(status, reasons, expected)
    inventories = _prepare_submissions(batch)
    submissions = [submission for submission in inventories.values() if isinstance(submission, _DexSubmission)]
    source_aliases = None
    block_reason = None
    if submissions:
        try:
            source_aliases = count_source_aliases(target for submission in submissions for target in submission.targets)
        except JadxAssessmentError as error:
            block_reason = str(error)

    version = None
    deadline = time.monotonic() + limits.batch_timeout_seconds
    if block_reason is None and submissions:
        try:
            executable = _resolve_jadx(executable)
            if executable is None:
                block_reason = "jadx-unavailable"
            else:
                version, reason = _probe(executable, limits, verify_cleanup=handoff is not None)
                block_reason = None if reason == "ok" else reason
        except ResourceLimitError as error:
            block_reason = error.result.reason_code
        except JadxAssessmentError as error:
            block_reason = str(error)
        except (OSError, RuntimeError):
            block_reason = "jadx-private-io-failed"

    if handoff is not None and block_reason is not None:
        handoff.reject(block_reason)
    runs = []
    budget = JavaBudget(limits.max_java_files, limits.max_java_bytes)
    for entry in batch.entries:
        submission = inventories.get(entry.identity.ordinal)
        aliases = None
        if isinstance(submission, _DexSubmission) and source_aliases is not None:
            aliases = count_source_aliases(submission.targets) if source_aliases.total else source_aliases
        if submission is None:
            run = _outcome(entry, "not-invoked", entry.reason_code)
        elif isinstance(submission, str):
            run = _outcome(entry, "not-invoked", submission)
        elif block_reason is not None:
            run = _outcome(entry, "not-invoked", block_reason)
        elif budget.remaining_files <= 0 or budget.remaining_bytes <= 0:
            run = _outcome(entry, "not-invoked", "java-output-budget")
        else:
            if deadline - time.monotonic() < 1:
                run = _outcome(entry, "not-invoked", "jadx-batch-timeout")
            else:
                run = _one_dex(executable, entry, submission, aliases, deadline, limits, budget, handoff)
                if run.reason in _FATAL_MONITOR_REASONS:
                    block_reason = run.reason
        if handoff is not None and handoff.failure is None:
            verified_empty = entry.status == "materialized" and submission == _NO_CLASS_DEFINITIONS
            # A staged value proves that this DEX delivered accepted Java and cleaned up.
            if not verified_empty and not handoff.last_staged_for(entry.identity.ordinal):
                handoff.reject(run.reason)
                block_reason = run.reason
        runs.append(replace(run, source_aliases=aliases))
    if block_reason is not None:
        reasons = (*reasons, block_reason)
    status = "assessed" if any(run.submitted for run in runs) else "not-invoked"
    return DexJadxResult(status, reasons, expected, verified, version, tuple(runs), source_aliases)


def evaluate_dex_jadx(
    authoritative_apk: Path, *, trusted_offline_environment: bool = False,
    executable: Path | None = None, limits: JadxLimits = JadxLimits(),
) -> DexJadxResult:
    """Evaluate a DEX-1 snapshot in an operator-isolated Kali environment.

    The explicit flag acknowledges external filesystem and network containment.
    This API measures available outputs and never establishes full coverage.
    """
    if trusted_offline_environment is not True:
        return DexJadxResult("not-invoked", ("trusted-evaluation-environment-required",))
    return _evaluate_snapshot(authoritative_apk, executable, limits)


def _evaluate_snapshot(
    authoritative_apk: Path, executable: Path | None, limits: JadxLimits,
    handoff: _HandoffTransaction | None = None,
) -> DexJadxResult:
    try:
        with materialize_apk_dex(authoritative_apk) as batch:
            return _evaluate(batch, executable, limits, handoff)
    except DexError as error:
        if handoff is not None:
            handoff.reject(error.reason_code)
        return DexJadxResult("dex-batch-rejected", (error.reason_code,))


def _evaluate_dex_jadx_with_evidence(
    authoritative_apk: Path, consumer: _EvidenceConsumer, *, trusted_offline_environment: bool = False,
    executable: Path | None = None, limits: JadxLimits = JadxLimits(),
) -> tuple[DexJadxResult, _HandoffResult]:
    """Run a trusted synthetic consumer; commit its bounded values only after cleanup.

    The consumer must exhaust the iterator and return a nonnegative 31-bit int.
    It must not retain source bytes or publish side effects during the callback.
    """
    if trusted_offline_environment is not True:
        reason = "trusted-evaluation-environment-required"
        return DexJadxResult("not-invoked", (reason,)), _HandoffResult("failed", reason)
    if not _supports_evidence_reading():
        reason = "java-evidence-platform-unsupported"
        return DexJadxResult("not-invoked", (reason,)), _HandoffResult("failed", reason)
    handoff = _HandoffTransaction(consumer, limits)
    result = _evaluate_snapshot(authoritative_apk, executable, limits, handoff)
    return result, handoff.result()
