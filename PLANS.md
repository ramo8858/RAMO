# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 4B - Kali Runtime Process-Group & Resource Containment

### Goal

Contain each JADX/Apktool invocation in a validated Linux session/process group, monitor the group's descendants and aggregate resources while it runs, and terminate/reap the owned group on any runtime boundary failure while preserving Milestone 4A output/workspace gates, privacy, schema, and rule behavior.

### In scope

- Add one immutable, injectable runtime-containment policy with validated production defaults for group process count, aggregate RSS, aggregate CPU, sampling intervals, termination grace, and filesystem free space.
- Gate production execution to Linux/Kali, with explicit test-backend injection only; unsupported production platforms fail before JADX or Apktool starts.
- Start every tool with `start_new_session=True`, immediately validate its PGID, and ensure RAMO's own process group can never be signalled.
- Monitor numeric `/proc` entries with bounded, robust stat parsing and aggregate same-group process count, RSS, and observed CPU time.
- Reuse `audit_workspace()` periodically during tool execution and check the workspace filesystem's available space before launch and while running.
- Terminate the complete validated group using bounded SIGTERM/SIGKILL/reap cleanup for timeout, output, runtime resource, workspace, free-space, and monitor failures.
- Detect successful direct-parent exit with remaining same-group descendants as `runtime-descendant-leak`, terminate them, and never report clean success.
- Pass one containment backend/policy per scan to both tool invocations, while creating a separate owned process group for each invocation.
- Preserve ToolRun shape, report keys/types, rule IDs, postcondition audits, PathPrivacy, SensitiveRedactor, and Milestone 4A capture semantics.
- Add portable mocked/unit tests and precisely skipped Linux live tests using only the running Python interpreter and small synthetic fixtures.

### Out of scope

- Cgroups, namespaces, seccomp, containers, AppArmor/SELinux, Windows Job Objects, privilege dropping, dedicated accounts, or network sandboxing.
- Guaranteed control of descendants that successfully escape into a different session/process group.
- Complete TOCTOU elimination or hard filesystem quotas; periodic workspace checks have a bounded overshoot window.
- Rule, Manifest/Network, Native/Flutter, signing, SBOM/CVE, SARIF, bilingual reporting, web, or dynamic-analysis changes.
- Report schema/version, rule IDs, report destinations, CLI flags, external tool installation, or dependency changes.
- Real APK, JADX, Apktool, private corpus, network, or Kali runtime acceptance in the Windows authoring session.

### Current evidence

- Milestone 4A already provides bounded combined output/tails, direct-child timeout kill/reap, bounded inherited-pipe handling, iterative workspace postcondition audits, and stable resource reasons.
- `temporary_scan_workspace()` owns unique per-scan JADX/Apktool directories and removes them on every context exit.
- `run_command()` currently has one bounded control loop but launches without a new session and can only kill/reap the direct child.
- Workspace limits currently run after each tool, so a still-running process can temporarily exceed them or consume critically low free space.
- There is no current aggregate descendant count, RSS, or CPU monitor, and successful direct exit can leave same-group descendants behind.
- PathPrivacy and SensitiveRedactor already sanitize terminal/TXT, exceptions, reports, ToolRun diagnostics, and Evidence Viewer output.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/runtime_containment.py`, `core/commands.py`, `scanner.py` | Add the Linux backend and `/proc` monitor, integrate it into the bounded command loop, and enforce the per-scan platform/backend gate. |
| Tests | `tests/test_runtime_containment.py`, `tests/test_resource_limits.py`, existing mocked scanner tests | Prove policy/parsing/decision behavior, stage blocking, privacy, Linux process-group cleanup, and regression compatibility with an explicit test backend. |
| Reports/docs | `PLANS.md` | Record Milestone 4B's exact containment policy, supported runtime, verification, and honest limitations. |

### Security and privacy assumptions

- APKs, extracted objects, tool output, process metadata, and filesystem metadata remain untrusted; application code is never installed, imported, launched, or executed.
- Kali Linux inside VirtualBox is the sole production runtime; Windows is an authoring/test host and cannot silently bypass containment.
- Tests use small synthetic processes, bytes/files, temporary directories, mocks, and the current Python interpreter; no private corpus, real APK, Android tool, or network is used.
- Physical `/proc`, workspace, repository, APK, and report paths plus diagnostic secrets remain internal; public failures continue through the established privacy/redaction boundary.

### Design decisions

- Use only the Python standard library and a frozen runtime policy injectable at command/scanner boundaries; expose no CLI bypass.
- Production defaults are 64 processes, 4 GiB configured RSS ceiling resolved to `min(4 GiB, floor(75% physical RAM))`, 1,800 aggregate CPU seconds, 0.20-second process sampling, 0.75-second workspace/free-space auditing, 1 GiB minimum free space, and a 0.50-second termination grace.
- Determine owned-PGID membership with `os.getpgid()` before bounded detailed stat reads; unrelated processes (including legitimate `pgrp=0` records) are skipped, while owned `/proc/<pid>/stat` is parsed via the final `)` and fails closed if unreliable.
- Track CPU monotonically per `(pid, starttime)` identity so observed CPU from exited members is retained; sum current RSS conservatively and count current processes in the owned PGID.
- Keep output draining first in each loop, then runtime sampling, then wall timeout, then normal-exit handling: output overflow wins over runtime/timeout, runtime failures win over simultaneous timeout, and descendants win over normal success.
- Use separate monotonic schedules to avoid tight full-tree audits; reuse the established workspace traversal rather than duplicating it.
- Validate physical memory and free-space policy before spawn; any inability to establish or monitor the group fails closed with a stable neutral reason.
- Use bounded SIGTERM, SIGKILL when members remain, direct-child reap, and bounded output cleanup—including attach-time failures after a successful new-session launch; never signal an invalid or RAMO-owned PGID.
- Retain existing post-tool workspace audits even after successful runtime monitoring.

### Verification

- Portable tests: policy validation, unsupported-platform gate, stat parsing, snapshot/limit decisions, workspace/free-space failures, monitor-error cleanup, precedence, scanner stage blocking, and redaction/privacy.
- Linux live tests: separate PGID, timeout/output/descendant/process/RSS/CPU/workspace termination, no capture residue, and workspace cleanup, with precise Windows skips and bounded fixtures.
- Regression tests: exact output caps, inherited-pipe fallback, postcondition workspace audits, preflight, privacy, schema, CLI, and existing analyzer behavior remain green.
- Required Windows checks: isolated-pycache compileall, focused runtime/resource tests, full unittest discovery, and complete diff/status inspection.
- Kali live verification remains required from actual Kali output before acceptance can be claimed.

### Risks and rollback

- Process groups are containment, not a complete sandbox: a descendant that successfully creates a different session/process group can escape this milestone's group signals.
- Without cgroups, namespaces, seccomp, a container, or a restricted service account, RAMO cannot provide hard kernel-enforced resource or process-tree isolation.
- Polling permits bounded overshoot between samples, and filesystem/process state can race after inspection; TOCTOU is reduced but not eliminated.
- Aggregate RSS conservatively double-counts shared pages, while very short-lived processes may consume CPU between `/proc` samples before being observed.
- Roll back the runtime module, command/scanner integration, focused tests, and this active plan; no persisted data or schema migration is involved.

### Done criteria

- Unsupported production platforms fail with `runtime-containment-unavailable` before external tools, while explicit test-backend injection remains internal-only.
- Each Linux tool receives a new validated session/process group distinct from RAMO; every terminal boundary follows bounded group termination and direct-child reap.
- Process count, aggregate current RSS, monotonic observed aggregate CPU, periodic workspace limits, and minimum free space stop the group with deterministic stable reasons.
- A direct successful exit with live same-group descendants produces `runtime-descendant-leak`, performs cleanup, and cannot become success.
- Existing output/tail/timeout semantics, postcondition audits, TemporaryDirectory cleanup, report schema, ToolRun shape, rule IDs, PathPrivacy, SensitiveRedactor, and analyzer behavior remain intact.
- Focused and full Windows-safe checks pass; Linux live tests are present but only Kali output can establish runtime acceptance; no real APK, dependency, network, Android tool, commit, or later milestone is used.

## Goal

State the observable outcome in one paragraph.

## In scope

- List the exact behaviors and artifacts covered.

## Out of scope

- List adjacent work that this change will not attempt.

## Current evidence

- Name the files, reports, tests, or failures that establish the baseline.

## Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code |  |  |
| Tests |  |  |
| Reports/docs |  |  |

## Security and privacy assumptions

- State authorization, data handling, network use, and untrusted-input assumptions.

## Design decisions

- Record important choices and rejected alternatives that affect maintainability or accuracy.

## Verification

- Positive tests:
- Negative tests:
- Regression tests:
- Performance/resource checks:
- Manual inspection, if required:

## Risks and rollback

- Describe failure modes, compatibility risks, and how to restore the previous behavior without losing user data.

## Done criteria

- List measurable acceptance conditions. Passing syntax checks alone is not sufficient.
