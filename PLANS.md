# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6 Identity-1A - Secure Authoritative APK Snapshot Primitive

### Goal

Add the reusable security foundation for a future RAMO-owned authoritative APK snapshot without changing the production scanner flow. Each temporary scan workspace owns a private input directory, and ingestion exposes one descriptor-bound, bounded helper that captures a host APK into a caller-selected destination.

### In scope

- Baseline `e4b3d34f4c30dda01246737cb622481acb657900` contains the accepted bounded Native coordinator with no production caller.
- The Identity-1 architecture audit established that full preflight currently runs before workspace creation and that scanner size, hashes, JADX, and Apktool continue to use the original host path.
- Keep Identity-1B production migration separate: it will create and consume the authoritative snapshot before full ZIP preflight.

### Out of scope

- Scanner, orchestration, CLI, PathPrivacy, report/schema, SourceHealth, rules, findings, or production call-order changes.
- Full ZIP preflight against the snapshot, report hashing, or passing the snapshot to JADX or Apktool.
- Native payload materialization, reconciliation, coordinator, ELF, hardening, Flutter, ABI, or ownership changes.
- Content hashing, cryptographic identity claims, dependencies, real/private APKs, external tools, network access, staging, commits, or Kali acceptance.

### Current evidence

- Current preflight validates the host path with `lstat` and then reopens it without descriptor identity checks.
- `temporary_scan_workspace` currently owns only `jadx` and `apktool` children.
- Windows is an authoring/test host; Kali remains the runtime acceptance environment.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Workspace | `core/workspace.py` | Add an owned `input` child to every `ScanWorkspace` lifecycle. |
| Ingestion | `core/ingestion.py` | Add a single-open, descriptor-validated, bounded, failure-atomic APK snapshot capture helper. |
| Tests/docs | `tests/test_apk_snapshot_identity_6b6i1a.py`, `PLANS.md` | Cover policy, source identity, destination exclusivity, bounded I/O, mutation checks, cleanup, workspace ownership, and zero production integration. |

### Security and privacy assumptions

- The host path and APK bytes are untrusted, while the supplied destination parent is caller-owned and already exists.
- The helper never extracts, parses, imports, or executes APK content and never uploads input-derived data.
- `lstat`/`fstat` identity, size, and timestamp checks detect common races but do not prove that an externally writable source was immutable or cryptographically byte-identical during capture.
- The successfully captured file is intended to become RAMO's authoritative byte subject only when a later production migration uses it.

### Design decisions

- Reuse `DEFAULT_APK_PREFLIGHT_LIMITS.max_apk_size_bytes` as the snapshot default.
- Open the source path once with `O_RDONLY` plus feature-detected `O_BINARY`, `O_CLOEXEC`, and `O_NOFOLLOW`; validate the opened descriptor with `fstat` before copying.
- Create the exact caller-supplied destination with `O_CREAT | O_EXCL`, restrictive mode, and feature-detected `O_CLOEXEC`.
- Read fixed bounded chunks from the opened descriptor, require the validated expected size, perform a one-byte overflow read, and compare descriptor identity, size, and available nanosecond timestamps after copying.
- Remove the partial destination on every failure after exclusive creation. Do not modify or delete the source.

### Verification

- At least 60 focused synthetic tests cover policy, source gates, descriptor identity, destination handling, bounded I/O, mutation detection, failure atomicity, workspace lifetime, and scope regressions.
- Run ingestion, workspace, scanner-preflight, path-privacy, resource-limit, and runtime-containment regressions, followed by full Windows unittest discovery.
- Run `python -m compileall -q .`, `git diff --check`, complete diff review, and cached/status checks.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Concurrent source mutation can evade metadata checks on filesystems or by actors able to restore metadata; the helper makes no immutability or cryptographic identity claim.
- `O_NOFOLLOW` and `O_CLOEXEC` are feature-detected for Windows portability; post-open `fstat` remains mandatory everywhere.
- Reverting the workspace field, helper, focused test module, and plan update restores the exact production behavior and workspace shape of the baseline.

### Done criteria

- Every workspace contains distinct `input`, `jadx`, and `apktool` children and cleans all three with the owned root.
- Snapshot capture uses one source open, descriptor identity/size validation, bounded reads, exclusive private destination creation, post-copy mutation checks, fsync, and failure cleanup.
- The helper performs no ZIP parsing and adds no content hash.
- Scanner preflight order, original JADX/Apktool paths, reports, SourceHealth, Native analysis, rules, and CLI behavior remain unchanged.
- Focused and full Windows tests pass; Kali acceptance remains pending user-provided output.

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
