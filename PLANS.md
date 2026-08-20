# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Isolated Per-Scan Workspace Lifecycle

### Goal

Give every accepted `scan_apk()` invocation an isolated, OS-temporary extraction workspace whose JADX/Apktool children cannot escape it and which is removed deterministically after success, tool failure, timeout, or analysis exception.

### In scope

- Add a small standard-library workspace context manager under `core/`.
- Create fixed `jadx` and `apktool` child paths beneath a unique per-scan root.
- Run external tools with the per-scan root as their working directory.
- Keep requested TXT/HTML/JSON reports at the existing `out_base` destination and generate them before workspace cleanup.
- Add `unittest` coverage using synthetic APKs and mocked external-tool boundaries only.

### Out of scope

- Report/evidence redaction or schema changes.
- Disk quotas, output-size or memory limits, process sandboxing, and TOCTOU remediation.
- Rule, Native/Flutter, signing, SBOM, CVE, SARIF, web, or dynamic-analysis changes.
- CLI redesign or tool installation/version changes.

### Current evidence

- `scanner.py` currently puts timestamped JADX and Apktool directories directly beneath caller-selected `out_base` and never removes them.
- External tools currently inherit the caller's working directory because `run_command(..., cwd=None)` is used.
- Local `DecompiledLayout`, `AnalysisContext`, and `ReportModel` objects retain extracted-file path strings only for the lifetime of a scan; no module-global scanner state reuses them.
- Command output capture already uses an OS temporary file and unlinks it in `finally`, but it is not owned by the per-scan workspace.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/workspace.py`, `scanner.py`, `core/commands.py` | Own a unique temporary root, contain tool destinations, set tool cwd, and clean on every exit path. |
| Tests | `tests/test_workspace.py` | Prove uniqueness, containment, cleanup, non-reuse, default location, and mocked-tool behavior. |
| Reports/docs | `PLANS.md` | Record this bounded lifecycle implementation; do not change report fields or rule semantics. |

### Security and privacy assumptions

- APKs and extracted files remain untrusted; application code is never executed by RAMO.
- Production defaults use the operating system temporary location, not the repository, shared folder, or caller output directory.
- Tests use synthetic ZIP/APK fixtures and mocks; no private corpus, external tool, or network access is used.
- Final requested reports remain outside the temporary workspace and are written before cleanup.

### Design decisions

- Use `tempfile.TemporaryDirectory` as the ownership and cleanup boundary; never recursively delete a caller-supplied path.
- Use fixed child names and containment validation before constructing tool commands.
- Inject only an optional parent for deterministic tests; RAMO still creates and owns the unique child directory.
- Put command-output capture under the tool cwd when supplied, so a failed unlink is still covered by workspace cleanup.
- Keep report generation inside the workspace context so evidence viewers can read extracted sources before cleanup.

### Verification

- Positive tests: two scans get distinct contained paths; successful scans clean their roots while reports remain outside.
- Negative tests: JADX failure, Apktool failure, timeout/raised tool exception, and analysis exception all clean the owned root.
- Regression tests: no previous marker is visible to a later scan; default workspace is outside repository/current directory; existing preflight tests remain unchanged.
- Manual inspection: verify both tool output arguments and both tool cwd values use the active workspace, and review all persistent path-bearing state.

### Risks and rollback

- Reports still contain the existing evidence/path representation; privacy/redaction is explicitly deferred.
- Python and external tools may create artifacts outside RAMO's requested destinations independently; process sandboxing is out of scope.
- Roll back only the workspace module and its scanner/command integration; no data or schema migration is required.

### Done criteria

- Every tool destination is a validated descendant of one unique per-scan workspace.
- Workspace cleanup is proven for success, tool failure/timeout/exception, and analysis exception paths.
- Default creation does not use the repository or current directory, and cleanup never targets a caller-owned parent.
- Existing reports and scanner result semantics remain intact; preflight tests still pass.
- Windows-safe checks pass; Kali acceptance remains pending; no real APK, dependency, network, or commit is used.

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
