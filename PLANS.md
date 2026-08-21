# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 4A - Bounded Tool Output & Workspace Postcondition Gate

### Goal

Bound RAMO's retained JADX/Apktool output and reject unsafe or oversized generated workspace trees before later tools or analyzers consume them, while preserving the existing isolated workspace, path privacy, secret redaction, report schema, and rule behavior.

### In scope

- Add one immutable, injectable `ResourceLimits` policy with production defaults for combined tool output, diagnostic tail, workspace entries, total bytes, and individual file bytes.
- Stream merged stdout/stderr through a fixed-size binary reader into a capped workspace capture file and a capped in-memory diagnostic tail.
- Give inherited output pipes a bounded non-blocking shutdown path so a descendant holding the writer open cannot deadlock RAMO.
- Kill and reap a child immediately after output overflow is observed, while keeping timeout and output-limit outcomes distinct.
- Audit each owned workspace iteratively after JADX and after Apktool, stopping at the first exceeded limit or unsafe object.
- Count directories and regular files, reject symlinks and special files without following them, and fail closed on unexpected audit errors.
- Abort later tool/analyzer stages on command resource failure or workspace audit failure, relying on the existing `TemporaryDirectory` lifecycle for cleanup.
- Preserve existing report keys/types, rule IDs, report destinations, PathPrivacy, and SensitiveRedactor behavior.
- Add focused standard-library `unittest` coverage using tiny synthetic limits, temporary files, mocks, and the running Python interpreter only.

### Out of scope

- Runtime child memory, CPU, process-count, filesystem-quota, cgroup, container, free-space, or workspace-size polling controls; these remain Milestone 4B.
- Complete TOCTOU protection: a very fast child may temporarily write excessive workspace data before the postcondition audit runs.
- Generic process sandboxing, new secret or PII patterns, rule correctness, Native/Flutter, signing, SBOM/CVE, SARIF, bilingual reporting, web, or dynamic analysis.
- Report schema/version, rule IDs, report destinations, CLI flags, tool installation, or dependency changes.
- Real APK, JADX, Apktool, private corpus, or network validation.

### Current evidence

- Safe APK Preflight already bounds declared archive metadata before external tools run.
- `temporary_scan_workspace()` owns unique per-scan JADX/Apktool directories and removes them on every context exit.
- `run_command()` currently captures merged output to an unbounded temporary text file inside that workspace and retains its final 80 lines.
- External-tool timeouts already kill and reap the direct child, but output overflow has no distinct failure state.
- `scan_apk()` currently proceeds from JADX to Apktool and analysis without checking generated entry types or actual workspace sizes.
- PathPrivacy and SensitiveRedactor already sanitize terminal/TXT, exceptions, reports, ToolRun diagnostics, and Evidence Viewer output.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/resource_limits.py`, `core/commands.py`, `scanner.py` | Add the central policy/result mechanism, capped binary command capture, iterative workspace audit, and fail-closed scanner gates. |
| Tests | `tests/test_resource_limits.py`, existing mocked scanner tests | Prove exact cap boundaries, kill/reap behavior, bounded tails/files, workspace policies, scanner stage blocking, privacy/redaction, cleanup, and compatibility. |
| Reports/docs | `PLANS.md` | Record the bounded Milestone 4A design and its explicit Milestone 4B limitations. |

### Security and privacy assumptions

- APKs, extracted objects, tool output, and filesystem metadata remain untrusted; application code is never installed, imported, launched, or executed.
- Only directories and regular files are valid generated workspace objects; links and special objects fail closed.
- Tests use small synthetic bytes/files and temporary directories; no private corpus, real APK, external Android tool, or network is used.
- Physical paths and raw diagnostic values remain internal; public failures and output tails continue through the established privacy/redaction boundary.

### Design decisions

- Use integer byte constants and a frozen dataclass policy injectable at the command and scanner boundaries; do not add CLI configuration.
- Merge stderr into stdout, read fixed-size binary chunks from a pipe, write no more than the capture allowance, and retain only the configured trailing bytes.
- Treat the first byte beyond the cap as `tool-output-limit`, taking precedence over a simultaneous successful exit; kill/reap and join the reader before returning.
- Keep timeout behavior separately classified as `timeout`, with the same direct-child kill/reap guarantee.
- Traverse with a bounded stack of pending directory paths and one active `os.scandir()` context at a time, `stat(follow_symlinks=False)`, no recursive call stack or complete entry list, and immediate stop on failure.
- Read the pipe non-blockingly in the controlling thread, drain already-available bytes for a small bounded grace period after direct-child exit, then close the owned read boundary and return a safe capture failure if an inherited writer prevents EOF.
- Exclude the trusted workspace root itself from the entry count; count every contained directory and regular file, and conservatively double-count hard links.
- Represent failures with stable reason codes and neutral messages containing no physical path or raw tool output.
- Audit the full owned workspace after JADX and again after the Apktool step (including skipped Apktool paths) before collection or analysis.

### Verification

- Positive tests: below/exact tool caps and a normal workspace pass; scanner reaches later stages only after both audits.
- Negative tests: cap-plus-one/noisy/timeout children, entry/total/file limits, internal/external symlinks, special files, and mocked stat/scandir errors fail with the correct code.
- Boundary tests: capture and tail remain byte-bounded; output overflow and audit failure block later stages and workspace cleanup still occurs.
- Shutdown tests: inherited writers cannot hold `run_command()` or a reader thread alive; deep traversal keeps at most one `scandir` handle open and closes it on success and failure.
- Privacy tests: resource errors remove physical roots and output-tail display redacts a synthetic secret.
- Regression tests: existing 90 PathPrivacy, redaction, workspace, preflight, schema, CLI, and raw-log tests remain green.
- Required Windows checks: isolated-pycache compileall, focused resource tests, full unittest discovery, and complete diff/status inspection.

### Risks and rollback

- Postcondition auditing cannot stop a fast child from temporarily consuming excessive disk before process exit; runtime disk containment remains Milestone 4B.
- Direct-child termination does not yet impose memory, CPU, descendant-process, or OS quota controls.
- Closing RAMO's inherited-pipe read boundary prevents capture deadlock but does not terminate descendant processes; process-tree containment remains Milestone 4B.
- Filesystem objects can race after audit; this gate reduces exposure but is not a complete TOCTOU defense.
- Roll back the policy module, command streaming path, scanner gates, and focused tests; no persisted data or schema migration is required.

### Done criteria

- Combined captured tool output and diagnostic tail never exceed their configured byte caps, and output overflow is distinct from timeout with kill/reap cleanup.
- Direct-child exit, timeout, and output overflow all end with a closed capture boundary and no surviving RAMO reader thread, even when a descendant inherited the writer.
- Workspace audit stops at the first exceeded limit, rejects every link/special object, and converts unexpected traversal errors into `workspace-audit-error`.
- JADX failures block Apktool/analyzers where required; Apktool failures block analyzers; owned workspaces and capture files are removed by existing lifecycles.
- Existing report schema, ToolRun shape, rule IDs/findings, report destinations, PathPrivacy, SensitiveRedactor, and analyzer semantics remain intact.
- Focused and full Windows-safe compile/test checks pass; Kali acceptance remains pending; no real APK, dependency, network, external Android tool, commit, or Milestone 4B containment is used.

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
