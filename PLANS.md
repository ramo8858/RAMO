# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6 Identity-1B - Production Authoritative APK Snapshot Migration

### Goal

Wire the accepted Identity-1A snapshot primitive into the production scanner lifecycle. Every scan creates its private workspace before full ZIP preflight, captures the host APK once as `input/source.apk`, and uses only that authoritative snapshot for preflight, byte metadata, and external-tool input while preserving the original path and filename as presentation identity.

### In scope

- Baseline `155a28fda5d41eddf53b762e53ec520e761a4bf4` contains the accepted failure-atomic Identity-1A snapshot helper and owned workspace input directory.
- Move only the scanner byte trust flow onto that accepted primitive.
- Preserve all existing layout, orchestration, rule, report-schema, SourceHealth, and Native behavior.

### Out of scope

- Native ZIP-entry materialization, physical entry identity, coordinator production hookup, ELF, hardening, Flutter, ABI, or ownership changes.
- SourceHealth, rules, findings, report models/schema, reporters, CLI, PathPrivacy implementation, or runtime-containment changes.
- A host/snapshot comparison hash, source immutability claim, dependencies, real/private APKs, real external tools, network access, staging, commits, or Kali acceptance.

### Current evidence

- Identity-1A provides `capture_apk_snapshot()` and `ScanWorkspace.input_dir` but has no production caller.
- Production currently performs preflight, size, MD5, SHA-256, JADX, and Apktool against the original host path before or after late workspace creation.
- Existing workspace privacy mapping safely collapses private files under the workspace root to `workspace-artifact` in public output.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Scanner | `scanner.py` | Create the workspace before capture/preflight and route every byte-dependent operation to `input/source.apk`. |
| Focused tests | `tests/test_apk_snapshot_production_6b6i1b.py` | Prove production order, source separation, failure cleanup, presentation identity, privacy, hashes, and unchanged Native scope. |
| Regression update/docs | `tests/test_apk_snapshot_identity_6b6i1a.py`, `PLANS.md` | Replace obsolete zero-production-hookup assertions and document the accepted Identity-1B trust flow. |

### Security and privacy assumptions

- The host path and APK bytes remain untrusted; the accepted descriptor-bound capture gate is the only production read of the host input.
- After capture, the workspace snapshot is authoritative for full preflight, size, hashes, and tool input.
- The original expanded path and filename are retained only for public identity, labels, privacy mapping, and compatible report names.
- The migration does not claim that the externally writable source was immutable during capture.

### Design decisions

- Capture exactly once to `workspace.input_dir / "source.apk"`, passing `preflight_limits.max_apk_size_bytes` to the accepted helper.
- Bind workspace privacy before any snapshot path can enter output or captured tool commands.
- Call full preflight only on the snapshot, then compute size, MD5, and SHA-256 only from the snapshot.
- Pass the snapshot path to JADX and every Apktool command record, including skipped runs.
- Do not resolve, stat, open, hash, or otherwise revalidate the original path after successful capture; presentation uses already-captured lexical values only.

### Verification

- Focused synthetic tests cover exact call order, paths, original-path non-reopening, failure gates and cleanup, byte metadata, report identity, output filenames, and console/JSON/HTML/TXT command privacy.
- Run Identity-1A, ingestion, workspace, scanner-preflight, path-privacy, resource-limit, runtime-containment, Native inventory, and Native coordinator regressions, followed by full Windows unittest discovery.
- Run `python -m compileall -q .`, `git diff --check`, complete diff review, and cached/status checks.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- External tools receive the private snapshot path internally; public rendering depends on the existing bound workspace privacy mapping and must remain regression-tested.
- The snapshot counts toward existing workspace resource limits, preserving current audit behavior but reducing output headroom by the bounded APK size.
- Reverting the scanner migration, focused tests, obsolete assertions, and plan update restores the Identity-1A foundation with no production caller.

### Done criteria

- Production order is workspace/privacy binding, capture, snapshot preflight, snapshot size/hashes, JADX/Apktool, existing analysis/reporting, then workspace cleanup.
- No byte-dependent operation after capture uses or reopens the original host path.
- Public `apk_path`, `apk_name`, output names, console labels, and schema remain compatible while private `source.apk` paths never leak.
- Capture/preflight failures block tools and analyzers and remove the owned workspace.
- Native models, coordinator call graph, ELF, SourceHealth, rules, reports, and CLI remain unchanged.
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
