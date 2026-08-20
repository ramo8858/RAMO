# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Safe APK Preflight Gate

### Goal

Reject malformed, unsafe, encrypted, symbolic-link, duplicate-destination, or resource-excessive APK/ZIP inputs at the scanner trust boundary before RAMO can invoke JADX or Apktool.

### In scope

- Add metadata-only APK/ZIP validation in `core/ingestion.py`.
- Enforce centralized file-size, entry-count, declared-size, and compression-ratio limits.
- Normalize archive destinations deterministically and reject traversal, absolute paths, ZIP symlinks, encrypted entries, and normalized collisions.
- Call the preflight once at the start of `scan_apk`, which is the shared boundary for single- and multi-APK scans.
- Add standard-library `unittest` coverage using only synthetic archives and mocked external-tool calls.

### Out of scope

- Extracting archive entries during preflight.
- Workspace lifecycle or report-redaction redesign.
- Rule, report-schema, Native/Flutter, CVE, SARIF, web, or dynamic-analysis changes.
- Tool installation or version changes.

### Current evidence

- `scanner.py` currently validates only existence and the `.apk` suffix before invoking JADX and optionally Apktool.
- Both external analyzer invocations are reached exclusively through `scan_apk`.
- The repository has no automated test suite at this baseline.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/ingestion.py`, `scanner.py` | Add the preflight model/validator and enforce it before scanner side effects or tools. |
| Tests | `tests/test_ingestion.py`, `tests/test_scanner_preflight.py` | Cover valid, malformed, adversarial, encrypted, collision, symlink, and limit cases plus the no-tool-on-failure invariant. |
| Reports/docs | `PLANS.md` | Record this bounded implementation; do not change report fields or rule semantics. |

### Security and privacy assumptions

- APKs and ZIP metadata are untrusted and are never extracted or executed by the preflight.
- Tests create synthetic archives only; no real APK, secret, endpoint, hash, or report is used.
- Failure messages use stable reason codes and do not include archive entry names or file contents.
- No network access or production dependency is added.

### Design decisions

- Use `os.lstat` so an input symlink is rejected before path resolution can hide it.
- Read the classic EOCD and, when required, the ZIP64 locator/fixed EOCD fields, then walk fixed Central Directory headers with bounded seeks and require the physical count to match before constructing `zipfile.ZipFile`; retain the post-open entry-count check as defense in depth.
- Use `zipfile` only for central-directory metadata and read local file headers directly without reading compressed payload bytes.
- Normalize entry destinations by rejecting NUL, absolute/drive/UNC/traversal forms first, converting backslashes to slashes, removing empty and `.` segments, applying Unicode NFC and `casefold`, and joining with `/` for collision detection.
- Treat positive uncompressed size with zero compressed size as an infinite compression ratio and reject it.
- Keep limits immutable and injectable for focused tests while preserving conservative production defaults.

### Verification

- Positive tests: valid minimal ZIP/APK and zero-length entries.
- Negative tests: invalid/truncated ZIP, malformed classic/ZIP64 end or Central Directory metadata, under-declared physical entry counts, unsafe paths, input/ZIP symlinks, encryption, duplicate destinations, and each resource limit.
- Regression tests: failed preflight never calls the external command boundary; successful preflight permits mocked JADX/Apktool calls.
- Performance/resource checks: enforce both declared and physical Central Directory entry counts through fixed-size reads before `ZipFile` construction, then retain the existing count check; no entry extraction or payload CRC scan.
- Manual inspection: search all JADX/Apktool call sites, review the complete diff, and confirm rule/report schemas are untouched.

### Risks and rollback

- Strict normalization may reject unusual but technically readable archives; stable reason codes and focused tests make the behavior reviewable.
- Declared ZIP metadata cannot prove payload CRC integrity without decompression; external tools remain responsible for deeper decoding after the gate.
- Roll back by reverting only the files listed in this active plan; no data migration or report-schema rollback is required.

### Done criteria

- Every required rejection case has a deterministic test.
- No scanner path can invoke JADX or Apktool after a failed preflight.
- Production limits match the approved defaults and are centralized.
- Windows-safe compile and unit checks pass; Kali acceptance remains explicitly pending.
- No real APK is opened or scanned, no dependency is added, and no commit is created.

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
