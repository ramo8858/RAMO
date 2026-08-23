# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6 Identity-3 - Physically Bound Native Payload Materialization

### Goal

Create an internal context-managed bridge from the RAMO-owned authoritative APK snapshot and retained `NativeArchiveIdentity` to one bounded private Native payload file whose same still-open descriptor is ready for later Identity-4 ELF parsing.

### In scope

- Baseline `9d1128841ead39f84b271cdef6782d67f182effa` contains the accepted authoritative snapshot and frozen per-entry physical ZIP identity.
- Select exactly `ZipFile.infolist()[identity.physical_index]`; never search or fall back by filename.
- Independently verify the exact Central Directory record at `identity.central_directory_offset`, then cross-check every decoder metadata field against the retained identity.
- Stream the decoded payload into a private exclusive RAMO-owned file, verify exact size and CRC32, rewind the same descriptor, and keep it open for the context lifetime.

### Out of scope

- Scanner/orchestration/AnalysisContext integration, SourceHealth changes, production Native analysis, or production tool reordering.
- ELF parsing from descriptors, ELF API/hardening changes, per-entry cryptographic hashing, CVE/version/build-mode inference, or external decompression.
- Reconciliation or Flutter semantic changes, public/report fields, physical-path exposure, dependencies, real/private APKs, network, subprocesses, staging, commits, or Kali acceptance.

### Current evidence

- Identity-2 retains the exact zero-based physical ordinal, absolute Central Directory offset, local-header offset, method, flags, CRC32, sizes, and normalized logical path.
- `ZipInfo` is available as a decoder transport, but its metadata must agree exactly with the retained identity before its stream is opened.
- Current production still relies on external extraction for `native_strings`; the internal materializer has no production caller in this task.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Primitive | `native/materialization.py` | Add exact physical-record/ZipInfo checks, bounded streaming, private exclusive output, and same-descriptor context lifetime. |
| Focused tests | `tests/test_native_materialization_6b6i3.py` | Prove selection, mismatches, ZIP64, decoding, limits, CRC/size, destination safety, descriptor lifetime, cleanup, privacy, and scope. |
| Plan | `PLANS.md` | Freeze Identity-3 behavior and document the later production ordering constraint, Identity-4 descriptor consumer, and 6B6B budgets. |

### Security and privacy assumptions

- The supplied APK is already the RAMO-owned authoritative snapshot; Identity-3 never receives or opens the original host APK.
- The retained identity remains authority. `ZipInfo` is transport only after exact physical-index, Central Directory, and metadata agreement.
- Result state contains no `Path` or snapshot/materialized/destination path; the context privately owns cleanup.
- CRC32 is explicitly verified as archive integrity only, never described as cryptographic identity.

### Design decisions

- Open the authoritative snapshot once with read-only, binary, CLOEXEC, and NOFOLLOW flags where supported; validate the descriptor as a regular file.
- Read only the bounded physical Central Directory record at the retained absolute offset and reuse ingestion's exact path normalization and ZIP64 ordering.
- Call `infolist()` once, select only the retained zero-based index, and fail closed without name lookup or fallback on every mismatch.
- Freeze the pre-decompression limit at 128 MiB and default decoded read request at 1 MiB; explicitly verify exact count, one-byte overflow probe, and streaming CRC32.
- Generate the exclusive target solely from the trusted physical index under an existing non-symlink caller-owned directory; use 0600, CLOEXEC, NOFOLLOW, `fstat`, `fsync`, and partial-write handling.
- Rewind the same destination descriptor to zero and yield it open. Context cleanup closes it exactly once and removes the internal file with Identity-1A exception precedence.

### Verification

- Focused synthetic tests cover exact index selection, both metadata representations, ZIP64, stored/deflated decoding, unsupported/encrypted entries, limits, streaming/CRC, destination defenses, descriptor lifetime, failure atomicity, privacy, and scope.
- Run Identity-2, Native inventory, Flutter, coordinator, ingestion, snapshot Identity-1A/1B, path-privacy, and workspace regressions, followed by full Windows unittest discovery.
- Run `python -m compileall -q .`, `git diff --check`, complete diff review, and cached/status checks.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Python `zipfile` supports normal APK stored/deflated entries; unsupported methods fail symbolically without external decompressors.
- CRC32 detects archive corruption but is not attacker-resistant identity; exact physical metadata binding supplies selection integrity, not cryptographic authenticity.
- Reverting the standalone module, focused tests, and plan restores Identity-2 with no production behavior change.

### Done criteria

- Exact ordinal selection, targeted Central Directory verification, and ZipInfo cross-check all fail closed before decoding on disagreement.
- Stored and deflated payloads stream with bounded requests into an exclusive private regular file; exact size, overflow, CRC32, fsync, and final fstat are verified.
- The same rewound descriptor remains valid inside the context and is closed once before the materialized file is removed on exit.
- No production caller, ELF descriptor parser, SourceHealth/report/schema/reconciliation/Flutter change, per-entry cryptographic hash, or external tool is introduced.
- Identity-4 will consume the same still-open descriptor. 6B6B will add aggregate production budgets and SourceHealth semantics; neither is complete here.
- Later 6B6B wiring must perform authoritative Native materialization/analysis before JADX or Apktool can interact with `source.apk`, unless the snapshot is equivalently protected or revalidated.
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
