# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6 Identity-2 - Authoritative Native Physical ZIP Identity

### Goal

Retain immutable physical ZIP identity for every Native entry accepted into the bounded authoritative inventory. Identity comes directly from the existing physical Central Directory walk over the RAMO-owned APK snapshot and remains internal until a later task performs physically bound payload materialization.

### In scope

- Baseline `2e46d5b90a6c6db87fccac0a5c7ee0feefbc7fbe` contains the accepted production authoritative APK snapshot flow.
- Add one frozen internal identity model and bind it to retained `NativeArchiveEntry` values during the existing physical Central Directory traversal.
- Retain zero-based physical index, absolute Central Directory header offset, ZIP64-resolved local-header offset and sizes, flags, method, CRC32, and normalized logical path.
- Preserve Native inventory limits, reconciliation, Flutter packaging, coordinator, SourceHealth, report schema, and scanner behavior.

### Out of scope

- Native payload materialization, decoder selection/cross-checking, per-entry cryptographic hashing, or production ELF/coordinator hookup.
- SourceHealth, rules, findings, report models/schema, reporters, scanner, CLI, reconciliation semantics, Flutter semantics, hardening, or ELF parser changes.
- Physical filesystem or snapshot paths, raw filename bytes outside ingestion, dependencies, real/private APKs, external tools, network access, staging, commits, or Kali acceptance.

### Current evidence

- The existing physical walker already owns Central Directory order, raw header offsets, decoded safe logical paths, fixed fields, and ZIP64-expanded sizes.
- The existing accumulator retains only logical path, filename, ABI, and sizes, so later work cannot select one exact physical record safely.
- `zipfile.ZipInfo` remains a validation/transport view and must not become the source of authoritative physical identity.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Internal model | `native/models.py` | Add a frozen, validated physical identity and bind it exactly to its `NativeArchiveEntry`. |
| Ingestion | `core/ingestion.py` | Retain physical header values during the existing walk, including ZIP64-resolved local offset and sizes. |
| Focused tests | `tests/test_native_physical_identity_6b6i2.py` | Prove model validation, physical order/offsets, ZIP64, collision/truncation behavior, privacy, and unchanged downstream scope. |
| Compatibility/docs | Existing focused Native/Flutter/coordinator tests and `PLANS.md` | Supply internal fixture identities and document the Identity-2 trust boundary without changing behavior. |

### Security and privacy assumptions

- All ZIP fields remain untrusted until the full preflight succeeds; failed preflight results never expose a retained inventory.
- Physical identity contains archive-relative metadata only: no `Path`, filesystem path, snapshot path, or raw filename bytes.
- Logical path plus size is explicitly insufficient byte identity; later selection must bind to the retained physical record.
- CRC32 is an archive integrity invariant that later streaming may verify, not cryptographic identity or attacker-resistant proof.

### Design decisions

- Use a dedicated frozen `NativeArchiveIdentity` held in exactly one new `NativeArchiveEntry` field.
- Define physical index as the zero-based ordinal of every physical Central Directory record, including non-Native entries.
- Record Central Directory offset from the current walker position and fixed-header method, flags, and CRC directly from that same record.
- Expand ZIP64 uncompressed size, compressed size, and local-header offset from the record's own ZIP64 extra field before constructing identity.
- Reject invalid integer types/ranges in the model, including bool-as-int, negative values, out-of-width CRC/method/flags, and values beyond ZIP64 unsigned widths.
- Do not add another archive traversal or use `ZipInfo` to reconstruct identity.

### Verification

- Focused synthetic tests cover frozen validation, exact physical fields/order, ZIP64 resolution, path/collision failures, truncation, Flutter/reconciliation preservation, privacy, and prohibited-scope checks.
- Run ingestion, Native inventory, Flutter packaging, Native coordinator, snapshot Identity-1A/1B, scanner-preflight, and path-privacy regressions, followed by full Windows unittest discovery.
- Run `python -m compileall -q .`, `git diff --check`, complete diff review, and cached/status checks.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- A field-index mistake could bind incorrect physical metadata; focused fixtures independently decode Central Directory bytes and assert every retained value.
- ZIP64 extra fields are conditional and ordered; malformed/missing required values continue to fail preflight rather than retaining placeholders.
- Reverting the model field, walker retention, focused fixture compatibility, and plan update restores the Identity-1B baseline without changing public data.

### Done criteria

- Every retained authoritative Native entry contains exact validated physical identity from its accepted Central Directory record.
- Zero-based indexes and absolute Central Directory offsets remain physical-order values even when logical entries sort differently.
- ZIP64 placeholders are never retained where resolved values are required.
- Native retention/completeness, reconciliation, Flutter, coordinator, ELF, SourceHealth, scanner, and public schema semantics remain unchanged.
- No materialization, decoder cross-check, per-entry hash, or public physical metadata is introduced.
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
