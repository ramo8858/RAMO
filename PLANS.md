# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B5 - Conservative Flutter Packaging Identification

### Goal

Add a pure internal classifier over accepted authoritative Native inventory metadata for conservative Flutter native-packaging observations without changing ingestion, extraction, parsing, or production behavior.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A accepted at `62419de`:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- **Milestone 6B3B accepted at `bd6a901`:** bounded SysV/GNU-hash dynamic-symbol counts, symbols, imports, and exports.
- **Milestone 6B3C accepted at `0221f31`:** bounded PT_NOTE walking and GNU Build ID metadata.
- **Milestone 6B4 accepted at `868383b`:** conservative internal ELF hardening semantics.
- **Milestone 6B5 implemented / pending acceptance:** conservative internal Flutter packaging identification.
- Keep next work separate: 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- Dart code/snapshot/AOT parsing, `libapp.so` or `libflutter.so` binary semantics, Flutter/Dart/engine versioning, build-mode inference, engine vulnerability, or CVE inference.
- ELF parsing, hardening evaluation, Native ownership decisions, Native rules, findings, recommendations, severity, confidence percentages, or security scores.
- ZIP re-walking, extraction truth, scanner/orchestration/SourceHealth integration, public report schemas, reporters, CLI behavior, Native inventory/reconciliation changes, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, Flutter SDK, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `868383bc27cc683c907e882b06eb20bd0e8f6876` is accepted with 792/792 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The accepted 6B1 inventory preserves validated case-sensitive logical paths, final filenames, ABI classification, retained entries, and explicit completeness flags; no extraction reconciliation or schema change is needed for packaging truth.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models | `native/models.py` | Add exact Flutter packaging state, per-ABI facts, and top-level frozen metadata. |
| Classifier | `native/flutter.py` | Identify exact standard per-ABI pairs and conservative nonstandard/truncated states from authoritative inventory only. |
| Tests/docs | `tests/test_flutter_packaging_6b5.py`, `PLANS.md` | Cover models, purity, exact paths, pairing, degradation, isolation, scope, and accepted production regressions; record active milestone status. |

### Security and privacy assumptions

- Every inventory field originated from attacker-controlled APK metadata but has already passed the accepted bounded preflight trust path.
- The classifier consumes only immutable retained inventory metadata and never re-walks the ZIP, reads files or ELF payloads, invokes parsers/tools, or consults extracted output.
- Results retain only state, canonical reason, and sorted ABI-level booleans: no archive/physical paths, sizes, hashes, usernames, exception text, or binary contents.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Recognize only exact case-sensitive final basenames `libflutter.so` and `libapp.so`; a standard pair requires exact `lib/<abi>/<basename>` paths within the same non-empty ABI.
- Retained nonstandard paths with exact Flutter basenames may support `PARTIAL` but never create ABI rows or a detected pair.
- Any retained standard complete pair proves `DETECTED`; incomplete overall inventory changes only its reason to `flutter-packaging-detected-partial-inventory` because retained entries remain authoritative.
- Incomplete inventory with no retained Flutter signal is `UNKNOWN`; any retained half/nonstandard exact signal is `PARTIAL`; complete negative coverage is `ABSENT`.
- Ignore reconciliation, extracted files, ELF status, hardening, symbols, and Build ID, and keep `native_binary`/`native_strings` production behavior unchanged.

### Verification

- Focused tests cover exact models, purity/no-I/O, complete/incomplete absence, exact and wrong-case names, same/split/multiple ABI pairs, nonstandard paths, truncation, isolation, deterministic output, deferred scope, and production regressions.
- Explicit 6B4, 6B3C, 6B3B, 6B3A, 6B2, 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect accepted behavior.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Filenames and layout are packaging signals only; even `DETECTED` does not prove framework certainty, version, build mode, code ownership, vulnerability, or CVE applicability.
- Truncated inventory cannot support a negative absence claim; retained complete pairs remain positive authoritative facts while overall coverage remains disclosed by reason code.
- Nonstandard exact basenames are deliberately retained only as a coarse partial signal and are not paired under an `unknown` ABI.
- Reverting the additive models, classifier, focused tests, and active-plan update restores 6B4 without affecting reports or stored data.

### Done criteria

- Exact standard same-ABI pairs, incomplete pairs, nonstandard signals, and complete/incomplete negative inventory produce the requested deterministic states and canonical reason codes.
- ABI rows are unique, path-free, and lexically sorted; repeated and reordered evaluation is identical and does not mutate inventory.
- No ingestion, reconciliation, ELF, hardening, scanner, orchestration, SourceHealth, rule, report, reporter, CLI, Native string, or Native binary behavior changes.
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
