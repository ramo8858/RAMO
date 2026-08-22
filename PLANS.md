# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B1 - Bounded Native Archive Inventory and Truthful Native SourceHealth

### Goal

Derive a bounded, authoritative internal Native-library inventory during Safe APK Preflight's validated physical Central Directory walk, reconcile it with audited JADX/Apktool output, and make `native_binary`/`native_strings` SourceHealth distinguish a proven empty source set from unavailable or incomplete Native coverage.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 implemented with collision review correction / pending acceptance:** bounded authoritative Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- Keep later batches separate: 6B2 bounded ELF parser foundation; 6B3 ELF metadata/dependencies; 6B4 hardening semantics; 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- ELF payload parsing, headers, dependencies, symbols, hardening, Build IDs, or binary provenance redesign.
- Flutter packaging or Dart AOT semantics, Native/Flutter rules, CVE correlation, or SBOM/version inference.
- Changes to current printable-string extraction, Native ownership filtering (including `libapp.so`/`libflutter.so`), rule contracts, public report schemas, CLI behavior, runtime containment, Manifest, or NSC semantics.
- Dependencies, real/private APKs, external Android/Native tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `a68cc09ff80387c138c37d893bfae91bdfe253f2` is the accepted 5A implementation with 396/396 Kali tests.
- Milestone 6A established that extraction output cannot prove archive absence and that structured ELF/Flutter support remains unimplemented.
- Safe APK Preflight already owns the authoritative physical Central Directory walk and archive-safety gates.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Preflight/inventory | `core/ingestion.py`, `native/models.py` | Capture truthful totals and at most 128 entries / 512 MiB of safe `.so` metadata during the existing physical walk without payload reads or new rejection gates. |
| Reconciliation/health | `native/inventory.py`, `core/layout.py`, `orchestration.py`, `scanner.py` | Map audited Apktool/JADX candidates by logical path, validate size, bound legacy string inputs, and emit symbolic Native health events. |
| Tests/docs | Focused 6B1 tests, scanner privacy fixture, `PLANS.md` | Prove inventory, limits, reconciliation, empty/present health semantics, security invariants, and unchanged 43-rule positive/negative contracts. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; tests use synthetic ZIP/APK fixtures and temporary synthetic extracted files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Inventory entry lists remain internal; public health notes use bounded symbolic, path-neutral language and current privacy/redaction boundaries remain unchanged.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- The physical Central Directory remains authoritative; `ZipFile.infolist()` remains only the existing safety-validation path, not a Native inventory source.
- Count and declared-byte totals continue for every safe `.so` after retention truncates; production retention is physical-order deterministic and O(128) metadata.
- ABI is known only for exact case-sensitive `lib/<abi>/<filename>.so`; all other safe `.so` paths use `unknown`.
- Apktool maps relative to its audited output root; JADX maps only relative to its known `resources` root. Exact size-consistent Apktool output wins over JADX, and conflicts degrade coverage.
- A complete authoritative zero-entry set completes both Native source IDs only for the empty set. Present entries keep `native_binary` unsupported while `native_strings` reflects reconciliation, filtering, and the unchanged 20 MiB/file extractor.
- `Coverage.native_libs` uses the authoritative APK count; no inventory array or source ID is added publicly.

### Verification

- Focused tests cover physical-walk classification and bounds, late unsafe entries, reconciliation, deterministic duplicate selection, mismatches, empty/present/filtered/missing/oversized/unreadable states, authoritative coverage count, and the three Native-consuming rule contracts.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named security/source/5A regressions, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Truncated inventory, missing/mismatched extraction, ownership filtering, oversized files, and read errors must keep Native string coverage degraded so zero-hit rules cannot become safer.
- Same-size reconciliation is not content identity; hashing and ELF metadata are deliberately deferred.
- Printable-string ordinal remains in `Evidence.line_no` until the later binary-provenance batch.
- Structured ELF and Flutter support remain deferred to 6B2-6B7.

### Done criteria

- Safe APK Preflight derives truthful bounded Native inventory without payload reads or weakened archive rejection behavior.
- Reconciliation admits only size-consistent authoritative matches and bounds legacy Native-string inputs to the retained policy.
- Proven empty Native sets complete both Native sources; all present, truncated, filtered, missing, mismatched, oversized, or unreadable cases aggregate truthfully.
- All 43 rule contracts and positive semantics remain unchanged; focused and full Windows tests pass and Kali acceptance remains pending user-provided output.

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
