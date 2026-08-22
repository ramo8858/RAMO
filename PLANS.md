# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B4 - Conservative ELF Hardening Semantics

### Goal

Add a pure internal evaluator over accepted `ElfParseResult` metadata for conservative NX, GNU RELRO, BIND_NOW, Full RELRO, PIE, and TEXTREL observations without changing parsing or production behavior.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A accepted at `62419de`:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- **Milestone 6B3B accepted at `bd6a901`:** bounded SysV/GNU-hash dynamic-symbol counts, symbols, imports, and exports.
- **Milestone 6B3C accepted at `0221f31`:** bounded PT_NOTE walking and GNU Build ID metadata.
- **Milestone 6B4 implemented / pending acceptance:** conservative internal ELF hardening semantics.
- Keep next work separate: 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- New ELF payload parsing, relocations, symbol versions, GNU property notes, CET, BTI, PAC, stack canary, fortify, CFI, SafeStack, ShadowCallStack, RPATH/RUNPATH, W^X, stripping/debug, compiler, package/CVE, or security-score semantics.
- Flutter packaging, `libapp.so`/`libflutter.so` roles, Dart/AOT semantics, Native rules, findings, or reporting conclusions.
- Scanner/orchestration/SourceHealth integration, public report schemas, CLI behavior, Native inventory/reconciliation, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `0221f31bafcd6dc6b7144c6d7037918e36b9378b` is accepted with 720/720 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The accepted parser already exposes the trusted header, program-header, dynamic-tag, symbol-status, and Build ID metadata required for pure hardening evaluation.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models | `native/models.py` | Add exact frozen feature-state, observation, and six-field hardening metadata models. |
| Evaluator | `native/hardening.py` | Derive conservative hardening observations from an immutable parse result with no I/O or mutation. |
| Tests/docs | `tests/test_elf_hardening_6b4.py`, `PLANS.md` | Cover model, purity, semantic, independence, synthetic end-to-end, and deferred-scope requirements; record active milestone status. |

### Security and privacy assumptions

- Every parsed byte is attacker-controlled; files are never executed, imported, loaded, memory-mapped, or passed to an external parser.
- The evaluator trusts only the bounded parser result and never re-reads, executes, imports, maps, or passes application code to external tooling.
- Results retain only enum states and canonical reason codes: no raw bytes, offsets, paths, usernames, or exception text.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Treat `PT_GNU_STACK`, `PT_GNU_RELRO`, `PT_INTERP`, and accepted dynamic-tag entries as the only 6B4 evidence sources.
- Missing evidence stays `UNKNOWN` where required: notably missing `PT_GNU_STACK` and `ET_DYN` without `PT_INTERP`.
- Compute Full RELRO only from the separate GNU RELRO and BIND_NOW observations; do not label segment presence as Partial RELRO.
- Ignore dynamic-symbol and Build ID subfeature status because neither is evidence for these six observations.
- Keep `native_binary` production state unchanged because hardening remains an unintegrated internal fact model.

### Verification

- Focused tests cover exact models, purity/no-I/O, failed parses, each semantic branch, duplicate/conflicting evidence, feature independence, deterministic ordering, synthetic parser-to-evaluator cases, and deferred scope.
- Explicit 6B3C, 6B3B, 6B3A, 6B2, 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect accepted behavior.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Generic 6B4 semantics cannot distinguish every `ET_DYN` executable from a shared object, so the no-`PT_INTERP` case remains explicitly unknown until 6B6 has APK/path context.
- Missing `PT_GNU_STACK` cannot prove NX and remains unknown.
- The layer reports structural declarations, not runtime enforcement, exploitability, or overall security.
- Reverting the additive models, evaluator, focused tests, and active-plan update restores 6B3C without affecting reports or stored data.

### Done criteria

- All six observations follow the requested exact conservative states and canonical reason codes using only accepted parser metadata.
- Non-parsed inputs return six path-neutral unknown observations without inspecting partial internals; repeated and reordered evaluation is deterministic.
- No scanner, orchestration, SourceHealth, rule, report, CLI, Native inventory, or reconciliation behavior changes.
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
