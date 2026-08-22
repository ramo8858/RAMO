# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B3B - Bounded Dynamic Symbols, Imports, and Exports

### Goal

Extend the standalone bounded ELF parser with hash-derived dynamic-symbol counts, bounded symbol/name parsing, and conservative internal import/export classification without integrating results into production behavior.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A accepted at `62419de`:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- **Milestone 6B3B implemented / pending acceptance:** bounded SysV/GNU-hash dynamic-symbol counts, symbols, imports, and exports.
- Keep later batches separate: 6B3C remaining ELF metadata / Build ID if justified; 6B4 hardening semantics; 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- Relocations, PLT/GOT usage, symbol versions, static symbols, demangling, Build ID, section-name resolution, architecture-specific symbol semantics, or hardening conclusions.
- Flutter packaging, `libapp.so`/`libflutter.so` roles, Dart/AOT semantics, Native rules, or Native findings.
- Scanner/orchestration/SourceHealth integration, public report schemas, CLI behavior, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `62419de854f2c6da4864e2465686dc28522ed81f` is accepted with 543/543 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The accepted 6B2 bounded random-access ELF parser foundation is present; 6B3A extends it internally with bounded dynamic metadata and dependency parsing.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models/policy | `native/models.py` | Add symbol/hash/name limits, symbol-subfeature status, raw symbol records, and dynamic symbol metadata. |
| Parser | `native/elf.py` | Derive bounded counts from DT_HASH/DT_GNU_HASH, parse mapped dynamic symbols entry-by-entry, resolve bounded names, and classify imports/exports conservatively. |
| Tests/docs | `tests/test_elf_symbols_6b3b.py`, `PLANS.md` | Hand-build synthetic symbol/hash fixtures and record active milestone status. |

### Security and privacy assumptions

- Every parsed byte is attacker-controlled; files are never executed, imported, loaded, memory-mapped, or passed to an external parser.
- Reader limits are enforced before reads; hash arrays, symbol counts/ranges, per-name bytes, and total retained-name bytes are bounded before attacker-driven iteration or retention.
- Results retain no raw bytes or physical paths and expose no OS exception text.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Establish regular-file type and size from the opened descriptor with `fstat`; a narrow `lstat` precheck provides deterministic non-regular rejection on Windows and descriptor validation closes the race window for type/size.
- Keep PT_DYNAMIC authoritative and accept a symbol table only when DT_HASH and/or DT_GNU_HASH supplies a bounded count.
- Map every hash, symbol table, and string-table range through file-backed PT_LOAD bytes; never use p_memsz or section headers as fallback authority.
- Read hash headers, buckets/chains, symbols, and names incrementally without whole-table buffers.
- Preserve raw symbol order and fields while classifying only named GLOBAL/WEAK undefined imports and named visible defined exports.
- Represent coherent metadata without a supported count oracle as a symbol-subfeature UNSUPPORTED result while keeping the ELF parse successful.
- Keep `native_binary` production state unchanged because this parser remains unorchestrated in 6B3B.

### Verification

- Focused tests cover required cross-field, endian/class, dynamic-entry, mapping, string, conflict, resource, atomicity, and deferred-scope behavior using only hand-built synthetic bytes and injected tiny limits.
- Explicit 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect existing production semantics.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Files with multiple PT_DYNAMIC segments, extended numbering, or nonstandard symbol entries remain explicitly unsupported or malformed as specified.
- Dynamic imports/exports do not establish runtime use, providers, versions, relocations, packages, CVEs, ownership, or Flutter roles.
- Same-process file replacement remains outside this milestone; descriptor revalidation and bounded reads fail deterministically if the opened file becomes inconsistent.
- Reverting the additive model/parser changes and focused tests restores 6B3A without affecting reports or stored data.

### Done criteria

- Parser enforces hash bucket/bloom, symbol count/range, per-name, total-name, per-read, and cumulative limits before unsafe reads or allocations.
- Valid ELF32/ELF64 little- and big-endian symbol fixtures parse deterministically; malformed, ambiguous, unsupported-subfeature, and budget outcomes are exact and path-neutral.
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
