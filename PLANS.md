# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B3A - ELF Dynamic Metadata and Dependencies

### Goal

Extend the dependency-free bounded ELF parser with standalone PT_DYNAMIC metadata, DT_NEEDED dependencies, SONAME, and the minimum file-backed PT_LOAD address mapping needed to resolve dynamic strings, without integrating results into production behavior.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A implemented / pending acceptance:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- Keep later batches separate: 6B3B dynamic symbols/imports/exports; 6B3C remaining ELF metadata such as Build ID if justified; 6B4 hardening semantics; 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- Dynamic symbols, imports/exports, symbol versions, relocations, Build ID, section-name resolution, architecture/ABI naming, or hardening conclusions.
- Flutter packaging, `libapp.so`/`libflutter.so` roles, Dart/AOT semantics, Native rules, or Native findings.
- Scanner/orchestration/SourceHealth integration, public report schemas, CLI behavior, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `c8a01a33a11a40dee7c82d0b9958be1c67de0fb7` is accepted with 480/480 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The accepted 6B2 bounded random-access ELF parser foundation is present; 6B3A extends it internally with bounded dynamic metadata and dependency parsing.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models/policy | `native/models.py` | Add dynamic-entry/string limits, frozen dynamic records, and an additive parse-result field. |
| Parser | `native/elf.py` | Tighten table offset consistency and add bounded PT_DYNAMIC parsing, PT_LOAD mapping, conflict checks, and chunked strict UTF-8 string resolution. |
| Tests/docs | `tests/test_elf_dynamic_6b3a.py`, `tests/test_elf_parser_6b2.py`, `PLANS.md` | Hand-build synthetic dynamic fixtures and adjust only the directly superseded 6B2 cross-field expectation. |

### Security and privacy assumptions

- Every parsed byte is attacker-controlled; files are never executed, imported, loaded, memory-mapped, or passed to an external parser.
- Reader limits are enforced before reads; dynamic counts, table sizes, dependency counts, string lengths, and file-backed ranges are validated before attacker-driven allocation or resolution.
- Results retain no raw bytes or physical paths and expose no OS exception text.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Establish regular-file type and size from the opened descriptor with `fstat`; a narrow `lstat` precheck provides deterministic non-regular rejection on Windows and descriptor validation closes the race window for type/size.
- Treat the single PT_DYNAMIC segment as authoritative and parse fixed-size entries one at a time through the existing bounded reader until DT_NULL.
- Retain unknown dynamic tags numerically while interpreting only DT_STRTAB, DT_STRSZ, DT_NEEDED, and DT_SONAME.
- Resolve the complete declared dynamic string-table range through equivalent, unambiguous file-backed PT_LOAD mappings; never use p_memsz or treat DT_STRTAB as a file offset.
- Resolve referenced strings in small chunks with strict UTF-8, bounded per-parse caching, exact offset checks, and no whole-table buffer.
- Reject conflicting singleton tags and multiple PT_DYNAMIC segments deterministically instead of selecting an arbitrary value or segment.
- Keep `native_binary` production state unchanged because this parser remains unorchestrated in 6B3A.

### Verification

- Focused tests cover required cross-field, endian/class, dynamic-entry, mapping, string, conflict, resource, atomicity, and deferred-scope behavior using only hand-built synthetic bytes and injected tiny limits.
- Explicit 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect existing production semantics.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Files with multiple PT_DYNAMIC segments, extended numbering, or nonstandard larger table entries remain explicitly unsupported.
- Dynamic dependency names do not establish packages, versions, CVEs, symbols, hardening, Android ABI, ownership, or Flutter roles.
- Same-process file replacement remains outside this milestone; descriptor revalidation and bounded reads fail deterministically if the opened file becomes inconsistent.
- Reverting the additive model/parser changes and focused tests restores 6B2 without affecting reports or stored data.

### Done criteria

- Parser enforces dynamic entry, string-table, string-length, dependency-count, per-read, and cumulative limits before unsafe reads or allocations.
- Valid ELF32/ELF64 little- and big-endian dynamic fixtures parse deterministically; malformed, ambiguous, unsupported, and budget failures return exact path-neutral outcomes with no partial metadata.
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
