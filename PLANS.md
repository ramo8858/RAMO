# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B2 - Bounded Stdlib ELF Parser Foundation

### Goal

Add a dependency-free, bounded, internal parser that identifies ELF32/ELF64 files, handles both byte orders, parses standard file/program/section headers structurally, and returns deterministic path-free statuses without integrating ELF results into scanner behavior, SourceHealth, rules, or reports.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 implemented / pending acceptance:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- Keep later batches separate: 6B3 ELF metadata/dependencies; 6B4 hardening semantics; 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- Dynamic sections, `DT_NEEDED`, SONAME, Build ID, symbols, imports/exports, hardening conclusions, architecture/ABI naming, or section-name resolution.
- Flutter packaging, `libapp.so`/`libflutter.so` roles, Dart/AOT semantics, Native rules, or Native findings.
- Scanner/orchestration/SourceHealth integration, public report schemas, CLI behavior, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `6206ec37727a15de8c0674ce64defcd9a63d69b4` is accepted with 420/420 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The repository has no dependency-free bounded random-access ELF parser yet.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models/policy | `native/models.py` | Add frozen parser policy, statuses, byte order, structural ELF records, and a path-free parse result. |
| Reader/parser | `native/reader.py`, `native/elf.py` | Use descriptor-derived size, bounded exact reads, structural header/table parsing, safe ranges, and stable symbolic failures. |
| Tests/docs | `tests/test_elf_parser_6b2.py`, `PLANS.md` | Hand-build bounded synthetic bytes for reader, endian/class, malformed, table, range, extended-numbering, and resource regressions. |

### Security and privacy assumptions

- Every parsed byte is attacker-controlled; files are never executed, imported, loaded, memory-mapped, or passed to an external parser.
- Reader limits are enforced before reads and table counts/ranges are validated before count-based allocation or iteration.
- Results retain no raw bytes or physical paths and expose no OS exception text.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Establish regular-file type and size from the opened descriptor with `fstat`; a narrow `lstat` precheck provides deterministic non-regular rejection on Windows and descriptor validation closes the race window for type/size.
- Read the 16-byte identifier and only the remaining fixed header bytes, then read validated table entries individually; no file-wide buffer exists.
- Require exact standard program/section entry sizes whenever the corresponding count is non-zero.
- Reject extended numbering explicitly rather than reading section zero to recover counts.
- Validate table bounds using `offset <= file_size` and `entry_size <= (file_size - offset) // count`; validate segment/section payload ranges with safe subtraction.
- Recognize only numeric `SHT_NOBITS` for the required file-range exception; retain all other types and flags without semantic interpretation.
- Keep `native_binary` production state unchanged because this parser is not orchestrated in 6B2.

### Verification

- Focused tests cover all 58 required reader/parser behaviors using only hand-built synthetic bytes and injected tiny limits.
- Explicit 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect existing production semantics.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Files that use extended numbering or nonstandard larger table entries remain explicitly unsupported.
- Structural parsing alone does not establish dependencies, symbols, hardening, Android ABI, ownership, or Flutter roles.
- Same-process file replacement remains outside this milestone; descriptor revalidation and bounded reads fail deterministically if the opened file becomes inconsistent.
- Removing the three internal parser files and focused tests restores the 6B1 behavior without affecting reports or stored data.

### Done criteria

- Reader and parser enforce all configured limits before reads/allocations and close files on every path.
- Valid ELF32/ELF64 little- and big-endian structural fixtures parse deterministically; malformed, unsupported, oversized, budget, and I/O fixtures return exact stable outcomes.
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
