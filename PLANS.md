# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B3C - Bounded PT_NOTE and GNU Build ID Metadata

### Goal

Complete the currently planned bounded ELF metadata foundation with structural PT_NOTE walking and narrow GNU Build ID extraction without integrating results into production behavior.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A accepted at `62419de`:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- **Milestone 6B3B accepted at `bd6a901`:** bounded SysV/GNU-hash dynamic-symbol counts, symbols, imports, and exports.
- **Milestone 6B3C implemented / pending acceptance:** bounded PT_NOTE walking and GNU Build ID metadata.
- Keep later batches separate: 6B4 hardening semantics; 6B5 Flutter packaging identification; 6B6 Native/Flutter integration; 6B7 reporting/evaluation.

### Out of scope

- Section-note parsing, SHT_NOTE semantics, GNU ABI/property or Android note semantics, relocations, symbol versions, package/CVE inference, architecture mapping, or hardening conclusions.
- Flutter packaging, `libapp.so`/`libflutter.so` roles, Dart/AOT semantics, Native rules, or Native findings.
- Scanner/orchestration/SourceHealth integration, public report schemas, CLI behavior, runtime containment, Safe APK preflight, Manifest, or NSC changes.
- Dependencies, real/private APKs, compiled fixtures, external ELF/Android tools, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `bd6a901d1885b0db88ae994f464f20ba14eb4a21` is accepted with 648/648 Kali tests.
- Current Native structured analysis remains intentionally unsupported in production until later per-library orchestration proves complete coverage.
- The accepted 6B2 bounded random-access ELF parser foundation is present; 6B3A extends it internally with bounded dynamic metadata and dependency parsing.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models/policy | `native/models.py` | Add note/build-ID limits, Build ID subfeature status/metadata, and an additive parse-result field. |
| Parser | `native/elf.py` | Walk PT_NOTE records structurally, read only exact GNU Build ID candidates, and aggregate deterministic subfeature results. |
| Tests/docs | `tests/test_elf_build_id_6b3c.py`, `PLANS.md` | Hand-build synthetic PT_NOTE fixtures and record active milestone status. |

### Security and privacy assumptions

- Every parsed byte is attacker-controlled; files are never executed, imported, loaded, memory-mapped, or passed to an external parser.
- Reader limits are enforced before reads; note counts, segment extents, and Build ID descriptor bytes are bounded before attacker-driven iteration or retention.
- Results retain no raw bytes or physical paths and expose no OS exception text.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Establish regular-file type and size from the opened descriptor with `fstat`; a narrow `lstat` precheck provides deterministic non-regular rejection on Windows and descriptor validation closes the race window for type/size.
- Treat PT_NOTE program segments as the only note authority; do not inspect SHT_NOTE or section names.
- Walk each segment within its exact p_filesz, read one header at a time, skip unknown payloads without reading them, and share the accepted reader byte budget.
- Aggregate GNU Build ID candidates with deterministic precedence: record-limit, conflict, size-limit, empty, parsed, absent.
- Keep `native_binary` production state unchanged because this parser remains unorchestrated in 6B3C.

### Verification

- Focused tests cover note endian/class handling, alignment, segment bounds, payload skipping, limits, aggregation precedence, atomicity, and deferred scope using only hand-built synthetic bytes and injected tiny limits.
- Explicit 6B1, ingestion/preflight, SourceHealth, privacy, and redaction modules protect existing production semantics.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Build IDs provide opaque identification metadata only; they do not establish version, package, provenance, authenticity, integrity, or CVE status.
- GNU ABI/property notes, Android/vendor notes, and every section-derived note remain intentionally uninterpreted.
- Same-process file replacement remains outside this milestone; descriptor revalidation and bounded reads fail deterministically if the opened file becomes inconsistent.
- Reverting the additive model/parser changes and focused tests restores 6B3B without affecting reports or stored data.

### Done criteria

- Parser enforces per-segment note ranges, global record count, Build ID descriptor, per-read, and cumulative limits before payload reads or retention.
- Valid ELF32/ELF64 little- and big-endian note fixtures parse deterministically; malformed, conflicting, unsupported-subfeature, and budget outcomes are exact and path-neutral.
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
