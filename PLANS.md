# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6 Identity-4 - Same-Open-Descriptor ELF Parsing

### Goal

Extend the accepted Identity-3 trust chain by parsing each RAMO-owned materialized Native payload directly through its same still-open descriptor, without descriptor duplication, path reconstruction, reopen, or production integration.

### In scope

- Baseline `90ba933d22ba828355b237b0d673362e0aee0654` accepts Identity-3 authoritative payload materialization.
- Add `BoundedFileReader.from_fd()` with fstat-only validation and non-owning `io.FileIO(..., closefd=False)` wrapping.
- Add `parse_elf_fd()` and refactor path/fd entry points onto one shared bounded parser core with identical policy and byte accounting.
- Prove semantic parity, descriptor lifetime, no duplication/reopen, and the synthetic materializer-to-parser trust chain.

### Out of scope

- Scanner/orchestration/AnalysisContext integration, production Native analysis/tool ordering, or SourceHealth changes.
- Materializer/model changes, ELF result fields, hardening/rule/Flutter semantics, ABI correlation, version/CVE/package inference, findings, reports, CLI, or 6B6B completion.
- Descriptor duplication, path reopen, `/proc/self/fd`, temporary copies, mmap, full-file buffering, dependencies, real/private APKs, network, or new subprocesses. Staging and committing require reviewed Kali results, the actual diff, and operator approval.

### Current evidence

- Identity-3 yields a path-free `NativeMaterializedPayload.file_descriptor`, keeps that descriptor open for its context lifetime, and removes the private file only during cleanup.
- At the accepted baseline, `BoundedFileReader.open(path)` establishes descriptor size, bounded random-access reads, and path ownership; `parse_elf(path)` is the only parser entry point.
- Production `native/analysis.py` still parses reconciled external paths and `native_binary` remains `UNSUPPORTED`; Identity-4 must not alter either behavior.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Reader | `native/reader.py` | Add strict fd argument validation, fstat size/type checks, and a non-owning closefd-false wrapper. |
| Parser | `native/elf.py` | Add `parse_elf_fd()` and move all ELF semantics into one shared reader core while preserving `parse_elf(path)`. |
| Focused tests | `tests/test_elf_descriptor_identity_6b6i4.py` | Prove API, parity, budgets, ownership, privacy, exception propagation, no reopen/dup, and end-to-end trust-chain behavior. |
| Compatibility | `tests/test_native_materialization_6b6i3.py` | Replace only the obsolete deferred-parser assertion while preserving all Identity-3 security semantics. |
| Plan | `PLANS.md` | Record the Identity-4 trust boundary and deferred 6B6B production integration. |

### Security and privacy assumptions

- Descriptor arguments are internal programmer-facing API values; bool and non-int values raise `TypeError` and negative integers raise `ValueError`.
- Use `fstat` for validity, regular-file type, and current size. Closed descriptors and non-negative integers outside the OS descriptor range produce a symbolic `IO_ERROR`.
- The caller/materializer retains descriptor ownership; closing the reader wrapper must never close or replace the caller descriptor.
- `ElfParseResult` remains path-free and descriptor-free, and expected untrusted ELF failures retain existing symbolic status semantics.

### Design decisions

- Validate the fd argument, then `os.fstat(fd)` before constructing `io.FileIO(fd, mode="rb", closefd=False)`; never call `dup`, `open`, or path resolution.
- Apply the existing 128 MiB size limit before ELF reads and reuse every existing `ElfParserPolicy`, range, and cumulative read-accounting rule unchanged.
- Use absolute reader seeks so parsing succeeds independently of the initial offset. The caller keeps the descriptor open and avoids concurrent seeks, reads, or writes; parsing may change its offset.
- Centralize all structural, dynamic, symbol, import/export, GNU Build ID, and failure-result semantics in one `_parse_elf_reader()` core.
- Keep path parsing owning through `BoundedFileReader.open()` and fd parsing non-owning through `BoundedFileReader.from_fd()`.
- Let unexpected programming exceptions propagate through wrapper cleanup without translation; catch only existing narrowly classified reader/parser failures.
- Carry forward the Identity-3 ordering constraint for 6B6B: analyze authoritative Native payloads before JADX or Apktool can interact with the snapshot, unless the snapshot is equivalently protected or revalidated.

### Verification

- Focused synthetic tests cover fd validation/type/size, expected statuses, ownership, offset independence, path/fd parity across ELF classes/endianness/metadata, single-read and cumulative budgets, byte accounting, exception propagation, and the snapshot → preflight → materialization → still-open descriptor chain.
- On Kali, from `/media/sf_RAMO-Work/ramo` with `PYTHONPATH=/media/sf_RAMO-Work`, run `python -m compileall -q .`, `python -m unittest -v ramo.tests.test_elf_descriptor_identity_6b6i4 ramo.tests.test_native_materialization_6b6i3`, and `python -m unittest discover -s tests` for the full regression suite.
- On Windows, review the entire Git diff including the new test file, run `git diff --check`, and verify the index and changed-file scope. Windows is not an acceptance environment.

### Risks and rollback

- An owning wrapper could close the materializer descriptor; closefd-false behavior and every outcome class receive explicit lifetime tests.
- A second parser branch could drift; parity tests compare complete frozen results and bytes-read accounting across path and fd inputs.
- Reverting the reader constructor, parser entry/core refactor, focused tests, compatibility assertion, and plan restores the accepted Identity-3 baseline without production behavior change.

### Done criteria

- `parse_elf_fd()` consumes the exact supplied regular descriptor through one non-owning wrapper and shares all parsing logic and resource accounting with `parse_elf(path)`.
- Path/fd results are equivalent for parsed, malformed, unsupported, budget-exceeded, ELF32/64, LE/BE, structural, dynamic, symbol, and Build ID fixtures.
- Caller descriptors remain open after every ordinary outcome and unexpected parser failure; materializer cleanup remains the sole owner in the end-to-end chain.
- The chain test blocks path opens and descriptor duplication during parsing, verifies the wrapper gets the supplied descriptor, and checks that the materializer closes it and deletes its temporary file on exit. Diff review confirms no path reconstruction, temporary copy, or result-model expansion.
- Scanner, orchestration, AnalysisContext, SourceHealth, production Native analysis, `native_binary`, reports, rules, CLI, hardening, Flutter, and materialization semantics remain unchanged.
- Identity-4 acceptance requires passing Kali results, review of the actual diff, and operator approval before staging and committing. 6B6B remains deferred.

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
