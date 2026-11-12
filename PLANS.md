# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B7 - Native Reporting and Final Evaluation

### Baseline and public contract

- 6B6B is accepted at `a1d0825`. The starting working tree and index are clean.
- JSON serializes a privacy-filtered copy of `ReportModel`. HTML uses that same public-copy boundary and ignores raw log lines. TXT uses the existing console `Output.line` stream. Native coverage is currently exposed by `coverage.native_libs` and `source_results`.

### Design

- Build one explicit, sanitized projection from the accepted inventory, existing authoritative results, and finalized `native_binary` SourceHealth. Use it for JSON, HTML, and TXT. Keep the raw results and ZIP physical identity out of report serialization.
- Add an optional JSON `native_analysis` section with its own `schema_version: 1`. Existing top-level fields and renderer call signatures keep their behavior when no Native projection is supplied.
- Separate analysis coverage and budget reasons from presentation truncation. Show ELF header facts, bounded imports/exports/dependencies, SONAME, Build ID, hardening observations and Flutter packaging. Preserve the canonical SourceHealth states and reasons.
- Render a concise summary for empty or missing results, and show detailed rows only when available. Escape HTML text, neutralize control and bidi formatting characters, and reuse path and secret redaction. Limit the public rows, lists and text independently of parser limits.

### Report schema and limits

- `native_analysis.schema_version` is `1`. `coverage` contains `state`, `reason_codes`, `identified`, `retained`, `inventory_complete`, `parser_invocations`, `parsed`, `hardening_evaluated`, `skipped_before_parse`, `materialization_failures`, `elf_bytes_read`, `budget_limited`, and `budget_reasons`. Unavailable counts are `null`. A cleanup failure can coexist with a completed parser invocation.
- `libraries` reports `logical_path`, `abi`, declared `size_bytes`, `status`, `parse_reason`, `integration_reason`, and nullable `elf`, `dynamic`, `build_id` and `hardening`. `elf` shows the numeric machine value, a label for recognized machine values, class and endianness. `dynamic` contains SONAME, `needed`, and the dynamic symbol status and reason plus `imports` and `exports`. Each name collection has `total`, `omitted` and `names`. Build ID has status, reason and value. Hardening has state and reason for NX, GNU RELRO, BIND_NOW, full RELRO, PIE and TEXTREL.
- `flutter_packaging` has state, reason, ABI counts and flags for the two standard libraries. It describes packaging signals. `presentation` records omitted library rows and text values. Reports prioritize attempted parses, then materialization failures, then skips, each in physical archive order. The original SourceHealth item remains canonical.
- The Native section caps output at 32 library rows, 16 Flutter ABI rows and 16 names per import, export or dependency list. Logical paths, Build IDs and other strings are limited to 512, 256 and 160 Unicode code points respectively. Over-limit values use an explicit placeholder. The report excludes raw Native results, ZIP record coordinates, open descriptors and workspace filenames.
- Existing fields and direct HTML/JSON calls remain compatible. Consumers that reject unknown JSON keys need to allow the optional `native_analysis` field. A completed authoritative empty inventory uses `COMPLETE` with a no-Native summary. A scan with no decompiled content still follows the existing scanner failure path.

### Verification

- Windows 11, Python 3.14.6, RAMO 1.1, working diff on `a1d0825`. `compileall` exited 0. Focused regressions ran 950 tests (20 skipped) and full discovery ran 1,254 (29 skipped), both exit 0. The 11 new tests cover format output, tool failures, Java/Smali and scoring parity, coverage, failure states, deterministic ordering, hostile strings, privacy and output limits.
- `python -B -m ramo.tests.evaluate_native_reporting_6b7` uses a 96,524-byte synthetic APK, 128 libraries, eight real parses and 4,112 ELF bytes read. The reporting stress pass substitutes 33,280 presentation inputs per parsed result to exercise output caps. Five timed repetitions after warm-up measure median wall time, with a separate `tracemalloc` run for peak Python allocations.
- Measured coordinator-only median 19.03 ms and peak 251,245 bytes. Legacy rendering of the same report measured 0.33 ms and 128,662 bytes, with 38,286 bytes HTML and 1,734 bytes JSON. Native rendering measured 69.84 ms and 1,205,318 bytes, with 297,023 bytes HTML, 96,051 bytes JSON and 71,385 bytes for the Native TXT section. These are synthetic in-memory UTF-8 output sizes and Python allocation measurements.
- On Kali, from `/media/sf_RAMO-Work/ramo` with `PYTHONPATH=/media/sf_RAMO-Work`, repeat `python3 -m compileall -q .`, `python3 -B -m unittest discover -s tests` and `python3 -B -m ramo.tests.evaluate_native_reporting_6b7`. Kali acceptance, Linux-specific containment and real-tool performance remain pending. Release readiness requires those results and actual diff review.

### Deferred

- Track case-sensitive APK filename compatibility separately. Keep the current `duplicate-entry-destination` policy.
- Public GitHub release readiness remains tracked in private issue #2. 6B7 does not publish a release.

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
