# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6A - Internal Budgeted Native Analysis Coordinator

### Goal

Add a bounded internal coordinator over the accepted Native inventory, reconciliation, ELF parser, hardening evaluator, and Flutter classifier without changing production orchestration, SourceHealth, rules, or reports.

### In scope

- **Milestone 5A accepted at `a68cc09`:** all 43 rule decisions use the accepted Finding/RuleNote contracts and registry-ordered finalization.
- **Milestone 6A completed and accepted:** read-only Native/Flutter static-analysis architecture audit.
- **Milestone 6B1 accepted at `6206ec3`:** authoritative bounded Native inventory, extraction reconciliation, and truthful Native SourceHealth.
- **Milestone 6B2 accepted at `c8a01a3`:** bounded stdlib random-access reader and structural ELF32/ELF64 parser foundation.
- **Milestone 6B3A accepted at `62419de`:** bounded PT_DYNAMIC entries, dependencies, SONAME, string-table metadata, and file-backed PT_LOAD address mapping.
- **Milestone 6B3B accepted at `bd6a901`:** bounded SysV/GNU-hash dynamic-symbol counts, symbols, imports, and exports.
- **Milestone 6B3C accepted at `0221f31`:** bounded PT_NOTE walking and GNU Build ID metadata.
- **Milestone 6B4 accepted at `868383b`:** conservative internal ELF hardening semantics.
- **Milestone 6B5 accepted at `83e5347`:** conservative internal Flutter packaging identification.
- **Milestone 6B6 architecture audit accepted:** the production flow, trust boundaries, SourceHealth semantics, cumulative resource limits, and public compatibility were reviewed read-only.
- **Milestone 6B6A implemented / pending acceptance:** internal budgeted Native coordinator with no production caller.
- Keep next work separate: 6B6B production hookup and truthful `native_binary` SourceHealth; 6B6C optional ABI/machine correlation; 6B7 reporting/evaluation.

### Out of scope

- Scanner/orchestration/`AnalysisContext` hookup, `native_binary` or `native_strings` SourceHealth changes, reconciliation redesign, or content-identity verification.
- Public report/schema/CLI changes, rules, findings, CheckResults, recommendations, severity, confidence, risk scores, or security claims.
- ABI normalization or ELF-machine correlation, Native ownership classification, Dart/AOT parsing, Flutter version/build-mode inference, CVE matching, or external Native tools.
- Dependencies, real/private APKs, compiled fixtures, JADX, Apktool, compilers, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `83e5347bd477d38310ddd923e087fd72112eb1e8` is accepted with 847/847 Kali tests.
- The accepted reconciliation correlates authoritative logical identity to a selected extracted candidate by normalized logical key and uncompressed-size equality; it does not prove byte identity.
- Native structured analysis remains intentionally unsupported in production until 6B6B atomically adds orchestration and truthful SourceHealth.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models | `native/models.py` | Add exact frozen integration policy, per-library analysis, and APK-level analysis models with fail-closed invariants. |
| Coordinator | `native/analysis.py` | Analyze only reconciliation matches in logical-path order under full-result and cumulative-read budgets; classify Flutter once. |
| Tests/docs | `tests/test_native_integration_6b6a.py`, `PLANS.md` | Cover models, eligibility, determinism, budgets, isolation, privacy, and zero production integration; record milestone status and blocker. |

### Security and privacy assumptions

- Every inventory field and extracted candidate originates from attacker-controlled APK/tool output; identity is authoritative only at the logical inventory level.
- Eligible physical parser inputs come exclusively from `NativeReconciliation.matches`; the coordinator never discovers, filters, hashes, or executes binaries.
- Returned state contains logical APK identity, bounded parser metadata, hardening metadata, Flutter packaging metadata, and accounting only—never physical paths, workspaces, tool output, or arbitrary errors.
- Windows is the authoring/test host; Kali remains the scanner execution and acceptance environment.

### Design decisions

- Process exactly `reconciliation.matches`, sorted by authoritative `archive_entry.logical_path`; duplicate logical paths are invariant failures.
- Retain at most eight full parser results by default and reserve the accepted full per-file read budget before each invocation under a 256 MiB APK-level read ceiling.
- Invoke each eligible analyzed candidate exactly once; validate non-negative bounded parser accounting and parser-observed size equality with the authoritative declared uncompressed size.
- Evaluate hardening only for `PARSED`; retain expected parser statuses and continue; propagate unexpected failures.
- Compute Flutter packaging exactly once from authoritative inventory, independently of reconciliation and ELF outcomes.
- Keep physical paths ephemeral and preserve `libapp.so`/`libflutter.so` ELF eligibility independently of legacy string exclusions.

### Verification

- Focused tests cover exact models, eligibility, logical-path ordering, duplicate detection, exactly-once calls, expected-status isolation, result/read budgets, size/accounting invariants, Flutter isolation, path privacy, and scope.
- Explicit 6B5, 6B4, 6B3C, 6B3B, 6B3A, 6B2, 6B1, ingestion/preflight, SourceHealth, privacy, redaction, and containment modules protect accepted behavior.
- Windows verification uses isolated Python 3.14 bytecode output, full discovery, tracked/no-index whitespace checks, and complete status/diff review.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Size-matched extraction does not prove byte-for-byte identity with the APK entry. Before 6B6B permits `native_binary COMPLETE`, decide whether this correspondence is sufficient or add a separate bounded content-identity verification step.
- Full parser results retain large bounded structures; the eight-result and 256 MiB read defaults limit aggregate exposure but may reduce future coverage and must remain explicit.
- Reverting the additive models, coordinator, focused tests, and active-plan update restores the accepted 6B5 production behavior unchanged.

### Done criteria

- Returned models contain exactly the requested fields and enforce all parse/hardening/integration-reason/accounting invariants.
- Only reconciliation matches are represented, in authoritative logical-path order; every entry is retained as a full or lightweight result without physical-path leakage.
- Parser, hardening, and Flutter invocation counts, budget behavior, expected failure isolation, and unexpected failure propagation are deterministic and tested.
- No ingestion, reconciliation, parser semantics, scanner, orchestration, AnalysisContext, SourceHealth, rule, report, reporter, CLI, Native string, or production Native binary behavior changes.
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
