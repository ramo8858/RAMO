# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3B - Representative Rule Migration Batch

### Goal

Migrate exactly four representative rules to post-rule-group CheckResults: V5-CLEARTEXT-DOMAIN-EXCEPTIONS, V6-DEPRECATED-PERMISSIONS, V7-DEBUGGABLE, and V7-TEST-ONLY. Finalize their decisions centrally after all legacy rule groups complete, while preserving existing Findings and correcting the selected-evidence storage path.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B active:** central finalization and exactly four migrated contracts, using existing Findings as positive evidence.
- Correct the existing `DecisionResult.selected_evidences` to `Finding.evidences` integration without changing schemas or rule triggers.

### Out of scope

- The other 39 registered rules; no automatic CheckResults for them.
- SQL, WebView, allowBackup, exported-component, SafetyNet, hostname-verifier, Manifest-effective, NSC-effective, Native, or Flutter semantics.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `d691a41` is accepted with 259/259 Kali tests.
- `AnalysisContext.record_check_result()` already validates same-rule Finding linkage and canonical registry order.
- SourceState is available but no rule currently finalizes an outcome from it.
- Profile decisions select filtered evidence, but `add_finding()` currently stores the original bounded evidence list.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py`, `core/context.py`, `orchestration.py` | Add four deterministic contracts, terminal central finalization, final consistency validation, and selected-evidence storage correction. |
| Rules | Existing V5/V6/V7 modules | Leave positive detector triggers and Finding content unchanged. |
| Tests/docs | Focused 5A.3B tests, `PLANS.md` | Prove all six outcomes, terminality, source mapping, evidence selection, privacy, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic models and temporary files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only four rule IDs in this batch.
- Required sources are branch-specific; available sources include only required sources with exact COMPLETE state.
- Positive Findings take precedence over degraded coverage, except an applicability-false/Finding contradiction fails finalization.
- The finalizer is terminal, validates exact migrated IDs and final Finding counts, and preserves registry order.
- Profiled Findings store only selected bounded candidate evidence, in original candidate order; unprofiled Findings remain unchanged.

### Verification

- Focused tests cover the four contracts, all six outcomes, source-state precedence, terminal finalization, exact migrated IDs, selected-evidence storage, privacy, and unchanged unprofiled behavior.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only four rules receive results; reports must not imply full-rule coverage.
- Complete source coverage is not a security verdict; V5 scoped-cleartext remains UNKNOWN on complete no-hit.
- Selected-evidence correction can change stored evidence for existing profiled rules, but not their triggers or decision outcomes.
- 5A.3C-F remain future work for the other 39 rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the four migrated rules and none is auto-generated for the other 39.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- V6 permission, V7 Boolean Manifest, and V5 NSC-reference branches implement their audited outcome contracts.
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
