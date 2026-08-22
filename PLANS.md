# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3C - V2/V3 Storage & Crypto Rule Migration

### Goal

Extend the accepted central finalizer to exactly twelve V2/V3 storage and crypto rules. Preserve the four 5A.3B contracts and all legacy Finding detector behavior, yielding exactly sixteen registry-ordered migrated results.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B completed at `35474b4`:** central finalization for four representative rules and the selected-evidence storage correction.
- **5A.3C implemented / pending acceptance:** migrate exactly six V2 and six V3 rules, using existing Findings as positive evidence and UNKNOWN-only heuristic negatives.

### Out of scope

- The other 27 registered rules; no automatic CheckResults for them.
- SQL, WebView, allowBackup, exported-component, SafetyNet, hostname-verifier, Manifest-effective, NSC-effective, Native, or Flutter semantics.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `35474b4` is accepted with 285/285 Kali tests.
- The 5A.3B finalizer is terminal, validates final same-rule Finding counts, and covers exactly four migrated rules.
- Existing V2/V3 detectors already produce stable same-rule Findings from bounded source scans; no detector semantics change is needed.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py` | Add twelve deterministic V2/V3 contracts and finalizers to the accepted central finalization path. |
| Rules | Existing V2/V3 modules | Leave positive detector triggers and Finding content unchanged. |
| Tests/docs | Focused 5A.3C tests, 5A.3B regression tests, `PLANS.md` | Prove exact migration set, source mapping, UNKNOWN-only negatives, secret precedence, selected evidence, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic models and temporary files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only the sixteen completed 5A.3B/5A.3C IDs.
- All new V2/V3 negatives are UNKNOWN-only: complete source coverage yields UNKNOWN/Medium with `semantic-negative-not-provable`, never PASS.
- Positive Findings take precedence over degraded coverage; V2-HARDCODED-SECRETS is FAIL only when a final same-rule Finding is Confirmed, otherwise REVIEW.
- Required sources are exact symbolic contracts; available sources include only required sources with exact COMPLETE state.
- The finalizer remains terminal, atomic, validates exact migrated IDs and final Finding counts, and preserves registry order.

### Verification

- Focused tests cover all twelve V2/V3 contracts, source-state precedence, UNKNOWN-only negatives, secret precedence, selected-evidence linkage, terminal finalization, and the existing 5A.3B contracts.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only sixteen rules receive results; reports must not imply full-rule coverage.
- Complete V2/V3 source coverage is not a security verdict; all twelve new no-hit results remain UNKNOWN.
- 5A.3D, 5A.3E, and 5A.3F remain future work for the other 27 rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the sixteen migrated rules and none is auto-generated for the other 27.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- V2/V3 positive Findings use their specified FAIL/REVIEW outcomes, while all V2/V3 no-hit branches remain UNKNOWN or ERROR based on required source health.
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
