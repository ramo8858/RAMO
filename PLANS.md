# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3E - V6 Platform Rule Migration

### Goal

Extend the accepted central finalizer to exactly six approved V6 platform rules. Preserve all prior twenty-six contracts and legacy Finding behavior, except for the bounded Raw SQL group-reuse and WebView JavaScript receiver/overconfirmation corrections, yielding exactly thirty-two registry-ordered migrated results.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B completed at `35474b4`:** central finalization for four representative rules and the selected-evidence storage correction.
- **5A.3C completed at `8271c8a`:** migrate exactly six V2 and six V3 rules using existing Findings as positive evidence and UNKNOWN-only heuristic negatives.
- **5A.3D completed at `6035538`:** migrate four V4 and six V5 code/artifact rules, and correct the HostnameVerifier cross-file fallback state bug.
- **5A.3E implemented / pending acceptance:** migrate six V6 rules; correct only Raw SQL group reuse and WebView JavaScript receiver/overconfirmation behavior.

### Out of scope

- The other 11 registered rules; no automatic CheckResults for them.
- V6-CUSTOM-URL-SCHEMES is deferred to 5A.3F/Manifest semantics; no full Manifest-effective, NSC-effective, Native, Flutter, Raw SQL dataflow, or WebView reachability semantics.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `6035538` is accepted with 315/315 Kali tests.
- The finalizer is terminal, validates final same-rule Finding counts, and covers exactly twenty-six migrated rules.
- Raw SQL reuses compound evidence as three independent profile groups; WebView JavaScript allows unrelated annotations to waive receiver identity.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py`, `rules/v6_platform.py`, `rules/detectors_platform.py`, `core/decision.py` | Add six deterministic V6 contracts; stop Raw SQL group reuse and require same-receiver WebView correlation while preserving local decision-group identity. |
| Rules | Existing V6 module | Keep positive detector thresholds and Finding content unchanged except for the approved bounded corrections. |
| Tests/docs | Focused 5A.3E tests, prior migration regression tests, `PLANS.md` | Prove exact migration set, source mapping, UNKNOWN-only negatives, SQL/WebView correctness, selected evidence, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic models and temporary files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only the thirty-two completed 5A.3B/5A.3E IDs.
- All new V6 negatives are UNKNOWN-only: complete source coverage yields UNKNOWN/Medium with `semantic-negative-not-provable`, never PASS.
- Positive Findings take precedence over degraded coverage; all six new V6 outcomes are REVIEW.
- Required sources are exact symbolic contracts; available sources include only required sources with exact COMPLETE state.
- The finalizer remains terminal, atomic, validates exact migrated IDs and final Finding counts, and preserves registry order.
- Raw SQL remains a compound heuristic Finding, not three independently established decision groups; WebView JavaScript requires same-receiver local correlation and does not auto-confirm basic exposure.

### Verification

- Focused tests cover all six V6 contracts, source-state precedence, UNKNOWN-only negatives, SQL/WebView correctness, selected-evidence linkage, terminal finalization, and prior-batch contracts.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only thirty-two rules receive results; reports must not imply full-rule coverage.
- Complete V6 source coverage is not a security verdict; all six new no-hit results remain UNKNOWN.
- 5A.3F remains future work for the other 11 rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the thirty-two migrated rules and none is auto-generated for the other 11.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- V6 positive Findings use REVIEW, while all V6 no-hit branches remain UNKNOWN or ERROR based on required source health.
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
