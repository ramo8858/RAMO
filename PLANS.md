# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3F1 - Conservative Manifest Finding Migration

### Goal

Extend the accepted central finalizer to exactly two conservative Manifest Finding rules, preserving the prior thirty-two contracts and yielding exactly thirty-four registry-ordered migrated results without adding effective-Manifest semantics.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B completed at `35474b4`:** central finalization for four representative rules and the selected-evidence storage correction.
- **5A.3C completed at `8271c8a`:** migrate exactly six V2 and six V3 rules using existing Findings as positive evidence and UNKNOWN-only heuristic negatives.
- **5A.3D completed at `6035538`:** migrate four V4 and six V5 code/artifact rules, and correct the HostnameVerifier cross-file fallback state bug.
- **5A.3E completed at `34113d9`:** migrate six V6 rules; correct Raw SQL group reuse and WebView JavaScript receiver/overconfirmation behavior.
- **5A.3F-A completed:** accepted read-only final contract audit for the remaining eleven rules.
- **5A.3F1 implemented / pending acceptance:** migrate V2-ALLOW-BACKUP and V6-CUSTOM-URL-SCHEMES conservatively.

### Out of scope

- The other 9 registered rules; no automatic CheckResults for them.
- Full Manifest-effective, NSC-effective, Native, Flutter, Raw SQL dataflow, or WebView reachability semantics.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- **5A.3F2 future:** the remaining three V5 NSC Finding rules.
- **5A.3F3 future:** structured RuleNote linkage and five Note rules.
- **5A.3F4 future:** SafetyNet correction and the final Note rule.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `34113d9` is accepted with 332/332 Kali tests.
- The finalizer is terminal, validates final same-rule Finding counts, and covers exactly thirty-two migrated rules.
- The existing Manifest model inventories per-component schemes and can distinguish no non-HTTP(S) declaration from a declared custom scheme without inferring effective reachability.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py` | Add two Manifest-only REVIEW contracts and the conservative custom-scheme N/A/UNKNOWN discriminator. |
| Rules | Existing V2/V6 modules | Leave detector triggers and Finding content unchanged. |
| Tests/docs | Focused 5A.3F1 tests, exact-count regression tests, `PLANS.md` | Prove 34/9 boundaries, source precedence, actual positives, custom-scheme applicability, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic Manifest/model fixtures and temporary synthetic source files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only the thirty-four completed 5A.3B/5A.3F1 IDs.
- V2-ALLOW-BACKUP no-Finding results remain UNKNOWN even for a COMPLETE Manifest; no PASS or N/A is inferred.
- V6-CUSTOM-URL-SCHEMES uses NOT_APPLICABLE only when a COMPLETE parsed Manifest contains no non-HTTP(S) scheme declaration anywhere; a declared custom scheme without a Finding remains UNKNOWN.
- Positive Findings take precedence over degraded coverage; both new outcomes are REVIEW.
- Required sources are exactly `("manifest",)`; available sources include it only with exact COMPLETE state.
- The finalizer remains terminal, atomic, validates exact migrated IDs and final Finding counts, and preserves registry order.
- No parser, model, schema, reporter, CLI, Note, or orchestration changes are included.

### Verification

- Focused tests cover both contracts, source-state precedence, actual positives, allowBackup UNKNOWN negatives, custom-scheme N/A/UNKNOWN distinction, terminal finalization, and prior-batch corrections.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only thirty-four rules receive results; reports must not imply full-rule coverage.
- COMPLETE Manifest coverage does not prove effective backup safety or custom-scheme reachability.
- 5A.3F2-5A.3F4 remain future work for the other nine rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the thirty-four migrated rules and none is auto-generated for the other nine.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- Both positive Findings use REVIEW; allowBackup no-hit stays UNKNOWN; custom-scheme no-hit is N/A only for proven absence from a COMPLETE Manifest inventory.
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
