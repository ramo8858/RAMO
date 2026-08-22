# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3F2 - Conservative V5 NSC Finding Migration

### Goal

Extend the accepted central finalizer to exactly three conservative V5 Network Security Config Finding rules, preserving the prior thirty-four contracts and yielding exactly thirty-seven registry-ordered migrated results without resolving effective NSC policy.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B completed at `35474b4`:** central finalization for four representative rules and the selected-evidence storage correction.
- **5A.3C completed at `8271c8a`:** migrate exactly six V2 and six V3 rules using existing Findings as positive evidence and UNKNOWN-only heuristic negatives.
- **5A.3D completed at `6035538`:** migrate four V4 and six V5 code/artifact rules, and correct the HostnameVerifier cross-file fallback state bug.
- **5A.3E completed at `34113d9`:** migrate six V6 rules; correct Raw SQL group reuse and WebView JavaScript receiver/overconfirmation behavior.
- **5A.3F-A completed:** accepted read-only final contract audit for the remaining eleven rules.
- **5A.3F1 completed at `c72aff4`:** migrate V2-ALLOW-BACKUP and V6-CUSTOM-URL-SCHEMES conservatively.
- **5A.3F2 implemented / pending acceptance:** migrate the three remaining V5 NSC Finding rules conservatively.

### Out of scope

- The other 6 registered NOTE rules; no automatic CheckResults for them.
- Full Manifest-effective, NSC-effective, Native, Flutter, Raw SQL dataflow, or WebView reachability semantics.
- Manifest defaults and full Network Security Config inheritance/effective-policy resolution remain a later semantic-quality milestone.
- **5A.3F3 future:** structured RuleNote linkage and five Note rules.
- **5A.3F4 future:** SafetyNet correction and the final Note rule.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `c72aff4` is accepted with 346/346 Kali tests.
- The finalizer is terminal, validates final same-rule Finding counts, and covers exactly thirty-four migrated rules.
- The existing Manifest reference field and direct NSC model observations support conditional source contracts without effective-policy inference.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py` | Add three conditional Manifest/NSC REVIEW contracts and the scoped no-reference contradiction/N/A guard. |
| Rules | Existing V5 module | Leave detector triggers and Finding content unchanged. |
| Tests/docs | Focused 5A.3F2 tests, exact-count regression tests, `PLANS.md` | Prove 37/6 boundaries, conditional sources, actual positives, degraded precedence, scoped applicability, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic Manifest/NSC model fixtures and temporary synthetic source files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only the thirty-seven completed 5A.3B/5A.3F2 IDs.
- Manifest COMPLETE with no NSC reference requires only `("manifest",)`; otherwise the new rules require `("manifest", "network_security_config")` so degraded Manifest state cannot imply no reference.
- Cleartext and app-wide user-trust zero-hit results remain UNKNOWN; scoped user trust is N/A only when a COMPLETE Manifest proves no NSC reference.
- Positive Findings take precedence over degraded coverage; all three new outcomes are REVIEW.
- Available sources include only conditionally required sources with exact COMPLETE state.
- The finalizer remains terminal, atomic, validates exact migrated IDs and final Finding counts, and preserves registry order.
- No parser, model, effective NSC resolution, schema, reporter, CLI, Note, or orchestration changes are included.

### Verification

- Focused tests cover all three conditional contracts, source-state precedence, actual positives, zero-hit semantics, scoped contradiction/N/A behavior, terminal finalization, and prior-batch corrections.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only thirty-seven Finding rules receive results; reports must not imply NOTE migration or effective NSC-policy coverage.
- COMPLETE Manifest/NSC parsing does not prove effective cleartext or trust-anchor policy because inheritance and platform defaults remain unresolved.
- 5A.3F3-5A.3F4 remain future work for the six NOTE rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the thirty-seven migrated rules and none is auto-generated for the other six NOTE rules.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- All three positive Findings use REVIEW; zero-hit cleartext/app-wide trust stays UNKNOWN; scoped trust is N/A only for proven no-reference applicability.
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
