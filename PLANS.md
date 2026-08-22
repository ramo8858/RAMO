# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3D - V4 + Network Code/Artifact Migration

### Goal

Extend the accepted central finalizer to exactly four V4 and six V5 code/artifact rules. Preserve all prior sixteen contracts and legacy Finding behavior, except for the approved per-file HostnameVerifier fallback correction, yielding exactly twenty-six registry-ordered migrated results.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 completed at `d691a41`:** source-health state aggregation and propagation.
- **5A.3A completed:** accepted read-only 43-rule decision-contract audit.
- **5A.3B completed at `35474b4`:** central finalization for four representative rules and the selected-evidence storage correction.
- **5A.3C completed at `8271c8a`:** migrate exactly six V2 and six V3 rules using existing Findings as positive evidence and UNKNOWN-only heuristic negatives.
- **5A.3D implemented / pending acceptance:** migrate four V4 and six V5 code/artifact rules, and correct only the HostnameVerifier cross-file fallback state bug.

### Out of scope

- The other 17 registered rules; no automatic CheckResults for them.
- Raw SQL, WebView JavaScript confirmation, allowBackup, exported-component, SafetyNet, Manifest-effective, NSC-effective, Native, or Flutter semantics.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `8271c8a` is accepted with 300/300 Kali tests.
- The finalizer is terminal, validates final same-rule Finding counts, and covers exactly sixteen migrated rules.
- The current HostnameVerifier fallback is incorrectly gated by aggregate findings while processing multiple files.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/rule_finalization.py`, `rules/detectors_network.py` | Add ten deterministic V4/V5 contracts and make the HostnameVerifier constant fallback independent per file. |
| Rules | Existing V4/V5 modules | Leave detector triggers and Finding content unchanged other than the approved HostnameVerifier cross-file fix. |
| Tests/docs | Focused 5A.3D tests, prior migration regression tests, `PLANS.md` | Prove exact migration set, source mapping, UNKNOWN-only negatives, detector order independence, selected evidence, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic models and temporary files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- Contracts reference the existing registry but cover only the twenty-six completed 5A.3B/5A.3D IDs.
- All new V4/V5 negatives are UNKNOWN-only: complete source coverage yields UNKNOWN/Medium with `semantic-negative-not-provable`, never PASS.
- Positive Findings take precedence over degraded coverage; their FAIL/REVIEW outcome is explicit per contract, not inferred from severity.
- Required sources are exact symbolic contracts; available sources include only required sources with exact COMPLETE state.
- The finalizer remains terminal, atomic, validates exact migrated IDs and final Finding counts, and preserves registry order.
- The HostnameVerifier fallback decision is local to the current file before its evidence is merged globally.

### Verification

- Focused tests cover all ten V4/V5 contracts, source-state precedence, UNKNOWN-only negatives, HostnameVerifier cross-file order independence, selected-evidence linkage, terminal finalization, and prior-batch contracts.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Only twenty-six rules receive results; reports must not imply full-rule coverage.
- Complete V4/V5 source coverage is not a security verdict; all ten new no-hit results remain UNKNOWN.
- 5A.3E and 5A.3F remain future work for the other 17 rules and deferred semantic corrections.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of the twenty-six migrated rules and none is auto-generated for the other 17.
- Finalization is terminal and validates final same-rule Finding counts before reporting.
- V4/V5 positive Findings use their specified FAIL/REVIEW outcomes, while all V4/V5 no-hit branches remain UNKNOWN or ERROR based on required source health.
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
