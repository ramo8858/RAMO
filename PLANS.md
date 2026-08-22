# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3F4 - SafetyNet Absence-Inference Correction and Final NOTE Migration

### Goal

Correct the SafetyNet absence-as-proof defect and migrate `V8-SAFETYNET-LEGACY` through the accepted structured `RuleNote` architecture, yielding exactly one registry-ordered `CheckResult` for all forty-three registered rules without claiming Play Integrity absence or migration completeness from regex non-detection.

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
- **5A.3F2 completed at `15be3a8`:** migrate the three remaining V5 NSC Finding rules conservatively.
- **5A.3F3 completed at `80ba849`:** add structured RuleNote linkage and migrate V7-WEAK-OBFUSCATION-HEURISTIC, V8-ROOT-DETECTION, V8-ANTI-DEBUG, V8-INTEGRITY-CHECKS, and V8-EMULATOR-DETECTION.
- **5A.3F4 implemented / pending acceptance:** correct SafetyNet absence inference and migrate the final NOTE rule.

### Out of scope

- Any SafetyNet or Play Integrity detector-pattern expansion, dependency analysis, callgraph analysis, reachability, API ownership, version resolution, or migration-completeness inference.
- Full Manifest-effective, NSC-effective, Native, Flutter, Raw SQL dataflow, or WebView reachability semantics.
- Manifest defaults and full Network Security Config inheritance/effective-policy resolution remain a later semantic-quality milestone.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `80ba849` is accepted with 384/384 Kali tests.
- The finalizer is terminal, registry-aware, and covers thirty-seven FINDING plus five NOTE rules.
- `V8-SAFETYNET-LEGACY` is the sole remaining rule and incorrectly gates its legacy observation on Play Integrity regex non-detection.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Rule/registry | `rules/v8_resilience.py`, `rules/registry.py` | Emit SafetyNet whenever its existing patterns hit, treat Play Integrity hits only as positive co-presence context, and remove the invalid absence claim from metadata and legacy output. |
| Finalization | `core/rule_finalization.py` | Add the final NOTE contract with exact JADX/Apktool source semantics, producing 43/43 registry-ordered results. |
| Tests/docs | Focused 5A.3F4 tests, boundary-only regression updates, `PLANS.md` | Prove detector semantics, positive/zero/degraded decisions, privacy, atomicity, terminality, 43/43 coverage, and preservation of all prior contracts. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic Manifest/NSC model fixtures and temporary synthetic source files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- The accepted RuleNote schema and PathPrivacy-to-SensitiveRedactor boundary remain unchanged; SafetyNet summaries contain only bounded positive observations and no structured evidence.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- RuleNote creation uses the actual registry and fails closed for unknown or FINDING-kind IDs; no note-prefix parsing is authoritative.
- A central context helper records one structured RuleNote and the exact existing legacy note once.
- Contracts cover all forty-three registry identities after adding only `V8-SAFETYNET-LEGACY`.
- Positive same-rule RuleNotes produce REVIEW/Medium/note-present even with degraded sources; zero notes never prove defensive absence and follow the requested UNKNOWN/ERROR source precedence.
- Available sources include only exact required sources with COMPLETE state.
- Registry-aware validation forbids mixed Finding/RuleNote linkage and checks exact same-rule observation counts atomically.
- The finalizer remains terminal, atomic, validates both observation kinds according to registry kind, and preserves registry order.
- Legacy notes remain the sole human-facing NOTE rendering; structured RuleNotes are additive to sanitized public JSON only.

### Verification

- Focused tests cover RuleNote immutability, bounded validation/storage, legacy compatibility, privacy/redaction, exact registry-kind linkage, source-state precedence, all five actual positive/zero-note contracts, SafetyNet exclusion, and terminal finalization.
- Required Windows checks use Python 3.14 with isolated bytecode output, focused tests, named regression modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- A SafetyNet regex hit proves only that legacy SafetyNet text was observed; Play Integrity co-presence does not establish effective migration.
- Regex non-detection remains semantically insufficient to prove either API family absent from complete application semantics.
- Manifest effective semantics, NSC effective policy, Native/Flutter structured analysis, and stronger negative proofs remain deferred.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of all forty-three registered rules; no unmigrated IDs remain.
- Finalization is terminal and validates final same-rule Finding or RuleNote counts according to registry kind before reporting.
- SafetyNet positives use REVIEW/Medium with exact note_count; complete zero-note results use UNKNOWN/Medium and degraded coverage follows the accepted symbolic precedence.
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
