# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.3F3 - Structured RuleNote Linkage and Five NOTE Rule Decision Migrations

### Goal

Add an explicit structured `RuleNote` linkage model and migrate exactly five existing NOTE rules to registry-aware `CheckResult` contracts, preserving legacy note text and yielding exactly forty-two registry-ordered migrated results. `V8-SAFETYNET-LEGACY` intentionally remains the sole unmigrated NOTE rule.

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
- **5A.3F3 implemented / pending acceptance:** add structured RuleNote linkage and migrate V7-WEAK-OBFUSCATION-HEURISTIC, V8-ROOT-DETECTION, V8-ANTI-DEBUG, V8-INTEGRITY-CHECKS, and V8-EMULATOR-DETECTION.

### Out of scope

- `V8-SAFETYNET-LEGACY` detector logic, note wording, absence inference, and CheckResult contract; it remains legacy plain-note-only behavior.
- Full Manifest-effective, NSC-effective, Native, Flutter, Raw SQL dataflow, or WebView reachability semantics.
- Manifest defaults and full Network Security Config inheritance/effective-policy resolution remain a later semantic-quality milestone.
- **5A.3F4 future:** SafetyNet absence-inference correction and the final NOTE migration.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `15be3a8` is accepted with 360/360 Kali tests.
- The finalizer is terminal, validates final same-rule Finding counts, and covers exactly thirty-seven migrated FINDING rules.
- Six registry-kind NOTE rules still emit legacy `ReportModel.notes` strings without authoritative structured linkage.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Models/context | `models.py`, `core/context.py`, `core/check_results.py` | Add frozen bounded RuleNote storage, central legacy-compatible creation, additive note counts, and registry-aware report linkage validation. |
| Finalization/reporting | `core/rule_finalization.py`, public/report serialization paths | Add five NOTE contracts, final RuleNote consistency checks, and sanitized additive JSON without duplicate human rendering. |
| Rules | Existing V7/V8 modules | Route exactly five existing positive note emissions through the structured helper without changing detectors, regexes, thresholds, or legacy wording. |
| Tests/docs | Focused RuleNote and 5A.3F3 suites, regression tests, `PLANS.md` | Prove the model/privacy boundary, exact NOTE linkage, 42/1 migration boundary, actual-rule decisions, SafetyNet exclusion, atomicity, terminality, and compatibility. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; this batch uses synthetic Manifest/NSC model fixtures and temporary synthetic source files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- RuleNote messages are bounded and public copies pass through the existing PathPrivacy then SensitiveRedactor boundary; RuleNote evidence is intentionally unsupported because these summaries do not provide uniformly accurate structured provenance.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Finalize only after V2-V8 legacy rule groups have finished appending Findings and notes.
- RuleNote creation uses the actual registry and fails closed for unknown or FINDING-kind IDs; no note-prefix parsing is authoritative.
- A central context helper records one structured RuleNote and the exact existing legacy note once.
- Contracts cover the prior thirty-seven FINDING rules plus exactly five NOTE rules; `V8-SAFETYNET-LEGACY` is excluded.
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

- Exactly one NOTE rule remains without a CheckResult; reports must not imply SafetyNet migration or effective absence inference.
- Regex non-detection remains semantically insufficient to prove a defensive capability is absent.
- 5A.3F4 remains future work for the SafetyNet correction and final NOTE contract.

### Done criteria

- Exactly one registry-ordered CheckResult exists for each of forty-two migrated rules; the sole remainder is NOTE-kind `V8-SAFETYNET-LEGACY`.
- Finalization is terminal and validates final same-rule Finding or RuleNote counts according to registry kind before reporting.
- All five positive NOTE observations use REVIEW/Medium with exact note_count; complete zero-note results use UNKNOWN/Medium and degraded coverage follows the required symbolic precedence.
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
