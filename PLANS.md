# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A.2 - Source Completeness & Error Propagation

### Goal

Add scan-local, machine-readable source-health tracking so later rule migration can distinguish a successful zero-hit inspection from missing, failed, partial, or unsupported source coverage without changing current rule findings.

### In scope

- **5A.1 completed at `74fc47a`:** CheckResult, decision validation, 43 stable identities, report-aware Finding linkage, and additive check reporting.
- **5A.2 active:** add SourceState/SourceResult, deterministic scan-local aggregation, source queries, and additive source-health reporting.
- Propagate text/binary read failures, the bounded Native string size skip, Manifest/NSC reliability, and existing JADX/Apktool ToolRun outcomes without changing detector triggers.
- Preserve the existing seven symbolic source IDs and keep physical item keys private to the in-memory tracker.
- Set or preserve `partial_scan` for material degraded coverage; zero-match successful reads remain COMPLETE contributions.
- **5A.3 future:** migrate rules to CheckResults and repair deferred rule/decision correctness defects.

### Out of scope

- Rule migration, automatic CheckResult creation, or changing CheckResult available sources (5A.3).
- SQL, WebView, allowBackup, exported-component, SafetyNet, or `selected_evidences` fixes.
- Manifest defaults and Network Security Config inheritance/effective policy semantics.
- ELF parsing, Flutter AOT analysis, or changing `libapp.so`/`libflutter.so` ownership/filter policy.
- Schema-version or exit-code changes, dependencies, real/private APKs, external tool execution, network access, commits, or Kali acceptance.

### Current evidence

- Baseline `74fc47a` has 216 accepted tests and the completed 5A.1 decision foundation.
- Text and binary helpers currently collapse successful empty input, read failure, and bounded size omission to empty evidence collections.
- Manifest/NSC models retain parse state and ToolRun retains execution state, but neither is normalized into rule-consumable source health.
- Native processing remains printable-string-only with a 20 MiB item limit and current ownership exclusions.
- PathPrivacy and SensitiveRedactor already define the public presentation boundary.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `models.py`, `core/source_health.py`, `core/context.py`, `search/text.py`, `search/binary.py`, `orchestration.py` | Add immutable source results, scan-local aggregation and queries, and explicit error/skip/tool/structured-source propagation. |
| Reports | `core/path_privacy.py`, `reporting/` | Add sanitized deterministic source-health output only when results exist. |
| Tests/docs | `tests/test_source_*.py`, `PLANS.md` | Prove source-state, propagation, privacy, compatibility, and deterministic-reporting invariants. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; 5A.2 uses synthetic models and temporary files only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Define `SourceState` independently from `CheckOutcome` and keep frozen `SourceResult` records tuple-backed and bounded.
- Aggregate per-item events inside `AnalysisContext`; item keys may support in-memory deduplication but never enter public results.
- Resolve mixed success and degradation to PARTIAL; preserve prior PARTIAL/ERROR evidence when later successful items arrive.
- Treat successful readable zero-hit text or zero-string Native input as COMPLETE processing, not a finding or security verdict.
- Translate existing ToolRun, Manifest, referenced NSC, text-read, Native-read, size-skip, and Native-exclusion facts into the existing seven symbolic source IDs.
- Keep Native structured analysis explicitly UNSUPPORTED and retain the current 20 MiB string limit and ownership exclusions.
- Serialize and render source results additively after PathPrivacy and SensitiveRedactor processing, without changing CheckResults or findings.

### Verification

- Focused tests cover all five states, mixed aggregation, validation, queries, text/binary/Manifest/NSC/tool propagation, Native limitations, compatibility, rendering, privacy/redaction, immutability, and cross-format ordering.
- Required Windows checks use Python 3.14 with isolated bytecode output, three focused unittest modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Until 5A.3, rules do not consume source health to populate CheckResults, so current finding behavior remains unchanged.
- Text and Native states cover only the current developer-owned/filter-selected inputs; exclusions are represented as degraded coverage rather than silently claimed complete.
- `native_binary` remains UNSUPPORTED because printable strings are not structured ELF analysis, and no Dart source-recovery claim is made.
- Rollback removes the additive source model/tracker/report paths, focused tests, and this active-plan update; no persisted schema migration is involved.

### Done criteria

- All five states and mixed aggregation are validated centrally with stable source IDs, bounded symbolic reasons/notes, deterministic order, and private item keys.
- Text/binary successful empty input differs from read/decode failure, and the existing Native size bound produces an explicit skipped contribution.
- Manifest, referenced NSC, JADX, Apktool, resource text, Native strings, and unsupported structured Native coverage propagate honestly without weakening existing scan blocking.
- Legacy ReportModel construction and Finding/CheckResult behavior remain compatible; `source_results` is additive and empty by default.
- JSON, HTML, and console/TXT expose the same source order and sanitize source public content without mutating the internal model.
- Focused and full Windows tests pass; 5A.3 rule migration and deferred Manifest/NSC/Native/Flutter semantics remain untouched and are reported explicitly.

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
