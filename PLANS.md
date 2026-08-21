# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 5A - Rule-Correctness Foundation

### Goal

Split the accepted Milestone 5A audit response into three reviewable stages. This active stage, 5A.1, adds a backward-compatible per-rule decision model, validation boundary, identity registry, and public reporting without changing any existing detector semantics.

### In scope

- **5A.1 CheckResult / decision foundation:** introduce the six canonical outcomes, bounded symbolic coverage fields, central validation/recording, all 43 stable rule identities, and additive JSON/HTML/TXT output.
- Require explicit complete required-source declarations before PASS; reject duplicate per-rule decisions and evidence-free FAIL/REVIEW outcomes.
- Preserve all existing Finding fields, rule IDs, detector triggers, severities, statuses, exit codes, and legacy callers with empty `check_results`.
- Route public check content through PathPrivacy and SensitiveRedactor without mutating the internal report.
- Add standard-library synthetic tests for validation, compatibility, privacy, serialization, rendering, and deterministic registry order.
- **5A.2 source-completeness/error propagation:** later connect actual parser/analyzer availability, partial coverage, unsupported sources, and operational failures to UNKNOWN/ERROR decisions.
- **5A.3 rule migration + decision correctness fixes:** later migrate existing rules, fix decision contracts, and address the deferred `selected_evidences` linkage defect.

### Out of scope

- Implementing source-completeness tracking or parser/error propagation (5A.2).
- Migrating any existing rule or fixing SQL, WebView, allowBackup, exported-component, SafetyNet, or `selected_evidences` semantics (5A.3).
- Manifest/Network Security Config semantic correction, which remains a separate later milestone.
- Native/Flutter analysis, which remains a separate later milestone.
- Schema-version migration, exit-code changes, dependencies, real/private APKs, JADX, Apktool, network access, or Kali acceptance.

### Current evidence

- The accepted read-only audit identified 43 current IDs: 37 Finding outputs and 6 legacy Note outputs.
- `ReportModel` currently contains positive Findings only, so an absent Finding cannot distinguish PASS, NOT_APPLICABLE, UNKNOWN, or ERROR.
- Existing confidence strings are `High`, `Medium`, and `Low`; this milestone reuses that public vocabulary.
- JSON serialization already uses a sanitized dataclass copy; HTML and console/TXT have established privacy/redaction boundaries.
- The `DecisionResult.selected_evidences` linkage defect and known detector correctness bugs are explicitly deferred to 5A.3.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `models.py`, `core/check_results.py`, `core/context.py`, `rules/registry.py` | Add CheckOutcome/CheckResult, validation, canonical ordering, and one recording API. |
| Reports | `core/path_privacy.py`, `reporting/`, `orchestration.py` | Add sanitized, deterministic check output only when results exist. |
| Tests/docs | `tests/test_check_*.py`, `PLANS.md` | Prove the 5A.1 invariants and record the 5A.1/5A.2/5A.3 split. |

### Security and privacy assumptions

- APK-derived content remains untrusted and is never executed; 5A.1 uses synthetic models only.
- Windows remains the authoring/test host, while Kali remains the sole scanner execution and acceptance environment.
- Symbolic sources never contain physical paths. Free-form coverage notes are bounded and public copies are path/secret sanitized defensively.
- No third-party dependency, network access, private data, real APK, external Android tool, or commit is needed.

### Design decisions

- Define `CheckOutcome` as the canonical six-value string enum and keep `CheckResult` data-only with tuple-backed source/note fields.
- Validate registered normalized rule IDs, current confidence vocabulary, kebab-case reason codes, canonical symbolic source IDs, bounded notes, and outcome/finding-count consistency.
- PASS requires at least one declared required source and inclusion of every required source in available sources; empty-hit behavior alone cannot create PASS.
- Store one result per rule through `AnalysisContext.record_check_result`; reject duplicates and sort by the immutable 43-entry registry order.
- Keep the registry identity-only: rule ID, current title, category, and legacy FINDING/NOTE output type.
- Serialize `check_results` additively and render a compact HTML and console/TXT section only when populated.
- Preserve the legacy empty-result wording; when decisions exist, use neutral no-positive-finding wording and identify unresolved UNKNOWN/ERROR checks.

### Verification

- Focused tests cover all outcomes, positive/negative validation, duplicate rejection, 43 registry identities, compatibility, rendering, privacy/redaction, immutability, and cross-format ordering.
- Required Windows checks use Python 3.14 with isolated bytecode output, three focused unittest modules, full discovery, `git diff --check`, and complete diff/status inspection.
- No Kali runtime claim is made from Windows-only checks.

### Risks and rollback

- Until 5A.2 and 5A.3, current rules do not populate the new field and absence of a CheckResult retains legacy ambiguity.
- A finding count is foundational linkage metadata, not yet a full evidence identity relation.
- Source availability values represent declarations only; they do not yet prove analyzer completeness.
- Rollback removes the additive model/registry/report paths, focused tests, and this active plan change; no persisted schema migration is involved.

### Done criteria

- Invalid PASS, evidence-free FAIL/REVIEW, finding-bearing non-applicable/unresolved outcomes, invalid IDs/confidence/sources, and duplicate rule results are rejected centrally.
- The registry contains exactly the 43 inspected current IDs in deterministic order with no duplicates.
- Legacy ReportModel construction and Finding JSON shape remain compatible; `check_results` is additive and empty by default.
- JSON, HTML, and console/TXT expose the same registry order and sanitize check-result public content without mutating the internal model.
- Focused and full Windows tests pass; all deferred 5A.2/5A.3 and later analyzer semantics remain untouched and are reported explicitly.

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
