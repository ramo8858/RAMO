# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 3B - Sensitive Evidence / Secret Redaction

### Goal

Keep original source text and secret-bearing evidence available to RAMO's internal static analysis while redacting recognized high-confidence secret values from every default user-visible boundary.

### In scope

- Add one standard-library `SensitiveRedactor` for default public secret redaction.
- Cover explicit secret assignments, authorization credentials, HTTP URL credentials and sensitive query values, private-key material, and narrow standalone token formats.
- Compose secret redaction after existing `PathPrivacy` handling at report, console/TXT, error, and evidence-viewer boundaries.
- Redact a deep public report copy while leaving the live `ReportModel` and physical evidence files unchanged.
- Redact complete Evidence Viewer source text before line splitting so multiline private keys cannot escape.
- Keep all existing report keys/types, rule IDs, report destinations, and raw-log omission unchanged.
- Add focused standard-library `unittest` coverage using synthetic strings/files and mocks only.

### Out of scope

- Generic entropy scanning, arbitrary Base64/hex censorship, PII or customer-data classification.
- Resource containment, process sandboxing, TOCTOU, or lifecycle changes.
- Rule correctness, Native/Flutter, signing, SBOM, CVE, SARIF, bilingual reporting, web, or dynamic-analysis changes.
- Report schema/version, rule ID, report destination, tool installation, or dependency changes.
- Real APK execution or external-tool/network validation.

### Current evidence

- Milestone 3A already creates a path-safe deep public report copy and centralizes terminal/TXT path handling in `Output`.
- The live model intentionally retains raw Finding, Evidence, warning/note, and ToolRun text needed by rule evaluation and diagnostics.
- Direct JSON/HTML reporter calls currently apply path privacy but have no central secret-redaction policy.
- Evidence Viewer currently reads a bounded physical source file and sanitizes lines individually, which cannot safely contain multiline private-key material.
- CLI error formatting removes host paths but does not yet redact credentials embedded in exception text.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/sensitive_redaction.py`, path/public-output integration modules | Centralize high-confidence secret matching and compose it after path sanitization. |
| Tests | `tests/test_sensitive_redaction.py` | Prove redaction coverage, false-positive protections, direct reporter safety, unchanged live data, and viewer rendering-only behavior. |
| Reports/docs | `PLANS.md` | Record the bounded Milestone 3B design without changing schema or rule semantics. |

### Security and privacy assumptions

- APKs, extracted text, tool output, and errors remain untrusted; application code is never installed, imported, launched, or executed.
- Original source text, evidence values, commands, and diagnostics remain internal for analysis; only public representations are redacted.
- Tests use unmistakably synthetic values and temporary files; no private corpus, real APK, external tool, or network is used.
- Detection is deliberately limited to explicit high-confidence contexts and token formats; no generic entropy policy is introduced.

### Design decisions

- Use one central, deterministic `SensitiveRedactor.redact_text()` implementation with stable non-reversible category placeholders.
- Consume backslash-escaped quotes and backslashes inside same-line quoted secret assignments/calls before replacing the complete logical value.
- Use central structured-argv redaction for recognized long secret option/value pairs in public ToolRun and command displays.
- Apply `PathPrivacy` first and secret redaction second so safe URLs remain path-safe while secret query/userinfo values are still removed.
- Reuse the Milestone 3A deep-copy boundary; redact only the copy and keep semantic identity fields and the live model intact.
- Give reporters safe default redactors so direct `report_to_dict()` and `build_html_report()` calls fail closed.
- Read Evidence Viewer content from the physical source, redact the complete decoded text in memory, then split and HTML-escape it without writing a redacted source copy.
- Prefer explicit assignment/authentication/URL/private-key/token shapes; do not infer secrets from length, entropy, generic Base64, or generic hexadecimal text.

### Verification

- Positive tests: each required secret class is removed while useful surrounding context and category placeholders remain.
- Negative tests: SHA/fingerprint, package/class/rule IDs, ordinary URLs, approved Android paths, generic Base64, UUIDs, and hex constants remain unchanged.
- Boundary tests: direct JSON/HTML serialization, Output/CLI/TXT/error paths, ToolRun/warnings/notes, and Evidence Viewer contain no recognized raw values.
- Integrity tests: live `ReportModel` and physical evidence files retain their original raw synthetic text for analysis.
- Regression tests: existing PathPrivacy, workspace, preflight, schema, CLI, and raw-log omission behavior remains green.
- Manual inspection: review serialized fields, HTML source/attributes, complete viewer output, terminal/TXT lines, and the complete diff.

### Risks and rollback

- Context-free secrets outside the explicit formats can remain visible; generic entropy scanning is intentionally deferred to avoid broad false positives.
- Encoded, obfuscated, fragmented, or unusual credential syntaxes may require later explicit detectors.
- Roll back the central redactor and its boundary composition; no persisted data or schema migration is required.

### Done criteria

- Default terminal, TXT, CLI errors, JSON, HTML, and Evidence Viewer contain no recognized raw secret values.
- Ordinary URLs, hashes, identifiers, logical paths, and approved Android paths remain unchanged absent explicit secret context.
- Internal analysis, live reports, physical sources, and tool execution retain original values.
- Existing report keys/types, rule IDs, findings, report destinations, path privacy, and scanner semantics remain intact.
- Focused and full Windows-safe compile/test checks pass; Kali acceptance remains pending; no real APK, dependency, network, external tool, or commit is used.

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
