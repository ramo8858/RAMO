# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Default Host/Workspace Path Privacy

### Goal

Keep absolute APK, host, repository, output, and temporary-workspace paths available to RAMO's internal analysis while exposing only deterministic logical labels at terminal, error, JSON, HTML, and evidence-viewer boundaries.

### In scope

- Add one standard-library path-privacy helper with portable Windows, UNC, and POSIX classification.
- Map evidence beneath the owned extraction roots to `jadx/...` or `apktool/...`, and map the input APK to its safe filename only.
- Sanitize report copies, console lines, command displays, tool output, evidence viewers, and CLI errors without changing internal physical paths.
- Keep independently supplied raw log lines out of HTML entirely, and sanitize path-bearing Finding free text at the public-copy boundary.
- Keep all existing report keys/types and report destinations unchanged.
- Add focused `unittest` coverage with synthetic paths, files, APK fixtures, and mocked tool boundaries only.

### Out of scope

- Generic secret, credential, endpoint, or evidence-value redaction.
- Report schema/version changes or report-destination changes.
- Disk quotas, output-size or memory limits, process sandboxing, and TOCTOU remediation.
- Rule, Native/Flutter, signing, SBOM, CVE, SARIF, web, or dynamic-analysis changes.
- Tool installation/version changes or real APK execution.

### Current evidence

- `scanner.py` prints the resolved APK and output paths, while command display exposes the resolved APK and workspace destinations.
- `ReportModel`, manifest/network models, `ToolRun`, and `Evidence` retain physical strings that serialize directly into JSON and HTML.
- Console finding emission formats `Evidence.path` directly; CLI failure and batch messages format raw arguments and exceptions directly.
- Evidence viewers display the raw source path, embed it in HTML data attributes through the main report, and derive viewer names from it.
- The accepted workspace lifecycle already supplies trusted `jadx` and `apktool` roots suitable for deterministic public mapping.

### Expected changes

| Area | Files or modules | Intended change |
| --- | --- | --- |
| Code | `core/path_privacy.py`, `output.py`, `scanner.py`, `cli.py`, reporters | Centralize logical labels and apply them only at public boundaries. |
| Tests | `tests/test_path_privacy.py` | Prove cross-platform mapping, fail-closed behavior, report/HTML/console/error privacy, and retained physical file access. |
| Reports/docs | `PLANS.md` | Record this bounded privacy implementation without changing report schema or rule semantics. |

### Security and privacy assumptions

- APKs and extracted files remain untrusted; application code is never installed, imported, launched, or executed.
- Physical paths remain internal and are needed for parser/search file access and subprocess argument lists.
- Tests use synthetic paths/files and mocks; no private corpus, real external tool, or network access is used.
- Privacy is limited to filesystem paths; secret/evidence-value redaction remains a separate task.

### Design decisions

- Use lexical portable path handling rather than host-dependent `Path` semantics so Windows and POSIX strings map consistently on either OS.
- Keep the live `ReportModel`, `DecompiledLayout`, and evidence paths physical; build a deep public report copy before serialization.
- Map only contained descendants of trusted roots, reject traversal, and return a neutral label for unknown absolute paths.
- Protect only explicit web/Android logical URI schemes; local `file:` and `jar:file:` filesystem URIs fail closed to a neutral label.
- Give console output a sanitizer callback and give CLI errors a safe formatter that preserves stable reason codes while suppressing path-bearing exception details.
- Generate evidence viewers from physical sources before workspace cleanup, but display and link by logical labels only.

### Verification

- Positive tests: Windows/POSIX APK filename labels and deterministic JADX/Apktool logical descendants.
- Negative tests: UNC, repository/shared/temp prefixes, traversal, unknown absolute paths, and path-bearing exceptions fail closed.
- Regression tests: JSON, HTML, console, and evidence viewers contain logical paths but no physical roots; internal files remain readable; all existing tests pass.
- Reporter-boundary tests: direct raw-log input remains unrendered, and Finding title/description/recommendation/references cannot bypass path privacy while URLs and narrowly approved Android application paths remain intact.
- Manual inspection: review serialized fields, HTML attributes/titles, terminal commands, error paths, and the complete diff.

### Risks and rollback

- Arbitrary secret values and APK-derived sensitive text are not redacted by this boundary.
- Third-party tools may emit unusual path formats that require future classifier extensions; known physical roots remain deterministically replaced.
- Roll back the privacy helper and its boundary integrations; no data or schema migration is required.

### Done criteria

- Default terminal, CLI error, JSON, HTML, and evidence-viewer output contains no absolute APK/workspace/repository/output path.
- Extracted evidence retains safe useful `jadx/...` and `apktool/...` identity; unknown absolute paths use a neutral label with no `..`.
- Internal analysis and tool invocation still receive usable physical paths.
- Existing report keys/types, rule IDs, findings, report destinations, and scanner result semantics remain intact.
- Windows-safe compile/test checks pass; Kali acceptance remains pending; no real APK, dependency, network, or commit is used.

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
