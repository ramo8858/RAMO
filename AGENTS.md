# RAMO Repository Guidance

## Project contract

- RAMO is an authorized static-security analyzer for Android APK files.
- Codex edits the repository from the Windows 11 host. Kali Linux running inside VirtualBox is the sole scanner execution and validation environment.
- The repository may be shared from Windows into Kali through a VirtualBox shared folder. Windows is not a RAMO runtime target.
- Label commands that must run in Kali. Do not claim a runtime check passed unless its Kali output is available in the task or a direct authorized Kali command bridge is configured.
- Keep private APKs and raw private reports in Kali-only directories outside the Windows shared folder. Only sanitized artifacts may be copied back when required.
- The current delivery surface is the CLI. A web interface and dynamic analysis are later phases.
- APK is the only accepted application package format in the current scope.
- Treat the current source tree as the baseline. Do not reset it to older embedded Git history or replace it with a rewrite.
- Read `docs/PROJECT_SCOPE.md` and `docs/ARCHITECTURE.md` before changing behavior.
- For work affecting more than three files or adding an analyzer, create or update an execution plan using `PLANS.md` before implementation.

## Security boundaries

- Analyze only APKs the operator owns or is explicitly authorized to test.
- Treat APKs and every extracted artifact as untrusted input.
- Static analysis must never install, launch, import, or execute code from an APK.
- Do not upload APKs, hashes, extracted files, secrets, endpoints, evidence, or reports to third-party services.
- Internet access may download public standards or vulnerability databases; it must not submit application-derived data.
- Keep real APKs, extracted workspaces, and scan reports outside Git.
- Use argument lists for subprocesses; never add `shell=True`. Preserve explicit timeouts and capture failures without losing the rest of the report.
- Validate paths and extraction limits before adding any direct archive extraction.
- Redact secret values in user-facing or shareable output by default.

## Engineering workflow

- Keep changes small and reviewable. Do not combine a broad refactor with a new security feature.
- Preserve existing rule IDs and JSON fields unless a documented schema migration is part of the task.
- Do not silently weaken, suppress, or reclassify an existing finding.
- Add or update tests for every behavior change. If the needed test infrastructure does not exist, establish the smallest suitable harness first.
- A new production dependency requires a concrete need, license review, version rationale, and a documented fallback or failure mode.
- Prefer deterministic parsing and structured evidence over keyword-only matching.
- Never label a generic regex hit as a confirmed vulnerability. Status, severity, and confidence must follow the available evidence.
- Binary evidence must not pretend a string index is a source line. Extend the evidence model when offsets, sections, symbols, or ABI metadata are required.
- Normalize equivalent Native findings across ABIs while retaining the affected ABI list.
- Run `python -m compileall -q .` for every Python change. Once the repository gains a test/lint command, update this file and run those checks as well.
- Codex may prepare Kali commands from Windows, but it must wait for the user's Kali output before treating those checks as evidence.
- Report every command executed, its result, untested areas, and remaining limitations.

## Code review rules

### Correctness and regression

- Flag changed behavior without a positive and negative test.
- Flag parsing that crashes the whole scan when one artifact is malformed.
- Flag unbounded file reads, extraction, recursion, evidence growth, or subprocess execution.
- Flag path handling that assumes the analyst's current directory or a fixed username.

### Finding integrity

- Flag findings whose evidence does not satisfy the rule's documented requirements.
- Flag severity or confidence upgrades that lack an explicit rationale.
- Flag outdated or unsupported MASVS, MASWE, MASTG, or CWE mappings.
- Flag reports that expose full secrets or confidential application identifiers.

### Native and Flutter

- Do not classify `libapp.so` and `libflutter.so` as equivalent ownership.
- Do not exclude either file from all analysis merely to reduce noise.
- Require per-ABI normalization and clear partial-coverage warnings.
- Do not claim Dart source recovery when only ELF metadata or printable strings were inspected.

## Definition of done

A task is complete only when the requested behavior is implemented, relevant checks pass, the diff has been reviewed, documentation matches actual behavior, sensitive data is absent from Git/output, and limitations are stated plainly.
