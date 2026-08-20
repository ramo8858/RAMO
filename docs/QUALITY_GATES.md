# RAMO Quality Gates

## Gate 0: Baseline control

Before feature development:

- Establish a reproducible Kali environment and record tool versions.
- Add automated tests around current parsers, search helpers, decisions, orchestration, and serialization.
- Capture a baseline report for a public training APK.
- Record current warnings, tool failures, duration, coverage, and finding IDs.

## Gate 1: Code change

Every behavior change must satisfy:

- A narrow implementation plan when the change spans multiple modules.
- Positive and negative tests at the lowest useful layer.
- No new unbounded input processing.
- No `shell=True` or APK code execution.
- Graceful handling of malformed or unsupported artifacts.
- `python -m compileall -q .` and the repository test/lint commands once defined.
- A reviewed diff with unrelated changes removed.

## Gate 2: Rule change

A rule cannot ship until it has:

- Stable ID and stated applicability.
- Evidence requirements and counter-evidence conditions.
- Severity, confidence, and status rationale.
- Positive, negative, and realistic-noise fixtures.
- False-positive analysis.
- Current, verified standards references where applicable.
- Redacted evidence behavior for secrets.

## Gate 3: Analyzer change

A parser or analyzer must demonstrate:

- Valid, malformed, truncated, and unsupported inputs.
- Deterministic output.
- Bounded time, memory, evidence, and file reads.
- Partial-coverage reporting instead of silent omission.
- Backward-compatible serialization or an explicit schema migration.

## Gate 4: Release candidate

- Run the public baseline corpus and authorized private corpus using aliases.
- Compare finding IDs, severities, confidence, coverage, duration, and failures with the previous baseline.
- Review every new Critical or High result manually.
- Record false positives and false negatives against known ground truth.
- Confirm that APKs, extracted files, confidential identifiers, and unredacted secrets are absent from Git and shareable artifacts.
- Publish limitations and unsupported cases with the release evidence.

## Finding language

- **Confirmed:** the rule's strong evidence requirements are satisfied; this does not automatically prove exploitability.
- **Potential/Risky:** relevant behavior is present but context or reachability is incomplete.
- **Observed/Enabled:** a feature or configuration exists and requires review.
- **Informational:** inventory, protection, or coverage information without a direct vulnerability claim.
