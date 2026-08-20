---
name: ramo-code-quality
description: Apply RAMO repository quality and security gates when implementing, refactoring, debugging, or reviewing Python code. Use for code changes and code review; use the specialized rule, Native/Flutter, or release skills when those scopes apply.
---

# RAMO Code Quality

Read `AGENTS.md`, `docs/ARCHITECTURE.md`, and `docs/QUALITY_GATES.md` before changing code.

Codex edits on Windows while RAMO executes in Kali. Mark Kali-only commands clearly and treat user-provided Kali output as the runtime evidence; never infer a successful Kali check from a Windows-only edit session.

## Work contract

1. State the requested outcome, affected modules, and observable done criteria.
2. Use `PLANS.md` when the change affects more than three files, changes an analyzer/report schema, or has multiple dependent stages.
3. Separate prerequisite refactoring from behavior changes. Keep the smallest reviewable diff.
4. Preserve current rule IDs, result semantics, and JSON fields unless the task explicitly includes a migration.

## Implementation invariants

- Treat all APK-derived data as untrusted.
- Never install, import, launch, or execute application code.
- Keep subprocess calls shell-free, bounded, and failure-aware.
- Do not add silent `except Exception` paths that erase coverage or failure evidence.
- Bound file size, recursion, extraction, subprocess duration, and evidence counts.
- Keep analyzer output deterministic and path-independent.
- Redact secrets in shareable output.
- Require a reason and license review for every new production dependency.

## Verification

- Add positive and negative tests for changed behavior.
- Exercise malformed and unsupported input when parsing changes.
- Run `python -m compileall -q .` plus the repository's current test and lint commands.
- Inspect `git diff --check`, the complete diff, and generated schema/report changes.
- Do not claim completion when a required check was skipped; name the blocker and the unverified behavior.

In the final handoff, list changed files, commands and results, behavior preserved, new limitations, and remaining risks.
