---
name: ramo-release-evaluation
description: Evaluate a RAMO release, analyzer, rule set, report, or regression against public fixtures and an authorized APK corpus. Use for accuracy, false-positive, coverage, performance, privacy, and release-readiness reviews; not for implementing unrelated features.
---

# RAMO Release Evaluation

Read `docs/QUALITY_GATES.md` and `docs/AUTHORIZED_TESTING.md`. Keep private applications outside Git and use aliases in all shareable artifacts.

## Prepare the evaluation

1. Record the RAMO commit, configuration, dependency/tool versions, and rule/catalog version.
2. Define the corpus, authorization status, aliases, known ground truth, expected rules, and expected absences.
3. Include positive controls, negative controls, malformed inputs, Java/Kotlin applications, Native libraries, and Flutter Debug/Release samples when relevant.
4. Keep public and private results separable. Never upload application-derived material.

## Measure

- Per-rule true positives, false positives, false negatives, and unreviewed results when ground truth exists.
- Finding IDs, severity, confidence, status, evidence count, and standards mapping changes.
- Analyzer coverage, partial-scan reasons, tool failures, crashes, duration, and resource use.
- Determinism across repeated scans.
- Redaction and absence of private names, secrets, APKs, extracted files, and raw confidential evidence from shareable output.

## Decide

Compare with the previous baseline. Manually review every new Critical or High result and any broad suppression. A release fails if it loses required evidence, crashes on one malformed artifact, silently reduces coverage, leaks protected data, or changes public schema without migration notes.

Produce a concise release-evaluation record with environment, corpus aliases, metrics, regressions, accepted limitations, failed gates, and a clear ship/no-ship recommendation. Never describe automated static analysis as complete security assurance.
