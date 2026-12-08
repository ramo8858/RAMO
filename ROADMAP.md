# RAMO development roadmap

This document distinguishes the current GitHub snapshot from planned and in-progress work. Items below are engineering goals, not promises of completed functionality or release dates.

## Current repository snapshot

- Python CLI for local static APK review on Linux.
- JADX and optional Apktool extraction workflow.
- Manifest and network security configuration analysis.
- OWASP MASVS-oriented rule groups.
- Evidence-oriented text, HTML and JSON reporting.

## Milestone 1 — Safe analysis foundation

Integrate and validate the newer development work for:

- Bounded APK archive preflight and rejection of unsafe archive entries.
- Per-scan workspace isolation, output redaction and path privacy.
- External-tool resource and runtime containment.
- Conservative, evidence-aware rule decisions and explicit incomplete coverage.

## Milestone 2 — Native and Flutter analysis

Integrate the structured native library inventory and bounded ELF analysis work, including dynamic metadata, symbols, GNU Build ID, hardening observations and Flutter packaging identification.

Before marking native analysis complete, validate the identity of analyzed extracted bytes against the authoritative archive entry and enforce aggregate analysis budgets. Keep missing or ambiguous evidence explicit.

## Milestone 3 — Reporting and evaluation

- Integrate native and Flutter results into the reporting pipeline.
- Evaluate accuracy and incomplete-analysis behavior on authorized synthetic and redistributable fixtures.
- Document reproducible test procedures, limitations and expected results.
- Prepare installation documentation and a reviewed initial release.

## Milestone 4 — Open-source release readiness

- Select an OSI-approved license after verifying copyright and dependency obligations.
- Synchronize the reviewed local development history and validate the exact release revision.
- Audit all files and history for private data, APKs, credentials and internal artifacts.
- Add continuous integration for reproducible tests once the test suite is synchronized.
- Publish contribution guidance and enable a private vulnerability reporting channel.

Dynamic analysis, automatic exploitation and production certification are outside the current scope.
