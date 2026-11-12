# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: APK Case-Sensitive Resource Path Compatibility

### Baseline and failure path

- 6B6B and 6B7 are accepted at `e0b3f52`. The starting working tree and index are clean.
- `scan_apk` captures `input/source.apk` and calls `preflight_apk`. The physical Central Directory walker establishes Native identity. The later ZipInfo pass used one normalized casefolded key for every destination, rejecting ASCII case-distinct resources with `duplicate-entry-destination`.

### Design and boundaries

- In `core/ingestion.py`, distinguish exact and case-sensitive logical duplicates, separator and dot aliases, NFC and Unicode fold aliases, ASCII case-only paths, and file/directory conflicts. Keep the existing duplicate reason code. Reject conflicts where a file is a prefix of another path, including under the folded key.
- Allow a folded collision only between distinct regular files with canonical portable ASCII names under exact `res/`, with identical case-sensitive parent paths and differing basenames. Exclude Native names (including case variants of `.so`), directories, reserved device names, and unsafe components. Reject all other collision groups. Carry only an internal boolean after all metadata validation succeeds.
- Trust boundary: original APK → private snapshot → full ZIP validation → bounded authoritative Native analysis. For accepted case collisions, block both JADX and Apktool before invocation on every destination. Filesystem case sensitivity alone cannot prove that the tools preserve output identity through resource transformations. The reduced path never materializes resource paths.
- `scanner.py` sends the reduced scan to `orchestration.py`. Preserve Native coverage, mark extraction-dependent sources missing, and record `resource-case-extraction-unverified` with skipped tool runs and a partial scan. Keep extraction-dependent rules unevaluated. Normal scans retain their original tool, rule and report flow.
- Preserve snapshot ownership, physical ordinals, Native reconciliation boundaries, ZIP64 and header checks, accepted budgets, runtime containment, path privacy, the report schema, and CLI semantics.

### Verification and release status

- Windows 11 / Python 3.14.6: compileall exited 0, 439 focused tests (21 skipped) exited 0, and full discovery of 1,269 tests (29 skipped) exited 0. The 15 new tests use synthetic APKs for two- and three-way ASCII collisions, physical payload selection, Native ELF and empty inventory, alias rejection, Native collisions, special files, prefix conflicts, malformed metadata, ZIP64 and inventory limits. The scanner tests simulate overwriting output maps and verify partial HTML/JSON/TXT coverage.
- The compatibility path skips extraction even on a case-sensitive destination. It does not inspect resource payloads, binary Manifest, Java or Smali, and produces no extraction-dependent check outcomes. CLI tool discovery still requires JADX on PATH. `native_binary` can be complete for its own scope while the overall scan is partial.
- On Kali, from `/media/sf_RAMO-Work/ramo` with `PYTHONPATH=/media/sf_RAMO-Work`, run `python3 -m compileall -q .`, `python3 -B -m unittest -v ramo.tests.test_case_sensitive_resources`, and `python3 -B -m unittest discover -s tests`. Kali acceptance completed on 2026-11-12: compileall exit 0; 218 focused tests passed; 1,269 full tests passed (one skipped), exit 0. The local app-test7008-lab.apk scan exited 0 with partial_scan=True, 3/3 Native ELF libraries parsed, Flutter packaging detected, and HTML/JSON/TXT reports generated outside the shared workspace. The actual implementation diff was independently reviewed before staging.
- Public release readiness remains tracked in private issue #2 after acceptance.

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
