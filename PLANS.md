# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: DEX-1 authoritative inventory and materialization

### Baseline and scope

- Accepted baseline `93225dd` had a clean worktree and index. `core.dex_materialization.materialize_apk_dex` is a context-managed internal API for a private snapshot from `capture_apk_snapshot`. The CLI and production scanner do not call it. Native and Flutter analysis, SourceHealth, rule evaluation, report schemas and the case-distinct resource scan path retain their existing behavior.
- The API reuses full ZIP preflight on the same opened APK descriptor as materialization. The physical Central Directory walk retains the zero-based ordinal, exact name, Central Directory and local offsets, ZIP flags, method, resolved sizes and CRC. The local-header pass reconciles those values with the ordinal's ZIP metadata and derives the compressed span. Results are available only after collision and nonoverlap checks and a final snapshot metadata comparison.
- Canonical inputs are exact root-level `classes.dex` and `classesN.dex` with ASCII decimal `N >= 2` and no leading zero. Order is numeric. Archive-level duplicates and collisions follow full preflight. A standalone alias, directory masquerading as a canonical DEX, or excess canonical count rejects the DEX batch. Other normalized `.dex` suffixes count as noncanonical skips without retaining their names. Numbering gaps are flagged, and the remaining canonical members can be individually inspected.

### Budgets, validation, and limitations

- The ceilings are 32 canonical records, 128 MiB per entry and 256 MiB aggregate, applied separately to compressed input and uncompressed output. The per-entry ceiling matches Native materialization, the aggregate matches the Native ELF read budget, and the count is one quarter of Native inventory retention. Reserve declared sizes before each attempt, including attempts that fail. The same output ceiling bounds the separate DEX verification read. DEX-only Central Directory decoding is capped at 32 MiB and the existing APK size, ZIP count, expansion and aggregate limits still apply. Payload reads and decoded chunks are at most 64 KiB.
- Stored and raw DEFLATE payloads are bounded by the Central Directory span. DEX-1 checks local ZIP64 sizes, exact DEFLATE termination, exact output length and CRC. ZIP data descriptors are outside the compressed span and supply neither bounds nor checksums to DEX-1. The private temporary workspace owns the ordinal-derived files, which are created exclusively. The API exposes successful payloads by the read-only descriptor used for verification, closes them and removes outputs on context exit.
- Verify little-endian standalone DEX 035 and 037–040 using the AOSP header layout, declared length, header section and map-list extents, SHA-1 and Adler-32. Version 041, other unsupported versions and reverse-endian input produce explicit skips. The API checks header-level integrity and does not validate map items, class definitions, instruction streams, cross-DEX descriptors or APK authenticity. The caller owns the private immutable snapshot, and the workspace relies on OS isolation from other users.

### Verification and next milestones

- Windows 11 / Python 3.14.6: `python -m compileall -q .` exited 0. DEX inventory ran 12 tests, DEX materialization ran 24 (one skipped), ingestion and snapshot/Identity-2/3/4 ran 307 (11 skipped), Native/ELF/Flutter ran 581, and resource compatibility, SourceHealth, privacy, workspace and containment ran 117 (17 skipped). All exited 0. `python -B -m unittest discover -s tests` ran 1,305 tests (30 skipped), exit 0. Windows could not create real symlinks for the new destination test. The simulated reparse-point rejection passed.
- Kali independent acceptance completed on 2026-11-12: compileall exit 0; DEX-1 tests 36/36 passed; security regression 241/241 passed; full regression 1,305 tests (one skipped), exit 0. The authorized real APK test materialized one canonical classes.dex (physical ordinal 13, DEX version 037, 5,121,472 bytes) and matched the independently measured SHA-256, exit 0. The actual implementation diff was reviewed before staging.
- DEX-2 is isolated JADX plus evidence for consumed inputs and output coverage. DEX-3 is dedicated Smali input and coverage. DEX-4 is bounded binary Manifest and resource recovery. Public release readiness is outside DEX-1.

## Accepted plan: APK Case-Sensitive Resource Path Compatibility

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
