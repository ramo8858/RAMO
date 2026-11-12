# RAMO Execution Plan Template

Use this template before changes that affect more than three files, add an analyzer, change the report schema, or alter rule semantics.

## Active plan: Milestone 6B6B - Production Authoritative Native ELF Integration

### Goal

Analyze bounded Native payloads from the validated private APK snapshot before external tools run, and carry the internal ELF, hardening, and Flutter packaging results into the scan context.

### Accepted baseline

- `117edbe` accepts Identity-4. The index and working tree were clean before implementation.
- `scan_apk` captures the snapshot and runs preflight, then runs JADX and optional Apktool. `analyze_layout` builds the context, reconciles the inventory to extracted files for Native strings, and runs existing rules. The legacy 6B6A coordinator has no production caller.

### Design and boundaries

- In `scanner.py`, call the authoritative coordinator immediately after successful preflight. Use the existing private input directory for the materializer's exclusive ordinal-named file.
- In `native/analysis.py` and `native/models.py`, process retained entries in ascending physical Central Directory ordinal. Reuse the accepted materializer, same-descriptor parser, hardening evaluator, Flutter classifier, and policies. Preserve the legacy path-based coordinator and its result model.
- Enforce the 128 MiB individual materialization and parser file ceilings before decoding. Retain the materializer's 1 MiB read request and the parser's 64 MiB read ceiling. Require a full parser allowance to be available before starting an entry, charge actual bytes read, and stop invoking the parser at 8 invocations or when the remaining 256 MiB aggregate allowance cannot fund another full invocation. Skips never invoke the materializer. The validated inventory bounds total retained candidates and declared bytes.
- The materializer owns the descriptor through context exit. Keep its symbolic failures alongside any parser result already produced. Propagate unexpected exceptions. Store only logical/ZIP identities, bounded results, and symbolic reasons.
- Pass internal state through `orchestration.py` into `AnalysisContext`. Derive `native_binary` SourceHealth from authoritative results and inventory completeness. A validated empty inventory is a complete observation. Missing trust inputs are missing coverage. Expected skips, failures, and unsupported ELF subfeatures degrade coverage. Keep extracted output and `native_strings` independent.
- Preserve the preflight collision and path policy, existing tool/rule behavior, CLI, scoring, and report schema. Public structured Native/Flutter output and release evaluation belong to 6B7.

### Verification

- Add synthetic tests for snapshot ordering, ordinal and descriptor identity, valid and failed parses, corrupted ZIP payloads/metadata, cleanup, budget accounting, Flutter, and truthful SourceHealth. Update only superseded scope assertions and affected test call signatures.
- Windows verification completed with exit code 0 for compileall, 1,012 focused tests (28 skipped), and 1,243 tests in full discovery (29 skipped). The tracked and new-file diffs have no whitespace diagnostics. The index is empty.
- Kali acceptance remains pending operator validation. Run `python3 -m compileall -q .` and `PYTHONPATH=/media/sf_RAMO-Work python3 -m unittest discover -s tests` from `/media/sf_RAMO-Work/ramo`.

### Done criteria

- A normal scan analyzes authoritative ELF before any external tool has access to the snapshot. Descriptor cleanup stays with Identity-3.
- Coverage accurately reflects all retained results and skipped inventory. Report serialization contains only the existing public SourceHealth fields.
- The implementation and synthetic regression results are ready for the operator's Kali acceptance and actual diff review.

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
