# RAMO Architecture

## Current pipeline

1. `cli.py` validates arguments and selects single or multi-APK scanning.
2. `scanner.py` creates output paths, hashes the APK, invokes JADX and optionally Apktool, collects results, and writes reports.
3. `core/layout.py` inventories Java, Kotlin, Smali, XML, asset text, and Native library paths.
4. `parsers/` builds structured manifest and network-security models.
5. `orchestration.py` creates an `AnalysisContext` and runs category modules.
6. `rules/` and `search/` find, correlate, filter, and classify evidence.
7. `reporting/` renders HTML and JSON; `output.py` writes console/TXT output.

## Core invariants

The case-distinct resource guard keeps whole-APK tools off the guarded archive. The independent recovery branch sends verified inputs to the same rule dispatcher and finalizer. See the [source and report contract](SECURITY_ANALYSIS_RECOVERY.md).

- A single malformed artifact should reduce coverage, not terminate unrelated analysis.
- Every finding must retain enough evidence to explain why it exists.
- Coverage and tool failures must be visible in reports.
- Scanner inputs are untrusted; analyzed application code is never executed.
- Framework noise reduction must not erase app-owned evidence.
- Equivalent findings across ABIs should be merged without losing ABI provenance.

## Current development status and limitations

The earlier baseline-gap list described an older revision and must not be read as the current implementation. At the P0-A code baseline, RAMO has an automated unit-test suite, bounded APK ingestion, structured Native ELF observations, Flutter packaging and structural coverage, and optional analysis for a narrowly supported Dart AOT profile. TXT, HTML and JSON reports are available.

The private release-preparation revision `25989df30a6689f3d56d1bf3351417e5702f3954` passed the [manual Ubuntu unit-test workflow](https://github.com/ramo8858/RAMO/actions/runs/48364734354). Independent Kali acceptance remains pending. Partial coverage, unsupported configurations and tool failures must remain visible; no universal Dart source recovery, complete vulnerability coverage, compliance certification or stable release is claimed. See the [release readiness checklist](RELEASE_READINESS.md) for the current publication gates.

## Historical design directions and ongoing extension points

The descriptions below record design goals and future refinement areas, not a list of unimplemented features. Current coverage is revision-specific and must be verified against the implementation and quality gates.

### Safe ingestion

Add format/magic validation, archive limits, path-traversal protection, workspace lifecycle controls, and explicit partial-scan reasons before relying on extracted content.

### Native analyzer

Produce structured per-file/per-ABI ELF metadata: architecture, bitness, endianness, Build ID, dynamic dependencies, imports, exports, sections, NX, RELRO, canary, PIE/PIC indicators, RPATH/RUNPATH, TEXTREL, symbol/debug state, and parse errors.

### Flutter analyzer

Detect Flutter packaging, inventory Flutter assets, treat `libapp.so` as application AOT and `libflutter.so` as engine code, fingerprint artifacts when evidence permits, and expose confidence/coverage without promising source recovery.

The production `--flutter` pipeline includes bounded Dart AOT structure reporting. The separate `--flutter-semantic` option implies `--flutter` and adds semantic analysis to the supported Android ARM64 Dart AOT profile. Native analysis reuses the validated APK member descriptor for ELF parsing, Flutter indicators, the structural probe and the semantic pass. Existing Native and Flutter reads take priority. The workspace releases the member before the scan publishes its Flutter reports.

`native/dart_semantic/` separates snapshot prefix and table parsing, object and Function recovery, ARM64 decoding, CFG and value flow, and the semantic detector. Capstone is resolved after the supported structural candidate gate. `reporting/flutter_semantic_report.py` supplies the projected metadata and informational observations for JSON, TXT and escaped HTML. Findings, check results, SourceHealth and risk scoring retain their existing inputs. See the [report contract and acceptance matrix](DART_AOT_SEMANTICS.md#sa-6-production-flutter-semantic-analysis).

### Rule engine

Keep complex correlation in Python while moving stable metadata and simple patterns into a versioned, validated representation only when that improves maintainability. Preserve stable rule IDs and document migrations.

### Reporting and evaluation

Extend the common data model before adding HTML/JSON/SARIF renderers. Evaluate precision, recall where ground truth exists, false positives, failures, duration, resource use, and coverage by analyzer.
