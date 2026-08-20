# RAMO Development Roadmap

## Delivery order

### 1. Engineering baseline

- Packaging and dependency definition.
- Automated unit and integration tests.
- Reproducible Kali tool diagnostics.
- Baseline report and regression snapshot.
- Safe workspace and input limits.

### 2. Native ELF analysis

- Structured ELF model and parser errors.
- ABI-aware inventory and deduplication.
- Binary hardening, dependencies, symbols, and suspicious imports.
- Evidence-model extension for offsets and binary metadata.

### 3. Flutter analysis

- Reliable Flutter detection.
- Separate `libapp.so`, `libflutter.so`, app-owned Native libraries, and third-party libraries.
- Flutter assets and configuration inventory.
- Controlled Debug and Release fixtures.
- Explicit AOT coverage and limitations.

### 4. Rule modernization

- Audit existing findings before adding breadth.
- Current MASVS/MASWE/MASTG/CWE mappings.
- Strong correlation, counter-evidence, redaction, and confidence rules.
- Structured V8/resilience findings where the evidence supports them.

### 5. Reporting and evaluation

- Coverage matrix and partial-scan reasons.
- Bilingual HTML presentation.
- Stable JSON schema and SARIF.
- Authorized corpus evaluation, false-positive tracking, performance, and release evidence.

## Later phases

- Dependency/SBOM and version-aware CVE correlation.
- Deep Dart AOT recovery when supported by version-specific tooling.
- Dynamic analysis in a separately authorized and isolated workflow.
- Web interface after the CLI and report schema stabilize.
