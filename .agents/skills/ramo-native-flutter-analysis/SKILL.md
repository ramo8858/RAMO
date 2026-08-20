---
name: ramo-native-flutter-analysis
description: Design, implement, test, or review RAMO analysis of ELF libraries, ABIs, Native code, Flutter packaging, libapp.so, libflutter.so, AOT artifacts, or flutter_assets. Use for static analyzer work only, not dynamic instrumentation.
---

# RAMO Native and Flutter Analysis

Read `docs/ARCHITECTURE.md`, `docs/QUALITY_GATES.md`, and the existing Native filtering/search paths before changing behavior.

## Ownership model

- Treat `libapp.so` as application AOT code whose evidence may belong to the developer.
- Treat `libflutter.so` primarily as Flutter engine code. Analyze its protections and fingerprintable metadata without attributing all engine strings to the app.
- Classify other libraries as first-party, framework/plugin, third-party, or unknown only when evidence supports the label.
- Do not remove `libapp.so` and `libflutter.so` from an exclusion list without adding role-aware analysis and noise controls.

## Analyzer invariants

- Parse each ELF artifact independently and retain path, ABI, architecture, hash, size, role, parser status, and coverage.
- Normalize equivalent results across ABIs while retaining the affected ABIs and material differences.
- Prefer structured ELF fields, dynamic tags, symbols, sections, dependencies, and offsets over printable strings.
- Represent malformed, unsupported, oversized, and timed-out artifacts as explicit partial coverage.
- Never execute an ELF, load it as a Python/native module, or run APK code.
- Keep tool invocation shell-free and bounded.
- Do not promise Dart source recovery. State the exact AOT metadata, strings, symbols, snapshots, or assets inspected.

## Verification

Use controlled fixtures for multiple ABIs, valid and malformed ELF files, hardening on/off cases, Flutter Debug/Release packaging, duplicate ABI artifacts, and engine/app ownership noise. Test the structured model before rule conclusions. Review JSON/HTML serialization and secret redaction when evidence is exposed.

End with coverage, limitations by Flutter/ELF version, tests, performance observations, and any dependency/license implications.
