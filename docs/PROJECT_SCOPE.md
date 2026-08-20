# RAMO Project Scope

## Purpose

RAMO performs authorized static security analysis of Android APK files and produces evidence-backed findings. It is intended to assist a qualified reviewer; it does not prove that an application is secure and it does not replace manual testing.

## Current baseline

- Editing/agent host: Codex on Windows 11.
- Runtime and validation environment: Kali Linux in a VirtualBox virtual machine.
- Repository exchange: a Windows folder mounted into Kali as a VirtualBox shared folder. Private APKs remain in Kali-only storage.
- Input: one APK or a directory containing APK files.
- Interface: command line.
- Analysis: JADX output, optional Apktool output, manifest and network-security parsing, Java/Kotlin/Smali/resource searches, limited Native string inspection, correlation, and HTML/JSON/TXT reporting.
- Test material: public training applications and privately held applications with written authorization.

## Target static-analysis release

- Safe APK ingestion and bounded workspaces.
- Reproducible tool and dependency diagnostics.
- Structured ELF analysis for every Native library and ABI.
- Flutter detection and distinct treatment of `libapp.so`, `libflutter.so`, Flutter assets, first-party libraries, and third-party libraries.
- Evidence-driven rules aligned with current OWASP MASVS, MASWE, and MASTG material.
- Bilingual HTML presentation, with stable English field names in JSON and future SARIF output.
- Regression, accuracy, coverage, and performance measurement.

## Explicitly later

- Dynamic analysis, emulator/device orchestration, Frida, and interception proxies.
- AAB, APKS, XAPK, and iOS packages.
- Web interface or multi-user service.
- Automatic exploitation.
- Guaranteed Dart source recovery from all Flutter AOT versions.

## Success criteria

RAMO succeeds when it reports what it actually inspected, separates confirmed evidence from review signals, fails safely on malformed input, preserves sensitive data locally, and produces reproducible results on the authorized corpus.
