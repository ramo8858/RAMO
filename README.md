# RAMO

![RAMO — Evidence-Driven Android Security Analysis](assets/brand/readme-hero.png)

**Review & Automated Metrics Optimizer**

**Evidence-driven static security analysis for Android APKs**

[العربية](README.ar.md) · [Release readiness](docs/RELEASE_READINESS.md) · [Brand guidelines](assets/brand/BRAND.md)

RAMO is a Python-based, CLI-first research project designed to help authorized mobile security reviewers inspect Android applications locally, identify potential security weaknesses, and understand the limits of automated analysis. It began as an academic research project and is being prepared for an open-source release.

> **Development preview — P0-A.** The synchronized baseline has passed Windows unit-test validation. Kali runtime and release acceptance for this exact revision remain pending. No production-ready release has yet been declared.

## Capabilities

| Area | Current development capabilities |
| --- | --- |
| APK review | Single-APK and batch review, bounded ingestion and private workspaces |
| Android configuration | Manifest, network security configuration, and available application resources |
| Security rules | 43 production rules with evidence-aware decisions, coverage information and explicit uncertainty |
| Native binaries | Structured ELF metadata, dependencies, symbols, Build ID and conservative hardening observations |
| Flutter | Packaging identification, structural coverage and optional bounded semantic observations for supported Dart AOT profiles |
| Reporting | TXT, HTML and JSON with findings, evidence, coverage, limitations and redaction |

RAMO organizes security review around [OWASP MASVS](https://mas.owasp.org/MASVS/) and related mobile security guidance. It does not certify compliance, establish exploitability automatically, or guarantee complete vulnerability coverage.

## Design principles

- Static analysis only: never install, launch or execute target application code.
- Local-first handling of APKs and reports; no application-derived data should be uploaded to external services.
- Treat archives and extracted artifacts as untrusted inputs.
- Make incomplete analysis and unsupported cases explicit.
- Prefer reproducible evidence and conservative interpretations over unsupported findings.

## Architecture

The high-level pipeline is:

```mermaid
flowchart TD
    A[Authorized APK] --> B[Input validation and private workspace]
    B --> C[Available Android analysis sources]
    B --> D[Native and optional Flutter analysis]
    C --> E[Evidence and coverage assessment]
    D --> E
    E --> F[TXT / HTML / JSON reports]
```

See [project scope](docs/PROJECT_SCOPE.md), [architecture notes](docs/ARCHITECTURE.md), and [quality gates](docs/QUALITY_GATES.md). Some technical documents retain historical design notes; the implementation and revision-specific validation are the authoritative record of current behavior.

## Environment and setup

The supported scanner runtime is Kali Linux. Windows is used for development and unit-test verification, not as a scanner runtime target.

The project uses Python 3, JADX, and optional Apktool for extraction coverage. The optional Flutter semantic mode has a separately documented dependency on Capstone 5.0.6 and a narrow supported Dart 3.6 Android ARM64 product snapshot profile with compressed pointers. Refer to the [Flutter documentation](docs/FLUTTER.md) and [semantic analysis contract](docs/DART_AOT_SEMANTICS.md#sa-6-production-flutter-semantic-analysis) for supported configurations and limitations.

Run commands from the parent directory of the cloned package named `ramo`. To inspect the command-line interface without processing an APK:

```bash
python3 -m ramo --help
```

Use only self-created, synthetic or explicitly authorized test applications in an isolated lab. Read [authorized testing requirements](docs/AUTHORIZED_TESTING.md) before handling application artifacts.

## Verification status

The synchronized P0-A code baseline is commit [06c1ce2](https://github.com/ramo8858/RAMO/commit/06c1ce21a27992dbd08edd5fd8981d83771ac1f2).

| Check | Recorded result |
| --- | --- |
| Windows compilation | Passed |
| Windows full unit-test discovery | 1,576 discovered; 1,537 passed; 39 skipped |
| Windows failures / errors | 0 / 0 |
| Kali acceptance for P0-A | Pending |

These are recorded baseline results, not a live CI badge or evidence of production readiness. The project uses synthetic fixtures for development tests. See [PLANS.md](PLANS.md) for revision-specific engineering records.

## Roadmap

- Improve detection accuracy and explicit source coverage.
- Complete source recovery validation and platform acceptance.
- Continue measuring false positives, false negatives and resource use on authorized fixtures.
- Reconcile technical documentation and establish reproducible continuous integration.
- Complete licensing, privacy review and release approval.

Dynamic analysis, automatic exploitation, universal Dart source recovery, and a web interface are outside the current release scope.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Do not submit private APKs, proprietary application code, credentials or raw scan reports.

## License

RAMO project code is licensed under the [Apache License, Version 2.0](LICENSE), subject to applicable third-party rights and notices. The license does not grant rights to third-party applications or private scan artifacts.

## Acknowledgments

RAMO is an independent project. It references OWASP mobile security guidance and uses established tools such as [JADX](https://github.com/skylot/jadx) and [Apktool](https://apktool.org/). It is not affiliated with or endorsed by those projects.
