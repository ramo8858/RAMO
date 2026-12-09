# Security policy

## Development status

RAMO is not yet a production-ready or security-supported release. The P0-A baseline has recorded Windows unit-test results; Kali acceptance for that revision remains pending. No support or remediation SLA is promised.

## Reporting vulnerabilities in RAMO

Use GitHub private vulnerability reporting if enabled. Otherwise, contact the repository maintainer to arrange a private disclosure channel before submitting technical details. Do not disclose sensitive information or exploitable defects through public issues.

Include the affected revision, environment, impact, expected and observed behavior, and a minimal synthetic reproduction where appropriate. Never attach real APKs, private evidence, secrets or customer data. Coordinate any public disclosure with the maintainer.

## Responsible use and data handling

- Review only applications you own or are explicitly authorized to analyze.
- Keep target applications and generated artifacts in isolated, authorized local storage.
- Treat APKs and extracted data as untrusted; never execute target application code through the static analyzer.
- Do not upload application-derived data to third-party services.
- Treat automated findings as evidence for qualified review, not proof of exploitability, compliance or complete coverage.

See [authorized testing requirements](docs/AUTHORIZED_TESTING.md) and [quality gates](docs/QUALITY_GATES.md).

This policy covers RAMO itself. Report third-party application vulnerabilities through their owners' authorized channels.
