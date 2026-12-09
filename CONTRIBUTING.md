# Contributing to RAMO

RAMO is a development-stage Android static security analysis research project. Contributions should improve correctness, reproducibility, safety, accessibility or documentation.

Read [README.md](README.md), [AGENTS.md](AGENTS.md), [project scope](docs/PROJECT_SCOPE.md), and [quality gates](docs/QUALITY_GATES.md) before proposing changes.

## Workflow

1. Discuss substantial changes before implementation.
2. Keep each patch focused; explain its purpose, trust boundaries and limitations.
3. Use synthetic or explicitly redistributable fixtures. Never commit private APKs, proprietary application code, keys, tokens, personal or customer data, or raw reports.
4. For behavior changes, provide positive, negative and failure-case tests and record the exact revision, environment, commands and actual results.
5. Review the diff for unrelated changes, resource limits, privacy and evidence integrity.
6. Submit changes for maintainer review. Windows tests do not replace Kali runtime acceptance.

Preserve rule IDs and report contracts unless an explicitly reviewed migration requires otherwise. Do not claim that absent evidence proves a security control is present.

Use [SECURITY.md](SECURITY.md) for vulnerabilities in RAMO itself. RAMO project code is licensed under [Apache-2.0](LICENSE). By submitting a contribution, ensure that you have the right to license it under Apache-2.0; preserve applicable third-party notices and verify redistribution rights before submitting third-party material.
