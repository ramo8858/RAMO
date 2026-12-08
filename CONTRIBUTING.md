# Contributing to RAMO

RAMO is a developing Android static security analysis research project. Contributions should improve accuracy, reproducibility, safety, or documentation.

## Before contributing

- Review [README.md](README.md) and [ROADMAP.md](ROADMAP.md).
- Discuss substantial changes with the maintainer before implementation.
- Use only synthetic, self-created, or explicitly redistributable test fixtures.
- Do not commit APKs from employers, clients, banking apps, credentials, signing keys, private reports, extracted code, or machine-specific paths.
- Respect the licenses of dependencies and third-party code. An explicit repository license is still pending.

## Development workflow

1. Create a focused branch for one change.
2. Document the intended behavior, security boundary, and limitations.
3. Add tests for normal input, malformed input, and relevant failure cases.
4. Run the available focused and regression tests in an isolated environment; report actual results and the tested revision.
5. Review the diff for unrelated changes, sensitive data, unsafe file access, and resource use.
6. Submit a pull request describing the change, evidence, limitations, and remaining work.

Prefer small, reviewable patches. Do not treat absent evidence as proof that a security control is present. Avoid introducing network access or execution of analyzed application code.

## Reporting issues

Include the RAMO revision, environment and tool versions, a minimal reproducible description, expected and actual behavior, and a sanitized or synthetic reproduction. Do not disclose exploitable defects in RAMO publicly; follow [SECURITY.md](SECURITY.md).

## Review expectations

Changes affecting archive parsing, filesystem boundaries, external processes, evidence handling, or security verdicts require explicit maintainer review. Do not claim passing tests that were not run. A successful scan is not a guarantee of security.
