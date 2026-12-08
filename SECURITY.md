# Security policy

## Status and scope

RAMO is a development-stage static Android APK analysis project. No production-ready or security-supported release is currently declared. The current repository snapshot must not be used to process confidential or untrusted applications.

Security issues in RAMO include unsafe archive handling, path traversal, external-tool execution boundaries, resource exhaustion, sensitive-data leakage, and incorrect handling of untrusted inputs.

## Reporting a vulnerability in RAMO

Use GitHub's private vulnerability reporting feature if it is enabled for this repository. If it is unavailable, contact the repository maintainer to arrange a private reporting channel before sending technical details. Do not create public issues containing exploit details, private artifacts, secrets, or customer information.

A useful report includes the affected revision, a concise description, impact, environment, and a minimal synthetic reproduction. Avoid sending real applications or credentials. Do not test against systems without authorization.

The maintainer will review reports as capacity permits. No response-time or remediation SLA is currently promised. Coordinate public disclosure with the maintainer.

## Safe use

- Analyze only applications you own or have explicit authorization to review.
- Use a disposable, isolated lab and trusted dependencies.
- Do not execute or install the target APK as part of RAMO's static review.
- Keep APKs, extracted artifacts, and reports local and outside version control.
- Treat findings as leads for human verification, not automatic confirmation of exploitability or compliance.

This policy covers RAMO itself; vulnerabilities in third-party applications should be reported through their respective owners' authorized disclosure processes.
