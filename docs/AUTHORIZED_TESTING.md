# Authorized Application Testing

## Required record

Before scanning a non-public application, keep a private authorization record containing:

- Application owner and approving contact.
- Approved APK and SHA-256.
- Static-analysis scope and prohibited activities.
- Test window and retention requirements.
- Approved recipients for the report.

Do not commit this record when it identifies a private application or organization.

## Handling rules

- Store APKs and extracted artifacts outside Git.
- Use aliases such as `Bank-A`, `Bank-B`, and `University-C` in shareable data.
- Do not upload files, hashes, endpoints, evidence, or reports to public scanning services.
- Network-enabled vulnerability updates may download public databases only.
- Redact tokens, keys, credentials, customer data, private endpoints, and internal certificate material from shareable output.
- Do not install or launch the APK during the static-analysis phase.
- Stop when the package, owner, scope, or test mode is uncertain.

## Reporting

Separate:

- Verified artifact facts.
- Automated findings.
- Manual-review observations.
- Limitations and failed analyzers.

Share the minimum evidence required to reproduce the conclusion. Full raw evidence remains in the authorized local environment.
