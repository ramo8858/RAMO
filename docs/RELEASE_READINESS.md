# RAMO development-preview publication checklist

## Reviewed baseline

- P0-A code baseline: `06c1ce21a27992dbd08edd5fd8981d83771ac1f2`.
- Reviewed private release-preparation revision: `25989df30a6689f3d56d1bf3351417e5702f3954`.
- PR #4 integrated documentation, Apache-2.0, community files and the brand package.
- The default branch is `sync/latest-local`; repository description and topics are configured.
- Windows baseline: 1,576 tests discovered, 1,537 passed and 39 skipped, no failures or errors.
- [Ubuntu CI run #1](https://github.com/ramo8858/RAMO/actions/runs/48364734354): successful compilation and unit-test step at the reviewed private revision. The maintainer's audit records 1,576 tests run and five skipped. Independent Kali acceptance is NOT RUN.

## Publication gates

- [x] Owner approved retaining the identified historical author metadata; no history rewrite is requested.
- [ ] Recheck all refs and GitHub-visible surfaces after the final changes.
- [x] Maintainer confirmed publication rights for the supplied brand assets and approved the referential-use policy in [BRAND.md](../assets/brand/BRAND.md). Relevant upstream font notices are included.
- [ ] Confirm final third-party notices and redistribution review against the candidate; the maintainer declaration is not independent legal verification.
- [ ] Complete independent Kali acceptance for the publication candidate, documenting exact revision, environment, test totals, failures, skips and limitations.
- [ ] Recheck final changes, sanitized examples, legacy branches, PRs, issues, workflow logs and other public-facing material.
- [ ] Verify applicable repository safeguards and private vulnerability reporting through owner-accessible settings.
- [ ] Obtain separate explicit maintainer approval before changing visibility to Public.

## Scope and limitations

The maintainer approved Apache-2.0 for the project code. Third-party rights remain subject to their applicable terms; the separate brand-use policy is documented in BRAND.md.

The maintainer's read-only audit of the reviewed private revision reported 100 reachable commits and 962 objects (570 blobs), with no live credential or private APK identified. The audit used pattern and contextual checks, not a dedicated secret-scanning executable; inaccessible GitHub surfaces remain a limitation. A negative result is not a guarantee of confidentiality.

The initial publication is a development preview, not a stable v1.0.0 release. No real APKs or raw reports belong in CI. No publication is authorized by this checklist.
