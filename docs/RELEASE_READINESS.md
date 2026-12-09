# P0-A public-release checklist

The synchronized baseline is 06c1ce21a27992dbd08edd5fd8981d83771ac1f2. It is a private development baseline, not a supported release.

## Evidence

- Windows: 1,576 tests discovered, 1,537 passed, 39 skipped; no failures or errors.
- Kali acceptance of this exact revision: pending.
- Prior local pattern/context review covered 55 commits and 522 unique blobs; no live credential was identified. This is not a guarantee that all sensitive material is absent.

## Required decisions before public visibility

- The maintainer approved Apache-2.0 and confirmed project-code ownership; the LICENSE file is included in this review branch. Complete third-party dependency, notice and redistribution review before public release.
- Resolve personal metadata in historical commits with owner approval.
- Audit every branch, tag, issue, PR, attachment, workflow log and release that would become publicly visible, including legacy branches. A private repository's visibility change is not restricted to its default branch.
- Review and merge the documentation patch; select a default branch without overwriting unrelated history.
- Review and enable CI; inspect actual results. Linux CI is not independent Kali scanner acceptance.
- Complete the exact-revision Kali acceptance required by AGENTS.md and document scope, test results and remaining limitations.
- Set repository description and topics. Enable private vulnerability reporting where supported.
- Confirm sanitized examples and ownership of branding.
- Obtain explicit maintainer approval before switching visibility to Public.

Do not publish a stable release or claim verified adoption until supporting evidence exists. No real APKs or raw reports should be uploaded to CI.
