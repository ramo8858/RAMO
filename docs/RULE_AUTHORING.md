# RAMO Rule Authoring Standard

## Required rule contract

Every rule must define:

| Field | Requirement |
| --- | --- |
| Rule ID | Stable and unique; preserve aliases during migrations |
| Applicability | Framework, source types, SDK/ABI constraints, and exclusions |
| Claim | The narrow security statement the evidence supports |
| Evidence | Required groups, proximity or structural relationship, and minimum count |
| Counter-evidence | Conditions that suppress or lower the result |
| Severity | Impact rationale, not a copied default |
| Confidence | Evidence-quality rationale |
| Status | Confirmed, Potential/Risky, Observed/Enabled, or Informational |
| Remediation | Specific, technically feasible, and scoped to the claim |
| Standards | Verified MASVS, MASWE, MASTG, and CWE identifiers where applicable |
| Tests | Positive, negative, realistic noise, and malformed input when relevant |

## Evidence principles

- Prefer parsed fields, call relationships, logical blocks, symbols, sections, and correlated evidence over isolated words.
- A literal, API name, permission, or library presence alone normally supports an observation, not confirmed exploitability.
- Do not infer data sensitivity solely from variable names when stronger context is available.
- Keep third-party framework code separate from app-owned code, but do not suppress application configuration or bundled artifacts merely because they live under a framework path.
- Deduplicate repeated evidence without erasing distinct files, ABIs, components, or call contexts.
- Binary artifacts need artifact-relative offsets, symbols, sections, or metadata. Do not expose a printable-string ordinal as a source line.

## Test minimum

1. A focused positive fixture that satisfies all evidence groups.
2. A focused negative fixture missing one essential group.
3. A benign or third-party noise case likely to trigger a weak matcher.
4. A regression assertion for severity, confidence, status, evidence count, and standards mapping.

## Standards maintenance

Use current official OWASP MAS sources. A mapping documents relevance; it does not prove compliance. Record deprecation or replacement when an older MASTG identifier remains for backward compatibility.
