---
name: ramo-rule-authoring
description: Design, implement, map, tune, or review RAMO security rules and finding decisions. Use for rule metadata, detectors, correlation, severity, confidence, standards mappings, false positives, and rule tests; not for analyzer infrastructure alone.
---

# RAMO Rule Authoring

Read `docs/RULE_AUTHORING.md` and the applicable code in `rules/`, `search/`, `core/context.py`, `core/decision.py`, `models.py`, and `constants.py`.

## Rule workflow

1. Write the rule contract before code: applicability, narrow claim, required evidence, counter-evidence, status, severity, confidence, remediation, and standards.
2. Decide whether the rule needs parsed data, logical-block correlation, source search, binary metadata, or a combination. Do not default to a global regex.
3. Preserve a stable rule ID. When semantics materially change, document compatibility or introduce a versioned successor rather than silently reusing the ID.
4. Implement evidence collection separately from the final decision when that improves testability.
5. Add positive, negative, realistic-noise, and mapping assertions before declaring the rule complete.

## Finding integrity

- One generic keyword, API name, permission, URL, or library name is normally an observation, not a confirmed vulnerability.
- Confidence reflects evidence quality; severity reflects plausible impact. Do not use one as a substitute for the other.
- Keep app-owned evidence distinct from framework or third-party noise.
- Do not fabricate source lines for binary data.
- Redact secret values while retaining enough masked evidence to explain the finding.
- Verify current OWASP identifiers from official sources and record deprecated mappings retained for compatibility.

Review the resulting finding in console, JSON, and HTML paths when the data model changes. Report expected false positives, unsupported variants, and the exact tests executed.
