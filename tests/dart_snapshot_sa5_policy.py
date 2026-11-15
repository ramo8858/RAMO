"""Versioned, private contract for the SA-5 detector trial."""

RULE_ID = "SA5-DART-PRNG-001"
LIBRARY = "dart:math"
CLASS = "_Random"
METHOD = "nextInt"
OBSERVATION = "evidence-supported-observation"
REVIEW = "review-required-candidate"
INSUFFICIENT = "insufficient-evidence"
UNSUPPORTED = "unsupported-analysis"
OBSERVATION_LIMIT = 1024
LEDGER_BYTES = 64 << 20
POLICY = "metadata-priority-with-spread-v1"
RULE = {
    "id": RULE_ID,
    "category": "cryptographic-randomness",
    "severity": "informational",
    "related_taxonomy": {"masvs": "MASVS-CRYPTO-1", "maswe": "MASWE-0012",
                         "mastg": "MASTG-TEST-0204", "cwe": "CWE-338"},
    "limitations": ["candidate-runtime-profile", "sampled-normal-flow-only", "sdk-metadata-not-authenticated",
                    "arguments-seed-and-result-use-unproven", "no-security-consumer-proven"],
    "guidance": ("Trace the generated value to its consumer. Use Random.secure() for security-sensitive "
                 "randomness when appropriate to the consumer's protocol and requirements."),
}
