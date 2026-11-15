"""Stable semantic detector and metadata-only report fields."""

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
FUNCTION_COUNTS = ("eligible_functions", "selected_functions", "analyzed_functions",
                   "partially_analyzed_functions", "unexamined_functions")
GRAPH_COUNTS = ("eligible_ranges", "ranges", "sampled_ranges", "partial_ranges", "executable_bytes", "instructions",
                "decoded", "unsupported_ir", "blocks", "reachable_blocks", "cfg_edges", "calls", "xrefs",
                "value_flow_steps")
CALL_TARGETS = ("resolved-entry", "shared-entry", "ambiguous-entry", "runtime-stub", "unmapped-executable",
                "outside-snapshot-text", "invalid-target", "unresolved-indirect")
DISPOSITIONS = (OBSERVATION, REVIEW, INSUFFICIENT, UNSUPPORTED)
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
