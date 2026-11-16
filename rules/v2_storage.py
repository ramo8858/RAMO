"""
MASVS V2 - Data Storage and Privacy rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.core.context import AnalysisContext, evidence_note
from ramo.core.credential_patterns import has_strong_credential
from ramo.search.text import compile_any_regex, search_text_files
from ramo.rules.detectors_crypto import find_hardcoded_secret_hits
from ramo.rules.detectors_storage import (
    find_sensitive_logging_hits,
    find_sensitive_clipboard_hits,
    find_plaintext_shared_prefs_hits,
    find_external_storage_sensitive_hits,
)


def run_v2_storage_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V2")
    refs = MASVS_REFS["V2"]

    world_mode_patterns = compile_any_regex([
        r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b",
        r"Context\.MODE_WORLD_(?:READABLE|WRITEABLE)",
    ], ignore_case=True)
    world_mode_hits = search_text_files(ctx.code_app_files, regexes=world_mode_patterns, max_total=80)
    if world_mode_hits:
        ctx.add_finding(
            rule_id="V2-WORLD-READABLE-WRITABLE",
            category="V2",
            title="Legacy world-readable/world-writable file mode detected",
            description="Legacy file modes that expose data to other apps or users were found in developer-controlled code.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Remove MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE usage and keep sensitive files in app-private storage only.",
            references=refs + ["CWE-732"],
            evidences=world_mode_hits,
            tags=["storage", "file-permissions"],
        )

    plaintext_pref_hits = find_plaintext_shared_prefs_hits(ctx.code_app_files)
    if plaintext_pref_hits:
        ctx.add_finding(
            rule_id="V2-PLAINTEXT-SHARED-PREFS-SENSITIVE",
            category="V2",
            title="Sensitive data may be written to plaintext SharedPreferences",
            description="A SharedPreferences write operation and sensitive identifiers were found in the same logical block without local evidence of encrypted preference usage.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Move secrets and session material to stronger storage such as Android Keystore-backed mechanisms or EncryptedSharedPreferences.",
            references=refs,
            evidences=plaintext_pref_hits,
            tags=["storage", "shared-preferences", "secret", "review-required"],
        )

    external_storage_hits = find_external_storage_sensitive_hits(ctx.code_app_files)
    if external_storage_hits:
        ctx.add_finding(
            rule_id="V2-EXTERNAL-STORAGE-SENSITIVE",
            category="V2",
            title="Sensitive data may reach external/shared storage",
            description="External storage access and sensitive write operations were found in the same logical block in developer-controlled code.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Keep sensitive records in app-private storage and encrypt any data that must leave the sandbox.",
            references=refs,
            evidences=external_storage_hits,
            tags=["storage", "external-storage", "privacy", "review-required"],
        )

    logging_hits = find_sensitive_logging_hits(ctx.code_app_files)
    if logging_hits:
        # find_sensitive_logging_hits already requires both a log sink and a
        # sensitive identifier in the same call argument list; declare them as
        # two groups so the decision layer treats them as correlated evidence.
        ctx.add_finding(
            rule_id="V2-SENSITIVE-LOGGING",
            category="V2",
            title="Potential sensitive information written to logs",
            description="A logging sink appears to receive secret/session-like data directly in developer-owned code.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Remove or redact sensitive values from logs, especially in production builds.",
            references=refs + ["CWE-532"],
            evidences=logging_hits,
            tags=["logging", "privacy", "secret", "review-required"],
            evidences_by_group={"log_sink": logging_hits, "sensitive_identifier": logging_hits},
        )

    clipboard_hits = find_sensitive_clipboard_hits(ctx.code_app_files)
    if clipboard_hits:
        ctx.add_finding(
            rule_id="V2-CLIPBOARD-SENSITIVE",
            category="V2",
            title="Sensitive value may be copied to the clipboard",
            description="Clipboard APIs and sensitive identifiers were found in the same logical block in developer code.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Avoid placing secrets on the clipboard or clear clipboard contents immediately after use.",
            references=refs + ["CWE-200"],
            evidences=clipboard_hits,
            tags=["clipboard", "privacy", "secret", "review-required"],
        )

    manifest_path = ctx.report.manifest.path or ctx.layout.manifest_path or "AndroidManifest.xml"
    if ctx.report.manifest.allow_backup is True:
        allow_backup_evidences = search_text_files(
            [manifest_path],
            regexes=compile_any_regex([
                r"""\bandroid:allowBackup\s*=\s*["']true["']"""
            ], ignore_case=True),
            max_per_file=3,
            max_total=3,
            capture_mode="match",
        )

        ctx.add_finding(
            rule_id="V2-ALLOW-BACKUP",
            category="V2",
            title="android:allowBackup is enabled",
            description="The manifest explicitly enables Android backup behavior for the application.",
            severity="Medium",
            confidence="High",
            status="Enabled",
            recommendation="Disable allowBackup for production unless backup exposure is intentionally accepted and documented.",
            references=refs + ["CWE-921"],
            evidences=allow_backup_evidences or [
                evidence_note(manifest_path, 'android:allowBackup="true"', source_type="xml")
            ],
            tags=["manifest", "backup", "misconfiguration"],
        )

    hardcoded_secret_hits = find_hardcoded_secret_hits(
        ctx.all_text_app_files, ctx.native_app_files, package=ctx.report.manifest.package,
    )
    if hardcoded_secret_hits:
        # Separate strong-pattern hits from generic-assignment hits so the profile
        # can elevate to Confirmed only on strong evidence.
        secret_value_hits = []
        sensitive_id_hits = []
        for evidence in hardcoded_secret_hits:
            group = secret_value_hits if has_strong_credential(evidence.snippet or "") else sensitive_id_hits
            group.append(evidence)
        groups = {
            "secret_value": secret_value_hits or hardcoded_secret_hits,
            "sensitive_identifier": sensitive_id_hits,
        }
        ctx.add_finding(
            rule_id="V2-HARDCODED-SECRETS",
            category="V2",
            title="Potential hard-coded secrets detected",
            description="Developer-controlled artifacts contain credential-shaped values, markers, or API key fields of unverified usage. Credential validity, privileges, and external use require separate verification.",
            severity="High",
            confidence="High",
            status="Risky",
            recommendation="Remove secrets from the shipped client and deliver them securely at runtime or keep them server-side.",
            references=refs,
            evidences=hardcoded_secret_hits,
            tags=["secret", "hardcoded", "storage"],
            evidences_by_group=groups,
        )
