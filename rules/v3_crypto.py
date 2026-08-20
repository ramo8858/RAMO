"""
MASVS V3 - Cryptography rules.
"""

from __future__ import annotations

from ramo.constants import MASVS_REFS
from ramo.core.context import AnalysisContext
from ramo.search.text import compile_any_regex, search_text_files
from ramo.rules.detectors_crypto import find_noncrypto_random_sensitive_hits


def run_v3_crypto_rules(ctx: AnalysisContext) -> None:
    ctx.emit_category("V3")
    refs = MASVS_REFS["V3"]

    weak_hash_patterns = compile_any_regex([
        r"MessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-1|SHA1)[\"']\s*\)",
        r"Mac\.getInstance\s*\(\s*[\"']HmacMD5[\"']\s*\)",
        r"Ljava/security/MessageDigest;->getInstance.*(?:MD5|SHA-1|SHA1)",
    ], ignore_case=True)
    weak_hash_hits = search_text_files(ctx.code_app_files, regexes=weak_hash_patterns, max_total=120)
    if weak_hash_hits:
        ctx.add_finding(
            rule_id="V3-WEAK-HASH",
            category="V3",
            title="Weak hash or MAC primitive detected",
            description="Developer-controlled code explicitly requests MD5, SHA-1, or HmacMD5.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Replace weak digests/MACs with stronger primitives such as SHA-256+ or modern keyed constructions.",
            references=refs,
            evidences=weak_hash_hits,
            tags=["crypto", "weak-hash"],
        )

    weak_cipher_patterns = compile_any_regex([
        r"Cipher\.getInstance\s*\(\s*[\"'](?:AES(?:/ECB(?:/PKCS5Padding)?)?|DES(?:ede)?(?:/[^\"']+)?)",
        r"Cipher\.getInstance\s*\(\s*[\"'](?:RC2|RC4|ARCFOUR|Blowfish|RSA/ECB/PKCS1Padding)[^\"']*[\"']\s*\)",
        r"Ljavax/crypto/Cipher;->getInstance.*(?:AES/ECB|DES|RC4|ARCFOUR|RSA/ECB/PKCS1Padding)",
    ], ignore_case=True)
    weak_cipher_hits = search_text_files(ctx.code_app_files, regexes=weak_cipher_patterns, max_total=120)
    if weak_cipher_hits:
        ctx.add_finding(
            rule_id="V3-WEAK-CIPHER",
            category="V3",
            title="Weak or legacy cipher mode/configuration detected",
            description="Developer code explicitly requests ECB, DES/3DES, RC4/ARCFOUR, Blowfish, or PKCS#1 v1.5 style RSA configuration.",
            severity="High",
            confidence="High",
            status="Confirmed",
            recommendation="Move to modern authenticated encryption modes such as AES-GCM and review RSA usage for modern padding requirements.",
            references=refs,
            evidences=weak_cipher_hits,
            tags=["crypto", "weak-cipher"],
        )

    static_iv_patterns = compile_any_regex([
        r"new\s+(?:IvParameterSpec|GCMParameterSpec)\s*\(\s*new\s+byte\s*\[\]\s*\{",
        r"new\s+(?:IvParameterSpec|GCMParameterSpec)\s*\(\s*[\"'][^\"']{4,}[\"']\.getBytes\s*\(",
        r"(?:IvParameterSpec|GCMParameterSpec)\s*\(\s*[^\n]*Base64\.(?:decode|getDecoder\(\)\.decode)\(\s*[\"'][A-Za-z0-9+/=]{8,}[\"']",
    ], ignore_case=True)
    static_iv_hits = search_text_files(ctx.jvm_app_files, regexes=static_iv_patterns, max_total=80)
    if static_iv_hits:
        ctx.add_finding(
            rule_id="V3-STATIC-IV-NONCE",
            category="V3",
            title="Static IV/nonce material detected",
            description="Literal IV or nonce material appears to be embedded directly in source code.",
            severity="High",
            confidence="Medium",
            status="Risky",
            recommendation="Generate IVs/nonces per operation according to the selected cipher mode requirements.",
            references=refs,
            evidences=static_iv_hits,
            tags=["crypto", "iv", "nonce"],
        )

    hardcoded_key_patterns = compile_any_regex([
        r"new\s+SecretKeySpec\s*\(\s*new\s+byte\s*\[\]\s*\{",
        r"new\s+SecretKeySpec\s*\(\s*[\"'][^\"']{8,}[\"']\.getBytes\s*\(",
        r"new\s+PBEKeySpec\s*\(\s*[\"'][^\"']{8,}[\"']\.toCharArray\s*\(",
        r"SecretKeySpec\s*\(\s*Base64\.(?:decode|getDecoder\(\)\.decode)\(\s*[\"'][A-Za-z0-9+/=]{16,}[\"']",
    ], ignore_case=True)
    hardcoded_key_hits = search_text_files(ctx.jvm_app_files, regexes=hardcoded_key_patterns, max_total=80)
    if hardcoded_key_hits:
        ctx.add_finding(
            rule_id="V3-HARDCODED-CRYPTO-KEY",
            category="V3",
            title="Hard-coded cryptographic key material likely present",
            description="Literal key material appears to be embedded in developer-controlled source code.",
            severity="High",
            confidence="High",
            status="Risky",
            recommendation="Generate keys securely and store them in Android Keystore or deliver them from a trusted backend when appropriate.",
            references=refs,
            evidences=hardcoded_key_hits,
            tags=["crypto", "key-management", "hardcoded-key"],
        )

    weak_prng_patterns = compile_any_regex([
        r"SecureRandom\.getInstance\s*\(\s*[\"']SHA1PRNG[\"']\s*\)",
        r"SHA1PRNG",
    ], ignore_case=True)
    weak_prng_hits = search_text_files(ctx.code_app_files, regexes=weak_prng_patterns, max_total=80)
    if weak_prng_hits:
        ctx.add_finding(
            rule_id="V3-WEAK-PRNG",
            category="V3",
            title="Weak PRNG configuration detected",
            description="Developer code explicitly requests SHA1PRNG or similar outdated randomness configuration.",
            severity="Medium",
            confidence="High",
            status="Confirmed",
            recommendation="Use platform-approved SecureRandom defaults instead of legacy provider-specific PRNG names.",
            references=refs,
            evidences=weak_prng_hits,
            tags=["crypto", "random"],
        )

    random_hits = find_noncrypto_random_sensitive_hits(ctx.code_app_files)
    if random_hits:
        ctx.add_finding(
            rule_id="V3-NONCRYPTO-RANDOM-SENSITIVE",
            category="V3",
            title="Non-cryptographic randomness may be used in a sensitive context",
            description="Random/Math.random usage and token/nonce/OTP-like identifiers were found in the same logical block in developer-owned code.",
            severity="Medium",
            confidence="Medium",
            status="Risky",
            recommendation="Use SecureRandom for tokens, nonces, salts, OTP seeds, keys, and other security-sensitive material.",
            references=refs,
            evidences=random_hits,
            tags=["crypto", "random", "token", "review-required"],
        )
