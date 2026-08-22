"""
Network, TLS, and artifact detectors (V5).

Moved from RAMO_V5.py:
  - find_http_url_hits
  - find_permissive_trustmanager_hits
  - find_permissive_hostname_verifier_hits
  - find_webview_ssl_bypass_hits
  - find_sensitive_artifact_files
  - HTTP_URL_RE, NETWORK_CONTEXT_RE
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from ramo.models import DecompiledLayout, Evidence
from ramo.core.layout import all_files_under, path_source_type
from ramo.search.filters import (
    dedupe_evidences,
    is_probably_documentation_path,
    is_probably_library_path,
    is_probably_test_or_sample_path,
)
from ramo.search.text import (
    read_text_lines_cached,
    should_skip_line,
    truncate_text,
)
from ramo.search.correlation import block_text, window_for_line
from ramo.rules.detectors_shared import (
    URL_FALSE_POSITIVE_RE,
    line_number_from_offset,
    line_at,
)


HTTP_URL_RE = re.compile(r"\bhttp://[A-Za-z0-9._:%/?#=&+\-~]+", re.IGNORECASE)
NETWORK_CONTEXT_RE = re.compile(
    r"(?i)(?:HttpURLConnection|HttpsURLConnection|OkHttpClient|Retrofit|Request\.Builder|new\s+URL\s*\(|openConnection\s*\(|WebView\.|loadUrl\s*\(|baseUrl|endpoint|socket|connect\s*\()"
)


def find_http_url_hits(paths: Sequence[str]) -> list[Evidence]:
    results: list[Evidence] = []
    config_name_hint_re = re.compile(r"(?i)(?:base[_-]?url|endpoint|api[_-]?url|host|server|origin|backend)")
    for path in paths:
        if is_probably_documentation_path(path) or is_probably_test_or_sample_path(path):
            continue
        lines = read_text_lines_cached(path)
        if not lines:
            continue
        source = path_source_type(path)
        per_file = 0
        for idx, line in enumerate(lines, start=1):
            if should_skip_line(line, URL_FALSE_POSITIVE_RE):
                continue
            match = HTTP_URL_RE.search(line)
            if not match:
                continue
            value = match.group(0)
            if any(regex.search(value) for regex in URL_FALSE_POSITIVE_RE):
                continue
            snippet_window = block_text(window_for_line(lines, idx, before=2, after=2))
            if source in {"java", "kotlin", "smali"}:
                if not NETWORK_CONTEXT_RE.search(snippet_window):
                    continue
            else:
                file_name = Path(path).name
                if not (config_name_hint_re.search(file_name) or config_name_hint_re.search(snippet_window)):
                    continue
            results.append(Evidence(path=path, line_no=idx, snippet=truncate_text(value), source_type=source))
            per_file += 1
            if per_file >= 4:
                break
    return dedupe_evidences(results)


def find_permissive_trustmanager_hits(paths: Sequence[str]) -> list[Evidence]:
    results: list[Evidence] = []
    impl_re = re.compile(r"(?s)(?:implements\s+X509TrustManager|new\s+X509TrustManager\s*\(\)\s*\{)")
    method_re = re.compile(
        r"(?s)(checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+CertificateException\s*)?\{(?P<body>.*?)\})"
    )
    issuers_re = re.compile(r"(?s)getAcceptedIssuers\s*\([^)]*\)\s*\{(?P<body>.*?)\}")
    for path in paths:
        text = "\n".join(read_text_lines_cached(path))
        if not text or not impl_re.search(text):
            continue
        lines = list(read_text_lines_cached(path))
        for match in method_re.finditer(text):
            body = (match.group("body") or "").strip()
            if "throw new CertificateException" in body:
                continue
            if re.search(r"(?i)TrustManagerFactory|defaultTrustManager|super\.checkServerTrusted", body):
                continue
            if body and re.search(r"(?i)checkValidity|verify|validate", body):
                continue
            line_no = line_number_from_offset(text, match.start())
            results.append(Evidence(path=path, line_no=line_no, snippet=truncate_text(line_at(lines, line_no) or match.group(1)), source_type=path_source_type(path)))
        for match in issuers_re.finditer(text):
            body = (match.group("body") or "").strip()
            if re.search(r"return\s+null\s*;|return\s+new\s+X509Certificate\s*\[\s*0\s*\]", body):
                line_no = line_number_from_offset(text, match.start())
                results.append(Evidence(path=path, line_no=line_no, snippet=truncate_text(line_at(lines, line_no) or match.group(0)), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_permissive_hostname_verifier_hits(paths: Sequence[str]) -> list[Evidence]:
    results: list[Evidence] = []
    impl_re = re.compile(r"(?s)(?:implements\s+HostnameVerifier|new\s+HostnameVerifier\s*\(\)\s*\{|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NullHostnameVerifier|NO_VERIFY)")
    verify_re = re.compile(r"(?s)boolean\s+verify\s*\([^)]*\)\s*\{(?P<body>.*?)\}")
    for path in paths:
        text = "\n".join(read_text_lines_cached(path))
        if not text or not impl_re.search(text):
            continue
        lines = list(read_text_lines_cached(path))
        body_hit_for_current_file = False
        for match in verify_re.finditer(text):
            body = (match.group("body") or "").strip()
            if not re.search(r"return\s+true\s*;", body):
                continue
            if re.search(r"(?i)equalsIgnoreCase|DEFAULT_HOSTNAME_VERIFIER|OkHostnameVerifier", body):
                continue
            line_no = line_number_from_offset(text, match.start())
            results.append(Evidence(path=path, line_no=line_no, snippet=truncate_text(line_at(lines, line_no) or match.group(0)), source_type=path_source_type(path)))
            body_hit_for_current_file = True
        if not body_hit_for_current_file and re.search(r"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NullHostnameVerifier|NO_VERIFY", text):
            line_no = line_number_from_offset(text, re.search(r"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NullHostnameVerifier|NO_VERIFY", text).start())
            results.append(Evidence(path=path, line_no=line_no, snippet=truncate_text(line_at(lines, line_no)), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_webview_ssl_bypass_hits(paths: Sequence[str]) -> list[Evidence]:
    results: list[Evidence] = []
    pattern = re.compile(r"(?s)onReceivedSslError\s*\([^)]*SslErrorHandler\s+[A-Za-z0-9_]+[^)]*\)\s*\{(?P<body>.*?)\}")
    for path in paths:
        text = "\n".join(read_text_lines_cached(path))
        if not text:
            continue
        lines = list(read_text_lines_cached(path))
        for match in pattern.finditer(text):
            body = (match.group("body") or "")
            if not re.search(r"\.proceed\s*\(", body):
                continue
            if re.search(r"cancel\s*\(", body) and not re.search(r"\.proceed\s*\(", body):
                continue
            line_no = line_number_from_offset(text, match.start())
            results.append(Evidence(path=path, line_no=line_no, snippet=truncate_text(line_at(lines, line_no) or match.group(0)), source_type=path_source_type(path)))
    return dedupe_evidences(results)


def find_sensitive_artifact_files(layout: DecompiledLayout) -> list[Evidence]:
    if not layout.apktool_dir:
        return []
    artifact_patterns = {
        ".jks": "Java KeyStore artifact shipped with app",
        ".bks": "BKS keystore artifact shipped with app",
        ".keystore": "Keystore artifact shipped with app",
        ".p12": "PKCS#12 archive shipped with app",
        ".pfx": "PKCS#12 archive shipped with app",
        ".key": "Private-key-like artifact shipped with app",
    }
    results: list[Evidence] = []
    for file_path in all_files_under(Path(layout.apktool_dir)):
        suffix = file_path.suffix.lower()
        if suffix not in artifact_patterns:
            continue
        if is_probably_library_path(str(file_path)):
            continue
        results.append(Evidence(path=str(file_path), line_no=None, snippet=artifact_patterns[suffix], source_type=path_source_type(file_path)))
    return dedupe_evidences(results)
