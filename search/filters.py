"""
Path filtering, noise-reduction helpers, and evidence deduplication.

Moved from RAMO_V5.py sections:
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ]
  is_probably_test_or_sample_path, is_probably_documentation_path,
  is_values_resource_path (originally below window_for_line)
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from ramo.constants import NATIVE_EXTS, TEXT_RESOURCE_EXTS
from ramo.models import Evidence


DEFAULT_EXCLUDED_PACKAGE_PREFIXES = (
    "android/",
    "androidx/",
    "android/support/",
    "com/android/",
    "com/google/",
    "com/facebook/",
    "com/squareup/",
    "okhttp3/",
    "okio/",
    "org/apache/",
    "org/intellij/",
    "org/jetbrains/",
    "org/bouncycastle/",
    "org/spongycastle/",
    "org/json/",
    "org/w3c/",
    "org/xml/",
    "org/xmlpull/",
    "java/",
    "javax/",
    "kotlin/",
    "kotlinx/",
    "sun/",
    "dalvik/",
    "io/flutter/",
    "io/reactivex/",
    "io/realm/",
    "io/sentry/",
)
DEFAULT_EXCLUDED_PATH_PARTS = (
    "/meta-inf/",
    "/original/",
    "/unknown/",
    "/assets/flutter_assets/",
    "/res/kotlin/",
    "/mozilla/public-suffix-list.txt",
)
DEFAULT_EXCLUDED_NATIVE_NAMES = (
    "libc++_shared.so",
    "libflutter.so",
    "libapp.so",
    "libhermes.so",
    "libreactnativejni.so",
    "libfbjni.so",
    "libjscexecutor.so",
    "libjsc.so",
    "libsqlcipher.so",
)
GENERATED_SOURCE_NAME_RE = re.compile(
    r"^(?:R(?:\$.+)?|BuildConfig|Manifest|BR|DataBinderMapperImpl|.+_Factory|.+_MembersInjector|Hilt_.+|Dagger.+)\.(?:java|kt|smali)$",
    re.IGNORECASE,
)
TEST_OR_SAMPLE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:test|tests|androidtest|mock|mocks|fixture|fixtures|sample|samples|demo|demos|example|examples|benchmark|benchmarks)(?:/|$)"
)
DOC_LIKE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:readme|changelog|license|notice|docs?|documentation)(?:[._/-]|$)"
)
VALUES_RESOURCE_PATH_RE = re.compile(r"(?i)/res/values(?:-[^/]+)?/")


def normalize_scan_path(path: str | Path) -> str:
    return str(path).replace("\\", "/").lower()


def normalize_evidence_snippet(snippet: str) -> str:
    return re.sub(r"\s+", " ", snippet.strip())


def package_path_fragment(package_name: str) -> str:
    if not package_name:
        return ""
    return "/" + package_name.replace(".", "/").lower().strip("/") + "/"


def package_relative_scan_path(path: str | Path) -> str:
    norm = normalize_scan_path(path)
    if "/sources/" in norm:
        return norm.split("/sources/", 1)[1]
    smali_match = re.search(r"/smali[^/]*/", norm)
    if smali_match:
        return norm[smali_match.end():]
    return norm


def is_generated_source_file(path: str | Path) -> bool:
    return bool(GENERATED_SOURCE_NAME_RE.match(Path(path).name))


def is_probably_library_path(path: str | Path, *, app_package: str = "") -> bool:
    norm = normalize_scan_path(path)
    rel = package_relative_scan_path(path)
    app_fragment = package_path_fragment(app_package)
    if app_fragment and app_fragment in norm:
        return False
    if any(part in norm for part in DEFAULT_EXCLUDED_PATH_PARTS):
        return True
    if is_generated_source_file(path):
        return True
    if Path(path).name.lower() in DEFAULT_EXCLUDED_NATIVE_NAMES:
        return True
    return any(rel.startswith(prefix) for prefix in DEFAULT_EXCLUDED_PACKAGE_PREFIXES)


def is_library_component_name(name: str, *, app_package: str = "") -> bool:
    cleaned = name.strip()
    if not cleaned or cleaned.startswith("."):
        return False
    if app_package and cleaned.startswith(app_package + "."):
        return False
    norm = cleaned.replace(".", "/").lower().strip("/") + "/"
    return any(norm.startswith(prefix) for prefix in DEFAULT_EXCLUDED_PACKAGE_PREFIXES)


def filter_developer_owned_paths(
    paths: Sequence[str],
    *,
    app_package: str = "",
    keep_resources: bool = False,
    keep_native: bool = False,
) -> list[str]:
    filtered: list[str] = []
    seen: set[str] = set()
    for path in paths:
        suffix = Path(path).suffix.lower()
        if keep_resources and suffix in TEXT_RESOURCE_EXTS:
            key = str(path)
            if key not in seen:
                filtered.append(key)
                seen.add(key)
            continue
        if keep_native and suffix in NATIVE_EXTS:
            if not is_probably_library_path(path, app_package=app_package):
                key = str(path)
                if key not in seen:
                    filtered.append(key)
                    seen.add(key)
            continue
        if not is_probably_library_path(path, app_package=app_package):
            key = str(path)
            if key not in seen:
                filtered.append(key)
                seen.add(key)
    return filtered


def dedupe_evidences(evidences: Sequence[Evidence]) -> list[Evidence]:
    seen: set[tuple[str, int, str, str]] = set()
    out: list[Evidence] = []
    for ev in evidences:
        norm_path = normalize_scan_path(ev.path)
        line_marker = ev.line_no if ev.line_no is not None else -1
        normalized_snippet = normalize_evidence_snippet(ev.snippet)
        if ev.line_no is not None:
            key = (norm_path, line_marker, ev.source_type, "")
        else:
            key = (norm_path, line_marker, ev.source_type, normalized_snippet)
        if key in seen:
            continue
        seen.add(key)
        out.append(ev)
    return out


def is_probably_test_or_sample_path(path: str | Path) -> bool:
    norm = normalize_scan_path(path)
    return bool(TEST_OR_SAMPLE_PATH_RE.search(norm))


def is_probably_documentation_path(path: str | Path) -> bool:
    norm = normalize_scan_path(path)
    return bool(DOC_LIKE_PATH_RE.search(norm))


def is_values_resource_path(path: str | Path) -> bool:
    norm = normalize_scan_path(path)
    return bool(VALUES_RESOURCE_PATH_RE.search(norm))
