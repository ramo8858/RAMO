"""Recognize keys in the documented Firebase Android configuration structures."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from ramo.core.credential_patterns import GOOGLE_API_KEY


_MAX_CONFIG_BYTES = 256 << 10
_FIREBASE_APP_ID = re.compile(r"1:([0-9]{1,20}):android:[0-9a-fA-F]{8,64}")
_ANDROID_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
_FIREBASE_KEY_RESOURCES = ("google_api_key", "google_crash_reporting_api_key")


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate Firebase configuration property")
    return result


def _json_keys(text: str, package: str) -> Counter[str]:
    keys: Counter[str] = Counter()
    if "\\u" in text:
        return keys
    config = json.loads(text, object_pairs_hook=_unique_json_object)
    project = config.get("project_info") if isinstance(config, dict) else None
    clients = config.get("client") if isinstance(config, dict) else None
    if not isinstance(project, dict) or not isinstance(clients, list):
        return keys
    project_number = project.get("project_number")
    for client in clients:
        info = client.get("client_info") if isinstance(client, dict) else None
        entries = client.get("api_key") if isinstance(client, dict) else None
        if not isinstance(info, dict) or not isinstance(entries, list):
            continue
        app_id = info.get("mobilesdk_app_id")
        android = info.get("android_client_info")
        client_package = android.get("package_name") if isinstance(android, dict) else None
        app = _FIREBASE_APP_ID.fullmatch(app_id) if isinstance(app_id, str) else None
        if (not app or app[1] != project_number or not isinstance(client_package, str)
                or not _ANDROID_PACKAGE.fullmatch(client_package) or (package and client_package != package)):
            continue
        for entry in entries:
            value = entry.get("current_key") if isinstance(entry, dict) else None
            if isinstance(value, str) and GOOGLE_API_KEY.fullmatch(value):
                keys[value] += 1
    return keys


def _resource_keys(text: str) -> Counter[str]:
    if "<!DOCTYPE" in text or "<!ENTITY" in text or "&#" in text:
        return Counter()
    resources = ET.fromstring(text)
    if resources.tag != "resources":
        return Counter()
    fields: dict[str, str] = {}
    for element in resources:
        name = element.get("name")
        if element.tag != "string" or name not in ("google_app_id", *_FIREBASE_KEY_RESOURCES):
            continue
        if name in fields or len(element):
            return Counter()
        fields[name] = (element.text or "").strip()
    if not _FIREBASE_APP_ID.fullmatch(fields.get("google_app_id", "")):
        return Counter()
    values = (fields.get(name, "") for name in _FIREBASE_KEY_RESOURCES)
    return Counter(value for value in values if GOOGLE_API_KEY.fullmatch(value))


def firebase_client_keys(path: Path, *, package: str) -> set[str]:
    """Exempt values only if every visible occurrence belongs to Firebase fields."""
    is_json_config = path.name == "google-services.json"
    if not is_json_config and path.suffix.lower() != ".xml":
        return set()
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_CONFIG_BYTES + 1)
        if len(raw) > _MAX_CONFIG_BYTES:
            return set()
        text = raw.decode("utf-8")
        keys = _json_keys(text, package) if is_json_config else _resource_keys(text)
    except (OSError, ValueError, RecursionError, ET.ParseError):
        return set()
    counts = Counter(match[0] for match in GOOGLE_API_KEY.finditer(text))
    return {key for key, expected in keys.items() if counts[key] == expected}
