"""
AndroidManifest.xml parser.

Moved from RAMO_V5.py section:
  [ SECTION: MANIFEST / XML PARSING ]
  bool_from_text, android_attr, normalize_resource_ref (originally in
  [ SECTION: GENERIC HELPERS / EXCLUSIONS / SEARCH PRIMITIVES ])
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from ramo.constants import ANDROID_NS
from ramo.models import ManifestComponent, ManifestModel


def bool_from_text(value: Optional[str]) -> Optional[bool]:
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def android_attr(elem: ET.Element, name: str) -> str:
    return elem.get(ANDROID_NS + name, "") or elem.get(name, "")


def normalize_resource_ref(value: str) -> str:
    value = value.strip()
    if value.startswith("@xml/"):
        return value.split("@xml/", 1)[1]
    return value


def parse_manifest(manifest_path: Path) -> ManifestModel:
    model = ManifestModel(path=str(manifest_path))
    if not manifest_path.exists():
        model.parse_error = "manifest file not found"
        return model
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except Exception as exc:
        model.parse_error = f"failed to parse XML: {exc}"
        return model
    model.package = root.get("package", "")
    model.version_name = android_attr(root, "versionName")
    model.version_code = android_attr(root, "versionCode")
    model.compile_sdk = root.get("compileSdkVersion", "") or android_attr(root, "compileSdkVersion")
    for uses_sdk in root.findall("uses-sdk"):
        if not model.min_sdk:
            model.min_sdk = android_attr(uses_sdk, "minSdkVersion")
        if not model.target_sdk:
            model.target_sdk = android_attr(uses_sdk, "targetSdkVersion")
    permissions: list[str] = []
    for tag_name in ("uses-permission", "uses-permission-sdk-23", "permission", "permission-tree", "permission-group"):
        for elem in root.findall(tag_name):
            name = android_attr(elem, "name")
            if name:
                permissions.append(name)
    model.permissions = sorted(set(permissions))
    app = root.find("application")
    if app is None:
        return model
    model.application_label = android_attr(app, "label")
    model.allow_backup = bool_from_text(android_attr(app, "allowBackup"))
    model.debuggable = bool_from_text(android_attr(app, "debuggable"))
    model.test_only = bool_from_text(android_attr(app, "testOnly"))
    model.uses_cleartext_traffic = bool_from_text(android_attr(app, "usesCleartextTraffic"))
    model.network_security_config = normalize_resource_ref(android_attr(app, "networkSecurityConfig"))
    try:
        target_sdk_int = int(model.target_sdk) if model.target_sdk else None
    except ValueError:
        target_sdk_int = None
    component_tags = ["activity", "activity-alias", "service", "receiver", "provider"]
    for kind in component_tags:
        for elem in app.findall(kind):
            name = android_attr(elem, "name") or "<unnamed>"
            exported_raw = bool_from_text(android_attr(elem, "exported"))
            permission = android_attr(elem, "permission")
            read_permission = android_attr(elem, "readPermission")
            write_permission = android_attr(elem, "writePermission")
            intent_filters = elem.findall("intent-filter")
            intent_filter_count = len(intent_filters)
            browsable = False
            schemes: list[str] = []
            authorities: list[str] = []
            actions: list[str] = []
            categories: list[str] = []
            for ifilt in intent_filters:
                for action in ifilt.findall("action"):
                    action_name = android_attr(action, "name")
                    if action_name:
                        actions.append(action_name)
                for category in ifilt.findall("category"):
                    category_name = android_attr(category, "name")
                    if category_name:
                        categories.append(category_name)
                    if category_name == "android.intent.category.BROWSABLE":
                        browsable = True
                for data_elem in ifilt.findall("data"):
                    scheme = android_attr(data_elem, "scheme")
                    authority = android_attr(data_elem, "host")
                    if scheme:
                        schemes.append(scheme)
                    if authority:
                        authorities.append(authority)
            if exported_raw is None:
                if kind in {"activity", "activity-alias", "service", "receiver"}:
                    effective_exported = intent_filter_count > 0
                elif kind == "provider":
                    if target_sdk_int is not None and target_sdk_int >= 17:
                        effective_exported = False
                    else:
                        effective_exported = True if intent_filter_count > 0 else None
                else:
                    effective_exported = None
            else:
                effective_exported = exported_raw
            model.components.append(
                ManifestComponent(
                    kind=kind,
                    name=name,
                    exported=exported_raw,
                    effective_exported=effective_exported,
                    permission=permission,
                    intent_filters=intent_filter_count,
                    browsable=browsable,
                    schemes=sorted(set(schemes)),
                    authorities=sorted(set(authorities)),
                    actions=sorted(set(actions)),
                    categories=sorted(set(categories)),
                    read_permission=read_permission,
                    write_permission=write_permission,
                )
            )
    return model
