"""
Decompiled project layout discovery helpers.

Moved from RAMO_V5.py sections:
  [ SECTION: GENERIC HELPERS ] - all_files_under, path_source_type
  [ SECTION: DECOMPILATION LAYOUT / COLLECTION ] - collect_layout
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ramo.constants import NATIVE_EXTS, TEXT_RESOURCE_EXTS
from ramo.models import DecompiledLayout


def all_files_under(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return [p for p in root.rglob("*") if p.is_file()]


def path_source_type(path: str | Path) -> str:
    p = Path(path)
    suffix = p.suffix.lower()
    if suffix == ".java":
        return "java"
    if suffix == ".kt":
        return "kotlin"
    if suffix == ".smali":
        return "smali"
    if suffix == ".xml":
        return "xml"
    if suffix in NATIVE_EXTS:
        return "native"
    if suffix == ".apk":
        return "apk"
    return "resource"


def collect_layout(jadx_dir: Optional[Path], apktool_dir: Optional[Path]) -> DecompiledLayout:
    layout = DecompiledLayout()
    resource_roots: list[Path] = []
    asset_roots: list[Path] = []
    native_roots: list[Path] = []
    if jadx_dir is not None and jadx_dir.exists():
        layout.jadx_dir = str(jadx_dir)
        sources_root = jadx_dir / "sources"
        resources_root = jadx_dir / "resources"
        if sources_root.exists():
            layout.sources_root = str(sources_root)
            for file_path in all_files_under(sources_root):
                if file_path.suffix == ".java":
                    layout.java_files.append(str(file_path))
                elif file_path.suffix == ".kt":
                    layout.kotlin_files.append(str(file_path))
        if resources_root.exists():
            if not layout.resources_root:
                layout.resources_root = str(resources_root)
            resource_roots.append(resources_root)
            asset_roots.append(resources_root)
            native_roots.append(resources_root)
    if apktool_dir is not None and apktool_dir.exists():
        layout.apktool_dir = str(apktool_dir)
        if not layout.resources_root and (apktool_dir / "res").exists():
            layout.resources_root = str(apktool_dir)
        resource_roots.append(apktool_dir / "res")
        asset_roots.append(apktool_dir / "assets")
        native_roots.append(apktool_dir / "lib")
        for file_path in all_files_under(apktool_dir):
            if file_path.suffix == ".smali" and "smali" in file_path.parts:
                layout.smali_files.append(str(file_path))
    manifest_candidates: list[Path] = []
    if apktool_dir is not None:
        manifest_candidates.append(apktool_dir / "AndroidManifest.xml")
    if jadx_dir is not None:
        manifest_candidates.append(jadx_dir / "resources" / "AndroidManifest.xml")
    for candidate in manifest_candidates:
        if candidate.exists():
            layout.manifest_path = str(candidate)
            break
    xml_set: set[str] = set()
    for root in resource_roots:
        if not root.exists():
            continue
        for file_path in all_files_under(root):
            if file_path.suffix == ".xml":
                xml_set.add(str(file_path))
    if layout.manifest_path:
        xml_set.add(layout.manifest_path)
    layout.xml_files = sorted(xml_set)
    asset_text_set: set[str] = set()
    for root in asset_roots:
        if not root.exists():
            continue
        for file_path in all_files_under(root):
            if file_path.suffix.lower() in TEXT_RESOURCE_EXTS and str(file_path) not in xml_set:
                asset_text_set.add(str(file_path))
    layout.asset_text_files = sorted(asset_text_set)
    native_set: set[str] = set()
    for root in native_roots:
        if not root.exists():
            continue
        for file_path in all_files_under(root):
            if file_path.suffix.lower() in NATIVE_EXTS:
                native_set.add(str(file_path))
    layout.native_libs = sorted(native_set)
    layout.java_files.sort()
    layout.kotlin_files.sort()
    layout.smali_files.sort()
    return layout
