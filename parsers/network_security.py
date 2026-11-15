"""
Android Network Security Config parser.

Moved from RAMO_V5.py section:
  [ SECTION: MANIFEST / XML PARSING ]
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from ramo.models import DecompiledLayout, ManifestModel, NetworkSecurityModel
from ramo.parsers.manifest import bool_from_text


def resolve_network_security_path(layout: DecompiledLayout, manifest: ManifestModel) -> Optional[Path]:
    if not manifest.network_security_config:
        return None
    preferred_roots: list[Path] = []
    if layout.apktool_dir:
        preferred_roots.append(Path(layout.apktool_dir) / "res" / "xml")
    if layout.resources_root:
        preferred_roots.append(Path(layout.resources_root) / "res" / "xml")
        preferred_roots.append(Path(layout.resources_root))
    for root in preferred_roots:
        candidate = root / f"{manifest.network_security_config}.xml"
        if candidate.exists():
            return candidate
    return None


def parse_network_security(layout: DecompiledLayout, manifest: ManifestModel) -> NetworkSecurityModel:
    return parse_network_security_file(manifest, resolve_network_security_path(layout, manifest))


def parse_network_security_file(manifest: ManifestModel, candidate: Path | None) -> NetworkSecurityModel:
    """Parse the bound resource, or preserve an unresolved Manifest reference."""
    model = NetworkSecurityModel(referenced_in_manifest=bool(manifest.network_security_config))
    if candidate is None:
        if manifest.network_security_config:
            model.path = f"@xml/{manifest.network_security_config}"
        return model
    model.path = str(candidate)
    model.exists = candidate.exists()
    if not candidate.exists():
        return model
    try:
        tree = ET.parse(candidate)
        root = tree.getroot()
    except Exception as exc:
        model.parse_error = f"failed to parse XML: {exc}"
        return model

    def local_name(elem: ET.Element) -> str:
        return elem.tag.split("}")[-1]

    def collect_direct_certificate_sources(parent: ET.Element) -> list[str]:
        sources: list[str] = []
        for child in list(parent):
            if local_name(child) != "trust-anchors":
                continue
            for cert in list(child):
                if local_name(cert) != "certificates":
                    continue
                src = (cert.get("src", "") or "").strip()
                if src:
                    sources.append(src)
        return sorted(set(sources))

    def collect_direct_pin_count(parent: ET.Element) -> int:
        total = 0
        for child in list(parent):
            if local_name(child) != "pin-set":
                continue
            total += len([pin for pin in list(child) if local_name(pin) == "pin"])
        return total

    root_cleartext = bool_from_text(root.get("cleartextTrafficPermitted"))
    base_config = next((elem for elem in list(root) if local_name(elem) == "base-config"), None)
    if base_config is not None:
        model.base_cleartext_permitted = bool_from_text(base_config.get("cleartextTrafficPermitted"))
        if model.base_cleartext_permitted is None:
            model.base_cleartext_permitted = root_cleartext
        base_sources = collect_direct_certificate_sources(base_config)
        model.base_trusts_user_certificates = "user" in base_sources
    else:
        model.base_cleartext_permitted = root_cleartext
        root_sources = collect_direct_certificate_sources(root)
        model.base_trusts_user_certificates = "user" in root_sources

    model.cleartext_permitted = model.base_cleartext_permitted
    model.trusts_user_certificates = model.base_trusts_user_certificates

    aggregate_sources: set[str] = set()
    if base_config is not None:
        aggregate_sources.update(collect_direct_certificate_sources(base_config))
        model.pin_count += collect_direct_pin_count(base_config)
    else:
        aggregate_sources.update(collect_direct_certificate_sources(root))
        model.pin_count += collect_direct_pin_count(root)

    for domain_cfg in root.iter():
        if local_name(domain_cfg) != "domain-config":
            continue
        domains = [
            (domain.text or "").strip()
            for domain in list(domain_cfg)
            if local_name(domain) == "domain" and (domain.text or "").strip()
        ]
        cleartext = bool_from_text(domain_cfg.get("cleartextTrafficPermitted"))
        trust_sources = collect_direct_certificate_sources(domain_cfg)
        pin_count = collect_direct_pin_count(domain_cfg)
        if trust_sources:
            aggregate_sources.update(trust_sources)
        model.pin_count += pin_count
        item = {
            "domains": domains,
            "cleartext_permitted": cleartext,
            "trust_anchors": trust_sources,
            "trusts_user_certificates": "user" in trust_sources,
            "pin_count": pin_count,
        }
        model.domain_configs.append(item)
        if cleartext is True:
            model.cleartext_domains.extend(domains or ["<unspecified-domain-config>"])
        if "user" in trust_sources:
            model.user_certificate_domains.extend(domains or ["<unspecified-domain-config>"])

    model.cleartext_domains = sorted(set(model.cleartext_domains))
    model.user_certificate_domains = sorted(set(model.user_certificate_domains))
    model.trust_anchors = sorted(aggregate_sources)
    model.pins_present = model.pin_count > 0
    return model
