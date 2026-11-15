"""Public projection of bounded Flutter coverage and metadata-only observations."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ramo.core.ingestion import FlutterAssetInventory
from ramo.native.flutter import LIBAPP_BASENAME, LIBFLUTTER_BASENAME, _ANDROID_ELF_ABIS
from ramo.native.flutter_aot_compat import DartAotProbeBatch, DartAotStatus
from ramo.native.models import AuthoritativeNativeScanAnalysis, FlutterPackagingState, NativeArchiveIdentity
from ramo.reporting.flutter_semantic_report import build_semantic_report, semantic_report_lines
from ramo.rules.flutter import review_flutter_indicators


FlutterReport = dict[str, Any]
MAX_BINARY_ROWS = 16
MAX_LOCATIONS_PER_CATEGORY = 16

_OBSERVATION_NOTES = {
    "https-url": "HTTPS-shaped text observed in selected binary ranges.",
    "http-url": "Review whether the HTTP-shaped text is used by a reachable network operation.",
    "credential-marker": "Review the marker in context before attributing any credential exposure.",
}
_BUDGET_REASONS = frozenset((
    "flutter-asset-depth-limit", "flutter-asset-file-limit", "flutter-asset-path-limit", "flutter-asset-prefix-limit",
    "flutter-evidence-budget", "flutter-evidence-byte-budget", "flutter-indicator-limit", "flutter-text-length-limit",
    "flutter-engine-read-budget", "native-elf-read-budget", "native-elf-result-limit",
    "elf-read-budget", "elf-single-read-limit", "elf-file-size-limit", "native-materialization-oversized",
    "elf-program-header-limit", "elf-section-header-limit", "elf-note-record-limit", "elf-build-id-size-limit",
    "native-inventory-entry-limit", "native-inventory-byte-limit",
    "aot-probe-read-budget",
))
_AOT_ARCHITECTURES = {3: "x86", 40: "ARM", 62: "x86-64", 183: "AArch64"}
_AOT_ROLE_LABELS = {
    "vm-data": "VM Snapshot Data",
    "vm-instructions": "VM Snapshot Instructions",
    "isolate-data": "Isolate Snapshot Data",
    "isolate-instructions": "Isolate Snapshot Instructions",
}


def _location(identity: NativeArchiveIdentity, abi: str, filename: str) -> dict:
    # Only project paths whose components are all recognized constants. An
    # unsupported ABI can contain arbitrary APK text, including credentials.
    safe_abi = abi if abi in _ANDROID_ELF_ABIS else None
    expected_path = f"lib/{safe_abi}/{filename}"
    return {
        "logical_path": expected_path if safe_abi and identity.logical_path == expected_path else None,
        "abi": safe_abi,
        "physical_ordinal": identity.physical_index,
        "central_directory_offset": identity.central_directory_offset,
        "local_header_offset": identity.local_header_offset,
    }


def has_flutter_scope(assets: FlutterAssetInventory, analysis: AuthoritativeNativeScanAnalysis) -> bool:
    return analysis.flutter_packaging.state is not FlutterPackagingState.ABSENT or assets.coverage != "absent"


def _dart_aot_report(batch: DartAotProbeBatch) -> dict:
    binaries = batch.binaries
    reasons = {row.reason_code for row in binaries}
    if not batch.native_inventory_complete:
        reasons.add("aot-native-inventory-incomplete")
    elif not binaries:
        reasons.add("aot-libapp-absent")
    candidates = sum(row.status is DartAotStatus.CANDIDATE_UNVERIFIED for row in binaries)
    image_binaries = sum(bool(row.images) for row in binaries)
    if batch.native_inventory_complete and not binaries:
        coverage = "absent"
    elif not candidates:
        coverage = "unavailable"
    elif batch.native_inventory_complete and image_binaries == len(binaries):
        coverage = "observed"
    else:
        coverage = "partial"
    rows = []
    for row in binaries[:MAX_BINARY_ROWS]:
        rows.append({
            **_location(row.identity, row.abi, LIBAPP_BASENAME),
            "status": row.status.value,
            "reason_code": row.reason_code,
            "coverage": "image-headers" if row.images else "snapshot-regions" if row.regions else "unavailable",
            "profile": row.profile,
            "elf_machine": row.elf_machine,
            "elf_architecture": _AOT_ARCHITECTURES.get(row.elf_machine),
            "snapshot_format_id": row.snapshot_format_id,
            "compressed_pointers": row.compressed_pointers,
            "bytes_read": row.bytes_read,
            "regions": [{
                "role": region.role,
                "virtual_address": region.virtual_address,
                "file_offset": region.file_offset,
                "size_bytes": region.size_bytes,
                "clustered_size_bytes": region.clustered_size_bytes,
            } for region in row.regions],
            "images": [{
                "role": image.role,
                "virtual_address": image.virtual_address,
                "file_offset": image.file_offset,
                "size_bytes": image.size_bytes,
                "instructions_section_offset": image.instructions_section_offset,
                "target_word_bytes": image.target_word_bytes,
            } for image in row.images],
        })
    return {
        "schema_version": 1,
        "coverage": coverage,
        "reason_codes": sorted(reasons),
        "native_inventory_complete": batch.native_inventory_complete,
        "bytes_read": batch.probe_bytes_read,
        "candidate_count": candidates,
        "image_header_count": sum(len(row.images) for row in binaries),
        "limitations": "Coverage describes mapped snapshot regions and selected image headers. "
                       "Candidate matches leave build provenance and program behavior unverified.",
        "binaries_omitted": len(binaries) - len(rows),
        "binaries": rows,
    }


def build_flutter_report(
    assets: FlutterAssetInventory, analysis: AuthoritativeNativeScanAnalysis, native_budget_reasons: set[str],
) -> FlutterReport | None:
    """Build the optional versioned section without raw strings or asset names."""
    packaging = analysis.flutter_packaging
    if not has_flutter_scope(assets, analysis) and analysis.flutter_semantic is None:
        return None

    evidence = analysis.flutter_evidence
    engines = analysis.flutter_engine_identity
    review = review_flutter_indicators(evidence)
    app_binaries = evidence.binaries if evidence is not None else ()
    engine_binaries = engines.binaries if engines is not None else ()
    observations = []
    for item in review.observations:
        locations = [
            {
                **_location(row.identity, row.abi, LIBAPP_BASENAME),
                "byte_offset": row.indicator.byte_offset,
                "byte_length": row.indicator.byte_length,
            }
            for row in item.locations[:MAX_LOCATIONS_PER_CATEGORY]
        ]
        observations.append({
            "category": item.category,
            "severity": item.severity,
            "confidence": item.confidence,
            "status": item.status,
            "outcome": "REVIEW" if item.status == "Risky" else None,
            "description": _OBSERVATION_NOTES[item.category],
            "location_count": len(item.locations),
            "locations_omitted": len(item.locations) - len(locations),
            "locations": locations,
        })

    engine_rows = []
    for row in engine_binaries[:MAX_BINARY_ROWS]:
        reference = row.reference
        engine_rows.append({
            **_location(row.identity, row.abi, LIBFLUTTER_BASENAME),
            "status": row.status,
            "reason_code": row.reason_code,
            "bytes_read": row.bytes_read,
            "engine_revision": reference.engine_revision if reference is not None else None,
            "matched_sha256": reference.sha256 if reference is not None else None,
            "reference_build_id": reference.build_id if reference is not None else None,
        })
    matched = sum(row.status == "matched" for row in engine_binaries)
    engine_status = "unknown"
    if matched:
        engine_status = "matched" if engines.native_inventory_complete and matched == len(engine_binaries) else "partial"
    engine_reasons = {row.reason_code for row in engine_binaries}
    if engines is None or not engines.native_inventory_complete:
        engine_reasons.add("flutter-engine-inventory-incomplete")
    elif not engine_binaries:
        engine_reasons.add("flutter-engine-candidate-absent")

    app_reasons = set(review.reason_codes)
    app_reasons.update(reason for row in app_binaries for reason in row.reason_codes)
    if evidence is not None and not evidence.native_inventory_complete:
        app_reasons.add("flutter-app-inventory-incomplete")
    inventory_limits = native_budget_reasons & {"native-inventory-entry-limit", "native-inventory-byte-limit"}
    budget_reasons = (set(assets.reason_codes) | app_reasons | engine_reasons | inventory_limits) & _BUDGET_REASONS
    report = {
        "schema_version": 1,
        "packaging_state": packaging.state.value,
        "packaging_reason": packaging.reason_code,
        "assets": {
            "coverage": assets.coverage,
            "reason_codes": list(assets.reason_codes),
            "retained_files": len(assets.entries),
            "omitted_files": assets.omitted_files,
            "retained_declared_bytes": sum(row.identity.uncompressed_size for row in assets.entries),
            "categories": dict(sorted(Counter(row.category for row in assets.entries).items())),
            "manifests_present": list(assets.manifests_present),
        },
        "libapp": {
            "coverage": review.coverage,
            "outcome": review.outcome.value,
            "reason_codes": sorted(app_reasons),
            "bytes_read": evidence.bytes_read if evidence is not None else 0,
            "binaries_omitted": max(0, len(app_binaries) - MAX_BINARY_ROWS),
            "binaries": [
                {
                    **_location(row.identity, row.abi, LIBAPP_BASENAME),
                    "coverage": row.coverage,
                    "reason_codes": list(row.reason_codes),
                    "bytes_read": row.bytes_read,
                    "ranges_eligible": row.ranges_eligible,
                    "ranges_fully_inspected": row.ranges_fully_inspected,
                }
                for row in app_binaries[:MAX_BINARY_ROWS]
            ],
        },
        "observations": observations,
        "engine_identity": {
            "status": engine_status,
            "reason_codes": sorted(engine_reasons),
            "matched_count": matched,
            "bytes_read": engines.bytes_read if engines is not None else 0,
            "binaries_omitted": len(engine_binaries) - len(engine_rows),
            "binaries": engine_rows,
        },
        "budget_reasons": sorted(budget_reasons),
    }
    if analysis.flutter_aot is not None:
        aot = _dart_aot_report(analysis.flutter_aot)
        report["dart_aot"] = aot
        report["budget_reasons"] = sorted(budget_reasons | (set(aot["reason_codes"]) & _BUDGET_REASONS))
    report["semantic_analysis"] = build_semantic_report(analysis.flutter_semantic)
    return report


def _location_label(row: dict) -> str:
    return (f"{row['logical_path'] or '[path withheld]'} | ABI {row['abi'] or 'unsupported'} | "
            f"ZIP ordinal {row['physical_ordinal']}, central offset {row['central_directory_offset']}, "
            f"local offset {row['local_header_offset']}")


def _dart_aot_lines(aot: dict) -> list[str]:
    lines = [
        f"Dart AOT structural analysis: {aot['coverage']} | probe bytes {aot['bytes_read']} | "
        f"candidates {aot['candidate_count']} | image headers {aot['image_header_count']}",
        aot["limitations"],
        f"  Reason codes: {', '.join(aot['reason_codes'])}",
    ]
    if aot["binaries_omitted"]:
        lines.append(f"  AOT rows omitted from this report: {aot['binaries_omitted']}")
    for row in aot["binaries"]:
        lines.append(f"  {_location_label(row)} | {row['status']} ({row['reason_code']}) | "
                     f"{row['coverage']} | probe bytes {row['bytes_read']}")
        if row["elf_machine"] is not None:
            lines.append(f"  ELF architecture {row['elf_architecture'] or 'unknown'} (e_machine={row['elf_machine']})")
        if row["profile"] is not None:
            pointers = {None: "unavailable", True: "yes", False: "no"}[row["compressed_pointers"]]
            lines.append(f"  Profile {row['profile']} | format {row['snapshot_format_id']} | compressed pointers {pointers}")
        for region in row["regions"]:
            label = _AOT_ROLE_LABELS[region["role"]]
            details = (f"symbol offset {region['file_offset']} | VA {region['virtual_address']} | "
                       f"size {region['size_bytes']} bytes")
            if region["clustered_size_bytes"] is not None:
                details += f" | clustered size {region['clustered_size_bytes']} bytes"
            lines.append(f"    {label}: {details}")
        for image in row["images"]:
            label = _AOT_ROLE_LABELS[image["role"]]
            lines.append(f"    {label} image: offset {image['file_offset']} | VA {image['virtual_address']} | "
                         f"size {image['size_bytes']} bytes | instruction section offset "
                         f"{image['instructions_section_offset']} | target word {image['target_word_bytes']} bytes")
    return lines


def flutter_report_lines(report: FlutterReport) -> list[str]:
    """Share the same projected records between console, TXT and HTML."""
    assets, app, engine = report["assets"], report["libapp"], report["engine_identity"]
    lines = [
        f"Flutter packaging: {report['packaging_state']} ({report['packaging_reason']}).",
        f"Flutter assets: {assets['coverage']} | retained files {assets['retained_files']} | "
        f"omitted files {assets['omitted_files']} | retained declared bytes {assets['retained_declared_bytes']}",
        "Manifest names observed: " + (", ".join(assets["manifests_present"]) or "none observed"),
        f"libapp.so coverage: {app['coverage']} | review outcome {app['outcome']} | bytes read {app['bytes_read']}",
        "Coverage describes selected binary ranges. Text may originate from the app, framework or bundled libraries.",
    ]
    if assets["categories"]:
        lines.append("Retained asset categories: " + ", ".join(
            f"{category} {count}" for category, count in assets["categories"].items()
        ))
    for label, group in (("Asset coverage", assets), ("libapp coverage", app), ("Engine identity", engine)):
        if group["reason_codes"]:
            lines.append(f"{label} reasons: " + ", ".join(group["reason_codes"]))
    if report["budget_reasons"]:
        lines.append("Flutter analysis limits reached: " + ", ".join(report["budget_reasons"]))
    for row in app["binaries"]:
        lines.append(f"  {_location_label(row)} | {row['coverage']} | "
                     f"ranges inspected {row['ranges_fully_inspected']}/{row['ranges_eligible']}")
        if row["reason_codes"]:
            lines.append("  Coverage reasons: " + ", ".join(row["reason_codes"]))
    if app["binaries_omitted"]:
        lines.append(f"libapp rows omitted from this report: {app['binaries_omitted']}")
    for row in report["observations"]:
        label = row["outcome"] or row["status"]
        lines.append(f"{row['category']} | {label} | severity {row['severity']} | confidence {row['confidence']}")
        lines.append(row["description"])
        for location in row["locations"]:
            lines.append(f"  {_location_label(location)} | byte offset {location['byte_offset']} | length {location['byte_length']}")
        if row["locations_omitted"]:
            lines.append(f"  Locations omitted from this report: {row['locations_omitted']}")
    lines.append(f"Flutter engine identity: {engine['status']} | matches {engine['matched_count']} | bytes read {engine['bytes_read']}")
    for row in engine["binaries"]:
        lines.append(f"  {_location_label(row)} | {row['status']} ({row['reason_code']})")
        if row["engine_revision"] is not None:
            lines.append(f"  Engine revision {row['engine_revision']} | SHA-256 {row['matched_sha256']}")
            if row["reference_build_id"] is not None:
                lines.append(f"  Reference Build ID {row['reference_build_id']}")
    if engine["binaries_omitted"]:
        lines.append(f"Engine rows omitted from this report: {engine['binaries_omitted']}")
    if "dart_aot" in report:
        lines.extend(_dart_aot_lines(report["dart_aot"]))
    if "semantic_analysis" in report:
        lines.extend(semantic_report_lines(report["semantic_analysis"]))
    return lines
