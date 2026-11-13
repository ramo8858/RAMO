"""Bounded public Native metadata shared by JSON, HTML, and TXT reports."""

from __future__ import annotations

import re
import unicodedata
from heapq import nsmallest
from html import escape
from typing import Any, TYPE_CHECKING

from ramo.core.path_privacy import PathPrivacy
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.models import SourceResult, SourceState
from ramo.native.flutter import _ANDROID_ELF_ABIS, _standard_flutter_location
from ramo.native.models import (
    NATIVE_INTEGRATION_REASON_CODES,
    AuthoritativeNativeScanAnalysis,
    ElfParseStatus,
    NativeArchiveInventory,
)
from ramo.reporting.flutter_report import build_flutter_report, flutter_report_lines

if TYPE_CHECKING:
    from ramo.core.ingestion import FlutterAssetInventory
    from ramo.output import Output


NativeReport = dict[str, Any]
MAX_LIBRARIES = 32
MAX_FLUTTER_ABIS = 16
MAX_NAMES = 16
MAX_PATH_CHARS = 512
MAX_NAME_CHARS = 160
MAX_BUILD_ID_CHARS = 256
_OMITTED_TEXT = "[omitted: report length limit]"
_ABSOLUTE_PATH_PREFIX = re.compile(r"^(?:[/\\]|[A-Za-z]:[/\\])")
_HTTP_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_WORKSPACE_DESCENDANT = re.compile(r"\bworkspace-artifact[/\\][^\s<>\"']+")
_SKIP_REASONS = NATIVE_INTEGRATION_REASON_CODES | {
    "elf-file-size-limit", "native-materialization-oversized",
}
_MACHINES = {3: "x86", 8: "MIPS", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
_HARDENING = (
    ("nx", "NX", "non_executable_stack"),
    ("relro", "GNU RELRO", "gnu_relro"),
    ("bind_now", "BIND_NOW", "bind_now"),
    ("full_relro", "Full RELRO", "full_relro"),
    ("pie", "PIE", "pie"),
    ("textrel", "TEXTREL", "text_relocations"),
)


def build_native_report(
    inventory: NativeArchiveInventory | None,
    analysis: AuthoritativeNativeScanAnalysis | None,
    source_health: SourceResult | None,
    *,
    path_privacy: PathPrivacy | None = None,
    sensitive_redactor: SensitiveRedactor | None = None,
    flutter_assets: FlutterAssetInventory | None = None,
) -> NativeReport:
    """Project explicit public fields without copying the analyzer's raw state."""
    privacy = path_privacy or PathPrivacy()
    redactor = sensitive_redactor or SensitiveRedactor()
    text_omitted = 0

    def public_text(
        value: str, limit: int = MAX_NAME_CHARS, *, archive_path: bool = False, withhold_urls: bool = False,
    ) -> str:
        nonlocal text_omitted
        if len(value) <= limit:
            if _ABSOLUTE_PATH_PREFIX.match(value):
                safe = privacy.public_path(value)
            else:
                safe = privacy.sanitize_text(value, external=not archive_path)
            safe = redactor.redact_text(_WORKSPACE_DESCENDANT.sub("workspace-artifact", safe))
            if withhold_urls:
                safe = _HTTP_URL.sub("[url withheld]", safe)
            if len(safe) <= limit:
                return "".join(
                    "\ufffd" if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char
                    for char in safe
                )
        text_omitted += 1
        return _OMITTED_TEXT

    def names(values: tuple[str, ...], *, withhold_urls: bool) -> dict:
        shown = [public_text(value, withhold_urls=withhold_urls) for value in values[:MAX_NAMES]]
        return {"total": len(values), "omitted": len(values) - len(shown), "names": shown}

    available = inventory is not None and analysis is not None
    binaries = analysis.binaries if available else ()
    has_source = source_health is not None and source_health.source_id == "native_binary"
    if available and has_source:
        state = source_health.state.value
        reason_codes = [public_text(code) for code in source_health.reason_codes[:20]]
    else:
        state = SourceState.MISSING.value
        reason_codes = ["native-authoritative-analysis-missing" if not available else "native-source-health-missing"]

    budget_reasons = set()
    if inventory is not None:
        if inventory.entry_limit_exceeded:
            budget_reasons.add("native-inventory-entry-limit")
        if inventory.byte_limit_exceeded:
            budget_reasons.add("native-inventory-byte-limit")
    invocations = parsed = hardening = skips = materialization_failures = 0
    for binary in binaries:
        if binary.reason_code in _SKIP_REASONS:
            budget_reasons.add(binary.reason_code)
            skips += 1
        elif binary.reason_code is not None:
            materialization_failures += 1
        result = binary.parse_result
        if result is not None:
            invocations += 1
            parsed += result.status is ElfParseStatus.PARSED
            if result.status in {ElfParseStatus.BUDGET_EXCEEDED, ElfParseStatus.OVERSIZED}:
                budget_reasons.add(f"native-elf-{result.status.value}")
            if result.build_id_metadata.reason_code in {"elf-build-id-size-limit", "elf-note-record-limit"}:
                budget_reasons.add(result.build_id_metadata.reason_code)
        hardening += binary.hardening is not None

    libraries = []
    flutter_projection = (
        build_flutter_report(flutter_assets, analysis, budget_reasons)
        if flutter_assets is not None and analysis is not None else None
    )
    # Keep attempted parses and materialization failures visible ahead of budget skips.
    selected = nsmallest(MAX_LIBRARIES, binaries, key=lambda binary: (
        binary.parse_result is None,
        binary.reason_code in _SKIP_REASONS,
        binary.entry.identity.physical_index,
    ))
    for binary in selected:
        flutter_location = _standard_flutter_location(binary.entry.logical_path) if flutter_projection is not None else None
        withhold_location = flutter_location is not None and flutter_location[0] not in _ANDROID_ELF_ABIS
        withhold_urls = flutter_location is not None
        result = binary.parse_result
        if result is not None:
            status = result.status.value
        elif binary.reason_code in _SKIP_REASONS:
            status = "skipped"
        else:
            status = "materialization-failed" if binary.reason_code is not None else "missing"

        header = result.header if result is not None else None
        dynamic = result.dynamic if result is not None else None
        build_id = result.build_id_metadata if status == "parsed" else None
        features = None
        if binary.hardening is not None:
            features = {}
            for key, _, attribute in _HARDENING:
                observation = getattr(binary.hardening, attribute)
                features[key] = {
                    "state": observation.state.value,
                    "reason": public_text(observation.reason_code),
                }
        libraries.append({
            "logical_path": "[path withheld]" if withhold_location else public_text(binary.entry.logical_path, MAX_PATH_CHARS, archive_path=True),
            "abi": "unsupported" if withhold_location else public_text(binary.entry.abi),
            "size_bytes": binary.entry.uncompressed_size,
            "status": status,
            "parse_reason": public_text(result.reason_code) if result is not None else None,
            "integration_reason": public_text(binary.reason_code) if binary.reason_code is not None else None,
            "elf": {
                "machine": header.e_machine,
                "architecture": _MACHINES.get(header.e_machine),
                "class_bits": header.class_bits,
                "endianness": header.endianness.value,
            } if header is not None else None,
            "dynamic": {
                "soname": public_text(dynamic.soname, withhold_urls=withhold_urls) if dynamic.soname is not None else None,
                "needed": names(dynamic.needed_libraries, withhold_urls=withhold_urls),
                "symbols": {
                    "status": dynamic.symbol_metadata.status.value,
                    "reason": public_text(dynamic.symbol_metadata.reason_code),
                    "imports": names(dynamic.symbol_metadata.imports, withhold_urls=withhold_urls),
                    "exports": names(dynamic.symbol_metadata.exports, withhold_urls=withhold_urls),
                },
            } if dynamic is not None else None,
            "build_id": {
                "status": build_id.status.value,
                "reason": public_text(build_id.reason_code),
                "value": public_text(build_id.value, MAX_BUILD_ID_CHARS) if build_id.value is not None else None,
            } if build_id is not None else None,
            "hardening": features,
        })

    flutter = analysis.flutter_packaging if available else None
    abi_rows = nsmallest(MAX_FLUTTER_ABIS, flutter.abis, key=lambda abi: abi.abi) if flutter is not None else []
    flutter_report = {
        "state": flutter.state.value,
        "reason": public_text(flutter.reason_code),
        "abi_total": len(flutter.abis),
        "abis_omitted": len(flutter.abis) - len(abi_rows),
        "abis": [
            {
                "abi": "unsupported" if flutter_projection is not None and row.abi not in _ANDROID_ELF_ABIS else public_text(row.abi),
                "has_libflutter": row.has_libflutter, "has_libapp": row.has_libapp,
            }
            for row in abi_rows
        ],
    } if flutter is not None else None
    report = {
        "schema_version": 1,
        "coverage": {
            "state": state,
            "reason_codes": reason_codes,
            "identified": inventory.total_native_count if inventory is not None else None,
            "retained": len(inventory.retained_entries) if inventory is not None else None,
            "inventory_complete": inventory.complete if inventory is not None else None,
            "parser_invocations": invocations if available else None,
            "parsed": parsed if available else None,
            "hardening_evaluated": hardening if available else None,
            "skipped_before_parse": skips if available else None,
            "materialization_failures": materialization_failures if available else None,
            "elf_bytes_read": analysis.total_elf_bytes_read if available else None,
            "budget_limited": bool(budget_reasons) if available or budget_reasons else None,
            "budget_reasons": sorted(budget_reasons),
        },
        "flutter_packaging": flutter_report,
        "libraries": libraries,
        "presentation": {
            "libraries_omitted": len(binaries) - len(libraries),
            "text_values_omitted": text_omitted,
        },
    }
    if flutter_projection is not None:
        report["flutter_analysis"] = flutter_projection
    return report


def _summary_lines(report: NativeReport) -> list[str]:
    coverage = report["coverage"]
    lines = [f"Native coverage: {coverage['state']}"]
    if coverage["identified"] == 0 and coverage["state"] == "COMPLETE":
        return [lines[0] + " — No Native libraries in the authoritative inventory."]
    if coverage["identified"] is not None:
        lines.append(f"Identified: {coverage['identified']} | Retained: {coverage['retained']}")
        if not coverage["inventory_complete"]:
            lines.append("The authoritative inventory was truncated.")
    if coverage["parsed"] is not None:
        lines.append(
            f"Parser invocations: {coverage['parser_invocations']} | Parsed: {coverage['parsed']} | "
            f"Hardening evaluated: {coverage['hardening_evaluated']} | "
            f"Skipped before parsing: {coverage['skipped_before_parse']} | "
            f"Materialization failures: {coverage['materialization_failures']} | "
            f"ELF bytes read: {coverage['elf_bytes_read']}"
        )
    if coverage["reason_codes"]:
        lines.append("Coverage reasons: " + ", ".join(coverage["reason_codes"]))
    if coverage["budget_reasons"]:
        lines.append("Analysis limits reached: " + ", ".join(coverage["budget_reasons"]))
    if report["presentation"]["libraries_omitted"]:
        lines.append(f"Library rows omitted from this report: {report['presentation']['libraries_omitted']}")
    if report["presentation"]["text_values_omitted"]:
        lines.append(f"Text values omitted by length limit: {report['presentation']['text_values_omitted']}")
    flutter = report["flutter_packaging"]
    if flutter is not None:
        lines.append(f"Flutter packaging: {flutter['state']} ({flutter['reason']}). Packaging indicators only.")
        for row in flutter["abis"]:
            signals = [name for name in ("libflutter", "libapp") if row[f"has_{name}"]]
            lines.append(f"  {row['abi']}: {', '.join(name + '.so' for name in signals)}")
        if flutter["abis_omitted"]:
            lines.append(f"Flutter ABI rows omitted from this report: {flutter['abis_omitted']}")
    return lines


def _library_title(library: dict) -> str:
    return f"{library['logical_path']} | ABI: {library['abi']} | {library['status']}"


def _library_lines(library: dict) -> list[str]:
    lines = [f"Declared size: {library['size_bytes']} bytes"]
    if library["parse_reason"]:
        lines.append(f"ELF parser: {library['parse_reason']}")
    if library["integration_reason"]:
        lines.append(f"Native analysis: {library['integration_reason']}")
    elf = library["elf"]
    if elf is not None:
        architecture = elf["architecture"] or "Unknown architecture"
        lines.append(f"{architecture} (e_machine={elf['machine']}), ELF{elf['class_bits']}, {elf['endianness']} endian")
    build_id = library["build_id"]
    if build_id is not None:
        value = build_id["value"] or f"{build_id['status']} ({build_id['reason']})"
        lines.append(f"GNU Build ID: {value}")
    dynamic = library["dynamic"]
    if dynamic is not None:
        if dynamic["soname"] is not None:
            lines.append(f"SONAME: {dynamic['soname']}")
        symbols = dynamic["symbols"]
        lines.append(f"Dynamic symbols: {symbols['status']} ({symbols['reason']})")
        for label, group in (("DT_NEEDED", dynamic["needed"]), ("Imports", symbols["imports"]), ("Exports", symbols["exports"])):
            if group["total"]:
                suffix = f" (+{group['omitted']} omitted)" if group["omitted"] else ""
                lines.append(f"{label} ({group['total']}): {', '.join(group['names'])}{suffix}")
    if library["hardening"] is not None:
        for key, label, _ in _HARDENING:
            observation = library["hardening"][key]
            lines.append(f"{label}: {observation['state']} ({observation['reason']})")
    return lines


def emit_native_report(out: Output, report: NativeReport) -> None:
    out.line("")
    out.line("==>> Native ELF and Flutter packaging")
    for line in _summary_lines(report):
        out.line(line)
    if report["libraries"]:
        out.line("Hardening states describe observed mitigations. Coverage describes processing only.")
        for library in report["libraries"]:
            out.line(_library_title(library))
            for line in _library_lines(library):
                out.line(f"  {line}")
    if "flutter_analysis" in report:
        out.line("")
        out.line("==>> Flutter static analysis")
        for line in flutter_report_lines(report["flutter_analysis"]):
            out.line(line)


def render_native_report_html(report: NativeReport) -> str:
    summary = "".join(f"<p>{escape(line)}</p>" for line in _summary_lines(report))
    rows = []
    for library in report["libraries"]:
        details = "".join(f"<li>{escape(line)}</li>" for line in _library_lines(library))
        rows.append(f"<details><summary>{escape(_library_title(library))}</summary><ul>{details}</ul></details>")
    note = (
        "<p>Hardening states describe observed mitigations. Coverage describes processing only.</p>"
        if rows else ""
    )
    flutter = ""
    if "flutter_analysis" in report:
        lines = "".join(f"<li>{escape(line)}</li>" for line in flutter_report_lines(report["flutter_analysis"]))
        flutter = f"<div id='flutter-analysis'><h3>Flutter static analysis</h3><ul>{lines}</ul></div>"
    return (
        "<section class='section' id='native-analysis'>"
        "<div class='section-head'><h2>Native ELF and Flutter packaging</h2></div>"
        f"{summary}{note}{''.join(rows)}{flutter}</section>"
    )
