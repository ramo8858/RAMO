"""Reconcile authoritative Native archive entries with audited tool output."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from ramo.models import DecompiledLayout, SourceState
from ramo.native.models import NativeArchiveEntry, NativeArchiveInventory, native_logical_key
from ramo.search.binary import inspect_binary_sources
from ramo.search.filters import filter_developer_owned_paths

if TYPE_CHECKING:
    from ramo.core.context import AnalysisContext


@dataclass(frozen=True)
class ReconciledNativeEntry:
    archive_entry: NativeArchiveEntry
    extracted_path: str
    extraction_source: str


@dataclass(frozen=True)
class NativeReconciliation:
    matches: tuple[ReconciledNativeEntry, ...] = ()
    missing_entries: tuple[NativeArchiveEntry, ...] = ()
    conflicting_entries: tuple[NativeArchiveEntry, ...] = ()
    extracted_only_count: int = 0


@dataclass(frozen=True)
class _ExtractedCandidate:
    logical_key: str
    physical_path: str
    source: str
    source_rank: int
    size: int | None


def _relative_logical_path(path: str, root: Path) -> str | None:
    if not str(root):
        return None
    try:
        relative = Path(path).relative_to(root)
    except ValueError:
        return None
    if not relative.parts:
        return None
    return "/".join(relative.parts)


def _candidate_for_path(path: str, layout: DecompiledLayout) -> _ExtractedCandidate | None:
    mappings: tuple[tuple[str, Path, int], ...] = (
        ("apktool", Path(layout.apktool_dir), 0),
        ("jadx", Path(layout.jadx_dir) / "resources", 1),
    )
    for source, root, source_rank in mappings:
        if not (layout.apktool_dir if source == "apktool" else layout.jadx_dir):
            continue
        logical_path = _relative_logical_path(path, root)
        if logical_path is None:
            continue
        try:
            size: int | None = Path(path).stat().st_size
        except OSError:
            size = None
        return _ExtractedCandidate(
            logical_key=native_logical_key(logical_path),
            physical_path=path,
            source=source,
            source_rank=source_rank,
            size=size,
        )
    return None


def reconcile_native_inventory(
    inventory: NativeArchiveInventory,
    layout: DecompiledLayout,
) -> NativeReconciliation:
    """Match bounded archive entries to deterministic, size-consistent output."""

    archive_by_key = {
        native_logical_key(entry.logical_path): entry
        for entry in inventory.retained_entries
    }
    candidates_by_key: dict[str, list[_ExtractedCandidate]] = {}
    extracted_only_count = 0
    for path in sorted(set(layout.native_libs)):
        candidate = _candidate_for_path(path, layout)
        if candidate is None or candidate.logical_key not in archive_by_key:
            if inventory.complete:
                extracted_only_count += 1
            continue
        candidates_by_key.setdefault(candidate.logical_key, []).append(candidate)

    matches: list[ReconciledNativeEntry] = []
    missing: list[NativeArchiveEntry] = []
    conflicts: list[NativeArchiveEntry] = []
    for entry in inventory.retained_entries:
        key = native_logical_key(entry.logical_path)
        candidates = sorted(
            candidates_by_key.get(key, ()),
            key=lambda item: (item.source_rank, item.physical_path),
        )
        valid = [
            candidate
            for candidate in candidates
            if candidate.size == entry.uncompressed_size
        ]
        if any(candidate.size != entry.uncompressed_size for candidate in candidates):
            conflicts.append(entry)
        if not valid:
            missing.append(entry)
            continue
        chosen = valid[0]
        matches.append(ReconciledNativeEntry(
            archive_entry=entry,
            extracted_path=chosen.physical_path,
            extraction_source=chosen.source,
        ))

    return NativeReconciliation(
        matches=tuple(matches),
        missing_entries=tuple(missing),
        conflicting_entries=tuple(conflicts),
        extracted_only_count=extracted_only_count,
    )


def _record_inventory_truncation(
    ctx: "AnalysisContext",
    inventory: NativeArchiveInventory,
) -> None:
    events = (
        (
            inventory.entry_limit_exceeded,
            "native-inventory-entry-limit",
            "Native archive inventory exceeded the retained entry limit.",
        ),
        (
            inventory.byte_limit_exceeded,
            "native-inventory-byte-limit",
            "Native archive inventory exceeded the retained declared-byte limit.",
        ),
    )
    for active, reason_code, note in events:
        if not active:
            continue
        ctx.source_health.record_item(
            "native_strings",
            SourceState.PARTIAL,
            item_key=reason_code,
            reason_codes=(reason_code,),
            coverage_notes=(note,),
            observed=False,
            failed=False,
            skipped=True,
        )


def apply_native_inventory_health(
    ctx: "AnalysisContext",
    inventory: NativeArchiveInventory,
    reconciliation: NativeReconciliation,
) -> None:
    """Select authoritative string inputs and emit bounded symbolic health."""

    if inventory.total_native_count == 0:
        if inventory.complete and reconciliation.extracted_only_count == 0:
            empty_note = "Authoritative APK inventory contains no Native libraries."
            for source_id in ("native_binary", "native_strings"):
                ctx.source_health.record_item(
                    source_id,
                    SourceState.COMPLETE,
                    item_key="native-inventory-empty",
                    coverage_notes=(empty_note,),
                )
            ctx.native_app_files = []
            return
        mismatch_note = "Extracted Native output conflicts with the authoritative APK inventory."
        for source_id in ("native_binary", "native_strings"):
            ctx.source_health.record_item(
                source_id,
                SourceState.PARTIAL,
                item_key="native-extraction-mismatch",
                reason_codes=("native-extraction-mismatch",),
                coverage_notes=(mismatch_note,),
                observed=False,
                failed=True,
            )
        ctx.native_app_files = []
        return

    binary_reasons = ["native-structured-analysis-unsupported"]
    binary_notes = ["Structured Native binary analysis is not implemented in this milestone."]
    if inventory.entry_limit_exceeded:
        binary_reasons.append("native-inventory-entry-limit")
        binary_notes.append("Native archive inventory exceeded the retained entry limit.")
    if inventory.byte_limit_exceeded:
        binary_reasons.append("native-inventory-byte-limit")
        binary_notes.append("Native archive inventory exceeded the retained declared-byte limit.")
    ctx.source_health.record_item(
        "native_binary",
        SourceState.UNSUPPORTED,
        item_key="native-binary-present",
        reason_codes=tuple(sorted(binary_reasons)),
        coverage_notes=tuple(sorted(binary_notes)),
        observed=False,
        failed=False,
        skipped=True,
    )

    _record_inventory_truncation(ctx, inventory)

    conflict_keys = {
        native_logical_key(entry.logical_path)
        for entry in reconciliation.conflicting_entries
    }
    for entry in reconciliation.missing_entries:
        mismatch = native_logical_key(entry.logical_path) in conflict_keys
        reason_code = "native-extraction-mismatch" if mismatch else "native-extraction-missing"
        note = (
            "An authoritative Native entry did not match extracted output."
            if mismatch
            else "An authoritative Native entry was missing from extracted output."
        )
        ctx.source_health.record_item(
            "native_strings",
            SourceState.MISSING,
            item_key=f"{reason_code}:{native_logical_key(entry.logical_path)}",
            reason_codes=(reason_code,),
            coverage_notes=(note,),
            observed=False,
            failed=True,
        )

    matched_by_key = {
        native_logical_key(match.archive_entry.logical_path): match
        for match in reconciliation.matches
    }
    for entry in reconciliation.conflicting_entries:
        key = native_logical_key(entry.logical_path)
        if key not in matched_by_key:
            continue
        ctx.source_health.record_item(
            "native_strings",
            SourceState.PARTIAL,
            item_key=f"native-extraction-mismatch:{key}",
            reason_codes=("native-extraction-mismatch",),
            coverage_notes=("Duplicate Native extraction output was inconsistent.",),
            observed=False,
            failed=True,
        )

    if reconciliation.extracted_only_count:
        ctx.source_health.record_item(
            "native_strings",
            SourceState.PARTIAL,
            item_key="native-extracted-only",
            reason_codes=("native-extraction-mismatch",),
            coverage_notes=("Extracted Native output was absent from the authoritative APK inventory.",),
            observed=False,
            failed=True,
        )

    matched_paths = [match.extracted_path for match in reconciliation.matches]
    eligible_paths = filter_developer_owned_paths(
        matched_paths,
        app_package=ctx.app_package,
        keep_native=True,
    )
    eligible_set = set(eligible_paths)
    for match in reconciliation.matches:
        if match.extracted_path in eligible_set:
            continue
        ctx.source_health.record_item(
            "native_strings",
            SourceState.PARTIAL,
            item_key=f"native-item-filtered:{native_logical_key(match.archive_entry.logical_path)}",
            reason_codes=("native-item-filtered",),
            coverage_notes=("One or more Native items remain outside current printable-string inspection.",),
            observed=False,
            failed=False,
            skipped=True,
        )

    ctx.native_app_files = eligible_paths
    inspect_binary_sources(ctx.native_app_files, ctx.source_health)
