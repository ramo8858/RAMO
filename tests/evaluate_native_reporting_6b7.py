"""Repeatable synthetic timing, Python allocation, and output-size evaluation."""

from __future__ import annotations

import gc
import io
import json
import platform
import tempfile
import tracemalloc
from contextlib import redirect_stdout
from pathlib import Path
from statistics import median
from time import perf_counter

from ramo.core.ingestion import capture_apk_snapshot, preflight_apk
from ramo.native.analysis import analyze_authoritative_native
from ramo.output import Output
from ramo.reporting.html_reporter import build_html_report
from ramo.reporting.json_reporter import report_to_dict
from ramo.reporting.native_report import build_native_report, emit_native_report
from ramo.tests.test_native_reporting_6b7 import (
    expand_stress_metadata,
    make_stress_apk,
    stress_source_health,
)
from ramo.tests.test_source_reporting import make_report


REPEATS = 5


def measure(action):
    action()  # Warm-up is excluded from timing and allocation measurements.
    durations = []
    for _ in range(REPEATS):
        start = perf_counter()
        action()
        durations.append(perf_counter() - start)
    gc.collect()
    tracemalloc.start()
    try:
        result = action()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, {"median_ms": round(median(durations) * 1000, 2), "python_peak_bytes": peak}


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="ramo-native-eval-") as tmp:
        root = Path(tmp)
        apk = make_stress_apk(root)
        snapshot = root / "source.apk"
        capture_apk_snapshot(apk, snapshot)
        preflight = preflight_apk(snapshot)
        if not preflight.ok:
            raise RuntimeError(f"Synthetic fixture preflight failed: {preflight.reason_code}")
        inventory = preflight.native_inventory
        analysis, analysis_metrics = measure(lambda: analyze_authoritative_native(snapshot, inventory, root))
        if any(binary.parse_result is not None and binary.hardening is None for binary in analysis.binaries):
            raise RuntimeError("Synthetic ELF fixture failed to parse")
        dense_analysis = expand_stress_metadata(analysis)
        health = stress_source_health()
        report = make_report(source_results=[health])
        report.partial_scan = True
        report.coverage.native_libs = inventory.total_native_count

        def render(*, native: bool):
            view = build_native_report(inventory, dense_analysis, health) if native else None
            html = build_html_report(report, [], native_report=view)
            structured = report_to_dict(report, native_report=view)
            encoded = json.dumps(structured, ensure_ascii=False, indent=2)
            txt = io.StringIO()
            if view is not None:
                with redirect_stdout(txt):
                    emit_native_report(Output(enable_color=False), view)
            return {
                "html_bytes": len(html.encode("utf-8")),
                "json_bytes": len(encoded.encode("utf-8")),
                "native_txt_bytes": len(txt.getvalue().encode("utf-8")),
            }

        legacy_sizes, legacy_metrics = measure(lambda: render(native=False))
        native_sizes, native_metrics = measure(lambda: render(native=True))
        print(json.dumps({
            "platform": platform.platform(),
            "python": platform.python_version(),
            "timed_repeats": REPEATS,
            "fixture": {
                "apk_bytes": apk.stat().st_size,
                "identified": inventory.total_native_count,
                "parsed": sum(binary.hardening is not None for binary in analysis.binaries),
                "elf_bytes_read": analysis.total_elf_bytes_read,
                "report_stress_names_per_parsed_entry": 2 * 16384 + 512,
            },
            "authoritative_coordinator_only": analysis_metrics,
            "legacy_render": {**legacy_metrics, **legacy_sizes},
            "native_render": {**native_metrics, **native_sizes},
        }, indent=2))


if __name__ == "__main__":
    main()
