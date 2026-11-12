"""Manual Kali evaluation for an authorized APK in an externally isolated VM."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from ramo.core.dex_jadx import DexJadxResult, evaluate_dex_jadx
from ramo.core.ingestion import ApkSnapshotError, capture_apk_snapshot
from ramo.core.workspace import temporary_scan_workspace


def _summary(result: DexJadxResult) -> dict:
    runs = []
    for run in result.runs:
        summary = asdict(run)
        if summary["output"] is not None:
            del summary["output"]["_fingerprint"]
        summary["peak_group_memory_bytes"] = None
        runs.append(summary)
    return {
        "status": result.status,
        "reasons": result.reasons,
        "jadx_version": result.jadx_version,
        "expected_dex": result.expected_dex,
        "verified_dex": result.verified_dex,
        "source_aliases": asdict(result.source_aliases) if result.source_aliases is not None else None,
        "submitted_dex": result.submitted_dex,
        "zero_exit_dex": result.clean_exits,
        "failed_submissions": result.failed_submissions,
        "dex_with_usable_java": result.usable_output_dex,
        "runs": runs,
    }


def _repeat_comparison(first: DexJadxResult, second: DexJadxResult) -> dict[int, bool | None]:
    second_outputs = {run.ordinal: run.output for run in second.runs}
    return {
        run.ordinal: (
            run.output.same_tree(other)
            if run.output is not None and (other := second_outputs.get(run.ordinal)) is not None
            else None
        )
        for run in first.runs
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authorized_apk", type=Path)
    parser.add_argument("--jadx", type=Path, help="absolute path to a trusted local JADX 1.5.5 installation")
    parser.add_argument("--repeat", action="store_true", help="compare paths and bytes in two runs")
    parser.add_argument("--trusted-offline-environment", action="store_true", required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        print(json.dumps({"status": "not-invoked", "reason": "kali-required"}))
        return 2

    try:
        with temporary_scan_workspace() as workspace:
            snapshot = workspace.input_dir / "source.apk"
            capture_apk_snapshot(args.authorized_apk, snapshot)
            results = [
                evaluate_dex_jadx(snapshot, trusted_offline_environment=True, executable=args.jadx)
                for _ in range(2 if args.repeat else 1)
            ]
        payload = {
            "runs": [_summary(result) for result in results],
            "snapshot_workspace_path_removed": not workspace.root.exists(),
            "peak_memory_measurement": "unavailable",
        }
        if args.repeat:
            payload["same_observed_java_tree_by_ordinal"] = _repeat_comparison(*results)
        print(json.dumps(payload, indent=2))
        return 0 if all(result.usable_output_dex for result in results) else 2
    except ApkSnapshotError as error:
        reason = error.reason_code
    except (OSError, RuntimeError):
        reason = "evaluation-workspace-error"
    print(json.dumps({"status": "not-invoked", "reason": reason}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
