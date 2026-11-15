# SDE-01 independent security analysis recovery

## Failure path and scope

At `3772f2d`, preflight accepts only the RC-1 narrow case-distinct resource family. The scanner then marks both whole-APK tools as skipped for `resource-case-extraction-unverified`. That branch previously built source-health records without entering the rule dispatcher or check finalizer. The 43 registered rules therefore produced no check records. Native and Flutter ran before this branch, and the timer started after both. The scan now uses a monotonic clock from entry through analysis and guarded workspace cleanup. Final report serialization follows the recorded analysis time.

The whole-APK extraction guard remains active. The independent reader repeats metadata validation on one opened private snapshot, binds Central Directory records to physical ZIP ordinals and local headers, and verifies exact stored or DEFLATE boundaries, uncompressed lengths and CRCs. It rechecks the snapshot before handing any staged inputs to rules. The recovered files live in the owned workspace and are created exclusively. Every case-fold collision group stays outside the staged tree, with group and member counts in the report. The original APK is unmodified. Each staged member retains the authoritative physical record and hash of the original bytes internally. Public evidence uses an APK member label plus ZIP ordinal, with ELF offsets for recovered Native evidence and no source-line attribution for projected binary XML.

| Source | Supported scope |
| --- | --- |
| Manifest | Exact root member, bounded UTF-8 or Android binary XML. Security-relevant binary attributes are checked against the Android resource IDs and expected types. Unsupported security references and malformed trees do not produce structured conclusions. |
| Network Security Config | Exact named or numeric reference from the verified Manifest. Numeric references require a direct XML entry in `resources.arsc`, a default configuration and the same file across all matching variants. Aliases, unsupported layouts, unresolved references and competing paths are unavailable. A referenced but unverifiable NSC prevents treating the Manifest cleartext declaration alone as effective app-wide policy. |
| Resources | A bounded subset of portable, non-colliding `res/` XML and text/XML assets. Missing, unsafe and outside-scope resources leave this source partial or missing. |
| DEX, Java and Smali | Canonical DEX members reuse DEX-1 materialization and integrity checks. A verified DEX count proves payload integrity. DEX-2/3's JADX evaluation requires an independently isolated execution environment and its consumer is experimental. This path leaves Java and Smali missing, so code-only checks retain their coverage limits. |
| Native strings | Exact retained, successfully parsed ELF members are eligible within the rule filters and source budget. Existing Flutter engine and app-AOT ownership filtering applies. |

The recovery reader admits up to 32 MiB of Central Directory metadata. Manifest and each XML/text resource are bounded at 512 KiB of input. The resource table is bounded at 16 MiB. Optional resource scanning is capped at 128 member attempts and 16 MiB; the referenced NSC is read independently from that sample. Native input is capped at 20 MiB per member, 48 MiB aggregate and 400,000 printable runs across accepted files. Both compressed and expanded sizes are charged for the new bounded passes using the larger declared size. DEX retains its existing limits, additionally constrained by the remaining workspace allowance. The original workspace limits and post-recovery audit apply. Raw staging is removed with the workspace. Layouts outside the supported Android resource grammar, overlays and conflicting configurations need independent confirmation.

The scanner dispatches the original rule groups and finalizes all 43 existing outcomes. Existing evidence and scoring thresholds apply. JSON adds `check_summary`, with the same counts in TXT and HTML. `evaluated` counts decisions with an admissible positive or sufficient inputs for the finalizer to assess them. It can include an `UNKNOWN` whose semantic negative is unprovable. `source_limited` counts decisions whose required source was unavailable, incomplete or in error. `NOT_APPLICABLE` is separate. Guarded scans also publish `source_recovery` without raw member contents, private paths or member hashes. Zero findings with unresolved coverage does not establish security.

The Android layouts and public framework attribute IDs were checked against the pinned Android source. [Resource layouts](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-15.0.0_r1/libs/androidfw/include/androidfw/ResourceTypes.h), [Framework attribute IDs](https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base/android-15.0.0_r1/core/res/res/values/public-final.xml).

## Manual Kali acceptance

Set `RAMO_SDE_APK` to the authorized APK supplied for SDE-01 and `RAMO_CAPSTONE_PYTHON` to the previously approved Capstone Python. Run the block in Kali Bash. Reports and logs stay in a private directory under `/mnt/ramo-build`. The baseline is exported with `git archive`; the working tree and index remain in place.

```bash
set -euo pipefail
umask 077
cd /media/sf_RAMO-Work/ramo
repo="$PWD"
: "${RAMO_SDE_APK:?Set the existing authorized APK path}"
: "${RAMO_CAPSTONE_PYTHON:?Set the approved Capstone Python path}"
test "$(git rev-parse HEAD)" = 3772f2defdc5322f9a57c96ead0a73afeaa1c569
git diff --cached --quiet
git diff --check
work=$(mktemp -d /mnt/ramo-build/sde01.XXXXXX)
mkdir -p "$work"/{tmp,before,after,baseline/ramo}
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache" RAMO_SA3_APPROVED_CAPSTONE=1
export PYTHONPATH="$(dirname "$repo")"
printf 'Private acceptance directory: %s\n' "$work"
git archive 3772f2d | tar -xf - -C "$work/baseline/ramo"
"$RAMO_CAPSTONE_PYTHON" -m compileall -q .
"$RAMO_CAPSTONE_PYTHON" -B -m unittest -v ramo.tests.test_apk_recovery_sde01 \
    ramo.tests.test_case_sensitive_resources ramo.tests.test_dex_1 ramo.tests.test_dex_2 \
    ramo.tests.test_dex_java_evidence ramo.tests.test_flutter_semantic_sa6 \
    ramo.tests.test_source_reporting ramo.tests.test_rule_registry |& tee "$work/focused.log"
"$RAMO_CAPSTONE_PYTHON" -B -m unittest discover -s tests |& tee "$work/regression.log"
(
    cd "$work/baseline"
    PYTHONPATH="$work/baseline" "$RAMO_CAPSTONE_PYTHON" -B -m ramo \
        --path "$RAMO_SDE_APK" --flutter-semantic --log --out "$work/before" --no-color
) |& tee "$work/before.log"
"$RAMO_CAPSTONE_PYTHON" -B -m ramo --path "$RAMO_SDE_APK" --flutter-semantic \
    --log --out "$work/after" --no-color |& tee "$work/after.log"
"$RAMO_CAPSTONE_PYTHON" -B - "$work" <<'PY' |& tee "$work/acceptance.log"
import json
import sys
from html import escape
from pathlib import Path

work = Path(sys.argv[1])

def read(side):
    report, = (work / side).glob("RAMO_*.json")
    return (json.loads(report.read_text(encoding="utf-8")),
            report.with_suffix(".txt").read_text(encoding="utf-8"),
            report.with_suffix(".html").read_text(encoding="utf-8"))

before, _, _ = read("before")
after, txt, html = read("after")
assert before["sha256"] == after["sha256"]
assert before["partial_scan"] and after["partial_scan"]
assert all(tool["status"] == "skipped" for scan in (before, after) for tool in scan["tool_runs"])
assert before["check_results"] == []
summary = after["check_summary"]
assert summary["registered"] == summary["reported"] == len(after["check_results"]) == 43
assert summary["evaluated"] > 0 and summary["source_limited"] > 0
recovery = after["source_recovery"]
assert recovery["collision_groups"] > 0 and recovery["colliding_members"] >= 2
assert recovery["manifest_recovered"]
assert after["coverage"]["java_files"] == after["coverage"]["smali_files"] == 0
assert all(any(check["rule_id"] == finding["rule_id"] for check in after["check_results"])
           for finding in after["findings"])
assert all(evidence.get("apk_entry_ordinal") is not None
           for finding in after["findings"] for evidence in finding["evidences"])
old = dict(before["native_analysis"]["flutter_analysis"]["semantic_analysis"])
new = dict(after["native_analysis"]["flutter_analysis"]["semantic_analysis"])
duration = new.pop("duration_seconds")
old.pop("duration_seconds")
assert old == new and new["status"] == "completed-with-partial-coverage"
assert 0 <= duration <= after["duration_seconds"]
line = next(line.strip() for line in txt.splitlines() if line.strip().startswith("Checks: 43/43"))
assert escape(line) in html
assert not any((work / "tmp").iterdir())
for mode, scan in (("before", before), ("after", after)):
    print("SDE01_SCAN", mode, "duration_seconds", round(scan["duration_seconds"], 3),
          "sources", {row["source_id"]: row["state"] for row in scan["source_results"]},
          "java", scan["coverage"]["java_files"], "smali", scan["coverage"]["smali_files"],
          "checks", len(scan["check_results"]), "findings", sorted({row["rule_id"] for row in scan["findings"]}))
print("SDE01_RECOVERY", recovery)
print("SDE01_CHECKS", summary)
print("SDE01_ACCEPTANCE=PASS")
PY
```

Review each positive finding in the private report against its cited physical member. A zero count is admissible with evaluated checks and explicit remaining source gaps.
