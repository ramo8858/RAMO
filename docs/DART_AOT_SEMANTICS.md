# Dart AOT semantic analysis

## SA-6 production Flutter semantic analysis

Independent Kali acceptance at `71a4bb6` passed 11 focused SA-5 tests and 1,531 full-suite cases with four skips. The authorized artifact yielded 172,171 recovered objects, 25,092 Function names, 25,091 Class and Library associations, 21,762 executable ranges and 329,668 resolved references. SA-3 decoded 65,536 words. SA-5 analyzed 559 of 22,932 eligible Functions (553 partial and 22,373 unexamined), with 512 ranges, 23,128 decoded words, 5,843 blocks, 7,580 CFG edges, 2,009 calls, 502 cross-references and 19,781 value-flow steps. The comparator matched and the detector produced zero observations. These are the accepted SA-5 results.

### CLI and dependency

`--flutter-semantic` implies `--flutter`, including eligibility for `--flutter-engine-catalog`. Default scans omit the Flutter section as before. Structural-only Flutter reports show a disabled semantic status. An opted-in scan without an eligible ARM64 libapp reports unavailable analysis and skips the decoder and snapshot parser. The RAMO CLI runs on Kali Linux. The target is a little-endian Android ARM64 product snapshot matching the pinned Dart 3.6 structural candidate and compressed-pointer layout. The runtime profile remains unauthenticated.

Reuse the approved Capstone environment if available. For a new Kali environment, install a reviewed wheel explicitly and compare its SHA-256 to the pinned release's wheel metadata before approving it. RAMO checks the Python distribution and binding versions and the native API major/minor, then initializes ARM64 decoding. Keep the import and dynamic library search paths under operator control. Capstone is optional, under the BSD 3-clause license, and is neither installed nor redistributed by RAMO. Existing Structural Flutter, Native and Java/DEX behavior works without it. [Pinned release and wheels](https://pypi.org/project/capstone/5.0.6/#files), [License](https://github.com/capstone-engine/capstone/blob/5.0.6/LICENSE.TXT).

```bash
python3 -m venv /mnt/ramo-build/ramo-capstone-5.0.6
/mnt/ramo-build/ramo-capstone-5.0.6/bin/python -m pip install --only-binary=:all: 'capstone==5.0.6'
cd /media/sf_RAMO-Work
/mnt/ramo-build/ramo-capstone-5.0.6/bin/python -c 'from ramo.native.dart_semantic.arm64 import load_capstone; load_capstone(); print("CAPSTONE_ARM64=ready")'
```

### Report contract and coverage

Version 1 extends `native_analysis.flutter_analysis.semantic_analysis` with status, reason, supported profile/ABI, required backend, ZIP ordinal when selected, elapsed time when measured, budgets and observed reads, recovery and scoped Function coverage, ARM64/CFG counters, call destinations, and detector dispositions. Status values are `disabled`, `unsupported`, `incomplete`, `failed` and `completed-with-partial-coverage`. A null observation count means no detector result is available. A completed result with count zero describes only the sampled normal flow. The analysis provides no security PASS.

`SA5-DART-PRNG-001` retains its informational direct-call contract. Up to 16 public rows contain the fixed rule ID, status, confidence and numerical ELF and virtual addresses. Counts account for omitted rows. Raw bytes, names from the snapshot, register facts, secret values and physical paths stay outside the semantic projection. One text projection feeds TXT and escaped HTML. Invalid semantic projection data yields a fixed failure record. General report I/O uses the scanner's existing failure handling.

The existing exact-entry Native materialization supplies one descriptor. Semantic analysis reads at most 21,234,176 additional bytes for one exact `lib/arm64-v8a/libapp.so` per APK, within existing per-ELF and scan-wide budgets. Native parsing, Flutter indicators, engine identity and structural analysis have priority. Failed attempts charge the grant when actual reads are unknown. The validated limits of 512 ranges, up to 512 bytes per range, 256 KiB executable bytes and 262,144 value-flow steps still apply. Descriptor mutation or member cleanup failure discards provisional observations. The private evaluators remain separate and write exclusive owner-only ledgers. Production publishes the bounded projection after workspace cleanup.

The case-sensitive resource guard continues to skip JADX/Apktool extraction. It retains Native and Flutter evidence from the verified descriptor. Remaining gaps include partial Function coverage, indirect dispatch, unverified ObjectPool binding, exception edges, unsupported Dart profiles, source reconstruction and additional semantic detectors. Capstone decodes in process. Python-level decoding and resource failures produce status, while a native decoder crash or host termination falls outside that error handling.

### SA-6 Kali final acceptance

Use the authorized paths supplied for SA-6. Set the nine variables below and run the block in Kali Bash. It keeps the three production scan modes, the independent witness and persistent logs in private Kali storage under `/mnt/ramo-build`. The existing SA-5 acceptance and regression logs remain baseline records.

```bash
set -euo pipefail
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_CAPSTONE_PYTHON:?Set the approved Capstone Python path}"
: "${RAMO_SA6_APK:?Set the authorized APK path}"
: "${RAMO_SA5_LEDGER:?Set the accepted SA-5 semantic ledger path}"
: "${RAMO_SA4_LEDGER:?Set the accepted SA-4 graph ledger path}"
: "${RAMO_SA3_CAPSTONE_LEDGER:?Set the accepted SA-3 Capstone ledger path}"
: "${RAMO_SA2_LEDGER:?Set the accepted SA-2 ledger path}"
: "${RAMO_SA1_LEDGER:?Set the accepted SA-1 ledger path}"
: "${RAMO_SA0_LEDGER:?Set the accepted SA-0 ledger path}"
: "${RAMO_FL5B_LEDGER:?Set the accepted FL-5B ledger path}"
work=$(mktemp -d /mnt/ramo-build/sa6.XXXXXX)
mkdir "$work"/{tmp,default,structural,semantic}
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache" RAMO_SA3_APPROVED_CAPSTONE=1
exec > >(tee -a "$work/acceptance.log") 2>&1
printf 'Private acceptance directory: %s\n' "$work"
test "$(git rev-parse HEAD)" = 71a4bb600436ab20e6d9e6db9faf7ab3dbcfe376
git diff --cached --quiet
git diff --check
"$RAMO_CAPSTONE_PYTHON" -m compileall -q .
"$RAMO_CAPSTONE_PYTHON" -B -c 'from ramo.native.dart_semantic.arm64 import load_capstone; load_capstone(); print("CAPSTONE_ARM64=ready")'
"$RAMO_CAPSTONE_PYTHON" -B -m unittest -v ramo.tests.test_flutter_semantic_sa6 \
    ramo.tests.test_dart_snapshot_sa5 ramo.tests.test_dart_snapshot_sa4 ramo.tests.test_dart_snapshot_sa3 \
    ramo.tests.test_dart_snapshot_sa2 ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0 \
    ramo.tests.test_flutter_aot_fl6 ramo.tests.test_case_sensitive_resources ramo.tests.test_dex_1 \
    ramo.tests.test_dex_2 ramo.tests.test_rule_registry |& tee "$work/focused.log"
"$RAMO_CAPSTONE_PYTHON" -B -m unittest discover -s tests |& tee "$work/regression.log"
measure=()
if test -x /usr/bin/time; then
    measure=(/usr/bin/time -f 'SA6_PROCESS elapsed_seconds=%e max_rss_kib=%M')
fi
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo --path "$RAMO_SA6_APK" --log --out "$work/default" --no-color
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo --path "$RAMO_SA6_APK" --flutter --log --out "$work/structural" --no-color
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo --path "$RAMO_SA6_APK" --flutter-semantic --log --out "$work/semantic" --no-color
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.evaluate_dart_snapshot_sa5 \
    "$RAMO_SA6_APK" --private-ledger "$work/private-semantic.json"
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.compare_dart_snapshot_sa5 \
    "$RAMO_SA6_APK" "$work/private-semantic.json" "$RAMO_SA4_LEDGER" "$RAMO_SA3_CAPSTONE_LEDGER" \
    "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
"$RAMO_CAPSTONE_PYTHON" -B - "$work" "$RAMO_SA5_LEDGER" <<'PY'
import json
import sys
from html import escape
from pathlib import Path

from ramo.reporting.flutter_semantic_report import semantic_report_lines
from ramo.rules.registry import RULE_REGISTRY

work, prior = map(Path, sys.argv[1:])

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def documents(mode):
    path, = (work / mode).glob("RAMO_*.json")
    return read(path), path.with_suffix(".txt").read_text(encoding="utf-8"), path.with_suffix(".html").read_text(encoding="utf-8")

default, _, _ = documents("default")
structural, _, _ = documents("structural")
enabled, txt, html = documents("semantic")
assert "flutter_analysis" not in default["native_analysis"]
assert len(RULE_REGISTRY) == 43
for field in ("findings", "rule_notes", "check_results", "source_results"):
    assert default[field] == structural[field] == enabled[field], field
legacy, current = (document["native_analysis"]["flutter_analysis"] for document in (structural, enabled))
assert legacy.pop("semantic_analysis")["status"] == "disabled"
semantic = current.pop("semantic_analysis")
assert legacy == current
assert semantic["status"] == "completed-with-partial-coverage"
assert semantic["coverage"] == "partial-normal-flow" and semantic["schema_version"] == 1
private_path = work / "private-semantic.json"
assert private_path.stat().st_mode & 0o777 == 0o600
assert not any((work / "tmp").iterdir())
reference, fresh = read(prior), read(private_path)
assert reference["sa5"] == fresh["sa5"] and reference["sa4"] == fresh["sa4"]
trial = fresh["sa5"]
for field, value in semantic["function_coverage"].items():
    assert value == trial[field], field
for field, value in semantic["arm64_cfg"].items():
    assert value == fresh["sa4"]["counts"][field], field
assert semantic["detector"]["call_dispositions"] == trial["calls"]
assert semantic["detector"]["observation_count"] == trial["calls"]["evidence-supported-observation"]
assert semantic["budget"]["known_bytes_read"] <= semantic["budget"]["granted_read_bytes"]
for line in semantic_report_lines(semantic):
    assert line in txt and f"<li>{escape(line)}</li>" in html
encoded = json.dumps(semantic)
assert str(work) not in encoded and str(work) not in "\n".join(semantic_report_lines(semantic))
assert not any(key in encoded for key in ('"register_values"', '"sa3_objects"', '"bytes":', '"caller"'))
print("SA6_RULES=43")
print("SA6_COVERAGE", semantic["function_coverage"])
print("SA6_RESOURCES", semantic["budget"], "duration_seconds", semantic["duration_seconds"])
print("SA6_OBSERVATIONS", semantic["detector"]["observation_count"])
print("SA6_PRODUCTION_ACCEPTANCE=PASS")
PY
```

## SA-5 private semantic security detection

The approved starting point is `e3a43d0`. Independent SA-4 acceptance matched the authorized ELF with 50 focused Kali passes and 1,521 passes plus three skips in full discovery. The operator observed 22,932 eligible Functions, 538 analyzed, 535 partial, and 512 sampled ranges. The sample yielded 27,539 decoded words, 6,953 blocks (5,635 reachable), 9,095 edges and 2,357 calls. Calls comprised 797 resolved entries, 917 runtime stubs, 12 shared entries, 400 unmapped executable targets and 231 unresolved indirect calls. SA-4 recorded 520 cross-references, 22,963 flow steps and 12,707 unsupported IR words. These are baseline SA-4 counts.

### Detector contract

`SA5-DART-PRNG-001` records an informational observation when original ARM64 `BL` bytes establish a call from a uniquely attributed Function to a uniquely attributed entry whose recovered SDK identity is `dart:math::_Random.nextInt`. The detector follows typed Function → Class → Library references and verifies the Function kind, method name and library URI. For a mangled `_Random` it checks the numeric suffix against the same Library's recovered private key. Source at the pinned Dart revision implements the default generator with multiply-with-carry and gives `_SecureRandom` a separate implementation. Snapshot metadata and executable links are checked structurally. SDK authenticity and the runtime profile remain unverified. [Dart implementation](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/sdk/lib/_internal/vm/lib/math_patch.dart#L182-L221), [Dart API](https://api.dart.dev/dart-math/Random-class.html), [Dart private names](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.cc#L14970-L15044).

A positive record requires a modeled path from a validated sampled entry to the call block. SA-5 narrows SA-4 reachability to opcode families with a supported fallthrough or transfer witness. It stops this proof at unmodeled effects, unknown controls and indirect calls. Conditional edges and earlier direct-call continuations describe possible normal flow, with no predicate or return proof. Missing coverage elsewhere in a range can coexist with a positive local witness. The signed PC-relative immediate establishes the destination address. Argument placement, the generator seed, the returned value and its downstream use are unproven, even when SA-4 records known, unknown or conflicting register facts. The reviewer should trace the result to its consumer and consider `Random.secure()` if that operation requires cryptographic randomness. Related taxonomy describes the security topic and does not record an audit or weakness verdict. [MASVS-CRYPTO-1](https://mas.owasp.org/MASVS/controls/MASVS-CRYPTO-1/), [MASWE-0012](https://mas.owasp.org/MASWE/MASVS-CRYPTO/MASWE-0012/), [MASTG-TEST-0204](https://mas.owasp.org/MASTG/tests/android/MASVS-CRYPTO/MASTG-TEST-0204/), [CWE-338](https://cwe.mitre.org/data/definitions/338.html).

| Classification | Meaning in the private trial |
| --- | --- |
| `evidence-supported-observation` | Typed, unique identities and a reachable, byte-witnessed direct call. Confidence applies to the scoped call claim. |
| `review-required-candidate` | A typed target candidate exists with shared or ambiguous attribution, an incomplete caller identity or a path outside the narrower witness. |
| `insufficient-evidence` | A sampled call lacks a qualified target, including unresolved indirect calls. This also includes ordinary unrelated calls. |
| `unsupported-analysis` | A modeled cross-range B is a tail-call candidate outside this detector. Unsupported snapshot and unavailable tool errors stop the run without publishing a ledger. |

Recorded observations carry the rule ID, caller and target identity references, Code and table identities, entry variants, ELF file offset, virtual address, original call word, destination and control/value provenance. The category, limitations, taxonomy and guidance are shared at the rule declaration. The ledger deduplicates by role, caller table row and site for this single rule, and retains up to 1,024 positive records, with a count of additional qualifying sites. Review, insufficient and unsupported sites are counted. Their underlying sampled calls remain in the private graph. Zero observations is a valid partial result.

### Targeting, limits and independent validation

SA-5 reuses the SA-0 descriptor transaction, SA-3 recovery and SA-4 graph and data-flow budgets. It gives up to 384 attributed ranges priority, with exact candidate metadata first and bounded name/URI hints second. It spreads the remainder by table order, retaining at least 128 spread slots when 512 or more ranges are eligible. When hints are scarce, spread fills the available slots. No extra executable reads are spent on selection. Function counters include aliases. Analyzed means at least one reachable decoded word. Partially analyzed counts those analyzed Functions with SA-4 range issues. Unexamined means eligible minus analyzed, including selected Functions without a reachable decoded word. Fully unenumerated records are outside the denominator. The overall coverage is `partial-normal-flow`.

The existing caps are 512 ranges, 512 bytes per range, 256 KiB and 65,536 instruction words per artifact, and 4,096 worklist transfers per range with 262,144 total. The trial reuses the SA-3 instruction, reader, object, pool and reference limits. Its extra work is bounded by recovered Functions, the sampled CFG and the call-site count. The serialized graph plus observations has a 64 MiB ceiling. The exclusive owner-only ledger is published after original descriptor and workspace cleanup checks pass. Console status and the acceptance summary omit paths, strings, offsets, hashes and instruction bytes. The trial is invoked separately from production and carries no risk or report decision.

The comparator reopens the authorized APK through the accepted SA-0 to SA-3 chain, verifies the prior SA-4 graph and the newly selected graph, and reconstructs typed identities, reachable blocks on the narrower opcode model, original branch targets and observation records without calling the detector. It checks missing and added observations as well as their coordinates and the counted dispositions. It does not independently re-run general Capstone, prove actual runtime reachability, replay all register facts or authenticate the SDK implementation. Inline calls, stripped identities, unsupported exceptional paths, unmapped dispatch and sampling can all conceal real usage.

Deferred categories include network protocols and TLS validation, which need resolved APIs and verified protocol or callback behavior. Other crypto configurations need verified argument types and values. Logging and storage need sensitive-source provenance and a resolved consumer. Hardcoded secrets need verified use through object-pool, stack or interprocedural evidence. Before SA-6, use the accepted Kali comparison, report measured coverage, peak memory and runtime, assess precision and recall on controlled fixtures and separately review any opt-in evidence contract, per-ABI coverage, failure isolation and report privacy.

### SA-5 Kali acceptance

Set the eight environment variables below to the existing private artifact paths and approved Python supplied for SA-5. Run the block in Kali Bash. An empty set of observations can pass if the scoped comparison, budgets and privacy checks pass. Keep the resulting ledger on Kali.

```bash
set -euo pipefail
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_CAPSTONE_PYTHON:?Set the approved Capstone Python path}"
: "${RAMO_SA5_APK:?Set the authorized APK path}"
: "${RAMO_SA4_LEDGER:?Set the accepted SA-4 graph ledger path}"
: "${RAMO_SA3_CAPSTONE_LEDGER:?Set the accepted SA-3 Capstone ledger path}"
: "${RAMO_SA2_LEDGER:?Set the accepted SA-2 ledger path}"
: "${RAMO_SA1_LEDGER:?Set the accepted SA-1 ledger path}"
: "${RAMO_SA0_LEDGER:?Set the accepted SA-0 ledger path}"
: "${RAMO_FL5B_LEDGER:?Set the accepted FL-5B ledger path}"
test "$(git rev-parse HEAD)" = e3a43d0e2ba073303239cc0590d34c311fdc9358
git diff --cached --quiet
work=$(mktemp -d /mnt/ramo-build/sa5.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache"
export RAMO_SA3_APPROVED_CAPSTONE=1
"$RAMO_CAPSTONE_PYTHON" -m compileall -q .
"$RAMO_CAPSTONE_PYTHON" -B -m unittest -v ramo.tests.test_dart_snapshot_sa5 ramo.tests.test_dart_snapshot_sa4 ramo.tests.test_dart_snapshot_sa3 ramo.tests.test_dart_snapshot_sa2 ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0
"$RAMO_CAPSTONE_PYTHON" -B -m unittest discover -s tests
git diff --check
measure=()
if test -x /usr/bin/time; then
    measure=(/usr/bin/time -f 'SA5_PROCESS elapsed_seconds=%e max_rss_kib=%M')
fi
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.evaluate_dart_snapshot_sa5 \
    "$RAMO_SA5_APK" --private-ledger "$work/semantic.json"
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.compare_dart_snapshot_sa5 \
    "$RAMO_SA5_APK" "$work/semantic.json" "$RAMO_SA4_LEDGER" "$RAMO_SA3_CAPSTONE_LEDGER" \
    "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
"$RAMO_CAPSTONE_PYTHON" -B - "$work/semantic.json" <<'PY'
import json
import os
import sys
from pathlib import Path

ledger = Path(sys.argv[1])
info = ledger.stat()
assert info.st_uid == os.getuid() and info.st_mode & 0o777 == 0o600
assert 0 < info.st_size <= 64 << 20
assert not any((ledger.parent / "tmp").iterdir())
with ledger.open(encoding="utf-8") as file:
    result = json.load(file)
graph, trial = result["sa4"], result["sa5"]
assert graph["backend"] == "capstone-5.0.6" and trial["coverage"] == "partial-normal-flow"
counts = graph["counts"]
assert 0 < counts["ranges"] <= 512 and 0 < counts["executable_bytes"] <= 256 << 10
assert 0 < counts["decoded"] <= counts["instructions"] <= 65_536
assert counts["value_flow_steps"] <= 262_144
assert 0 <= trial["partially_analyzed_functions"] <= trial["analyzed_functions"] <= trial["selected_functions"] <= trial["eligible_functions"]
assert trial["unexamined_functions"] == trial["eligible_functions"] - trial["analyzed_functions"]
assert sum(trial["calls"].values()) == counts["calls"]
assert len(trial["observations"]) <= 1024
assert trial["calls"]["evidence-supported-observation"] == len(trial["observations"]) + trial["withheld_observations"]
print("SA5_COVERAGE", {key: trial[key] for key in ("coverage", "eligible_functions", "selected_functions",
      "analyzed_functions", "partially_analyzed_functions", "unexamined_functions", "withheld_observations")})
print("SA5_CALLS", trial["calls"])
print("SA5_RESOURCES", {key: counts[key] for key in ("ranges", "executable_bytes", "instructions", "value_flow_steps")},
      "ledger_bytes", info.st_size)
print("SA5_ACCEPTANCE=PASS")
PY
```

## SA-4 private ARM64 graphs and register flow

The operator accepted SA-3 on Kali at `02de34a`: 1,511 full-suite passes with two skips, 15 Capstone-focused passes, and matching independent evidence. The approved APK yielded 172,171 object records, 25,092 recovered Function names, one isolate ObjectPool, 21,762 executable ranges and 65,536 Capstone-decoded words in a 262,144-byte sample. The isolate fill stopped at CID 28, ELF offset 3,283,072. These are baseline observations.

### Boundaries and Dart semantics

- SA-4 runs inside the SA-0 descriptor transaction and uses SA-3's verified objects, table rows, Code associations, executable mapping and Capstone 5.0.6. It derives checked, unchecked and monomorphic entry variants from each retained Code record. A table row bounds the range from above and can include padding or data. Calls resolve against exact supported entry addresses. A target can have several Function IDs in one row, several row candidates, a verified null-owner runtime stub, or an unresolved destination. The ledger keys destinations by address so repeated calls share alias lists. Unconditional B edges beyond a row are tail-call candidates. BLR remains unresolved, including closure calls and table dispatch. [Dart entry lookup](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L9409-L9445), [Code owners and stubs](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.cc#L18675-L18692), [closure entry-point initialization](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L5256-L5292).
- The compiler reserves PP=x27, THR=x26, dispatch=x21, CODE=x24 and Dart SP=x15 on this profile. AOT launch setup loads the global pool through THR and removes the object tag before storing PP. Pool loaders can use the single-instruction scaled offset or a multi-instruction address sequence. Exact single-instruction `ldr Xt,[x27,#imm]` geometry with an unproven base gives a slot candidate. A known numeric base instead gives a memory-address observation. Neither the existence of one recovered pool nor entry into a Function proves the runtime binding between PP and that pool. The pool inventory independently counts immediate, tagged, Code, unresolved and runtime-reset evidence. The register model assigns no resolved pool object to sampled loads. [Register conventions](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/constants_arm64.h#L144-L156), [global setup](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/assembler/assembler_arm64.cc#L1388-L1394), [pool load paths](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/assembler/assembler_arm64.cc#L439-L461).
- CID 28 is ExceptionHandlers. Its allocation records handler counts. Fill writes the packed async flag and count, one handled-types reference and per-entry PC offsets, outer try indices and flags. These records are relevant to exceptional control flow. SA-4 limits the CFG to modeled normal edges and preserves CID 28 as the snapshot stop. Validated functions and code can be analyzed with that stop intact. [ExceptionHandlers serialization](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L3737-L3829), [packed header](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/raw_object.h#L2399-L2425).

The CFG splits at known entry points, local branch targets, and instructions following transfers. It distinguishes sampled, unsampled, outside-range, invalid and unavailable successors. Reachability starts at each sampled entry, follows only modeled edges and is local to a range. A call continuation represents a possible return. Unknown bytes or an unsupported control instruction end a modeled path. Some ordinary instruction families retain fallthrough while invalidating register state. Statistics distinguish selected aliases, aliases whose range has a reachable decoded word, partial ranges, unsupported IR and decoded words. A sample that misses every valid entry contributes zero analyzed Functions.

The IR models move-wide constants, register copies, selected non-flag-setting add/subtract forms, ADR/ADRP, selected literal and unsigned-offset integer loads and stores, and explicit control transfers. It preserves constant and address facts, pool geometry candidates, conflicting joins and unknown values. Calls invalidate registers after recording the modeled incoming x0–x7 state. Those observations do not describe a Dart signature, formal argument placement, or all feasible paths. Loads do not read target program memory. There is no stack or alias model, predicate refinement, dispatch/closure resolution, recursion expansion or exception propagation. Worklist exhaustion discards that range's value facts and retains its structural graph.

### Sampling and verification

SA-3 samples in table order and can spend its executable budget before reaching later entries. SA-4 spreads up to 512 attributed ranges evenly through table order, including both ends, or accepts up to 512 explicit `--select ROLE:FUNCTION_ID` values. Aliases selecting the same row share one sample. This yields bounded positional coverage of at most 2.36% of the supplied SA-3 range count before counting aliases. Each range reads at most 512 bytes, with no increase to the 256 KiB and 65,536-word artifact ceilings. Selected ranges can omit interior blocks or even some entry variants. A range's worklist accepts at most 4,096 instruction transfers and the artifact at most 262,144, plus one final pass over sampled reachable instructions. The graph ledger is capped at 64 MiB. SA-3 object, reference, table and ELF limits still apply, and all output depends on successful descriptor rechecks and workspace cleanup.

The independent comparator first revalidates the accepted SA-3 mapping and earlier ledgers against the original APK. Then it checks selected coordinates, original words, supported branch encodings and targets, CFG partition, reachability, runtime-stub and shared-destination witnesses, pool summaries and PC-relative and pool-geometry witnesses. Register-lattice results for arithmetic, copies, conflicts and invalidation have separate synthetic expected cases. The byte comparator does not replay general Capstone or prove the entire register model independently.

### SA-4 Kali acceptance

Use the already approved Capstone Python and the private paths supplied for SA-4. Set `RAMO_CAPSTONE_PYTHON`, `RAMO_SA4_APK`, `RAMO_SA3_CAPSTONE_LEDGER`, `RAMO_SA2_LEDGER`, `RAMO_SA1_LEDGER`, `RAMO_SA0_LEDGER` and `RAMO_FL5B_LEDGER` to those paths. To additionally compare against the accepted SA-3 witness-only ledger, set `RAMO_SA3_WITNESS_LEDGER`. Use Bash on Kali. Keep the ledger inside the private directory and share only the summary.

```bash
set -euo pipefail
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_CAPSTONE_PYTHON:?Set the approved Capstone Python path}"
: "${RAMO_SA4_APK:?Set the authorized APK path}"
: "${RAMO_SA3_CAPSTONE_LEDGER:?Set the accepted SA-3 Capstone ledger path}"
: "${RAMO_SA2_LEDGER:?Set the accepted SA-2 ledger path}"
: "${RAMO_SA1_LEDGER:?Set the accepted SA-1 ledger path}"
: "${RAMO_SA0_LEDGER:?Set the accepted SA-0 ledger path}"
: "${RAMO_FL5B_LEDGER:?Set the accepted FL-5B ledger path}"
work=$(mktemp -d /mnt/ramo-build/sa4.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache"
"$RAMO_CAPSTONE_PYTHON" -m compileall -q .
RAMO_SA3_APPROVED_CAPSTONE=1 "$RAMO_CAPSTONE_PYTHON" -B -m unittest -v ramo.tests.test_dart_snapshot_sa4 ramo.tests.test_dart_snapshot_sa3 ramo.tests.test_dart_snapshot_sa2 ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0
RAMO_SA3_APPROVED_CAPSTONE=1 "$RAMO_CAPSTONE_PYTHON" -B -m unittest discover -s tests
git diff --check
measure=()
if test -x /usr/bin/time; then
    measure=(/usr/bin/time -f 'SA4_PROCESS elapsed_seconds=%e max_rss_kib=%M')
fi
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.evaluate_dart_snapshot_sa4 "$RAMO_SA4_APK" --private-ledger "$work/graphs.json"
"${measure[@]}" "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.compare_dart_snapshot_sa4 "$RAMO_SA4_APK" "$work/graphs.json" "$RAMO_SA3_CAPSTONE_LEDGER" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
if test -n "${RAMO_SA3_WITNESS_LEDGER:-}"; then
    "$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.compare_dart_snapshot_sa4 "$RAMO_SA4_APK" "$work/graphs.json" "$RAMO_SA3_WITNESS_LEDGER" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
fi
"$RAMO_CAPSTONE_PYTHON" -B - "$work/graphs.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

ledger = Path(sys.argv[1])
size = ledger.stat().st_size
assert 0 < size <= 64 << 20 and ledger.stat().st_mode & 0o777 == 0o600
assert not any((ledger.parent / "tmp").iterdir())
with ledger.open(encoding="utf-8") as lease:
    run = json.load(lease)["sa4"]
counts = run["counts"]
assert run["backend"] == "capstone-5.0.6"
assert 0 < counts["ranges"] <= 512 and 0 < counts["executable_bytes"] <= 256 << 10
assert 0 < counts["decoded"] <= counts["instructions"] <= 65_536
assert 0 < counts["analyzed_functions"] <= counts["functions"] <= counts["eligible_functions"]
assert counts["value_flow_steps"] <= 262_144
issues = Counter(issue for graph in run["graphs"] for issue in graph["issues"])
print("SA4_VALIDATION_COMMANDS=PASS", "coverage", run["coverage"], "selection", run["selection"],
      "ledger_bytes", size, "temp_empty", True)
print("SA4_COUNTS", counts, "partial_reasons", dict(issues))
for snapshot in run["snapshot"]:
    print(snapshot["role"], "pools", len(snapshot["pools"]), "fill", snapshot["fill_status"], "blocker", snapshot["blocker"])
PY
```

For a separate explicit selection, set `RAMO_SA4_FUNCTION` to an attributed Function identity chosen privately from the accepted SA-3 ledger. Repeat `--select` for additional identities. Compare the resulting separate ledger with the same SA-4 comparator.

```bash
: "${RAMO_SA4_FUNCTION:?Set an attributed role:Function-ID}"
"$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.evaluate_dart_snapshot_sa4 "$RAMO_SA4_APK" --select "$RAMO_SA4_FUNCTION" --private-ledger "$work/selected-graphs.json"
"$RAMO_CAPSTONE_PYTHON" -B -m ramo.tests.compare_dart_snapshot_sa4 "$RAMO_SA4_APK" "$work/selected-graphs.json" "$RAMO_SA3_CAPSTONE_LEDGER" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
```

## SA-3 private Function, Code and ARM64 analysis

The approved SA-2 Kali ledger recorded 122,275 objects, 25,092 Function objects, 25,738 Code objects and 31,786 strings. The reference totals were 68,413 resolved and 212,997 unresolved. Allocation spans were 7 for VM and 698 for Isolate. Isolate fill recovery stopped at CID 57, ELF offset 1,765,905. The comparator matched and SA-2 consumed 1,783,976 additional bytes. SA-3 recomputes its evidence from the same verified descriptor and compares it with that prior ledger. These SA-2 counters are baseline observations.

- **Additional fills.** Dart CID 57 is Closure. Its allocation writes a count followed by consecutive reference assignment. Full AOT writes six references in order: instantiator type arguments, function type arguments, delayed type arguments, Function, context and hash. The cached entry point is set after loading and is absent from the fill. SA-3 adds the pinned PatchClass, TypeParameters, ClosureData, FfiTrampolineData, Field, Script, Library, Namespace, Record, WeakProperty, ConstMap and ConstSet records, and reads bounded Instance bitmaps and words. CodeSourceMap, PcDescriptors and CompressedStackMaps retain opaque length-checked ranges. SA-2's default fill selection and ledger are preserved. [Cluster writer and reader](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L5212-L5294), [Closure fields](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/raw_object.h#L2929-L2984).
- **Function identity.** Names point to actual recovered String records in the private ledger. A Function owner can resolve directly to Class or through PatchClass. Its Class can resolve to Library and its name and URL strings. A named closure and the SDK's anonymous-closure marker have distinct evidence. Missing names are null. The one-based Code index selects an instruction-table row first. The retained suffix maps by ordinal into Code fills, and higher indices select deferred Code. Zero represents LazyCompile. A discarded row has an executable coordinate and no retained Code reference. Attribution to a retained range requires a Function-typed Code owner in the same stream whose own serialized index agrees. Another Function using that index is shown as a shared association. [Index interpretation](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1799-L1870), [index writer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8056-L8105).
- **Executable coordinates.** SA-1 validates the table and each PC inside the verified file-backed RX InstructionsSection. SA-3 records image/file/virtual coordinates for the payload and SDK entry variants, including the ARM64 monomorphic offset 8 and polymorphic offset 24 when present. The next row or payload end gives an upper bound. Gaps, alignment, unowned instructions and actual function ends can remain unknown. Only rows explicitly referenced by recovered Functions are sampled, once per stream/row, in row order. [Entry computation](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L9409-L9445), [ARM64 constants](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.h#L5771-L5775).
- **ObjectPool.** Fill reconciles the length with allocation, decodes slot type and reset behavior, and reads tagged references or signed immediates only when the format requires a payload. Native and runtime reset targets remain symbolic. The fixed ARM64 `ldr Xt, [x27, #offset]` form can yield a candidate slot with a 16-byte header and 8-byte stride. If one pool is recovered in the stream, its ID accompanies the candidate when the slot is in bounds. Root identity and the live PP register value are outside the proof. SA-4 needs data-flow provenance before binding the load to a pool and interpreting it as a call or constant access. [Pool fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L3182-L3315), [traits](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/assembler/object_pool_builder.h#L21-L62), [ARM64 pool loads](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/assembler/assembler_arm64.cc#L439-L461).
- **Decoder.** By default, a fixed-word witness reports B, BL, conditional branches, BR, BLR, RET, ADR/ADRP, literal loads and narrow PP load candidates. Other words are unclassified. Explicit `--capstone` selects Python and native API bindings compatible with Capstone 5.0.6, enables ARM64 operand detail, and distinguishes the backend's decoded and unknown words. It consumes only the validated four bytes and current address, with no loading or execution of the target ELF. This private optional backend adds no production dependency. The core and bindings use BSD terms. Preserve the distribution notices if redistributing, including applicable third-party notices. [Capstone 5.0.6 bindings](https://github.com/capstone-engine/capstone/blob/5.0.6/bindings/python/capstone/__init__.py), [license](https://github.com/capstone-engine/capstone/blob/5.0.6/LICENSE.TXT).

SA-3 retains the SA-2 byte-read and object-count budgets and adds 65,536 Functions across both streams, up to 131,072 pool entries and 524,288 Instance fields per stream, 256 KiB of executable bytes and 65,536 four-byte decode attempts per artifact, at most 512 bytes per range, and a 256 MiB private ledger. The additional table/read ceiling is 4 MiB plus 256 KiB, subject to available ELF read budget. Count and serialization failures discard the result. Instruction budget exhaustion keeps verified metadata and marks affected ranges explicitly. The CLI opens an exclusive owner-only ledger after the original descriptor and workspace checks pass.

The independent comparator checks prior SA-2 allocation spans and stable object fields, including re-reading verifier bytes from the original ZIP entry. It checks the Closure and ObjectPool wire witnesses, Function and Code field order and serialized index, table-row PCs, the independent ELF program-header mapping, entry variants, raw instruction bytes and representative B/BL targets. General Capstone instruction semantics, complete root reachability, dispatch, multi-instruction PP loads, and source-code recovery are outside this milestone.

### SA-3-R1 reference limits and diagnostics

The original `sa2-reference-budget` could come from the per-reference policy or from a combined array check that used both budget room and remaining stream bytes. The prior real-artifact failure by itself cannot distinguish those causes. The reader now reports `sa2-array-length-mismatch` for divergent allocation and fill lengths and `sa2-array-length-invalid` for invalid encoded lengths or lengths past the pinned compressed-vector bound. It reports `sa2-reference-stream-truncated` if the serialized bytes cannot accommodate the references or a multibyte reference is incomplete. A structurally plausible group whose full reference count exceeds the available quota produces `sa2-reference-budget`. The minimum-byte check does not validate unread payloads. Array, ImmutableArray and TypeArguments count their fixed reference as well as their indexed entries. WeakArray counts its indexed entries only. Every decoded ID still passes the original namespace and range checks. [Compressed array layouts](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.h#L10994-L11011), [TypeArguments layout](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.h#L9084-L9099), [WeakArray layout](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.h#L6728-L6742).

Diagnostics expose the role, CID, ELF file offset, consumed and requested references, effective limit and its scope, and remaining stream bytes. An undecodable length has `requested_references=unknown`. The offset identifies the length, metadata or reference group near the failure, or the start of an incomplete reference. The count is local to that stream. When the scope is `artifact`, the effective stream limit is the artifact limit less the previously decoded VM references. A rejected transaction publishes no private ledger.

SA-2 retains its 524,288 references per stream. SA-3 allows at most 1,048,576 per stream and 1,310,720 across both streams, preventing two full-size streams from being retained together. Tagged Instance fields and serialized ObjectPool references count toward the reference policy and their separate field or slot ceilings. Unboxed fields and non-reference pool entries consume their own ceilings only. The 16 MiB snapshot read and 256 MiB ledger caps still apply independently. On Windows Python 3.14.6, a 65,536-edge allocation probe measured about 376.5 bytes per unresolved reference. Linear extrapolation to the artifact ceiling is about 471 MiB for edge objects alone. A sample named edge was 164 serialized bytes, equivalent to about 205 MiB at that ceiling before other records. These are synthetic estimates. Actual peak memory and ledger size depend on the artifact and can be measured with the commands below.

### Kali acceptance

Set `RAMO_SA3_APK` and `RAMO_SA2_LEDGER`, `RAMO_SA1_LEDGER`, `RAMO_SA0_LEDGER`, `RAMO_FL5B_LEDGER` to the existing private paths supplied for SA-3. Run this block in Bash on Kali and share only the symbolic or numeric summary. All module paths resolve through the existing shared repository. Keep the shell open for the optional checks below.

```bash
set -eu
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_SA3_APK:?Set the authorized APK path}"
: "${RAMO_SA2_LEDGER:?Set the accepted SA-2 JSON path}"
: "${RAMO_SA1_LEDGER:?Set the accepted SA-1 JSON path}"
: "${RAMO_SA0_LEDGER:?Set the accepted SA-0 JSON path}"
: "${RAMO_FL5B_LEDGER:?Set the accepted FL-5B JSON path}"
work=$(mktemp -d /mnt/ramo-build/sa3-r1.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache"
python3 -m compileall -q .
python3 -B -m unittest -v ramo.tests.test_dart_snapshot_sa3 ramo.tests.test_dart_snapshot_sa2 ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0
python3 -B -m unittest discover -s tests
git diff --check
measure=()
if test -x /usr/bin/time; then
    measure=(/usr/bin/time -f 'SA3_R1_EVALUATOR elapsed_seconds=%e max_rss_kib=%M')
fi
if "${measure[@]}" python3 -B -m ramo.tests.evaluate_dart_snapshot_sa3 "$RAMO_SA3_APK" --private-ledger "$work/functions.json"; then
    :
else
    status=$?
    test ! -e "$work/functions.json"
    test -z "$(find "$work/tmp" -mindepth 1 -print -quit)"
    printf 'SA3_R1_EVALUATION=BLOCKED exit=%s temp_empty=true ledger_absent=true\n' "$status"
    exit "$status"
fi
python3 -B -m ramo.tests.compare_dart_snapshot_sa3 "$RAMO_SA3_APK" "$work/functions.json" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
python3 -B - "$work/functions.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

ledger = Path(sys.argv[1])
assert ledger.stat().st_mode & 0o777 == 0o600
assert 0 < ledger.stat().st_size <= 256 << 20
assert not any((ledger.parent / "tmp").iterdir())
report = json.loads(ledger.read_text(encoding="utf-8"))
run = report["sa3"]
limits = run["reference_limits"]
assert limits == {"per_stream": 1_048_576, "per_artifact": 1_310_720}
counts = [s["resolved_reference_count"] + s["unresolved_reference_count"] for s in report["sa3_objects"]["streams"]]
assert max(counts) <= limits["per_stream"] and sum(counts) <= limits["per_artifact"]
print("SA3_R1_VALIDATION_COMMANDS=PASS", "backend", run["backend"], "coverage", run["coverage"],
      "executable_bytes", run["executable_bytes_read"], "attempted", run["attempted_instructions"],
      "decoded", run["decoded_instructions"], "temp_empty", True, "ledger_bytes", ledger.stat().st_size,
      "reference_limits", limits, "total_references", sum(counts))
for stream, objects in zip(run["streams"], report["sa3_objects"]["streams"], strict=True):
    functions = stream["functions"]
    print(stream["role"], "associations", dict(Counter(f["association"] for f in functions)),
          "names", sum(f["name"] is not None for f in functions),
          "class_names", sum(f["owner_class_name"] is not None for f in functions),
          "library_urls", sum(f["library_url"] is not None for f in functions),
          "ranges", len(stream["ranges"]), "pools", len(stream["pools"]),
          "references", objects["resolved_reference_count"] + objects["unresolved_reference_count"],
          "resolved", objects["resolved_reference_count"], "unresolved", objects["unresolved_reference_count"],
          "fill_status", objects["status"], "blocker", objects["blocker"])
PY
```

### Optional Capstone and independent decoder

Check for an already approved Capstone installation with `python3 -B -c 'from importlib.metadata import version; print(version("capstone"))'`. Use the exact build only if approved. Selecting `--capstone` with a missing or incompatible backend fails with a symbolic reason. If the operator approves provisioning, use the following public-wheel-only install command. The virtual environment uses Kali's existing `venv` support. Python 3.9 or newer needs no Capstone runtime Python dependency on the reviewed wheel. An x86_64 Kali VM can decode ARM64 application bytes. [Pinned wheels and metadata](https://pypi.org/pypi/capstone/5.0.6/json).

```bash
python3 -m venv "$work/capstone-venv"
cat > "$work/capstone-requirement.txt" <<'EOF'
capstone==5.0.6 --hash=sha256:0358855773100bb91ae6681fabce7299df83156945ba943f6211061a592c54a6 --hash=sha256:fa7892f0c89455078c18f07d2d309fb07baa53061b8f9a63db1ea00d41a46726
EOF
"$work/capstone-venv/bin/python" -m pip --isolated install --index-url https://pypi.org/simple --require-hashes --only-binary=:all: --no-deps -r "$work/capstone-requirement.txt"
sa3_python="$work/capstone-venv/bin/python"
```

Set `sa3_python=python3` if the existing installation is the approved one. Run the optional comparison below using an already approved AArch64 GNU objdump if available. The optional comparison feeds at most 16 validated words from the private ledger to a local tool and verifies mnemonic and target address. No application bytes go to the package index.

```bash
RAMO_SA3_APPROVED_CAPSTONE=1 "$sa3_python" -B -m unittest -v ramo.tests.test_dart_snapshot_sa3
"$sa3_python" -B -m ramo.tests.evaluate_dart_snapshot_sa3 "$RAMO_SA3_APK" --capstone --private-ledger "$work/functions-capstone.json"
"$sa3_python" -B -m ramo.tests.compare_dart_snapshot_sa3 "$RAMO_SA3_APK" "$work/functions-capstone.json" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
```

Set `RAMO_SA3_APPROVED_OBJDUMP` to the absolute path of the existing approved `aarch64-linux-gnu-objdump` binary before optionally running:

```bash
: "${RAMO_SA3_APPROVED_OBJDUMP:?Set the approved AArch64 GNU objdump path}"
"$sa3_python" -B -m ramo.tests.compare_dart_snapshot_sa3 "$RAMO_SA3_APK" "$work/functions-capstone.json" "$RAMO_SA2_LEDGER" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER" --approved-objdump "$RAMO_SA3_APPROVED_OBJDUMP"
```

## SA-2 private object recovery

SA-2 uses the Dart revision `ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04` and the exact SA-0 compressed-pointer Android ARM64 product-profile gate. It reads both clustered streams on the single verified ELF descriptor and returns the private evidence only after the SA-0 integrity and cleanup transaction. The format identifier remains a compatibility witness and the structural profile retains `CANDIDATE_UNVERIFIED`.

- The decoder reads the five prefix fields, checks allocation tag flags and ordering, and assigns consecutive reference IDs starting at the declared base count plus one. It locates the first fill only after consuming all declared allocations and reconciling allocated slots and retained Code entries. Known layouts include fixed count, count plus object sizes or lengths, Class predefined/dynamic subgroups, Code retained/deferred subgroups, Integer inline values, and canonical-table trailers where present. Instance, typed-data and other supported allocation grammars can establish a span independently of fill support. [Serializer and deserializer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8671-L8728), [allocation dispatch](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8850-L9055).
- Fill handlers cover String, Integer/Mint/Smi, Double, WeakArray, Array, ImmutableArray, TypeArguments, Type, FunctionType, RecordType, TypeParameter, Class, Function and Code. Strings retain one-byte code units or the original little-endian UTF-16 code units, including unpaired surrogates. The reader checks the repeated length/width and stores the exact payload coordinates and byte digest with the private value. The ledger has typed references and a separate serialized Function code index and retained Code ordinal. Heap size is present only for supported objects where the pinned layout warrants it. [String fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L6610-L6768), [Class](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1080-L1198), [Function](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1879-L1920), [Code](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L3050-L3088).
- Serialized references use high groups first. Counts use low groups first. The isolate's base slot count must equal the VM's declared total. A reference resolves only when a filled target exists in the correct stream. Unrecovered runtime base slots and targets beyond the recovered fills have separate reasons. Resolution records identity, not target-type validation or reachability. [Reference codec](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/datastream.h#L399-L423), [base slots and roots](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L6921-L7210).
- An unsupported allocation stops at its tag. An unsupported fill stops at its first unread byte and preserves preceding fills. No resynchronization is attempted. Invalid lengths, IDs, ranges, budgets or integrity checks abort the transaction. Roots, pool/dispatch, deferred units, source recovery and code ownership joins remain outside the verified scope.

SA-2 charges up to 16 MiB across both streams, subject to the remaining ELF read budget. Each stream can declare at most 4,096 clusters and 262,144 total slots and can emit at most 524,288 references, 65,536 strings and 4 MiB of string payload. Read-ahead counts toward the limit. The optional comparator caps input ledger bytes at 256 MiB. The Kali CLI creates an exclusive owner-only ledger and prints only symbolic status. Keep ledgers and the private temporary parent outside the shared directory.

The separate comparator reuses the accepted SA-1 artifact, instruction-table and first-allocation checks. Without calling the SA-2 decoder, it checks declared intervals and cluster tags, then independently encodes reported String lengths and values and compares both allocation/fill length fields and actual payload bytes. It likewise checks byte witnesses for emitted reference IDs, status consistency and fill coordinates. This is a witness comparison of emitted records. It does not independently decode all later allocation grammars, scalar fields or graph edges. A ledger with no witnessed String record cannot satisfy this acceptance check.

### Kali acceptance

Set `RAMO_SA2_APK`, `RAMO_SA1_LEDGER`, `RAMO_SA0_LEDGER` and `RAMO_FL5B_LEDGER` to the four existing private paths supplied for SA-2. Run the following in Kali. The final projection reports counts and ELF coordinates only.

```bash
set -eu
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_SA2_APK:?Set the authorized APK path}"
: "${RAMO_SA1_LEDGER:?Set the accepted SA-1 JSON path}"
: "${RAMO_SA0_LEDGER:?Set the accepted SA-0 JSON path}"
: "${RAMO_FL5B_LEDGER:?Set the accepted FL-5B JSON path}"
work=$(mktemp -d /mnt/ramo-build/sa2.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp" PYTHONPYCACHEPREFIX="$work/pycache"
python3 -m compileall -q .
python3 -B -m unittest -v ramo.tests.test_dart_snapshot_sa2 ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0
python3 -B -m unittest discover -s tests
git diff --check
python3 -B -m ramo.tests.evaluate_dart_snapshot_sa2 "$RAMO_SA2_APK" --private-ledger "$work/objects.json"
python3 -B -m ramo.tests.compare_dart_snapshot_sa2 "$RAMO_SA2_APK" "$work/objects.json" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
python3 -B - "$work/objects.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

ledger = Path(sys.argv[1])
assert ledger.stat().st_mode & 0o777 == 0o600
assert not any((ledger.parent / "tmp").iterdir())
report = json.loads(ledger.read_text(encoding="utf-8"))["sa2"]
print("SA2_READ_BYTES", report["bytes_read"], "coverage", report["coverage"], "temp_empty", True)
for stream in report["streams"]:
    kinds = dict(sorted(Counter(row["object_type"] for row in stream["records"]).items()))
    print(stream["role"], stream["status"], "allocations", len(stream["allocation_spans"]),
          "fill_start", stream["fill_file_offset"], "record_types", kinds, "string_bytes", stream["string_bytes"],
          "resolved", stream["resolved_reference_count"], "unresolved", stream["unresolved_reference_count"],
          "blocker", stream["blocker"])
PY
```

### Optional AOTopsy differential comparison

The reviewed AOTopsy revision `01011df108eaf5a0c1757cf5842115f9fb8b6303` recognizes `f956f595844a2f845a55707faaaa51e4` under Dart 3.6.2, with five header fields and the corresponding CID and tag layout. Its ARM64 corpus records this 3.6 variant and its static reader contains allocation and fill handlers, both string widths, reference-ID indexes, named objects and Class, Function and Code metadata. The debug paths use best-effort dispatch with broader fallbacks than the pinned SDK. The displayed string path converts code units through Go strings and escapes or truncates values, so raw byte witnesses remain authoritative. Machine-readable exports are available for broader analyses. SA-2 uses its own verified reader and treats tool output as optional corroboration. [Format table](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/internal/snapshot/version.go), [cluster and fill implementation](https://github.com/BroNils/aotopsy/tree/01011df108eaf5a0c1757cf5842115f9fb8b6303/internal/cluster), [exports](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/README.md).

The source uses Go 1.25.4 and `golang.org/x/arch` v0.23.0. It reads ELF and snapshot data statically without a Flutter SDK or Dart VM. An offline run can use a provisioned binary. Redistribution must retain the BSD-3-Clause copyright, conditions and disclaimer and review dependency notices. Only after operator approval, build and record a local digest as follows. An already approved binary at the exact revision can be supplied as `RAMO_APPROVED_AOTOPSY` and skip the build. [Build requirements](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/go.mod), [license](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/LICENSE).

```bash
set -eu
umask 077
pin=01011df108eaf5a0c1757cf5842115f9fb8b6303
tool=$(mktemp -d /mnt/ramo-build/sa2-tool.XXXXXX)
git init -q "$tool/src"
git -C "$tool/src" fetch --depth 1 https://github.com/BroNils/aotopsy.git "$pin"
git -C "$tool/src" checkout --detach FETCH_HEAD
test "$(git -C "$tool/src" rev-parse HEAD)" = "$pin"
(
  cd "$tool/src"
  GOTOOLCHAIN=local go mod download
  GOTOOLCHAIN=local go mod verify
  GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -trimpath -ldflags "-X main.commit=$pin" -o "$tool/aotopsy" ./cmd/aotopsy
)
sha256sum "$tool/aotopsy" > "$tool/binary.sha256"
export RAMO_APPROVED_AOTOPSY="$tool/aotopsy"
```

In the Kali acceptance shell above, stage only the verified ARM64 ELF and run the approved binary under bounded private diagnostics. The numeric limits are initial operator ceilings. Go's memory target is soft, with an independent address-space limit. Keep diagnostics private and compare common role/CID allocation spans and fill coordinates after adding each snapshot's ELF base offset. Compare String IDs, widths and losslessly displayed values and inspect common Class/Function name and owner IDs only when present. Record tool disagreement and early stops independently of exit status. Resource exhaustion or best-effort output without comparable records is inconclusive.

```bash
: "${RAMO_APPROVED_AOTOPSY:?Set the approved pinned binary path}"
pin=01011df108eaf5a0c1757cf5842115f9fb8b6303
timeout -k 1s 5s "$RAMO_APPROVED_AOTOPSY" version | grep -Fq "commit $pin,"
python3 -B - "$RAMO_SA2_APK" "$RAMO_SA1_LEDGER" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER" "$work/libapp.so" <<'PY'
import shutil
import sys
from pathlib import Path
from ramo.tests.compare_dart_snapshot_sa1 import _ledger, compare

apk, sa1, sa0, fl5b, target = map(Path, sys.argv[1:])
def stage(elf):
    elf.seek(0)
    with target.open("xb") as output:
        shutil.copyfileobj(elf, output, length=1 << 20)

compare(apk, _ledger(sa1), _ledger(sa0), _ledger(fl5b), inspect=stage)
PY
(
  ulimit -v 2097152 -f 32768 -t 120 -c 0
  export GOMEMLIMIT=768MiB GOMAXPROCS=2
  timeout -k 3s 120s "$RAMO_APPROVED_AOTOPSY" _debug clusters --lib "$work/libapp.so" --which both --max-steps 4000000 --debug-fill > "$work/aotopsy-clusters.log" 2>&1
  timeout -k 3s 120s "$RAMO_APPROVED_AOTOPSY" _debug strings --lib "$work/libapp.so" --which both --max-steps 4000000 --max-len 512 --names > "$work/aotopsy-strings.log" 2>&1
)
```

## SA-1 instruction tables and first allocation

SA-0's independent Kali acceptance on the existing artifact confirmed 278 additional read bytes, VM and isolate declared table lengths of 168 and 25,570, and first tags with CID 93, canonical and immutable. The VM's 1,168 declared total references equal the isolate's 1,168 declared base references. These are prior stream declarations. SA-1 independently checks the parts of the table and allocation records specified below. The approved candidate remains `CANDIDATE_UNVERIFIED`.

### Pinned layout and validation

- Dart revision `ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04` expands `ClassId` to `String=93`, `OneByteString=94` and `InstructionsSection=21`. The profile is legacy Full AOT, ELF64 little-endian Android ARM64, product mode with compressed pointers. The table offset is measured from the paired **data image**, including its 64-byte header. The serializer places the table bytes in a noncanonical `OneByteString` and hashes it. The mapped writer emits an eight-byte tag including the hash above bit 31 and an eight-byte Smi length word. Compression gives a 30-bit nonnegative Smi value bound; it does not make the mapped writer's 16-byte header eight bytes long. The lower tag encodes CID, read-only GC bits and the 16-byte allocation size units or a zero overflow size tag. [CID expansion](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/class_id.h#L202-L231), [offset and container creation](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.cc#L319-L325), [string conversion](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.cc#L488-L501), [mapped fields](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.cc#L550-L638), [Smi and hash build switches](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/globals.h#L19-L41).
- The table payload starts with four little-endian uint32 values in order: canonical stack-map offset, row count, first row associated with retained Code, padding. Each row has a text-image-relative PC and payload-relative stack-map offset, both uint32. The declared stream count is the retained suffix count. With zero retained records the writer can still emit rows and leaves the first-retained field at zero. PCs must strictly increase and cover a complete aligned ARM64 instruction within the paired executable payload. Its actual size comes from the mapped InstructionsSection and excludes final object padding. The parser verifies contiguous opaque stack-map frames and their referenced boundaries. It does not interpret the stack maps or count functions. [Table layout](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/raw_object.h#L2297-L2324), [writer, counts and frames](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8183-L8308), [PC lookup](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.cc#L15877-L15924), [text length](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.cc#L745-L791).
- The first supported cluster is canonical immutable `String`. Its signed tag has already been read by SA-0. The next unsigned value is the allocation count, followed by that many values encoding code-unit length in the high bits and one-/two-byte width in bit zero. Reference slots are assigned consecutively from declared base count + 1. For the isolate root, the canonical trailer contains table length, first element and one unsigned gap per included key. All strings participate in this writer's canonical set, so first element is zero. Product hash tables reserve two header slots, use power-of-two capacity and leave an empty slot. VM String allocations omit the trailer. An unsupported first CID or flags stops that stream's allocation parsing with a symbolic status. Malformed data aborts the transaction. No adjacent cluster parser or fill/source-string recovery is included. [String allocation/fill writer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L6610-L6710), [role-specific dispatch](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L7976-L7978), [canonical gaps](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1283-L1349), [product table size/header](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/hash_table.h#L217-L221), [header constants](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/hash_table.h#L461-L475), [stream encoding](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/datastream.h#L399-L423).

The separate SA-1 policy allows at most **4 MiB** of reads across both streams, within the existing private ELF read allowance after SA-0 and structural reads. Per stream it allows a **1 MiB** table payload, **65,536** rows, **65,537** stack-map frames, **65,536** first-cluster allocation entries and **768 KiB** of allocation stream bytes. These caps accommodate the observed 25,570 declared isolate entries and leave room for rows with discarded Code, without committing to complete coverage of an unseen table. The bounded ledger contains counters and offsets, no payload bytes. It is returned after descriptor and workspace checks, with the earlier SA-0 fields intact. Production scan policies are outside this evaluator.

AOTopsy's pinned 3.6.2 ARM64 corpus and allocation/fill handlers remain useful for future differential tests of full graphs. No external tool was installed or run in SA-1. Start SA-2 after independent agreement on the actual artifact and retain the separation of VM base references, isolate slots, code-row indices and function attribution. Unsupported adjacent clusters, object fill, roots and code ownership are unresolved. [AOTopsy pinned handlers](https://github.com/BroNils/aotopsy/tree/01011df108eaf5a0c1757cf5842115f9fb8b6303/internal/cluster).

### Kali acceptance

Set the three variables to the authorized APK and existing private SA-0 and FL-5B ledgers. Run from the existing repository share. Keep temporary files and ledgers in the guest's writable private storage. The independent comparator uses standard-library ZIP/struct operations and a separate integer reader. It reconciles APK/ELF hashes with the earlier private ledgers, then checks the five fields, signed tag, first allocation and canonical gaps, mapped header and payload extent, and instruction-table row boundaries. It uses FL-5B coordinates and does not import or invoke the SA-1 parser. Its comparison is scoped to the existing canonical String artifact and does not compare stack-map internals. Print only symbolic acknowledgement and numerical summaries.

```bash
set -eu
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_SA1_APK:?Set the authorized APK path}"
: "${RAMO_SA0_LEDGER:?Set the private SA-0 JSON path}"
: "${RAMO_FL5B_LEDGER:?Set the private FL-5B JSON path}"
work=$(mktemp -d /mnt/ramo-build/sa1.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp"
python3 -m compileall -q .
python3 -B -m unittest -v ramo.tests.test_dart_snapshot_sa1 ramo.tests.test_dart_snapshot_sa0
python3 -B -m unittest discover -s tests
git diff --check
python3 -B -m ramo.tests.evaluate_dart_snapshot_sa1 "$RAMO_SA1_APK" > "$work/metadata.json"
python3 -B -m ramo.tests.compare_dart_snapshot_sa1 "$RAMO_SA1_APK" "$work/metadata.json" "$RAMO_SA0_LEDGER" "$RAMO_FL5B_LEDGER"
test -z "$(find "$TMPDIR" -mindepth 1 -maxdepth 1 -print -quit)"
python3 -B - "$work/metadata.json" <<'PY'
import json, sys
from pathlib import Path

sa1 = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["sa1"]
for table, allocation in zip(sa1["instruction_tables"], sa1["first_allocations"], strict=True):
    print(table["role"], "table_rows", table["row_count"], "declared_retained", table["declared_code_table_length"],
          "first_string_allocations", allocation["allocated_reference_count"])
print("SA1_READ_BYTES", sa1["bytes_read"])
PY
```

## Baseline and trust boundary

RAMO starts from `2c7daedd55bc167bcda6b1bf55e8646769cd7997`. The operator's Kali acceptance records 1,473 passes and one skip across 1,474 tests, 43 existing rules, and a four-header production comparison for the authorized Dart 3.6 Android AArch64 candidate. That is evidence about the structural probe. The artifact's build provenance and object graph remain unverified.

The scanner captures a private APK snapshot, preflights physical records, and calls the authoritative Native coordinator. The materializer reconciles the Central Directory ordinal, offsets, names and metadata, streams the exact entry with size and CRC checks, and exposes an owned descriptor. `parse_elf_fd` and `inspect_materialized_dart_aot` verify the ABI, legacy symbol quartet, file-backed LOAD ranges, metadata and image headers. `BoundedFileReader` bounds each read and the total, and the descriptor stamp and cleanup gate prevent publication of observations from a changed or unsuccessfully cleaned payload. The Flutter reporter projects structural data only. RC-1's resource extraction decision precedes the legacy Java/Smali path and stays independent. See [Native coordination](../native/analysis.py), [materialization](../native/materialization.py), [structural probe](../native/flutter_aot_compat.py) and [projection](../reporting/flutter_report.py).

The DEX handoff offers a design precedent. Its internal ledger attaches physical DEX identity to audited Java, and the consumer's pending results commit after successful cleanup. Java search evidence carries source paths and line numbers. Semantic AOT needs ELF coordinates and typed references, with its own coverage. The existing `Evidence`, rule finalizer and `CheckResult` cannot represent instruction/object provenance or infer coverage when a backend omits code. Reuse the transaction pattern and symbolic failures. Keep existing DEX/Java behavior. See [Java evidence](../core/java_evidence.py), [DEX transaction](../core/dex_jadx.py), [report models](../models.py) and [rule finalizer](../core/rule_finalization.py).

## Pinned Dart VM findings

The reference is Dart revision `ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04`. Flutter 3.27.0 pins engine `83bacfc52569459a4a654727cad2546820cb0d6a`, which pins that Dart revision. Recomputing the version generator's MD5 over the 15 public files in its declared order yielded `f956f595844a2f845a55707faaaa51e4`. The tagged Dart 3.6.0 and engine-pinned copies of `app_snapshot.cc` had the same Git blob ID. The format value can be shared by releases and it is neither build provenance nor authentication. The candidate flag stays `CANDIDATE_UNVERIFIED`. [Flutter engine pin](https://github.com/flutter/flutter/blob/3.27.0/bin/internal/engine.version), [engine DEPS](https://github.com/flutter/engine/blob/83bacfc52569459a4a654727cad2546820cb0d6a/DEPS), [format generator](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/tools/make_version.py#L18-L45).

| Topic | Verified in the pinned source | Recovery implication |
| --- | --- | --- |
| Clustered stream | The writer places the version and NUL-terminated features before five declared allocation/table fields. It then emits all cluster allocation records, all fills, then roots. Read-side allocation builds the reference table before any fill resolves references. There is no generic byte-length envelope for an arbitrary cluster. | The prefix and first allocation tag are independently navigable. Unknown allocation or fill layouts prevent locating the next record. Stop the affected stream at that point, without scanning for tag-like bytes. [Writer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8671-L8728), [reader](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L9516-L9608) |
| CID and references | Allocation tags pack CID with canonical and immutable bits. A stream reference is a table slot starting at 1. A program snapshot gets its base references from the VM table. Counts use low groups first with bit seven signalling termination. Reference IDs use a different high-groups-first encoding. | Track stream and base-table provenance separately from CID. Validate root references, cross-stream base identity and range before using a target. Deferred units have separate roots and a program-hash gate. [Tag writing](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L902-L921), [reference encoding](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/datastream.h#L399-L423), [program roots](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L7182-L7209), [unit reader](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L10033-L10072) |
| Pointer compression and strings | `CompressedObjectPtr` heap values use a heap base or Smi decoding. This is separate from serialized reference IDs and file offsets. The compressed AOT case uses clustered string handling, with allocation and fill lengths and one- or two-byte code units. The noncompressed path may use RO-data offsets for strings. The instructions table has its own read-only byte container. | Recover only strings whose encoding and extent are proven. Preserve their object identity and avoid treating arbitrary data as strings. Pinned object layouts matter even when a structural ID matches. [Compressed pointer code](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/tagged_pointer.h#L265-L297), [string allocation and fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L6610-L6768), [RO dispatch](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8983-L9024) |
| Class, Function and Code | Class fill retains profile-dependent fields. Function fill reads a code index and looks that up independently of its heap reference ID. Code fill reads the owner and instruction information. In Full AOT, there is a global object pool. Pool entries distinguish references, immediates and values substituted at runtime. | Link retained class/name and owner references only after validation. Preserve pool slot and entry kind. Runtime substitutions and unresolved native targets stay unknown. [Class fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1080-L1198), [Function fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L1879-L1920), [Code fill](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L3050-L3088), [object pool](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L3249-L3310) |
| Instructions and addresses | The table data records text-image-relative PCs and stack-map offsets. The stream table length counts retained Code entries. The embedded table has a separate row count and `first_entry_with_code`. The runtime derives checked, unchecked, monomorphic and polymorphic entry points from table position and fill bits. Some entries have no retained Code owner. The pinned registers include PP=x27, THR=x26 and HEAP_BITS=x28. | Verify row extents, order, code alignment and the real instructions payload endpoint. An adjacent table PC can cap a candidate interval, with gaps, alignment bytes, veneers and aliases tracked. A table row is not a source function. [Table writer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L8166-L8308), [entry points](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L9409-L9445), [runtime PC lookup](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.cc#L15861-L15967), [ARM64 registers](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/constants_arm64.h#L140-L157) |
| Stripping, obfuscation and optimization | ELF symbol stripping can leave snapshot structures and mapped data intact. The precompiler drops unreachable functions/fields, discards selected Code metadata and can obfuscate names without retaining the original name map in the snapshot. Inlining, specialization and deduplication break a one-to-one source-function mapping. | Recover retained names as emitted, opaque IDs for missing or obfuscated names, selected entry points, directly decoded call sites and typed constants. Original identifiers, source lines, inlined boundaries, reachability and dynamic call targets require separate evidence and are not guaranteed. Deferred units and native/Flutter channels need separate scope. [Precompiler passes](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/aot/precompiler.cc#L586-L654), [discarded code](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/aot/precompiler.cc#L2939-L3060), [obfuscation](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/aot/precompiler.cc#L3345-L3417) |

Version-specific source offsets describe a file format. They do not justify starting a Dart VM with snapshot pages from the APK. The upstream runtime maps executable pages and initializes runtime state as part of its own loader. RAMO must only read and interpret those bytes. [Runtime program loader](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc#L9981-L10030).

## Tool comparison

Reviewed public project sources and repository state in November 2026. None of the tools below was installed or run for this milestone. License entries identify reviewed upstream terms. A redistribution or linking decision also needs dependency notices and review against RAMO's distribution terms. Claims from upstream test corpora are external evidence for their recorded samples.

| Tool | Dart 3.6, ARM64 and recovery | Maintenance, dependencies, offline behavior and fit |
| --- | --- | --- |
| Blutter | Targets Android ARM64 and uses a matching Dart AOT runtime. Exports heap/pool objects, names where retained and annotated ARM64. The wrapper has a version-specific build path. A user reports a working 3.6 run, without an independently reproduced 3.6.0 candidate match. | MIT for Blutter, with separate Dart SDK and linked component terms. Repository pushed August 2026. Requires a C++20 toolchain, matching Dart build, CMake/Ninja, ICU, Capstone and Python helpers. The wrapper can fetch/build on cache miss. Offline requires an already provisioned matching build. The loader calls Dart_Initialize and Dart_CreateIsolateGroup with snapshot bytes. VM loading and large dumps make it unsuitable as a production RAMO adapter under the static-only contract. [README](https://github.com/worawit/blutter), [wrapper](https://github.com/worawit/blutter/blob/main/blutter.py), [pinned loader](https://github.com/worawit/blutter/blob/4a60ac648bf448c5a7596437243bcd0b9376fdf0/blutter/src/DartLoader.cpp#L19-L70), [3.6 report](https://github.com/worawit/blutter/issues/178), [license](https://github.com/worawit/blutter/blob/main/LICENSE) |
| Doldrums | Legacy Dart 2.10 and a 2.12 path. Includes ARM64 fixtures and emits class/function metadata with code offsets. Its partial deserializer and code offsets do not supply ARM64 instruction analysis or Dart 3.6 support. | Python and pyelftools, usable offline when provisioned. Last repository push May 2022. Repository metadata returned no license, so treat it as research only without clarified reuse rights. [Project and fixtures](https://github.com/rscloura/Doldrums), [repository metadata](https://api.github.com/repos/rscloura/Doldrums) |
| Darter | Legacy VM revision `1ef83b86ae`; documented ARM/ARM64 AOT object graph, string/class metadata and instruction references. The version catalog contains modern hashes, independent of decoder support. No demonstrated 3.6 parser. | AGPL-3.0. Python with pyelftools for ELF and Capstone for assembly; works offline once provisioned. Author marks the parser outdated despite a 2026 repository update. Historical reference, high porting effort and licensing review required before embedding. [README](https://github.com/mildsunrise/darter), [version catalog](https://github.com/mildsunrise/darter/blob/master/info/versions.md), [license](https://github.com/mildsunrise/darter/blob/master/LICENSE) |
| reFlutter | The catalog maps the target format ID to Flutter 3.27.x, among others. Android ARM64 dump mode changes the engine and obtains classes/methods/offsets from app startup or runtime instrumentation. It supplies no static clustered decoder or ARM64 semantic analysis for RAMO. | GPL-3.0, active October 2026. Python wrapper and matching patched engine or runtime instrumentation. Cached assets may cover provisioning offline, but repacking and runtime flows are outside this static project. Format catalog is corroboration only. [Project and modes](https://github.com/Impact-I/reFlutter), [catalog](https://raw.githubusercontent.com/Impact-I/reFlutter/main/enginehash.csv), [license](https://github.com/Impact-I/reFlutter/blob/main/LICENSE) |
| Capstone | Native ARM64 instruction decode across Dart builds. Provides opcode and operand detail. Class, function, boundary, pool, CFG and call resolution require input from RAMO or a snapshot backend. | BSD-style core with component notices. Active November 2026. Native library plus bindings or a small separate helper, usable offline once provisioned. Best candidate for an instruction-decoder adapter after approval; pin a supported release and verify operand/register stability. [AArch64 build option](https://github.com/capstone-engine/capstone/blob/next/BUILDING.md), [API](https://github.com/capstone-engine/capstone/blob/next/include/capstone/capstone.h), [license](https://github.com/capstone-engine/capstone/blob/next/LICENSES/LICENSE.TXT) |
| Ghidra | AArch64 disassembly, p-code and decompiler. Generic ELF import cannot reconstruct Dart snapshot objects or give Dart 3.6 class membership. The reviewed AOTopsy Flutter scripts add metadata and a Dart calling convention from an external extractor; they inherit that extractor's coverage. | Apache-2.0 core, active November 2026. Headless Ghidra needs a release-matched JDK, plus compatible scripting support and a private project. Offline after provisioning. Use as an independent analyst oracle for selected ranges, with high integration and resource cost for a scanner dependency. [Ghidra documentation](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md), [Dart calling convention extension](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/ghidra_scripts/AARCH64_dart.cspec) |
| AOTopsy | Static Go parser with allocation/fill handlers, ARM64 decoder, classes, functions, pools, ranges and xrefs. Pinned corpus metadata for a 3.6.2 ARM64 input records cluster counts, strings and code ranges. This is the closest external comparator. It does not validate the authorized APK's 3.6.0 profile or establish exact class and edge accuracy on it. | BSD-3-Clause with notices, active October 2026. Go 1.25.4 and `x/arch` at the reviewed revision, or prebuilt offline binary after operator review. No VM needed for static mode. Upstream decompilation/Frida export, broad scans and uncertain edges stay outside RAMO's trust boundary. Evaluate a bounded metadata-only adapter with explicit offsets and rejection behavior. [Pinned corpus record](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/internal/cluster/testdata/corpus/dart-3.6.2-arm64.so.json), [handlers](https://github.com/BroNils/aotopsy/tree/01011df108eaf5a0c1757cf5842115f9fb8b6303/internal/cluster), [Go dependencies](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/go.mod), [license](https://github.com/BroNils/aotopsy/blob/01011df108eaf5a0c1757cf5842115f9fb8b6303/LICENSE) |

## Architecture selection and implementation milestones

| Approach | Practical tradeoff |
| --- | --- |
| A. In-repo bounded Python decoder | Best control for verified descriptors, small deterministic prefixes, witness checks and unknown-layout failures. Full Cluster Allocate/Fill grammars, VM base tables and instruction semantics across releases are high maintenance. |
| B. Existing analyzer alone | Fastest route to exploratory coverage. Output is untrusted and can omit, invent or misattribute objects or call targets. Tool supply, bounds, ABI/profile match and independent verification would still be RAMO responsibilities. |
| C. Hybrid | Recommended. RAMO owns input, profile selection, ranges, budgets, evidence validation and transactions. Start by validating image/table metadata and use reviewed static backends for expensive object graphs and instruction decoding. Require a stable metadata contract and independent byte witnesses. If no backend meets it, use narrow source-derived Python decoders with explicit unknowns. |

1. **SA-1 — instruction table and earliest object witness.** Extend the private descriptor harness to validate one data-image table container with pinned OneByteString header, payload extent, row count, first retained index, stack-map offsets and RX ranges. Validate the actual text payload bounds using InstructionsSection, not the ELF segment alone. Where the source-proven first cluster is a canonical string cluster, validate its allocation records under a small cap. Report pool/table row counts and entry PCs separately from function count. Require synthetic drift, malformed row and mixed image tests, an independent real-artifact table comparison and no inferred owner.
2. **SA-2 — allocation, fill and references.** Compare source-proven readers with a pinned, approved static backend such as AOTopsy. Record independent expected results from existing fixtures or an existing approved static oracle. Implement or consume bounded cluster grammars, check base slots against the VM reference table, typed references against both namespace and extent, and known-field grammar against exact product flags. Only publish verified selected strings, class and library metadata with byte witnesses. Fuzz truncation, unknown CID, bogus lengths, graph cycles and profile drift. No resynchronization by pattern search.
3. **SA-3 — Functions, Code, pool, ARM64.** Follow slot -> Function -> code index -> table entry, join Code owner and pool slot kind, cross-check checked/unchecked aliases and candidate intervals. Disassemble verified aligned instruction spans via the approved adapter. Fixtures cover no owner, shared payloads, stubs, trampolines, padding, deferred and unknown code targets, unrooted strings and constant payloads mixed with RX. Compare exact file offsets and branch destinations with a separate decoder on selected ranges.
4. **SA-4 — references and call graph.** Add basic blocks and verified direct BL, separately label B (including tail jumps), and indirect BLR and dispatch as unresolved unless a bounded def-use proof identifies the target. Resolve PP-relative constants with the pinned compiler layout. Keep FFI, channel, engine and native targets as boundary edges. Model all candidate targets explicitly, with allowlisted uncertainty reasons. Test veneers, loops, callbacks, misaligned targets, unreachable blocks and graph truncation.
5. **SA-5 — private detector trial.** Use the bounded SA-4 IR and graph. Verify a modeled reachable direct call to the typed SDK identity for non-cryptographic randomness, retaining argument and downstream use as unproven. Measure false positives, false negatives and reproducibility before any registry change.
6. **SA-6 — opt-in production integration.** Promote the validated pipeline and expose scoped observations through a separate additive report contract. Preserve the 43 rules, scoring, text search, DEX, RC-1 and FL-6. Final acceptance depends on the manual Kali comparison of default, structural and semantic modes, including coverage, performance, failure isolation and privacy across JSON/TXT/HTML. Capstone remains optional.

### Evidence and limits

Keep immutable per-artifact provenance: exact physical ZIP identity and descriptor verification state, ELF machine/ABI, profile and backend revision, VM/isolate or loading unit, file offset, image-relative offset and virtual address where valid. Reference IDs and code-table indices are distinct fields. Record references/edges with the originating instruction address or serialized range, target type and confidence. Preserve aliases and counters for unsupported/omitted rows. Internally retain a bounded verified witness and sanitized projections. Public output uses typed numeric coordinates, redacted summaries and stable reason IDs. No raw strings, assembly, private path or binary dump by default. When correlating ABIs, preserve each ABI's evidence and never merge addresses by name alone.

Set independent ceilings for input/materialization, bytes fetched, maximum cluster count, allocated references, string bytes, table rows, decoded instructions, edges and data-flow work. Use SA-0's measured reads before tuning later budgets. Starting research ceilings, subject to benchmark, can be 32 MiB of cumulative semantic reads per ELF, 200,000 references, 20,000 table entries, 100,000 decoded instructions and 200,000 edges across a scan. Count attempted work, cap allocations before using input counts and use a separate scan cap for the sum of ABI work. A subprocess adapter also needs a fixed argv, pinned tool digest, controlled I/O, bounded stdout, workspace and output counts, CPU/memory/wall-time controls and successful cleanup. It receives only the selected materialized ELF. Never run or load target code or use download-and-build fallback. These controls do not require environment changes for the SA-0 in-process proof on the operator's existing trusted samples.

Use per-stage coverage and reason codes such as unsupported format, invalid range, unknown CID, budget exhausted and unresolved targets. A verified positive witness can support a scoped observation while other code remains unknown. Exhaustion, parser error and absence of a witness with incomplete prerequisites cannot produce PASS or imply the checks for Manifest, resources or Java were run. Keep source health and confidence separate. Holistic class, function or behavior equivalence to Java is not an achievable requirement for optimized and obfuscated snapshots.

## Private proof and Kali verification

`tests/evaluate_dart_snapshot_sa0.py` is separately invoked. It accepts an authorized APK and selects the exact ARM64 `libapp.so`. The single materialization and ELF parse feed both the existing four-image verifier and an allocation-prefix reader. It uses the Dart writer's actual terminal-byte encodings, distinguishes the signed-bitcast allocation tag from the five unsigned fields, checks integer bounds before handoff, rejects noncanonical encodings and never allocates by declared object count. The additional prefix budget is at most 512 bytes, charged alongside ELF reads and the existing 512-byte structural probe ceiling. The APK snapshot digest, checked separately with the existing bounded hasher, is private. Success returns only two prefix records with their offsets, declarations and first CID/flags, after descriptor checks and cleanup. The declared table offset is checked for containment when nonzero. The table contents, alloc/fill records, strings, object references and instructions are outside this proof's coverage.

Run in Kali using the existing authorized inputs and the repository share if already available. Substitute the existing private paths for the two environment variables. No third-party tools or new build are needed. The summary prints symbolic status, counts and read budgets only.

```bash
set -eu
umask 077
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH="$(dirname "$PWD")"
: "${RAMO_SA0_APK:?Set the existing authorized APK path}"
: "${RAMO_FL5B_LEDGER:?Set the prior private FL-5B JSON path}"
work=$(mktemp -d /mnt/ramo-build/sa0.XXXXXX)
mkdir "$work/tmp"
export TMPDIR="$work/tmp"
python3 -m compileall -q .
python3 -B -m unittest -v ramo.tests.test_dart_snapshot_sa0
python3 -B -m unittest discover -s tests
git diff --check
python3 -B -m ramo.tests.evaluate_dart_snapshot_sa0 "$RAMO_SA0_APK" > "$work/prefix.json"
python3 -B - "$work/prefix.json" "$RAMO_FL5B_LEDGER" <<'PY'
import json
import sys
from pathlib import Path

def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))

current, prior = map(read, sys.argv[1:])
for key in ("apk_sha256", "abi", "identity", "profile", "probe_status", "compressed_pointers", "regions", "images"):
    assert current[key] == prior[key], key
assert current["probe_status"] == "CANDIDATE_UNVERIFIED"
assert current["compressed_pointers"] is True and len(current["images"]) == 4
assert current["snapshot_format_id"] == prior["format_ids"]["vm-data"] == prior["format_ids"]["isolate-data"]
assert current["coverage"] == "declared-cluster-prefix-only" and 0 < current["prefix_bytes_read"] <= 512
vm, isolate = current["prefixes"]
assert [vm["role"], isolate["role"]] == ["vm-data", "isolate-data"]
for prefix, region in zip((vm, isolate), current["regions"][::2], strict=True):
    assert region["file_offset"] < prefix["file_offset"]
    assert prefix["file_offset"] + prefix["prefix_size_bytes"] <= region["file_offset"] + region["clustered_size_bytes"]
    assert prefix["declared_base_objects"] <= prefix["declared_objects"]
assert not any((Path(sys.argv[1]).parent / "tmp").iterdir())
print("SA0_PREFIX=matched structural_images=4 prefix_regions=2 prefix_read_bytes=" + str(current["prefix_bytes_read"]))
PY
```

The FL-5B ledger is a structural and same-artifact reference. It has no independent values for SA-0's new counters. A match verifies structural identity plus bounded parsing of the two declared prefixes. The next evidence gap is independently identifying the same instruction table, first cluster and base slots in the existing artifact. Use a reviewed external static comparator if already provisioned and approved, or compare source-derived fixed table records while retaining offsets locally. Gate SA-2 on that evidence and executable negative fixtures.
