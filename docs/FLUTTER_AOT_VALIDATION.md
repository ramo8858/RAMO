# FL-5 Dart AOT release fixture validation

## FL-6 production acceptance on Kali

The independent FL-5B evaluation supplied by the operator matched all four image headers of an authorized Android ARM64 artifact, confirmed compressed pointers and consumed 422 of 512 probe bytes. Build provenance remains unavailable. This result validates the prior private probe and provides a reference for the production comparison below.

Use the same authorized APK and the private JSON ledger from the independently checked FL-5B run, referred to as `RAMO_FL5B_LEDGER`. Run in a Kali-local checkout and keep the fixture and all outputs in Kali-only storage. Use the isolated offline environment without host shares described below for untrusted third-party APKs. This procedure uses the already available JADX and the existing Apktool configuration. Use the same tool versions and options for both runs. Run the focused and full test suites from the same checkout before acceptance.

```bash
set -eu
umask 077
: "${RAMO_FL5B_APK:?Set the authorized Kali-local APK path}"
: "${RAMO_FL5B_LEDGER:?Set the independently checked FL-5B JSON ledger path}"
: "${RAMO_CHECKOUT:?Set the RAMO checkout directory}"
cd "$RAMO_CHECKOUT"
export PYTHONPATH="$(dirname "$PWD")"
python3 -m compileall -q .
python3 -B -m unittest ramo.tests.test_flutter_aot_fl6 ramo.tests.test_flutter_aot_fl5b \
  ramo.tests.test_flutter_aot_compat_fl4 ramo.tests.test_flutter_aot_fl5_evaluation ramo.tests.test_flutter_fl3
python3 -B -m unittest discover -s tests
git diff --check

work=$(mktemp -d "$HOME/ramo-fl6.XXXXXX")
mkdir "$work/baseline" "$work/flutter"
/usr/bin/time -f 'elapsed_s=%e peak_rss_kib=%M exit=%x' -o "$work/baseline.time" \
  python3 -B -m ramo --path "$RAMO_FL5B_APK" --log --no-color --out "$work/baseline" > "$work/baseline.console"
/usr/bin/time -f 'elapsed_s=%e peak_rss_kib=%M exit=%x' -o "$work/flutter.time" \
  python3 -B -m ramo --path "$RAMO_FL5B_APK" --log --no-color --flutter --out "$work/flutter" > "$work/flutter.console"
cat "$work/baseline.time" "$work/flutter.time"
```

The time metrics cover each command and the platform's process-tree resource accounting. They are whole-scan measurements. Tool startup and output variability can dominate the AOT delta. For tighter estimates, repeat in fresh output directories and alternate the order. This is the production comparison against the previously checked four headers and a same-input comparison of rule output and actual RAMO finding scores. It prints only a symbolic outcome and counts.

```bash
python3 -B - "$work" "$RAMO_FL5B_LEDGER" <<'PY'
import json, sys
from html import escape
from pathlib import Path
from ramo.core.context import score_finding
from ramo.models import Finding
from ramo.reporting.flutter_report import flutter_report_lines

root, prior = map(Path, sys.argv[1:])
def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))

old_path, = (root / "baseline").glob("*.json")
new_path, = (root / "flutter").glob("*.json")
baseline, production, ledger = map(read_json, (old_path, new_path, prior))
assert baseline["sha256"] == production["sha256"] == ledger["apk_sha256"]
view = production["native_analysis"]["flutter_analysis"]
assert "flutter_analysis" not in baseline["native_analysis"]
aot = view["dart_aot"]
row, = (row for row in aot["binaries"] if row["abi"] == "arm64-v8a")
assert row["status"] == ledger["probe_status"] == "CANDIDATE_UNVERIFIED"
assert row["reason_code"] == ledger["probe_reason_code"]
assert row["profile"] == ledger["profile"]
assert all(value == row["snapshot_format_id"] for value in ledger["format_ids"].values())
assert len(ledger["format_ids"]) == 2
assert row["compressed_pointers"] is ledger["compressed_pointers"] is True
assert row["regions"] == ledger["regions"]
assert row["images"] == ledger["images"] and len(row["images"]) == 4
assert row["bytes_read"] == ledger["probe_bytes_read"] == 422
txt = new_path.with_suffix(".txt").read_text(encoding="utf-8")
html = new_path.with_suffix(".html").read_text(encoding="utf-8")
for line in flutter_report_lines(view):
    assert line in txt and f"<li>{escape(line)}</li>" in html
for field in ("findings", "check_results", "rule_notes", "source_results"):
    assert baseline[field] == production[field], field
before, after = ([score_finding(Finding(**row)) for row in report["findings"]]
                 for report in (baseline, production))
assert before == after
print("FL6_PRODUCTION_COMPARISON=matched images=4 finding_scores=" + str(len(after)))
PY
```

If the budget prevents four images from being reported, record the symbolic reasons and review both Native and Flutter coverage. Compare independently derived image locations using the [FL-5B procedure](#independent-comparison-on-kali), then resolve any artifact or coverage discrepancy before approving the release.

## FL-5B Dart 3.6 ARM64 image validation

An existing authorized Android ELF64 AArch64 artifact was independently checked with RAMO, `readelf` and bounded clustered-header inspection. Both data headers reported `f956f595844a2f845a55707faaaa51e4`, the legacy quartet was present, and separate file-backed R and RX segments contained their ranges. This corroborates the outer structural format. The engine banner is a secondary hint. Exact artifact build provenance, feature tokens and the new image-header comparison remain separate evidence. The candidate status is `CANDIDATE_UNVERIFIED`.

- **Format selection** — The pinned upstream tool hashes the raw bytes of its 15 listed VM files in order. Recalculation matched for the Dart `3.6.0` tag and `ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04`. Flutter `3.27.0` pins engine `83bacfc52569459a4a654727cad2546820cb0d6a`, whose DEPS pins that Dart revision. The format ID can be shared by different builds. [Dart release generator](https://github.com/dart-lang/sdk/blob/3.6.0/tools/make_version.py), [pinned generator](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/tools/make_version.py), [Flutter engine pin](https://github.com/flutter/flutter/blob/3.27.0/bin/internal/engine.version), [engine DEPS](https://github.com/flutter/engine/blob/83bacfc52569459a4a654727cad2546820cb0d6a/DEPS).
- **Clustered data** — Read magic, signed length and signed kind from the 20-byte header. Add the four magic bytes to the stored length. Verify kind 3 and compare the 32-byte format ID and bounded NUL-terminated feature string across VM and isolate. The profile requires `product`, `arm64`, `android`, the pinned global flag sequence and inactive target sanitizers. The compression Boolean comes from the explicit token. [Snapshot layout](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/snapshot.h), [length guard](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/snapshot.cc), [serializer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/app_snapshot.cc), [features](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/dart.cc), [flags](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/flag_list.h).
- **Four image headers** — For each data symbol, round the clustered length up to 64 bytes and add it to the symbol start. For each instruction symbol, use its start. On Android ARM64 the two image header fields are 8-byte little-endian words. The declared image size must equal the remaining data-symbol extent or the complete instruction-symbol extent and be aligned to 16 bytes. `InstructionsSectionOffset` must be zero for data or 64 for AOT text, with space for the fixed InstructionsSection header. The probe reads only the two image words. [Image fields](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.h), [image writer](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/image_snapshot.cc), [alignment](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/pointer_tagging.h), [target words](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/compiler/runtime_api.h), [InstructionsSection layout](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/raw_object.h), [header alignment](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/object.h), [VM word mode](https://github.com/dart-lang/sdk/blob/ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04/runtime/vm/globals.h).

### Independent comparison on Kali

Set `RAMO_FL5B_APK` to the existing authorized APK path in Kali-only storage. Use a Kali-local `RAMO_CHECKOUT` if the environment is isolated from host shares. The workflow writes a private JSON ledger after cleanup. Keep hashes, architecture-specific offsets and extracted bytes local to Kali. Independently compare the APK and ELF SHA-256 with the operator's private record. The following commands use existing tools.

```bash
set -eu
umask 077
: "${RAMO_FL5B_APK:?Set the authorized Kali-local APK path}"
: "${RAMO_CHECKOUT:?Set the RAMO checkout directory}"
cd "$RAMO_CHECKOUT"
export PYTHONPATH="$(dirname "$PWD")"
work=$(mktemp -d "$HOME/ramo-fl5b.XXXXXX")
python3 -B -m ramo.tests.evaluate_flutter_aot_fl5 "$RAMO_FL5B_APK" --abi arm64-v8a > "$work/probe.json"
python3 -B -m ramo.tests.evaluate_flutter_aot_fl5 "$RAMO_FL5B_APK" --abi arm64-v8a > "$work/repeat.json"
cmp "$work/probe.json" "$work/repeat.json"
unzip -p "$RAMO_FL5B_APK" 'lib/arm64-v8a/libapp.so' > "$work/libapp.so"
sha256sum "$RAMO_FL5B_APK" "$work/libapp.so" > "$work/artifacts.sha256"
LC_ALL=C readelf -W -h -l --dyn-syms "$work/libapp.so" > "$work/readelf.txt"
```

Use the unique file-backed `LOAD` mapping in `readelf.txt` for each symbol. Derive each file offset as `p_offset + (st_value - p_vaddr)`. Verify full symbol size, R for data and RX for instructions, with write permission clear. Set `vm_data`, `vm_text`, `isolate_data`, `isolate_text` to the four independently derived file offsets (decimal or `0x` hex). This independent reader calculates image locations and compares the two words per image with the private ledger. Run it only after confirming that the extracted file matches the operator's recorded ELF SHA-256 and length.

```bash
python3 - "$work/libapp.so" "$work/probe.json" "$vm_data" "$vm_text" "$isolate_data" "$isolate_text" <<'PY'
import json, struct, sys
from pathlib import Path

with open(sys.argv[2], encoding="utf-8") as ledger:
    report = json.load(ledger)
if report["probe_status"] != "CANDIDATE_UNVERIFIED" or len(report["images"]) != 4:
    raise SystemExit("probe-did-not-produce-four-candidate-images")
regions = {row["role"]: row for row in report["regions"]}
images = {row["role"]: row for row in report["images"]}
labels = ("vm-data", "vm-instructions", "isolate-data", "isolate-instructions")
features = []
with open(sys.argv[1], "rb") as elf:
    file_size = Path(sys.argv[1]).stat().st_size
    for role, value in zip(labels, sys.argv[3:], strict=True):
        start = int(value, 0)
        assert 0 <= start < file_size and start % 64 == 0
        assert regions[role]["file_offset"] == start
        elf.seek(start)
        if role.endswith("-data"):
            magic, stored_size, kind = struct.unpack("<Iqq", elf.read(20))
            clustered = stored_size + 4
            assert magic == 0xdcdcf5f5 and kind == 3 and clustered > 52
            assert elf.read(32) == b"f956f595844a2f845a55707faaaa51e4"
            assert clustered == regions[role]["clustered_size_bytes"]
            flags, terminator, _ = elf.read(min(204, clustered - 52)).partition(b"\0")
            assert terminator
            features.append(flags)
            image_offset = start + ((clustered + 63) // 64) * 64
        else:
            image_offset = start
        elf.seek(image_offset)
        size, instructions = struct.unpack("<QQ", elf.read(16))
        assert image_offset + size == start + regions[role]["size_bytes"]
        assert image_offset + size <= file_size and size % 16 == 0
        assert instructions == (0 if role.endswith("-data") else 64)
        assert (image_offset, size, instructions, 8) == tuple(
            images[role][key] for key in
            ("file_offset", "size_bytes", "instructions_section_offset", "target_word_bytes")
        )
assert features[0] == features[1]
tokens = features[0].split()
assert tokens[0] == b"product" and tokens[-3:-1] == [b"arm64", b"android"]
assert tokens[-1] in (b"compressed-pointers", b"no-compressed-pointers")
assert report["compressed_pointers"] is (tokens[-1] == b"compressed-pointers")
print("FL5B_IMAGE_COMPARISON=matched regions=4")
PY
```

Before FL-6, confirm this comparison and review unsupported or conflicting real cases independently. The profile remains a candidate until independently identified build provenance is available. FL-5B does not derive object identities or function boundaries from image edges.

## FL-5A Dart 3.7 gate status

FL-5A real-artifact verification is **BLOCKED** pending an authorized, self-built fixture and its independent build-side evidence. The repository contains synthetic ELF fixtures. The Windows host exposes Android tooling and Java, but no Flutter or Dart SDK was found in the configured paths or designated workspace locations. The Kali guest was available through its desktop, and the existing host-only SSH endpoint refused the connection. A suitable SDK and fixture inside Kali have yet to be confirmed. No private collection was searched.

The Dart 3.7.0 Android ELF64 product profile stays `CANDIDATE_UNVERIFIED` for `arm64-v8a` and `x86_64`. `VERIFIED_STRUCTURAL_PROFILE` requires positive, reproducible, independent evidence for the exact ABI and build configuration. Image-header inspection for 3.7.0 remains gated on that evidence. See the [compatibility matrix](FLUTTER_AOT_COMPATIBILITY.md) for the other unsupported profiles.

## Build the controlled fixtures on Kali

Use an existing, trusted Flutter 3.29.0 SDK with cached Android release artifacts, a compatible JDK, Android SDK and NDK matching the generated project, accepted SDK licences, and cached Gradle and Pub inputs. Keep the project, logs, APKs, symbols and all ledgers in Kali-only storage. The commands below assume an operator-provisioned environment and are intended for an offline build. A cache miss is a provisioning blocker.

Flutter 3.29.0 has framework revision `35c388afb57ef061d06a39b537336c87e0e3d1b1`, engine revision `f73bfc4522dd0bc87bbcdb4bb3088082755c5e87`, and engine Dart pin `a8bfb132c5f7b9555d13ea79eaf0eaa77825824d`. Confirm the installed Dart version is `3.7.0`. Retain the SDK archive provenance, the installed SDK version metadata, generated project, dependency lockfile, build log and command. [Official release manifest](https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json), [engine pin](https://github.com/flutter/flutter/blob/3.29.0/bin/internal/engine.version), [engine Dart pin](https://github.com/flutter/flutter/blob/f73bfc4522dd0bc87bbcdb4bb3088082755c5e87/DEPS).

```bash
set -eu
umask 077
export CI=true FLUTTER_SUPPRESS_ANALYTICS=true
FLUTTER=/absolute/path/to/verified/flutter-3.29.0/bin/flutter
work=$(mktemp -d "$HOME/ramo-fl5.XXXXXX")
"$FLUTTER" --version --machine > "$work/flutter-version.json"
python3 - "$work/flutter-version.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    version = json.load(stream)
assert version["frameworkVersion"] == "3.29.0", "Flutter version mismatch"
assert version["frameworkRevision"] == "35c388afb57ef061d06a39b537336c87e0e3d1b1", "Framework revision mismatch"
assert version["engineRevision"] == "f73bfc4522dd0bc87bbcdb4bb3088082755c5e87", "Engine revision mismatch"
assert version["dartSdkVersion"] == "3.7.0", "Dart version mismatch"
PY
"$FLUTTER" create --platforms=android --org org.ramofixtures --no-pub "$work/app"
cd "$work/app"
"$FLUTTER" pub get --offline
"$FLUTTER" -v build apk --release --no-pub --target-platform android-arm64 --split-per-abi \
  > "$work/arm64-build.log" 2>&1
cp build/app/outputs/flutter-apk/app-arm64-v8a-release.apk "$work/arm64-release.apk"
```

For `x86_64`, run the build again with `--target-platform android-x64`, record a separate log and copy `build/app/outputs/flutter-apk/app-x86_64-release.apk`. Each ABI has a separate acceptance decision. If the toolchain lacks x86-64 release artifacts, record that ABI as pending. For the obfuscation control, build the same project with `--obfuscate --split-debug-info="$work/private-symbols"` and preserve its APK and intermediate before a subsequent build. Use an independently pinned different Dart release as the negative control where available. A self-built Flutter debug APK without `libapp.so` is an acceptable deliberate incompatibility control. [Pinned build options](https://github.com/flutter/flutter/blob/3.29.0/packages/flutter_tools/lib/src/commands/build_apk.dart), [obfuscation procedure](https://docs.flutter.dev/deployment/obfuscate).

```bash
"$FLUTTER" -v build apk --debug --no-pub --target-platform android-arm64 \
  > "$work/debug-build.log" 2>&1
cp build/app/outputs/flutter-apk/app-debug.apk "$work/debug-control.apk"
```

## Capture independent build-side evidence and run RAMO

Before rebuilding, locate the exact generated `app.so` or the final Gradle packaged native intermediate for the ABI in the controlled project. Flutter's verbose log and the [pinned Android AOT build target](https://github.com/flutter/flutter/blob/3.29.0/packages/flutter_tools/lib/src/build_system/targets/android.dart) describe how the per-ABI `app.so` is generated and copied. If Gradle strips or rewrites the file before packaging, take the final stripped intermediate from the build, and preserve both artifacts and their relationship. The final intermediate must match the APK payload SHA-256 for a direct byte-for-byte comparison. Do not use a library extracted by the RAMO evaluator as the independent source.

```bash
abi=arm64-v8a
build_elf=/absolute/path/to/build-side/final/arm64-v8a/libapp.so
sha256sum "$work/arm64-release.apk" "$build_elf" > "$work/arm64-build.sha256"
LC_ALL=C readelf -W -h -l --dyn-syms "$build_elf" > "$work/arm64-build.elf.txt"

cd /media/sf_RAMO-Work/ramo
export PYTHONPATH=/media/sf_RAMO-Work
python3 -B -m ramo.tests.evaluate_flutter_aot_fl5 "$work/arm64-release.apk" --abi "$abi" \
  > "$work/arm64-ramo.json"
python3 -B -m ramo.tests.evaluate_flutter_aot_fl5 "$work/arm64-release.apk" --abi "$abi" \
  > "$work/arm64-ramo-repeat.json"
cmp "$work/arm64-ramo.json" "$work/arm64-ramo-repeat.json"
```

If using the debug control, run the same evaluator against `"$work/debug-control.apk"`. After preflight, a debug build lacking the target payload must exit `1` with `evaluation-exact-abi-entry-required` and write no JSON. A different-release control with an eligible payload may generate a ledger with `UNKNOWN` or `UNSUPPORTED`; evaluate its reported reason against that build's provenance.

The evaluator emits a **private** JSON ledger for the selected ABI after snapshot, payload and workspace checks and cleanup. Exit `0` means the ledger was generated. Inspect its actual `probe_status` and `probe_reason_code`. A nonzero exit produces a symbolic diagnostic. The evaluator never launches a compiler, VM, disassembler or APK. `readelf` above is an independent static check run against the trusted build intermediate. For any untrusted third-party APK, perform evaluation in a separate offline environment with host shared folders disconnected. Use a Kali-local RAMO checkout there.

### Comparison checklist

1. Compare the ledger's APK SHA-256 with the build record and its `libapp_sha256` with the final build-side ELF. Verify framework, engine and Dart pin from the build chain. A matching snapshot format identifier alone cannot establish the SDK release.
2. Compare ELF class, machine and endianness with `readelf -h`. In `--dyn-syms`, require unique defined global objects for `_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`, `_kDartIsolateSnapshotData` and `_kDartIsolateSnapshotInstructions`. Compare each symbol's virtual address and size with the ledger.
3. For each symbol use the containing file-backed `LOAD` row from `readelf -l`. Calculate `file_offset = p_offset + (symbol_value - p_vaddr)`. Require one mapping, the entire range within `p_filesz`, and R for data or RX for instructions with write permission clear. Compare offsets and sizes with the ledger's VM/isolate data and instruction regions. Check pairwise disjointness and 64-byte start alignment.
4. Independently inspect only the fixed header plus version bytes of each **data** symbol in the matching build-side ELF. With its independently calculated offset, the first 20 bytes are the little-endian magic, signed length excluding the four magic bytes, and kind. Bytes 20–51 hold the source-format identifier. Confirm magic `0xdcdcf5f5`, `kFullAOT` kind `3`, expected clustered length and format `d91c0e6f35f0eb2e44124e8f42aa44a7` in both data regions. Use the known build configuration and compare with the two reported `format_ids`; keep raw byte dumps private. [Pinned Dart header](https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/snapshot.h), [serialization](https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/app_snapshot.cc).
5. Record the control outcome and why it differs. For a genuine build that fails a structural check, retain the exact reason and inspect the independent symbol/segment/header evidence before proposing any parser change. Distinguish a stripped dynamic-symbol table from stripped static symbols. Obfuscation concerns the surviving identifiers and does not establish a specific change in the four ELF container symbols.

For step 4, supply the two **independently calculated** data offsets as decimal values or hex prefixed with `0x`. This reads 52 bytes per data symbol and prints only a known-format comparison and numerical fields.

```bash
python3 - "$build_elf" "$vm_data_offset" "$isolate_data_offset" <<'PY'
import struct, sys
expected = b"d91c0e6f35f0eb2e44124e8f42aa44a7"
with open(sys.argv[1], "rb") as elf:
    for role, argument in zip(("vm-data", "isolate-data"), sys.argv[2:], strict=True):
        offset = int(argument, 0)
        assert offset >= 0, "Invalid offset"
        elf.seek(offset)
        data = elf.read(52)
        if len(data) != 52:
            raise SystemExit("truncated-build-header")
        magic, encoded_size, kind = struct.unpack_from("<Iqq", data)
        print(role, offset, hex(magic), encoded_size + 4, kind, "expected_format", data[20:] == expected)
PY
```

Keep the private ledger and hashes inside Kali. Share only sanitized ABI, counts, status and reason codes for review. FL-6 readiness requires at least one verified release ABI and separately validated image-header checks from FL-5B. A synthetic candidate establishes the evaluation workflow only.
