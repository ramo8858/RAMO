# FL-5 Dart AOT release fixture validation

## Gate status

FL-5A real-artifact verification is **BLOCKED** pending an authorized, self-built fixture and its independent build-side evidence. The repository contains synthetic ELF fixtures. The Windows host exposes Android tooling and Java, but no Flutter or Dart SDK was found in the configured paths or designated workspace locations. The Kali guest was available through its desktop, and the existing host-only SSH endpoint refused the connection. A suitable SDK and fixture inside Kali have yet to be confirmed. No private collection was searched.

The Dart 3.7.0 Android ELF64 product profile stays `CANDIDATE_UNVERIFIED` for `arm64-v8a` and `x86_64`. `VERIFIED_STRUCTURAL_PROFILE` requires positive, reproducible, independent evidence for the exact ABI and build configuration. FL-5B image-header parsing is gated on that evidence. See the [compatibility matrix](FLUTTER_AOT_COMPATIBILITY.md) for the other unsupported profiles.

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
