# Flutter Android Dart AOT compatibility

FL-4 is a private structural evaluation of canonical `lib/<ABI>/libapp.so` entries. It compares selected bytes with an explicit source-derived profile. A structural match can be fabricated by an input and carries no claim about the producer, correctness of the object graph, ability to load the snapshot, runtime behavior or source recovery.

## Validation states

| State | Meaning |
| --- | --- |
| `VERIFIED_STRUCTURAL_PROFILE` | A pinned profile has reproduced the expected results on an independently identified, authorized real release fixture, with ABI and mode recorded. FL-4 emits no result in this state. |
| `CANDIDATE_UNVERIFIED` | The source expectations and synthetic fixture behavior agree. External artifact verification is **PENDING**. |
| `UNSUPPORTED` | An identified layout, ABI, snapshot kind or feature combination falls outside the implemented profile. |
| `UNKNOWN` | Available evidence is missing, unrecognized, conflicting, unsafe or budget-limited. No snapshot ranges are returned. |

## Compatibility matrix

Flutter release attribution below describes the upstream build chain. RAMO cannot infer a Flutter or Dart semantic version from an APK or from the snapshot hash alone. Artifact observations and their remaining validation requirements are recorded per row.

| Dart SDK source and format identifier | Flutter build chain | Android ABI and ELF | Expected structure and configuration | Validation and capability |
| --- | --- | --- | --- | --- |
| Dart `3.6.0` tag and engine Dart pin `ae7ca5199a0559db0ae60533e9cedd3ce0d6ab04`. Both yield format ID `f956f595844a2f845a55707faaaa51e4`. | Flutter `3.27.0` pins engine `83bacfc52569459a4a654727cad2546820cb0d6a`, which pins the Dart revision. This establishes the upstream build chain. | `arm64-v8a` / AArch64 (`EM_AARCH64` 183), little-endian ELF64 `ET_DYN`. | Legacy quartet, `kFullAOT`, Android ARM64 `product`, sanitizer flags off, pointer-compression token read from both data headers. | `CANDIDATE_UNVERIFIED`. A real authorized artifact independently corroborates the outer format, symbol extents and clustered headers. The FL-5B image checks passed synthetic tests. Real image comparison and artifact build provenance remain pending. [FL-5B source and procedure](FLUTTER_AOT_VALIDATION.md#fl-5b-dart-36-arm64-image-validation). |
| Dart `3.7.0`, engine Dart pin `a8bfb132c5f7b9555d13ea79eaf0eaa77825824d`. Source snapshot hash `d91c0e6f35f0eb2e44124e8f42aa44a7`. | Flutter `3.29.0`, engine `f73bfc4522dd0bc87bbcdb4bb3088082755c5e87`. [Release manifest][releases], [engine pin][engine-new], [Dart pin][dart-new]. | `arm64-v8a` / AArch64 (`EM_AARCH64` 183), `x86_64` / AMD64 (`EM_X86_64` 62), little-endian ELF64 `ET_DYN`. | Legacy four symbols. `kFullAOT` data headers. Product mode, Android target, ABI-specific `arm64` or `x64`, pointer compression, and neither target sanitizer. [Header][header-new], [serializer][writer-new], [ELF writer][elf-new], [feature producer][features-new], [engine build configuration][gn-new]. | `CANDIDATE_UNVERIFIED`. Synthetic APK fixtures for both ABIs. Validates symbol extents and clustered headers, and locates instruction ranges. Instruction image contents and the serialized object graph remain unverified. |
| Same Dart `3.7.0` format identifier and Flutter build chain. | Flutter `3.29.0`. [Release manifest][releases], [engine build configuration][gn-new]. | `armeabi-v7a` / ARM (`EM_ARM` 40), little-endian ELF32. | The legacy clustered header uses fixed-size fields. Other image fields and object layouts have word-size and build constraints that FL-4 does not validate for ELF32. [Header][header-new], [image format][image-new]. | `UNSUPPORTED`. Synthetic ELF32 tests verify rejection, including an ELF32 file placed under a 64-bit ABI. |
| Dart `2.19.6`, engine Dart pin `5b8936496673a285bf8f37472119bc2afb38a295`. Source snapshot hash `adb4292f3ec25074ca70abcd2d5c7251`. | Flutter `3.7.12`, engine `1a65d409c7a1438a34d21b60bf30a6fd5db59314`. [Release manifest][releases], [engine pin][engine-old], [Dart pin][dart-old]. | Android ARM32 and ELF64 ARM64/x86-64 are comparison targets. Actual fixture ABIs are unverified. | Legacy quartet and the same checked outer header field widths in this tag. The producer has a null-safety feature path and a different source snapshot hash. [Header][header-old], [serializer][writer-old], [features][features-old], [symbol definitions][api-old]. | `UNSUPPORTED` when the legacy header identifies this hash. Synthetic negative fixture only. |
| Dart commit [`d36adbacaf`][new-layout]. Source snapshot hash `7a24ff583597aa89300493dd93212a8a`. | Flutter release mapping not established. | ABI and image-word layout require independent validation per build. | The VM isolate was removed. The ELF loader uses `_kDartSnapshotData` and `_kDartSnapshotText`. The assembly writer can define legacy aliases, so a mixed set is ambiguous for this probe. [Loader][loader-later], [image writer][images-later]. | `UNSUPPORTED` for the newer symbol family alone. Mixed claims give `UNKNOWN`. Synthetic negative fixtures only. |
| Unknown or modified profile | Unknown | Unknown or incompatible | Missing dynamic symbols, noncanonical ZIP name, unrecognized signature/hash, or no reliable association with file-backed ranges. | `UNKNOWN`, or `UNSUPPORTED` for an explicitly recognized incompatible form. No fallback to magic scanning. |

## Source evidence and parser boundaries

- The Dart 3.7.0 `Snapshot` header uses magic `0xdcdcf5f5` at byte 0, a signed 64-bit length at byte 4 excluding the magic, and a signed 64-bit kind at byte 12. `kFullAOT` is 3 in this source. The selected Android profile reads these fields little-endian. The serializer appends the fixed-width snapshot version and a NUL-terminated feature sequence after the header. FL-4 checks both data headers and compares their versions and feature sequences without returning those bytes. [Snapshot header][header-new], [serialization][writer-new].
- The version generator computes MD5 over the raw bytes of the listed VM sources in their declared order. The three matrix identifiers were recomputed from those official raw sources. The two Flutter engine Dart pins were recomputed separately and agreed with their corresponding release-tag hashes. This is a format-selection signal. Different builds can share it, and it provides no authentication of the APK, build mode or toolchain. ELF GNU Build ID and FL-2 engine SHA-256 have separate meanings. [Dart 3.7.0 generator][hash-new], [Dart 2.19.6 generator][hash-old], [later generator][hash-later], [ELF Build ID implementation][elf-new].
- The pinned Dart API names `_kDartVmSnapshotData`, `_kDartVmSnapshotInstructions`, `_kDartIsolateSnapshotData` and `_kDartIsolateSnapshotInstructions`. The ELF writer emits these portion symbols as global `STT_OBJECT` with explicit sizes, including the instruction containers. It creates dynamic symbols even when static `.symtab` and `.strtab` are stripped. A binary stripped of required dynamic names, or with an ELF symbol-count source RAMO cannot validate, has unknown coverage. Obfuscation renames application identifiers, and optional DWARF or a matching obfuscation map may supply different evidence under separate custody. [Dart API][api-new], [ELF writer][elf-new], [gen_snapshot flags][gen-new], [Flutter obfuscation][obfuscation].
- In Dart 3.7.0 the VM and isolate clustered streams have separate data symbols. The writer appends a directly mapped data image after each clustered stream, rounded to the 64-byte object-start alignment. The instruction image has target-word fields distinct from the fixed clustered header. Pointer compression is an explicit feature and affects object representation and whether strings are stored in read-only mapped data. FL-4 checks space for the aligned data-image header and executable file-backed instruction extents. It leaves image words, relocations, individual functions, compressed object references and deferred loading units to separately validated profiles. [Alignment][alignment], [Image header][image-new], [Image writer][image-writer], [Feature flags][flags-new], [Snapshot header][header-new].
- The source feature sequence distinguishes `product`, `release` and `debug`. These are VM build labels. Flutter mode names and obfuscation choices require their own evidence. The probe accepts the positive or negative forms of the three pinned global flags in source order, then requires `no-tsan no-msan` and the exact CPU/OS/pointer-compression suffix. It does not infer a Flutter mode from the VM mode token. [Features producer][features-new], [Global flags][flags-new], [Engine build options][gn-new].

## RAMO trust and resource boundary

Use `probe_authoritative_dart_aot()` with a private preflight snapshot, its authoritative `NativeArchiveInventory` and an owned materialization directory. The probe retains `NativeArchiveIdentity` in its private results. It consumes the existing materializer's CRC and exact-name checks, `parse_elf_fd()` dynamic symbol metadata, `BoundedFileReader` and the existing virtual-to-file mapping. It rejects duplicate symbols, wrong symbol type or alignment, invalid ELF address width, competing `PT_LOAD` claims, overlapping regions and mismatched segment permissions. Descriptor metadata is checked across ELF parsing and structural reads. Results are returned after materialization cleanup. Raw bytes and host paths are absent from diagnostics. Private results contain logical archive identities and must stay internal.

This is a separate evaluation entry point. It selects only retained `libapp.so` entries, with the existing materialization and ELF size limits. The ELF parser and extra probe reads share the existing per-file ELF and aggregate Native read ceilings. Extra probe reads are further capped at 512 bytes per artifact and 4 KiB per batch. Existing structural parse invocation limits apply. The Dart 3.6 ARM64 candidate also checks four image headers within these limits. The production scanner, Flutter indicator analysis, engine matcher and public reports do not call the probe. A Native inventory truncation is carried into the batch result.

## FL-5 feasibility

| Approach | Coverage and output | Cost, risk and verification |
| --- | --- | --- |
| Profile-level metadata | Validate additional image header words and bounded section extents, with explicit per-region provenance. | Small read and memory budgets. Confirm expected boundaries against authenticated build artifacts, including negatives from another release and malformed ranges. Low semantic false-positive risk if the output remains structural. |
| Class and function identities | Recover only identities that survive compilation or are supplied by a matching symbol or obfuscation artifact. | Snapshot clustering, object tags and pointer representation vary by revision and build. Inlining, stripping and obfuscation limit usable names. Requires a versioned parser and comparison against build-side ground truth. |
| Function-to-executable mapping | Use validated code metadata or a verified separate debug artifact to associate instruction ranges with surviving identities. | CPU and metadata costs grow with method count and ABI coverage. Verify sizes, overlap, relocations and mapping against known functions before producing locations. An executable range alone is not a function boundary. |
| Targeted security semantics | Correlate selected verified call or data-flow evidence with a narrow rule. | Highest analysis cost and false-positive risk from library code, dead code and incomplete graph recovery. Requires paired positive and negative builds, reachability and ownership evidence, and explicit unknown coverage. |
| External libraries versus internal parser | A pinned external ELF or instruction library can help with format decoding and disassembly. A narrow internal parser keeps Dart profile and safety logic reviewable. | Evaluate exact revisions, licenses, transitive dependencies and execution model before adoption. A disassembler does not validate a Dart object graph. Runtime-assisted tools would cross the FL-4 boundary. Dart source is available under its [BSD-style license][license]; FL-4 adds no external code or dependency. |

The smallest FL-5 step is to obtain self-built authorized Flutter `3.29.0` Android release fixtures for the two ELF64 ABIs and run the existing probe on Kali. Record the compiler and engine revisions, APK and payload hashes in the private fixture ledger, packaging options, and expected symbol extents from trusted build artifacts. Include an obfuscated release and a different Dart revision as controls. If those agree, add bounded instruction-image and direct-mapped data-image header checks for one ABI. Function identities and security semantics need their own validation gates.

For the real-artifact check on Kali, pass one authorized APK in Kali-only storage. The command snapshots and preflights it, runs the private probe without external tools, and prints only ABI labels, counts and symbolic outcomes after cleanup. An expected candidate result is evidence to compare with the trusted fixture ledger before changing the matrix status.

```bash
cd /media/sf_RAMO-Work/ramo
export PYTHONPATH=/media/sf_RAMO-Work
python3 -B - /path/to/authorized-fixture.apk <<'PY'
import sys
from pathlib import Path
from ramo.core.ingestion import capture_apk_snapshot, preflight_apk
from ramo.core.workspace import temporary_scan_workspace
from ramo.native.flutter_aot_compat import probe_authoritative_dart_aot

with temporary_scan_workspace() as workspace:
    snapshot = workspace.input_dir / "source.apk"
    capture_apk_snapshot(Path(sys.argv[1]), snapshot)
    preflight = preflight_apk(snapshot)
    if not preflight.ok:
        raise SystemExit(preflight.reason_code)
    batch = probe_authoritative_dart_aot(snapshot, preflight.native_inventory, workspace.input_dir)

print("inventory_complete", batch.native_inventory_complete, "probe_bytes", batch.probe_bytes_read)
for binary in batch.binaries:
    print(binary.physical_ordinal, binary.abi, binary.status.value, binary.reason_code, len(binary.regions))
PY
```

[releases]: https://storage.googleapis.com/flutter_infra_release/releases/releases_linux.json
[engine-new]: https://github.com/flutter/flutter/blob/3.29.0/bin/internal/engine.version
[dart-new]: https://github.com/flutter/flutter/blob/f73bfc4522dd0bc87bbcdb4bb3088082755c5e87/DEPS
[engine-old]: https://github.com/flutter/flutter/blob/3.7.12/bin/internal/engine.version
[dart-old]: https://github.com/flutter/engine/blob/1a65d409c7a1438a34d21b60bf30a6fd5db59314/DEPS
[header-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/snapshot.h
[header-old]: https://github.com/dart-lang/sdk/blob/2.19.6/runtime/vm/snapshot.h
[writer-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/app_snapshot.cc
[writer-old]: https://github.com/dart-lang/sdk/blob/2.19.6/runtime/vm/app_snapshot.cc
[elf-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/elf.cc
[features-new]: https://github.com/dart-lang/sdk/blob/a8bfb132c5f7b9555d13ea79eaf0eaa77825824d/runtime/vm/dart.cc
[features-old]: https://github.com/dart-lang/sdk/blob/2.19.6/runtime/vm/dart.cc
[flags-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/flag_list.h
[gn-new]: https://github.com/flutter/flutter/blob/f73bfc4522dd0bc87bbcdb4bb3088082755c5e87/engine/src/flutter/tools/gn
[new-layout]: https://github.com/dart-lang/sdk/commit/d36adbacaf
[loader-later]: https://github.com/dart-lang/sdk/blob/d36adbacaf/runtime/bin/elf_loader.cc
[images-later]: https://github.com/dart-lang/sdk/blob/d36adbacaf/runtime/vm/image_snapshot.cc
[image-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/image_snapshot.h
[image-writer]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/image_snapshot.cc
[alignment]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/vm/pointer_tagging.h
[api-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/include/dart_api.h
[api-old]: https://github.com/dart-lang/sdk/blob/2.19.6/runtime/include/dart_api.h
[gen-new]: https://github.com/dart-lang/sdk/blob/3.7.0/runtime/bin/gen_snapshot.cc
[hash-new]: https://github.com/dart-lang/sdk/blob/3.7.0/tools/make_version.py
[hash-old]: https://github.com/dart-lang/sdk/blob/2.19.6/tools/make_version.py
[hash-later]: https://github.com/dart-lang/sdk/blob/d36adbacaf/tools/make_version.py
[obfuscation]: https://docs.flutter.dev/deployment/obfuscate
[license]: https://github.com/dart-lang/sdk/blob/3.7.0/LICENSE
