# Flutter static analysis

On Kali Linux, run from the directory containing the `ramo` package. `--flutter` adds bounded Flutter analysis to the console. `--log` writes TXT, HTML and JSON reports.

```bash
python3 -m ramo --path /path/to/authorized.apk --flutter --log --out /path/to/private-reports
```

The Flutter section summarizes verified asset ZIP metadata, selected `libapp.so` ranges and metadata-only observations. HTTP and credential markers need contextual review. HTTPS is informational. Asset manifests are reported by presence. An absent indicator or unknown identity provides no assurance about application security.

## Dart AOT structural analysis

`--flutter` includes `native_analysis.flutter_analysis.dart_aot` version `1` where the Flutter section is present. TXT and HTML show the same structural summaries. The section retains ABI, ELF architecture, the physical ZIP ordinal and offsets, a source-derived format identifier, and symbolic reasons. Candidate rows contain bounded VM and isolate data and instruction symbol ranges. The Dart 3.6 Android ARM64 product candidate also reports four validated image headers, their file offsets and sizes, the instruction section offsets, and the compression flag read from the snapshot features. The Dart 3.7.0 ARM64 and x86-64 candidate reports outer snapshot regions only. Other layouts can return unavailable coverage with a reason. [Compatibility matrix](FLUTTER_AOT_COMPATIBILITY.md).

Coverage `observed` means the four headers were inspected for each retained candidate and the Native inventory is complete. `partial` covers a mixture of outcomes or a candidate limited to outer regions. `unavailable` means no candidate structural evidence was accepted, and `absent` requires a complete inventory with no candidate library. `CANDIDATE_UNVERIFIED` leaves SDK build provenance unverified even when every image header matches. Structural observations are outside findings and risk scoring.

The scanner reuses the Native descriptor and ELF result. Extra AOT reads use up to 512 bytes per artifact and 4 KiB per batch within the existing Native allocation, after reserving existing analysis capacity. Reports group regions by ABI and omit excess binary rows with a count. Publication is gated by materialization and scan-workspace cleanup. [Production acceptance on Kali](FLUTTER_AOT_VALIDATION.md#fl-6-production-acceptance-on-kali).

## Offline engine identification

Add `--flutter-engine-catalog /path/to/trusted-engine-catalog.json` to enable engine matching. Selecting the file tells RAMO to trust its records. Without a catalog, engine identity stays unknown and no engine digest reads are performed.

Keep the catalog in an operator-controlled local directory outside APK extraction and shared report directories. Derive entries from authenticated upstream artifacts or documented, reproducible engine builds. Record the verified artifact source, revision and ABI. Compute SHA-256 and the byte size from the exact `libflutter.so` file. Verify the metadata and optional Build ID independently before replacing the catalog atomically. Retain an audit record of each update. RAMO validates the file format and artifact match. Catalog provenance remains the operator's responsibility.

Catalog v1 is UTF-8 JSON with `format_version` set to `1` and a `records` array. Each record requires `sha256` (64 lowercase hex digits), `size_bytes`, `abi` and `engine_revision` (40 lowercase hex digits). The optional `build_id` is lowercase hex. The catalog is limited to 512 KiB and 1,024 records. Use a regular local file. Supported ABI labels are `armeabi-v7a`, `arm64-v8a`, `x86` and `x86_64`.

Engine matching is subject to the existing Native read budget. An exact match identifies the component bytes and their catalog revision. Vulnerability assessment requires separate affected-version evidence. Reports keep the existing Native packaging fields and add `native_analysis.flutter_analysis` version `1` when requested and relevant. Display omissions are counted separately from analysis limits.
