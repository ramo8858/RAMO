# Flutter static analysis

On Kali Linux, run from the directory containing the `ramo` package. `--flutter` adds bounded Flutter analysis to the console. `--log` writes TXT, HTML and JSON reports.

```bash
python3 -m ramo --path /path/to/authorized.apk --flutter --log --out /path/to/private-reports
```

The Flutter section summarizes verified asset ZIP metadata, selected `libapp.so` ranges and metadata-only observations. HTTP and credential markers need contextual review. HTTPS is informational. Asset manifests are reported by presence. An absent indicator or unknown identity provides no assurance about application security.

## Offline engine identification

Add `--flutter-engine-catalog /path/to/trusted-engine-catalog.json` to enable engine matching. Selecting the file tells RAMO to trust its records. Without a catalog, engine identity stays unknown and no engine digest reads are performed.

Keep the catalog in an operator-controlled local directory outside APK extraction and shared report directories. Derive entries from authenticated upstream artifacts or documented, reproducible engine builds. Record the verified artifact source, revision and ABI. Compute SHA-256 and the byte size from the exact `libflutter.so` file. Verify the metadata and optional Build ID independently before replacing the catalog atomically. Retain an audit record of each update. RAMO validates the file format and artifact match. Catalog provenance remains the operator's responsibility.

Catalog v1 is UTF-8 JSON with `format_version` set to `1` and a `records` array. Each record requires `sha256` (64 lowercase hex digits), `size_bytes`, `abi` and `engine_revision` (40 lowercase hex digits). The optional `build_id` is lowercase hex. The catalog is limited to 512 KiB and 1,024 records. Use a regular local file. Supported ABI labels are `armeabi-v7a`, `arm64-v8a`, `x86` and `x86_64`.

Engine matching is subject to the existing Native read budget. An exact match identifies the component bytes and their catalog revision. Vulnerability assessment requires separate affected-version evidence. Reports keep the existing Native packaging fields and add `native_analysis.flutter_analysis` version `1` when requested and relevant. Display omissions are counted separately from analysis limits.
