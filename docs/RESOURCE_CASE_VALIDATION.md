# RC-1 case-distinct resource extraction

## Production decision

The reduced scan remains in force. ZIP validation admits distinct, portable ASCII file basenames under exact `res/` when they share the same exact parent and differ only by case. The exception excludes directories, Native names, reserved names, separator/dot aliases and Unicode-normalization or casefold aliases. Exact duplicate names and folded file/directory conflicts remain errors. Preflight validates metadata and record layout. It does not verify each resource payload or establish a decoded output identity.

The scanner captures a private APK snapshot, runs preflight and analyzes authoritative Native entries. It skips JADX and Apktool when `has_case_distinct_resources` is true. `collect_layout` consumes paths from a finished workspace and cannot establish which ZIP record produced a decoded file or detect an earlier overwrite. Workspace auditing bounds and inspects the surviving tree. The inventory and descriptor checks for Native and Flutter are independent of the resource output tree.

JADX 1.5.5 can assign aliases from the Android resource table and writes to destinations calculated from decoded resource containers. Apktool 2.12.1 uses decoded resource destinations and raw-copy paths, including raw resource copying in `--no-res` mode. These upstream source observations establish possible transformations. Installed tool behavior on the authorized APK requires separate measurement. [JADX alias selection](https://github.com/skylot/jadx/blob/v1.5.5/jadx-core/src/main/java/jadx/core/dex/nodes/RootNode.java#L259-L285), [JADX resource writes](https://github.com/skylot/jadx/blob/v1.5.5/jadx-core/src/main/java/jadx/core/xmlgen/ResourcesSaver.java#L37-L99), [Apktool resource decoding and copying](https://github.com/iBotPeaches/Apktool/blob/v2.12.1/brut.apktool/apktool-lib/src/main/java/brut/androlib/ApkDecoder.java#L187-L235).

A compatibility adapter would need a bounded mapping from exact physical ZIP records to output, including explicit omissions and transformation provenance. It would need to reject conflicting mapping claims, ambiguous names and failed integrity, workspace or cleanup checks before handing any evidence to rule evaluation. Raw name and byte matching can corroborate an unchanged copy. It cannot attribute rewritten XML, renamed files or table-generated resources. The internal DEX evidence handoff is separate from legacy rule orchestration.

## Independent checks on Kali

Use the existing authorized APK and the private FL-6 production JSON from the same APK. Prepare a local checkout before disconnecting host shares, using an offline isolated VM and its existing trusted tools. Export `RAMO_RC1_APK` and set `RAMO_FL6_REPORT` to their actual private paths before running the block. The following assumes a POSIX shell and storage at `/mnt/ramo-build` on a Kali-local filesystem. If the share is already disconnected, change to an existing Kali-local checkout containing the RC-1 patch. Keep console logs, decoded outputs and reports local.

```bash
# Kali, setup only while the share is mounted.
umask 077
repo_stage=$(mktemp -d /mnt/ramo-build/rc1-repo.XXXXXX)
cp -a /media/sf_RAMO-Work/ramo "$repo_stage/ramo"
cd "$repo_stage/ramo"
```

Disconnect host shares, passthrough mounts and networking in the VM before continuing. The `findmnt` check below detects a mounted VirtualBox share and prints the work-root filesystem type without printing mount paths. Verify that the work root and both artifacts are guest-local in the VM configuration. Use an offline snapshot or disposable guest for the optional tool experiment. The runtime limits bound normal tool use and do not supply OS-level isolation.

```bash
# Kali, offline and with host shares disconnected.
set -eu
umask 077
if findmnt -rn -t vboxsf >/dev/null; then
  printf '%s\n' 'RC1_HOST_SHARE_MOUNTED'
  exit 1
fi
findmnt -rn -T /mnt/ramo-build -o FSTYPE
: "${RAMO_RC1_APK:?Export the authorized Kali-local APK path}"
: "${RAMO_FL6_REPORT:?Set the prior private FL-6 JSON path}"
export PYTHONPATH="$(dirname "$PWD")"
work=$(mktemp -d /mnt/ramo-build/rc1-accept.XXXXXX)
mkdir "$work/tmp" "$work/reports"
export TMPDIR="$work/tmp"
python3 -m compileall -q .
python3 -B -m unittest ramo.tests.test_case_sensitive_resources ramo.tests.test_ingestion \
  ramo.tests.test_runtime_containment ramo.tests.test_resource_limits ramo.tests.test_workspace \
  ramo.tests.test_path_privacy ramo.tests.test_native_authoritative_6b6b ramo.tests.test_flutter_aot_fl6 \
  ramo.tests.test_dex_1 ramo.tests.test_dex_2
python3 -B -m unittest discover -s tests
git diff --check

python3 -B - <<'PY'
import os
import zipfile
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from ramo.core.ingestion import capture_apk_snapshot, normalize_archive_entry_path, preflight_apk

with TemporaryDirectory(prefix="rc1-metadata-") as directory:
    root = Path(directory)
    lower, upper = root / "test-case", root / "TEST-CASE"
    lower.write_bytes(b"lower")
    try:
        with upper.open("xb") as handle:
            handle.write(b"upper")
    except FileExistsError:
        assert upper.read_bytes() == b"lower"
        case_distinct = False
    else:
        assert (lower.read_bytes(), upper.read_bytes()) == (b"lower", b"upper")
        case_distinct = True
    snapshot = root / "source.apk"
    capture_apk_snapshot(Path(os.environ["RAMO_RC1_APK"]), snapshot)
    preflight = preflight_apk(snapshot)
    print(f"filesystem_case_distinct={case_distinct} preflight={preflight.reason_code}")
    assert preflight.ok and preflight.has_case_distinct_resources
    with zipfile.ZipFile(snapshot) as archive:
        groups = Counter(normalize_archive_entry_path(entry.orig_filename) for entry in archive.infolist())
    aliases = [count for count in groups.values() if count > 1]
    print(f"zip_entries={preflight.entry_count} case_alias_groups={len(aliases)} case_alias_members={sum(aliases)}")
PY

python3 -B -m ramo --path "$RAMO_RC1_APK" --flutter --log --no-color --out "$work/reports" > "$work/console.log"
python3 -B - "$work" "$RAMO_FL6_REPORT" <<'PY'
import json
import sys
from html import escape
from pathlib import Path
from ramo.reporting.flutter_report import flutter_report_lines

root, reference = map(Path, sys.argv[1:])
ledger, = (root / "reports").glob("*.json")
report = json.loads(ledger.read_text(encoding="utf-8"))
prior = json.loads(reference.read_text(encoding="utf-8"))
assert report["sha256"] == prior["sha256"]
reason = "resource-case-extraction-unverified"
assert report["partial_scan"] and not report["findings"] and not report["check_results"]
assert [(run["name"], run["status"], run["command"]) for run in report["tool_runs"]] == [
    ("jadx", "skipped", []), ("apktool", "skipped", [])]
sources = {entry["source_id"]: entry for entry in report["source_results"]}
for source in ("manifest", "network_security_config", "jadx_source", "apktool_tree", "resource_text", "native_strings"):
    assert (sources[source]["state"], sources[source]["reason_codes"]) == ("MISSING", [reason])
assert sources["native_binary"] == next(row for row in prior["source_results"] if row["source_id"] == "native_binary")
native = report["native_analysis"]
view = native["flutter_analysis"]
aot = view["dart_aot"]
assert aot == prior["native_analysis"]["flutter_analysis"]["dart_aot"]
assert aot["image_header_count"] == 4
assert all(row["status"] == "CANDIDATE_UNVERIFIED" for row in aot["binaries"] if row["images"])
txt, html = (ledger.with_suffix(ext).read_text(encoding="utf-8") for ext in (".txt", ".html"))
assert reason in txt and reason in html and "Output base: reports" in txt
assert all(line in txt and f"<li>{escape(line)}</li>" in html for line in flutter_report_lines(view))
assert not any((root / "tmp").iterdir())
print("RC1_PRODUCTION=partial tools_skipped=2 missing_sources=6 aot_images=4 reports=3")
PY
```

`Output base: reports` is the public `PathPrivacy` label. The `--out` directory still determines where files are written. The comparison intentionally checks the selected report directory and uses only symbolic output. Empty findings and checks here mean extraction-dependent checks were not evaluated.

### Optional diagnostic with the installed JADX and Apktool

Run this block in the same offline, no-share Kali environment. The commands mirror the production decoder arguments, with private tool state. Each run has the existing resource monitor, a 1,800-second timeout, and a strict workspace audit before comparison. Resource output counts cover only approved case-alias groups. Exact emitted names are compared by directory enumeration, which avoids a false exact-name match on an insensitive destination. The comparison reads at most 16 MiB per member and 64 MiB per tool from each side. Transformed rows require provenance beyond equality of names or contents. The diagnostic never feeds the generated outputs to RAMO rules. Version and outcome are logged locally alongside symbolic counts. Tool output and its names stay inside the private workspace and are cleaned on exit.

```bash
# Kali, same offline private environment and shell as above.
python3 -B - <<'PY' > "$work/tool-diagnostic.log" 2>&1
import hashlib
import io
import os
import zipfile
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from ramo.core.commands import PrivateCommandCapture, run_command, tool_exists
from ramo.core.ingestion import capture_apk_snapshot, normalize_archive_entry_path, preflight_apk
from ramo.core.resource_limits import audit_workspace
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.output import Output

MIB = 1024 * 1024

def digest(stream, expected):
    result = hashlib.sha256()
    remaining = expected
    while remaining:
        chunk = stream.read(min(remaining, 64 * 1024))
        if not chunk:
            return None
        remaining -= len(chunk)
        result.update(chunk)
    return None if stream.read(1) else result.digest()

def collect_raw_correspondences(snapshot_handle, output):
    with zipfile.ZipFile(snapshot_handle) as archive:
        groups = defaultdict(list)
        for entry in archive.infolist():
            groups[normalize_archive_entry_path(entry.orig_filename)].append(entry)
        counts = dict(exact_byte_matches=0, exact_name_absent=0, changed_at_exact_name=0, not_compared=0)
        remaining = 64 * MIB
        members_by_parent = defaultdict(list)
        for entries in groups.values():
            if len(entries) > 1:
                for entry in entries:
                    target = output / entry.orig_filename
                    members_by_parent[target.parent].append((target, entry))
        for parent, members in members_by_parent.items():
            expected_names = {target.name for target, _ in members}
            actual_names = set(os.listdir(parent)) & expected_names if parent.is_dir() else set()
            for target, entry in members:
                if target.name not in actual_names or not target.is_file():
                    counts["exact_name_absent"] += 1
                    continue
                if target.stat().st_size != entry.file_size:
                    counts["changed_at_exact_name"] += 1
                    continue
                if entry.file_size > min(16 * MIB, remaining):
                    counts["not_compared"] += 1
                    continue
                remaining -= entry.file_size
                with archive.open(entry) as src, target.open("rb") as dst:
                    before, after = digest(src, entry.file_size), digest(dst, entry.file_size)
                counts["exact_byte_matches" if before is not None and before == after else "changed_at_exact_name"] += 1
    return counts

for tool in ("jadx", "apktool"):
    if not tool_exists(tool):
        print(f"{tool} available=False")
        continue
    with TemporaryDirectory(prefix="rc1-tool-") as directory:
        root = Path(directory)
        home, tmp, target = root / "tool", root / "tmp", root / "decoded"
        home.mkdir(mode=0o700)
        tmp.mkdir(mode=0o700)
        snapshot = root / "source.apk"
        env = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "HOME": str(home), "TMPDIR": str(tmp),
               "JADX_CONFIG_DIR": str(home / "config"), "JADX_CACHE_DIR": str(home / "cache"),
               "JADX_TMP_DIR": str(tmp),
               "JAVA_TOOL_OPTIONS": f'-Duser.home="{home}" -Djava.io.tmpdir="{tmp}"'}
        if tool == "jadx":
            cmd = [tool, "--deobf", str(snapshot), "-d", str(target)]
            output = target / "resources"
        else:
            cmd = [tool, "d", "-f", str(snapshot), "-o", str(target)]
            output = target
        with io.BytesIO() as capture:
            version = run_command(Output(enable_color=False), cmd=[tool, "--version"], what=tool,
                                  timeout_seconds=30, cwd=root,
                                  private_capture=PrivateCommandCapture(capture, env))
            if version.status == "success":
                print(capture.getvalue().decode("utf-8", errors="replace").strip())
            else:
                print(f"{tool} version_status={version.status}")
                continue
        capture_apk_snapshot(Path(os.environ["RAMO_RC1_APK"]), snapshot)
        result = preflight_apk(snapshot)
        assert result.ok and result.has_case_distinct_resources
        with snapshot.open("rb") as source, io.BytesIO() as capture:
            before = descriptor_stamp(source.fileno())
            run = run_command(Output(enable_color=False), cmd=cmd, what=tool, timeout_seconds=1800, cwd=root,
                              private_capture=PrivateCommandCapture(capture, env))
            print(f"{tool} status={run.status} exit={run.exit_code}")
            if run.status in {"resource-limit", "timeout"}:
                continue
            audit_workspace(root, reject_hard_links=True)
            assert before == descriptor_stamp(source.fileno()) and os.path.samestat(os.fstat(source.fileno()), snapshot.lstat())
            counts = collect_raw_correspondences(source, output)
            assert before == descriptor_stamp(source.fileno())
            print(tool, counts)
PY
```

Keep `tool-diagnostic.log` private. A missing exact name can mean omission or aliasing. A changed exact name can mean transformation or overwrite. Even a successful exit and exact byte matches for all tested members establish only the final bytes of those members for this tool version, input and environment.
