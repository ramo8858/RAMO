"""
CLI entrypoint for RAMO.

"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from ramo.constants import TOOL_NAME
from ramo.core.commands import is_linux, tool_exists
from ramo.core.path_privacy import portable_filename, safe_error_message
from ramo.core.sensitive_redaction import SensitiveRedactor
from ramo.native.flutter_identity import FlutterEngineReferences
from ramo.scanner import ensure_dir, iter_apks_in_dir, scan_apk


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="RAMO",
        description="RAMO - Review & Automated Metrics Optimizer for Android APK static review.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-p", "--path", dest="apk_path", help="Scan a single APK file")
    group.add_argument("-m", "--multi", dest="apk_dir", help="Scan all APK files under a directory recursively")
    parser.add_argument("-l", "--log", action="store_true", help="Write TXT + HTML + JSON reports")
    parser.add_argument("--out", default=str(Path.cwd()), help="Output directory base (default: current directory)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    parser.add_argument("--timeout", type=int, default=1800, help="Timeout in seconds for each external tool execution (default: 1800)")
    parser.add_argument("--max-evidence", type=int, default=200, help="Maximum evidence lines stored per finding in reports (0 = unlimited)")
    parser.add_argument("--skip-apktool", action="store_true", help="Skip apktool extraction (reduces Smali/native coverage)")
    parser.add_argument("--flutter", action="store_true", help="Enable bounded Flutter evidence and coverage in reports")
    parser.add_argument(
        "--flutter-semantic", action="store_true",
        help="Enable bounded Dart AOT semantic analysis for supported ARM64 snapshots (implies --flutter)",
    )
    parser.add_argument(
        "--flutter-engine-catalog", metavar="PATH",
        help="Trust this local v1 engine reference catalog for offline identification (requires a Flutter option)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.flutter_engine_catalog is not None and not (args.flutter or args.flutter_semantic):
        parser.error("--flutter-engine-catalog requires --flutter or --flutter-semantic")
    sensitive_redactor = SensitiveRedactor()

    if not is_linux():
        print(f"[!] {TOOL_NAME} currently supports Linux execution only.")
        return 2
    if not tool_exists("jadx"):
        print("[!] Missing required tool: jadx")
        return 2

    references = None
    if args.flutter_engine_catalog is not None:
        try:
            references = FlutterEngineReferences.from_local_file(Path(args.flutter_engine_catalog).expanduser())
        except (ValueError, OSError, RuntimeError):
            print("[!] Flutter engine catalog rejected. Select a stable, trusted local v1 JSON catalog.")
            return 2
    flutter_options = {"flutter": True, "flutter_engine_references": references} if args.flutter else {}
    if args.flutter_semantic:
        flutter_options = {"flutter_semantic": True, "flutter_engine_references": references}

    success_count = 0
    failure_count = 0
    failure_items: list[str] = []

    try:
        out_base = Path(args.out).expanduser().resolve()
        ensure_dir(out_base)
        if args.apk_path:
            apk_label = sensitive_redactor.redact_text(
                portable_filename(args.apk_path, "apk")
            )
            try:
                ok, _, _, _ = scan_apk(
                    Path(args.apk_path),
                    enable_log=args.log,
                    out_base=out_base,
                    no_color=args.no_color,
                    timeout_seconds=args.timeout,
                    max_evidence=args.max_evidence,
                    skip_apktool=args.skip_apktool,
                    **flutter_options,
                )
                success_count += 1 if ok else 0
                failure_count += 0 if ok else 1
            except Exception as exc:
                failure_count += 1
                public_error = safe_error_message(
                    exc,
                    sensitive_redactor=sensitive_redactor,
                )
                failure_items.append(f"{apk_label}: {public_error}")
                print(f"[!] Scan failed for {apk_label}: {public_error}")
        else:
            apks = iter_apks_in_dir(Path(args.apk_dir))
            if not apks:
                print("[!] No APK files found under the provided directory.")
                return 2
            for idx, apk in enumerate(apks, start=1):
                apk_label = sensitive_redactor.redact_text(
                    portable_filename(apk, "apk")
                )
                print(f"\n[+] ({idx}/{len(apks)}) Scanning: {apk_label}")
                try:
                    ok, _, _, _ = scan_apk(
                        apk,
                        enable_log=args.log,
                        out_base=out_base,
                        no_color=args.no_color,
                        timeout_seconds=args.timeout,
                        max_evidence=args.max_evidence,
                        skip_apktool=args.skip_apktool,
                        **flutter_options,
                    )
                    success_count += 1 if ok else 0
                    failure_count += 0 if ok else 1
                except Exception as exc:
                    failure_count += 1
                    public_error = safe_error_message(
                        exc,
                        sensitive_redactor=sensitive_redactor,
                    )
                    failure_items.append(f"{apk_label}: {public_error}")
                    print(f"[!] Scan failed for {apk_label}: {public_error}")

        print("\n[+] Batch summary")
        print("-" * 82)
        print(f"    Succeeded: {success_count}")
        print(f"    Failed: {failure_count}")
        if failure_items:
            print("    Failure details:")
            for item in failure_items:
                print(f"      - {item}")
        return 0 if failure_count == 0 else 1
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        return 130
    except Exception as exc:
        print(
            "[!] RAMO failed: "
            f"{safe_error_message(exc, sensitive_redactor=sensitive_redactor)}"
        )
        return 1
