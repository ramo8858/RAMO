"""Private Dart 3.6 snapshot allocation, fill and reference reader."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, ElfParserPolicy
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.native.dart_semantic.objects import (
    ObjectRecoveryError, _Allocation, _Cursor, _READ_CHUNK, _ReferencePolicy, _Snapshot,
    _fill, _inspect, _record, _references,
)
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0


def evaluate(apk: Path, *, elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY) -> dict:
    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=_inspect)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", required=True, type=Path)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        report = evaluate(args.apk)
        _write_private_ledger(args.private_ledger, report)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (ObjectRecoveryError, sa0.SnapshotPrefixError) as exc:
        print(str(exc), file=sys.stderr)
    except OSError:
        print("sa2-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA2_PRIVATE_LEDGER=written")
        return 0
    return 1


def _write_private_ledger(path: Path, report: dict, *, byte_limit: int | None = None,
                          limit_reason: str = "sa3-ledger-budget") -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            if byte_limit is None:
                json.dump(report, output, ensure_ascii=True, separators=(",", ":"))
            else:
                written = 1
                for chunk in json.JSONEncoder(ensure_ascii=True, separators=(",", ":")).iterencode(report):
                    written += len(chunk)
                    if written > byte_limit:
                        raise ObjectRecoveryError(limit_reason)
                    output.write(chunk)
            output.write("\n")
    except (OSError, ValueError):
        path.unlink()
        raise


if __name__ == "__main__":
    raise SystemExit(main())
