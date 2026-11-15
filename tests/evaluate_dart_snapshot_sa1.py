"""Private evaluator for Dart 3.6 ARM64 instruction tables and first allocations."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, ElfParserPolicy
from ramo.native.reader import ElfReaderError
from ramo.native.dart_semantic.tables import SnapshotMetadataError, _READ_LIMIT, _inspect, _instruction_table
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0


def evaluate(apk: Path, *, elf_policy: ElfParserPolicy = DEFAULT_ELF_PARSER_POLICY) -> dict:
    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=_inspect)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path, help="Authorized APK in private Kali storage")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        result = evaluate(args.apk)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (SnapshotMetadataError, sa0.SnapshotPrefixError) as exc:
        print(str(exc), file=sys.stderr)
    except OSError:
        print("sa1-io-or-cleanup-failed", file=sys.stderr)
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
