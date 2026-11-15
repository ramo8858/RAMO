"""Private Dart 3.6 function mapping and bounded ARM64 analysis."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.native.dart_semantic.functions import FunctionRecoveryError, _edge, _inspect, _range, _target
from ramo.native.dart_semantic import arm64, fills
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1, evaluate_dart_snapshot_sa2 as sa2


_LEDGER_LIMIT = 256 << 20


def evaluate(apk: Path, *, elf_policy=DEFAULT_ELF_PARSER_POLICY, decode=None) -> dict:
    def inspect(*args):
        return _inspect(*args, decode=decode)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    parser.add_argument("--capstone", action="store_true", help="Use the explicitly approved Capstone 5.0.6 backend")
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        decode = None
        if args.capstone:
            try:
                decode = arm64.load_capstone()
            except (ImportError, OSError, ValueError) as exc:
                raise FunctionRecoveryError("sa3-capstone-unavailable-or-incompatible") from exc
        report = evaluate(args.apk, decode=decode)
        sa2._write_private_ledger(args.private_ledger, report, byte_limit=_LEDGER_LIMIT)
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (sa0.SnapshotPrefixError, sa1.SnapshotMetadataError, sa2.ObjectRecoveryError,
            FunctionRecoveryError, ValueError) as exc:
        reason = str(exc)
        print(reason if reason.startswith(("sa0-", "sa1-", "sa2-", "sa3-")) else "sa3-validation-failed",
              file=sys.stderr)
    except OSError:
        print("sa3-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA3_PRIVATE_LEDGER=written", "backend=" + report["sa3"]["backend"])
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
