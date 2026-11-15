"""Private, descriptor-bound Dart AOT control, call and register-flow evaluation."""

import argparse
import sys
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.native.dart_semantic import arm64
from ramo.native.dart_semantic.graphs import GraphError, _destination, _graphs, _select
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa2 as sa2
from ramo.tests import evaluate_dart_snapshot_sa3 as sa3


_LEDGER_BYTES = 64 << 20
_ROLES = ("vm-data", "isolate-data")


def evaluate(apk, *, decode, selections=(), elf_policy=DEFAULT_ELF_PARSER_POLICY):
    def inspect(*args):
        def analyze(reader, streams, recovered, layouts):
            return _graphs(reader, streams, recovered, layouts, decode, selections)

        return sa3._inspect(*args, analyze=analyze)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def _selector(value):
    role, separator, ref = value.partition(":")
    if role not in _ROLES or not separator or not ref.isascii() or not ref.isdigit() or len(ref) > 6:
        raise argparse.ArgumentTypeError("expected vm-data:REF or isolate-data:REF")
    if not 1 <= int(ref) <= 262_144:
        raise argparse.ArgumentTypeError("invalid Function reference ID")
    return role, int(ref)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    parser.add_argument("--select", type=_selector, action="append", default=[])
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        try:
            decode = arm64.load_capstone()
        except (ImportError, OSError, ValueError) as exc:
            raise GraphError("sa4-capstone-unavailable-or-incompatible") from exc
        result = evaluate(args.apk, decode=decode, selections=tuple(args.select))
        sa2._write_private_ledger(args.private_ledger, result, byte_limit=_LEDGER_BYTES, limit_reason="sa4-ledger-budget")
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except ValueError as exc:
        reason = str(exc)
        print(reason if reason.startswith(("sa0-", "sa1-", "sa2-", "sa3-", "sa4-")) else "sa4-validation-failed",
              file=sys.stderr)
    except OSError:
        print("sa4-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA4_PRIVATE_LEDGER=written")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
