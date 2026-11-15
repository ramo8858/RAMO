"""Private, bounded static trials of Dart AOT security observations."""

import argparse
import sys
from pathlib import Path

from ramo.core.ingestion import ApkSnapshotError
from ramo.native.flutter_aot_compat import _ProbeFailure
from ramo.native.materialization import NativeMaterializationError
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY
from ramo.native.reader import ElfReaderError
from ramo.native.dart_semantic import arm64, contract as policy, detector
from ramo.native.dart_semantic.detector import _evidence, _select
from ramo.tests import evaluate_dart_snapshot_sa0 as sa0, evaluate_dart_snapshot_sa1 as sa1
from ramo.tests import evaluate_dart_snapshot_sa2 as sa2
from ramo.tests import evaluate_dart_snapshot_sa3 as sa3, evaluate_dart_snapshot_sa4 as sa4


def evaluate(apk, *, decode, elf_policy=DEFAULT_ELF_PARSER_POLICY):
    def inspect(*args):
        def analyze(reader, streams, recovery, layouts):
            return detector.analyze(reader, streams, recovery, layouts, decode)

        return sa3._inspect(*args, analyze=analyze)

    return sa0._evaluate(apk, elf_policy=elf_policy, inspect=inspect)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--private-ledger", type=Path, required=True)
    args = parser.parse_args(argv)
    if sys.platform != "linux":
        print("evaluation-requires-kali", file=sys.stderr)
        return 2
    try:
        try:
            decode = arm64.load_capstone()
        except (ImportError, OSError, ValueError) as exc:
            raise sa4.GraphError("sa5-capstone-unavailable-or-incompatible") from exc
        result = evaluate(args.apk, decode=decode)
        sa2._write_private_ledger(args.private_ledger, result, byte_limit=policy.LEDGER_BYTES,
                                 limit_reason="sa5-ledger-budget")
    except (ApkSnapshotError, NativeMaterializationError, ElfReaderError) as exc:
        print(exc.reason_code, file=sys.stderr)
    except _ProbeFailure as exc:
        print(exc.reason, file=sys.stderr)
    except (sa0.SnapshotPrefixError, sa1.SnapshotMetadataError, sa2.ObjectRecoveryError,
            sa3.FunctionRecoveryError, sa4.GraphError) as exc:
        print(str(exc), file=sys.stderr)
    except ValueError:
        print("sa5-validation-failed", file=sys.stderr)
    except OSError:
        print("sa5-io-or-cleanup-failed", file=sys.stderr)
    else:
        print("SA5_PRIVATE_LEDGER=written")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
