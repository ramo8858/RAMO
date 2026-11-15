"""Production boundary for bounded semantic work on one verified ELF descriptor."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from time import monotonic

from ramo.native.dart_semantic import arm64, contract, detector, functions, graphs, objects, prefix, tables
from ramo.native.flutter_aot_compat import _DART_360, _ProbeFailure, DartAotProbeResult, DartAotStatus
from ramo.native.flutter_evidence import descriptor_stamp
from ramo.native.materialization import NativeMaterializedPayload
from ramo.native.models import ElfParserPolicy, ElfParseStatus
from ramo.native.reader import ElfReaderError


SUPPORTED_ABI = "arm64-v8a"
SUPPORTED_PATH = f"lib/{SUPPORTED_ABI}/libapp.so"
SUPPORTED_PROFILE = _DART_360.name
MAX_READ_BYTES = prefix._PREFIX_READ_LIMIT + objects._READ_LIMIT + functions._READ_LIMIT
MAX_PUBLIC_OBSERVATIONS = 16
_UNSUPPORTED_STRUCTURAL = frozenset({
    "aot-snapshot-version-unknown", "aot-snapshot-version-unsupported", "aot-snapshot-kind-unsupported",
    "aot-snapshot-profile-abi-unsupported", "aot-elf-abi-unsupported", "aot-snapshot-symbols-missing",
})


class SemanticStatus(str, Enum):
    DISABLED = "disabled"
    UNSUPPORTED = "unsupported"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    PARTIAL = "completed-with-partial-coverage"


@dataclass(frozen=True)
class SemanticLocation:
    elf_file_offset: int
    virtual_address: int
    target_virtual_address: int


@dataclass(frozen=True)
class SemanticAnalysis:
    status: SemanticStatus
    reason_code: str
    physical_ordinal: int | None = None
    duration_seconds: float | None = None
    budget_status: str = "not-assessed"
    read_budget_bytes: int = 0
    bytes_read: int | None = None
    recovery: dict[str, int] = field(default_factory=dict)
    functions: dict[str, int] = field(default_factory=dict)
    graph: dict[str, int] = field(default_factory=dict)
    call_targets: dict[str, int] = field(default_factory=dict)
    dispositions: dict[str, int] = field(default_factory=dict)
    observations: tuple[SemanticLocation, ...] = ()


def _summarize(reader, streams, recovery, layouts, decode, prefix_bytes, common):
    evidence = detector.analyze(reader, streams, recovery, layouts, decode)
    trial, cfg = evidence["sa5"], evidence["sa4"]
    counts = cfg["counts"]
    analyzed = trial["analyzed_functions"] > 0
    funcs = [function for stream in streams for function in stream["functions"]]
    recovered_streams = recovery["streams"]
    limited = (
        counts["ranges"] < counts["eligible_ranges"] or trial["withheld_observations"] > 0
        or any({"sample-truncated", "entry-unsampled", "value-flow-budget"}.intersection(row["issues"])
               for row in cfg["graphs"])
    )
    locations = tuple(
        SemanticLocation(site["file_offset"], site["virtual_address"], site["target"])
        for entry in trial["observations"][:MAX_PUBLIC_OBSERVATIONS] for site in (entry["site"],)
    )
    return SemanticAnalysis(
        SemanticStatus.PARTIAL if analyzed else SemanticStatus.INCOMPLETE,
        "semantic-sampled-normal-flow" if analyzed else "semantic-no-decoded-evidence", **common,
        budget_status="limited" if limited else "within-limits",
        bytes_read=prefix_bytes + recovery["bytes_read"] + reader.bytes_read,
        recovery={
            "objects": sum(len(stream["records"]) for stream in recovered_streams),
            "functions": len(funcs),
            "named_functions": sum(func["name"] is not None for func in funcs),
            "class_library_associations": sum(
                func["owner_class_name"] is not None and func["library_url"] is not None for func in funcs
            ),
            "resolved_references": sum(stream["resolved_reference_count"] for stream in recovered_streams),
            "partially_recovered_streams": sum(stream["blocker"] is not None for stream in recovered_streams),
        },
        functions={key: trial[key] for key in contract.FUNCTION_COUNTS},
        graph={key: counts[key] for key in contract.GRAPH_COUNTS},
        call_targets={key: counts.get("call_" + key, 0) for key in contract.CALL_TARGETS},
        dispositions=dict(trial["calls"]) if analyzed else {}, observations=locations,
    )


def _run(fd, structural, policy, common):
    try:
        decode = arm64.load_capstone()
    except ImportError:
        return SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-capstone-missing", bytes_read=0, **common)
    except (OSError, ValueError, AttributeError, TypeError):
        return SemanticAnalysis(SemanticStatus.UNSUPPORTED, "semantic-capstone-incompatible", bytes_read=0, **common)

    prefixes, prefix_bytes = prefix.read_prefixes(fd, structural, policy, 0)

    def summarize(reader, streams, recovery, layouts):
        return _summarize(reader, streams, recovery, layouts, decode, prefix_bytes, common)

    return functions._inspect(fd, structural, prefixes, policy, prefix_bytes, analyze=summarize)


def inspect_semantics(
    payload: NativeMaterializedPayload, structural: DartAotProbeResult, *,
    stamp: tuple[int, ...] | None, elf_policy: ElfParserPolicy, remaining: int,
) -> SemanticAnalysis:
    """Return metadata only. The caller gates publication on successful cleanup."""
    common = {"physical_ordinal": structural.physical_ordinal}
    if structural.status is not DartAotStatus.CANDIDATE_UNVERIFIED:
        if structural.status is DartAotStatus.UNSUPPORTED or structural.reason_code in _UNSUPPORTED_STRUCTURAL:
            return SemanticAnalysis(SemanticStatus.UNSUPPORTED, "semantic-profile-unsupported", **common)
        if structural.reason_code == "aot-probe-read-budget":
            return SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-read-budget", budget_status="limited", **common)
        return SemanticAnalysis(SemanticStatus.FAILED, "semantic-structural-verification-failed", **common)
    if (structural.profile != SUPPORTED_PROFILE or structural.compressed_pointers is not True
            or structural.abi != SUPPORTED_ABI):
        return SemanticAnalysis(SemanticStatus.UNSUPPORTED, "semantic-profile-unsupported", **common)

    limit = min(max(remaining, 0), MAX_READ_BYTES)
    if limit <= 0:
        return SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-read-budget", budget_status="limited", **common)
    common["read_budget_bytes"] = limit
    policy = replace(elf_policy, max_total_read_bytes=limit, max_single_read=min(elf_policy.max_single_read, limit))
    fd = payload.file_descriptor
    started = monotonic()
    try:
        if stamp is None or descriptor_stamp(fd) != stamp:
            return SemanticAnalysis(SemanticStatus.FAILED, "semantic-descriptor-changed", **common)
        try:
            result = _run(fd, structural, policy, common)
        except ElfReaderError as exc:
            if exc.status is ElfParseStatus.BUDGET_EXCEEDED:
                result = SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-read-budget", budget_status="limited", **common)
            else:
                result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-elf-read-failed", **common)
        except (prefix.SnapshotPrefixError, tables.SnapshotMetadataError, objects.ObjectRecoveryError,
                functions.FunctionRecoveryError, graphs.GraphError) as exc:
            code = str(exc).partition(" ")[0]
            if code.endswith(("-budget", "-limit")):
                result = SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-analysis-budget", budget_status="limited", **common)
            elif code in ("sa4-no-attributed-ranges", "sa4-no-executable-sample"):
                result = SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-no-executable-evidence", **common)
            else:
                result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-snapshot-invalid", **common)
        except _ProbeFailure:
            result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-snapshot-invalid", **common)
        except (ValueError, TypeError, IndexError, KeyError, RuntimeError):
            result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-analysis-error", **common)
        except MemoryError:
            result = SemanticAnalysis(SemanticStatus.INCOMPLETE, "semantic-memory-exhausted", budget_status="limited", **common)
        if descriptor_stamp(fd) != stamp:
            result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-descriptor-changed", **common)
    except OSError:
        result = SemanticAnalysis(SemanticStatus.FAILED, "semantic-descriptor-io-failed", **common)
    return replace(result, duration_seconds=round(monotonic() - started, 3))
