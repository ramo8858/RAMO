"""Synthetic coverage for private Flutter review and offline engine identity."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import unittest
from contextlib import contextmanager
from dataclasses import asdict, replace
from unittest.mock import patch

import ramo.native.analysis as native
from ramo.core.ingestion import capture_apk_snapshot, preflight_apk
from ramo.models import CheckOutcome
from ramo.native.elf import PT_NOTE
from ramo.native.flutter_evidence import FlutterEvidenceBatch, FlutterEvidencePolicy, FlutterIndicator
from ramo.native.flutter_identity import FlutterEngineIdentityOptions, FlutterEngineReference, FlutterEngineReferences
from ramo.native.materialization import NativeMaterializationError, materialize_native_payload
from ramo.native.models import DEFAULT_ELF_PARSER_POLICY, ElfParseStatus, NativeIntegrationPolicy, NativeInventoryPolicy
from ramo.native.reader import BoundedFileReader, ElfReaderError
from ramo.rules.flutter import review_flutter_indicators
from ramo.tests import test_native_authoritative_6b6b as native_fixture
from ramo.tests.test_elf_build_id_6b3c import note_record
from ramo.tests.test_elf_parser_6b2 import pack_program_header
from ramo.tests.test_flutter_evidence_fl1 import APP, DATA_OFFSET, ENGINE, SECRET, TEXT, URL, app_elf


X86_APP = "lib/x86_64/libapp.so"
X86_ENGINE = "lib/x86_64/libflutter.so"
HTTP = b"http://example.invalid/private/path"
SYNTHETIC_REVISION = hashlib.sha1(b"synthetic test fixture engine revision").hexdigest()


def reference_for(data, *, abi="arm64-v8a", build_id=None):
    return FlutterEngineReference(hashlib.sha256(data).hexdigest(), len(data), abi, SYNTHETIC_REVISION, build_id)


def engine_options(*records, **options):
    return FlutterEngineIdentityOptions(FlutterEngineReferences(1, records), **options)


def engine_with_notes(*notes, suffix=b""):
    blob = b"".join(notes)
    note = pack_program_header(
        64, "little", p_type=PT_NOTE, p_offset=DATA_OFFSET, p_align=4,
        p_filesz=len(blob), p_memsz=len(blob), p_flags=4,
    )
    return app_elf(blob + suffix, headers=(note,))


class _FlutterFixture(native_fixture.NativeProductionFixture):
    def snapshot(self, *entries, **preflight_options):
        apk = self.apk(*entries)
        snapshot = self.root / "private engine snapshot.apk"
        snapshot.unlink(missing_ok=True)
        capture_apk_snapshot(apk, snapshot)
        preflight = preflight_apk(snapshot, **preflight_options)
        self.assertTrue(preflight.ok, preflight)
        return snapshot, preflight.native_inventory

    def analyze(self, *entries, native_policy=None, **options):
        preflight_options = {"native_policy": native_policy} if native_policy is not None else {}
        snapshot, inventory = self.snapshot(*entries, **preflight_options)
        digest = hashlib.sha256(snapshot.read_bytes()).digest()
        result = native.analyze_authoritative_native(snapshot, inventory, self.workspace_parent, **options)
        self.assertEqual(hashlib.sha256(snapshot.read_bytes()).digest(), digest)
        self.assertEqual(list(self.workspace_parent.iterdir()), [])
        return result


class FlutterIndicatorReviewTests(_FlutterFixture):
    def evidence(self, *entries, policy=FlutterEvidencePolicy()):
        return self.analyze(*entries, flutter_evidence_policy=policy).flutter_evidence

    def test_observed_https_and_review_http_and_credential_keep_exact_provenance(self):
        data = TEXT + HTTP + b"\0"
        batch = self.evidence((APP, app_elf(data)), (ENGINE, app_elf(data)))
        review = review_flutter_indicators(batch)
        self.assertEqual((review.outcome, review.coverage), (CheckOutcome.REVIEW, "observed"))
        expected = {
            "https-url": ("Info", "Medium", "Observed", data.index(URL), len(URL)),
            "http-url": ("Low", "Low", "Risky", data.index(HTTP), len(HTTP)),
            "credential-marker": ("Low", "Low", "Risky", data.index(b"api_key="), len(b"api_key=")),
        }
        self.assertEqual({item.category for item in review.observations}, set(expected))
        for observation in review.observations:
            severity, confidence, status, position, length = expected[observation.category]
            self.assertEqual((observation.severity, observation.confidence, observation.status), (severity, confidence, status))
            location, = observation.locations
            self.assertEqual(location.identity, batch.binaries[0].identity)
            self.assertEqual((location.identity.logical_path, location.identity.physical_index, location.abi), (APP, 1, "arm64-v8a"))
            self.assertEqual((location.indicator.byte_offset, location.indicator.byte_length), (DATA_OFFSET + position, length))
            self.assertTrue(any(location.indicator is indicator for indicator in batch.binaries[0].indicators))
        serialized = str(asdict(review))
        for private in (str(self.root), SECRET.decode(), URL.decode(), HTTP.decode()):
            self.assertNotIn(private, serialized)

    def test_https_only_no_matches_and_unavailable_never_result_in_pass(self):
        for entries, expected_coverage, expected_categories in (
            (((APP, app_elf(URL)),), "observed", ("https-url",)),
            (((APP, app_elf(b"plain text")),), "observed", ()),
            (((APP, b"invalid ELF"),), "unavailable", ()),
            (((ENGINE, app_elf()),), "absent", ()),
        ):
            with self.subTest(coverage=expected_coverage):
                review = review_flutter_indicators(self.evidence(*entries))
                self.assertIs(review.outcome, CheckOutcome.UNKNOWN)
                self.assertEqual(review.coverage, expected_coverage)
                self.assertEqual(tuple(row.category for row in review.observations), expected_categories)
        self.assertEqual(review_flutter_indicators(None).coverage, "unavailable")

    def test_groups_across_abis_without_losing_distinct_offsets(self):
        first = b"\0" + HTTP + b"\0" + HTTP + b"\0"
        second = b"\0prefix " + HTTP + b"\0"
        batch = self.evidence((X86_APP, app_elf(first, machine=62)), (APP, app_elf(second)))
        review = review_flutter_indicators(batch)
        observation, = review.observations
        self.assertEqual(observation.category, "http-url")
        self.assertEqual([(loc.abi, loc.identity.physical_index, loc.indicator.byte_offset) for loc in observation.locations], [
            ("x86_64", 1, DATA_OFFSET + 1),
            ("x86_64", 1, DATA_OFFSET + len(HTTP) + 2),
            ("arm64-v8a", 2, DATA_OFFSET + 8),
        ])
        self.assertEqual(review, review_flutter_indicators(replace(batch, binaries=batch.binaries[::-1])))

    def test_truncation_preserves_only_accepted_spans_and_partial_coverage(self):
        data = HTTP + b"\0" + URL
        batch = self.evidence((APP, app_elf(data)), policy=FlutterEvidencePolicy(max_range_bytes=len(HTTP) + 4))
        review = review_flutter_indicators(batch)
        self.assertEqual((review.coverage, review.outcome), ("partial", CheckOutcome.REVIEW))
        self.assertEqual([row.category for row in review.observations], ["http-url"])
        batch = self.evidence((APP, app_elf(data)), policy=FlutterEvidencePolicy(max_range_bytes=3))
        review = review_flutter_indicators(batch)
        self.assertEqual((review.coverage, review.outcome, review.observations), ("partial", CheckOutcome.UNKNOWN, ()))
        incomplete = replace(self.evidence((APP, app_elf(HTTP))), native_inventory_complete=False)
        self.assertEqual(review_flutter_indicators(incomplete).coverage, "partial")

    def test_invalid_and_unsupported_metadata_do_not_produce_a_review(self):
        batch = self.evidence((APP, app_elf(HTTP)))
        item, = batch.binaries
        indicator, = item.indicators
        for changed in (
            replace(item, abi="x86_64"),
            replace(item, coverage="unavailable"),
            replace(item, ranges_fully_inspected=0),
            replace(item, indicators=(replace(indicator, byte_length=0),)),
            replace(item, indicators=(replace(indicator, byte_offset=item.identity.uncompressed_size),)),
            replace(item, indicators=(indicator, indicator)),
            replace(item, indicators=(FlutterIndicator(str(self.root), indicator.byte_offset, indicator.byte_length),)),
        ):
            with self.subTest(changed=changed.coverage):
                review = review_flutter_indicators(replace(batch, binaries=(changed,)))
                self.assertEqual((review.coverage, review.outcome, review.observations), ("unavailable", CheckOutcome.UNKNOWN, ()))
                self.assertNotIn(str(self.root), repr(review))
        duplicate = FlutterEvidenceBatch((item, item), True, item.bytes_read * 2)
        self.assertEqual(review_flutter_indicators(duplicate).reason_codes, ("flutter-evidence-invalid",))
        self.assertEqual(review_flutter_indicators(replace(batch, bytes_read=0)).coverage, "unavailable")

    def test_failed_cleanup_produces_no_observations_from_previously_read_bytes(self):
        @contextmanager
        def fail_on_exit(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        with patch.object(native, "materialize_native_payload", side_effect=fail_on_exit):
            review = review_flutter_indicators(self.evidence((APP, app_elf(HTTP))))
        self.assertEqual((review.coverage, review.outcome, review.observations), ("unavailable", CheckOutcome.UNKNOWN, ()))
        self.assertNotIn(str(self.root), repr(review))


class FlutterEngineReferenceTests(unittest.TestCase):
    def test_v1_document_orders_records_and_rejects_ambiguous_or_invalid_documents(self):
        first = reference_for(app_elf())
        second = reference_for(app_elf(machine=62), abi="x86_64")
        records = [asdict(first), asdict(second)]

        def document(rows=records, version=1):
            return json.dumps({"format_version": version, "records": rows}).encode()

        catalog = FlutterEngineReferences.from_json_bytes(document())
        self.assertEqual(catalog, FlutterEngineReferences.from_json_bytes(document(records[::-1])))
        self.assertEqual([row.sha256 for row in catalog.records], sorted(row.sha256 for row in (first, second)))
        for invalid in (
            document(version=True), document(version=2), document([records[0]] * 1025),
            document([records[0], dict(records[0], abi="x86_64")]),
            document([dict(records[0], size_bytes=True)]), document([dict(records[0], sha256="A" * 64)]),
            document([dict(records[0], version="forged")]), document([dict(records[0], build_id="f")]),
            b'{"format_version":1,"format_version":1,"records":[]}', b"\xff", b" " * (512 * 1024 + 1),
        ):
            with self.subTest(size=len(invalid)), self.assertRaises(ValueError):
                FlutterEngineReferences.from_json_bytes(invalid)


class FlutterEngineIdentityTests(_FlutterFixture):
    def one(self, data, options, *, path=ENGINE, **kwargs):
        analysis = self.analyze((path, data), flutter_engine_options=options, **kwargs)
        match, = analysis.flutter_engine_identity.binaries
        return analysis, match

    def test_complete_exact_engine_match_is_bound_to_physical_entry_and_keeps_native_result(self):
        data = engine_with_notes(note_record(descriptor=b"\x04\xab"))
        reference = reference_for(data, build_id="04ab")
        options = engine_options(reference, chunk_bytes=19)
        analysis, match = self.one(data, options)
        plain = self.analyze((ENGINE, data))
        self.assertIsNone(plain.flutter_engine_identity)
        self.assertEqual((analysis.binaries, analysis.total_elf_bytes_read), (plain.binaries, plain.total_elf_bytes_read))
        self.assertEqual((match.status, match.reason_code, match.reference), ("matched", "flutter-engine-sha256-match", reference))
        self.assertEqual((match.identity.logical_path, match.identity.physical_index, match.abi), (ENGINE, 1, "arm64-v8a"))
        self.assertEqual(match.identity, analysis.binaries[0].entry.identity)
        self.assertEqual(analysis.flutter_engine_identity.bytes_read, len(data))
        self.assertEqual(match.bytes_read, len(data))
        self.assertNotIn(str(self.root), str(asdict(match)))

    def test_unknown_for_missing_reference_or_same_size_alteration_despite_matching_build_id(self):
        note = note_record(descriptor=b"\x33")
        data = engine_with_notes(note, suffix=b"Flutter Engine synthetic version 9.9.9")
        altered = data[:-1] + b"0"
        ref = reference_for(data, build_id="33")
        for artifact, options, reason, byte_count in (
            (data, FlutterEngineIdentityOptions(), "flutter-engine-reference-unavailable", 0),
            (data, engine_options(), "flutter-engine-reference-unavailable", 0),
            (altered, engine_options(ref), "flutter-engine-reference-digest-unmatched", len(data)),
            (data + b"a", engine_options(ref), "flutter-engine-reference-size-unmatched", 0),
        ):
            with self.subTest(reason=reason):
                _, match = self.one(artifact, options)
                self.assertEqual((match.status, match.reason_code, match.bytes_read, match.reference), ("unknown", reason, byte_count, None))
                self.assertNotIn(hashlib.sha256(artifact).hexdigest(), str(asdict(match)))
                self.assertNotIn("9.9.9", repr(match))

    def test_rejects_wrong_abi_noncanonical_zip_names_and_build_metadata_conflicts(self):
        data = engine_with_notes(note_record(descriptor=b"\x33"))
        conflict = engine_with_notes(note_record(descriptor=b"\x33"), note_record(descriptor=b"\x44"))
        for artifact, path, ref, reason in (
            (data, ENGINE, reference_for(data, abi="x86_64"), "flutter-engine-reference-metadata-mismatch"),
            (data, X86_ENGINE, reference_for(data, abi="x86_64"), "flutter-engine-elf-abi-or-type-unsupported"),
            (data, ENGINE, reference_for(data, build_id="44"), "flutter-engine-reference-build-id-mismatch"),
            (conflict, ENGINE, reference_for(conflict), "flutter-engine-build-id-unverified"),
            (app_elf(), ENGINE, reference_for(app_elf(), build_id="44"), "flutter-engine-reference-build-id-mismatch"),
            (data, "lib//arm64-v8a/libflutter.so", reference_for(data), "flutter-engine-zip-identity-unverified"),
        ):
            with self.subTest(reason=reason):
                analysis, match = self.one(artifact, engine_options(ref), path=path)
                self.assertEqual((match.status, match.reason_code, match.reference), ("unknown", reason, None))
                self.assertIsNotNone(analysis.binaries[0].hardening)

    def test_nonengine_entries_and_incomplete_inventory_do_not_make_an_identity(self):
        data = app_elf()
        options = engine_options(reference_for(data))
        result = self.analyze(("other/libflutter.so", data), (APP, data), flutter_engine_options=options)
        self.assertEqual(result.flutter_engine_identity.binaries, ())
        result = self.analyze(
            (APP, data), (ENGINE, data), flutter_engine_options=options,
            native_policy=NativeInventoryPolicy(max_retained_entries=1),
        )
        self.assertFalse(result.flutter_engine_identity.native_inventory_complete)
        self.assertEqual(result.flutter_engine_identity.binaries, ())

    def test_per_file_batch_and_native_budgets_disallow_partial_hashes(self):
        data, second = app_elf(), app_elf(machine=62)
        ref = reference_for(data)
        _, match = self.one(data, engine_options(ref, max_file_bytes=len(data) - 1))
        self.assertEqual((match.status, match.reason_code, match.bytes_read), ("unknown", "flutter-engine-read-budget", 0))
        options = engine_options(ref, reference_for(second, abi="x86_64"), max_batch_bytes=len(data))
        result = self.analyze((ENGINE, data), (X86_ENGINE, second), flutter_engine_options=options)
        self.assertEqual([(item.status, item.bytes_read) for item in result.flutter_engine_identity.binaries], [
            ("matched", len(data)), ("unknown", 0),
        ])
        result = self.analyze(
            ("lib/arm64-v8a/libfirst.so", data), (ENGINE, data),
            flutter_engine_options=options, policy=NativeIntegrationPolicy(max_full_parse_results=1),
        )
        match, = result.flutter_engine_identity.binaries
        self.assertEqual((match.reason_code, match.bytes_read), ("native-elf-result-limit", 0))

    def test_optional_engine_hashing_preserves_later_native_and_fl1_capacity(self):
        data = app_elf()
        entries = ((ENGINE, data), (APP, data))
        reference = reference_for(data)
        options = engine_options(reference)
        elf_policy = replace(DEFAULT_ELF_PARSER_POLICY, max_single_read=256, max_total_read_bytes=256)
        native_policy = NativeIntegrationPolicy(max_total_elf_read_bytes=120 + 256 + len(data) + len(TEXT) - 1)
        fl1 = FlutterEvidencePolicy(max_file_bytes=len(TEXT))
        engine_only = self.analyze(*entries, policy=native_policy, elf_policy=elf_policy, flutter_engine_options=options)
        self.assertEqual(engine_only.flutter_engine_identity.binaries[0].status, "matched")
        baseline = self.analyze(*entries, policy=native_policy, elf_policy=elf_policy, flutter_evidence_policy=fl1)
        both = self.analyze(
            *entries, policy=native_policy, elf_policy=elf_policy, flutter_evidence_policy=fl1, flutter_engine_options=options,
        )
        self.assertEqual((both.binaries, both.flutter_evidence), (baseline.binaries, baseline.flutter_evidence))
        self.assertEqual(both.flutter_engine_identity.binaries[0].reason_code, "flutter-engine-read-budget")
        both = self.analyze(*entries, flutter_evidence_policy=fl1, flutter_engine_options=options)
        self.assertEqual(both.flutter_evidence, baseline.flutter_evidence)
        self.assertEqual(both.flutter_engine_identity.binaries[0].status, "matched")

    def test_truncated_descriptor_read_is_charged_and_never_matches(self):
        data = app_elf()
        original_read = BoundedFileReader.read_exact

        def short_read(reader, offset, count):
            if reader.policy.max_single_read == 17 and offset == 17:
                original_read(reader, offset, count - 1)
                raise ElfReaderError(ElfParseStatus.MALFORMED, "elf-short-read")
            return original_read(reader, offset, count)

        with patch.object(BoundedFileReader, "read_exact", new=short_read):
            result, match = self.one(data, engine_options(reference_for(data), chunk_bytes=17))
        self.assertEqual((match.status, match.reason_code, match.reference), ("unknown", "flutter-engine-descriptor-read-failed", None))
        self.assertEqual((match.bytes_read, result.flutter_engine_identity.bytes_read), (33, 33))

    def test_descriptor_mutation_after_parse_rejected_even_if_stat_is_unchanged(self):
        data = app_elf()
        modified = data[:-1] + b"!"
        parse = native.parse_elf_fd

        def parse_then_modify(fd, *, policy):
            result = parse(fd, policy=policy)
            os.lseek(fd, len(data) - 1, os.SEEK_SET)
            os.write(fd, b"!")
            return result

        with (
            patch.object(native, "parse_elf_fd", side_effect=parse_then_modify),
            patch.object(native, "descriptor_stamp", return_value=(0,)),
            patch("ramo.native.flutter_identity.descriptor_stamp", return_value=(0,)),
        ):
            _, match = self.one(data, engine_options(reference_for(modified)))
        self.assertEqual((match.status, match.reason_code, match.bytes_read), ("unknown", "flutter-engine-descriptor-mismatch", len(data)))

    def test_failed_materialization_and_cleanup_withhold_engine_match(self):
        data = app_elf()
        options = engine_options(reference_for(data))
        snapshot, inventory = self.snapshot((ENGINE, data))
        entry, = inventory.retained_entries
        with snapshot.open("r+b") as handle:
            handle.seek(entry.identity.local_header_offset + 26)
            name_size, extra_size = struct.unpack("<HH", handle.read(4))
            handle.seek(name_size + extra_size + len(data) - 1, 1)
            handle.write(b"!")
        result = native.analyze_authoritative_native(snapshot, inventory, self.workspace_parent, flutter_engine_options=options)
        failure, = result.flutter_engine_identity.binaries
        self.assertEqual((failure.status, failure.reason_code, failure.bytes_read), ("unknown", "native-materialization-crc-mismatch", 0))
        self.assertEqual(list(self.workspace_parent.iterdir()), [])

        @contextmanager
        def fail_on_exit(*args, **kwargs):
            with materialize_native_payload(*args, **kwargs) as payload:
                yield payload
            raise NativeMaterializationError("native-materialization-cleanup-failed", str(self.root))

        with patch.object(native, "materialize_native_payload", side_effect=fail_on_exit):
            result, match = self.one(data, options)
        self.assertEqual((match.status, match.reason_code, match.reference), ("unknown", "native-materialization-cleanup-failed", None))
        self.assertEqual(result.flutter_engine_identity.bytes_read, len(data))
        self.assertIs(result.binaries[0].parse_result.status, ElfParseStatus.PARSED)
        self.assertNotIn(str(self.root), repr(match))
