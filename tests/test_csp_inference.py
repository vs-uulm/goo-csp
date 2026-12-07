"""Unit tests for the core CSP inference package (``csp.inference``)."""
from __future__ import annotations

import pytest

from nemere.core.message import RawMessage
from nemere.inference.trackingBIDE import BIDEracker, HashableByteSequence

from csp.inference import CSP, Field, HashableTruncatedByteSequence, MessageFormat


def _make_messages(payloads):
    return [RawMessage(data=p) for p in payloads]


class TestCSPHelpers:
    """Tests for static helper methods on ``CSP``."""

    def test_occurrence_statistics_helpers(self):
        s1 = HashableByteSequence(b"\xaa\xbb\x01\x02", 101)
        s2 = HashableByteSequence(b"\x00\xaa\xbb\x02", 102)
        occ = (2, {s1: [0], s2: [1]})

        assert CSP.support(occ) == 2
        assert CSP.min_offset(occ) == 0
        assert CSP.max_depth(occ, length=2) == 3
        assert CSP.pos_var(occ) == pytest.approx(0.25)
        assert list(CSP.iterate_occurrences(occ)) == [(s1, 0), (s2, 1)]

    def test_remove_and_truncate_sequences(self):
        s1 = HashableByteSequence(b"01234567", 1)
        s2 = HashableByteSequence(b"abcdefgh", 2)

        remaining = CSP.remove_sequences([s1, s2], [s1])
        assert remaining == [s2]

        truncated_once = CSP.truncate_sequences([s2], 2, 6)
        assert len(truncated_once) == 1
        assert isinstance(truncated_once[0], HashableTruncatedByteSequence)
        assert truncated_once[0].sequence == b"cdef"
        assert truncated_once[0].offset == 2
        assert hash(truncated_once[0]) == hash(s2)

        truncated_twice = CSP.truncate_sequences(truncated_once, 1, 3)
        assert truncated_twice[0].sequence == b"de"
        assert truncated_twice[0].offset == 3


class TestCSPInference:
    """Tests for BIDE-backed CSP inference and segment conversion."""

    def test_by_bide_tracker_finds_frequent_prefix_and_restores_global_support(self):
        messages = _make_messages(
            [
                b"\xab\xcd\x01\x10\x20",
                b"\xab\xcd\x02\x30\x40",
                b"\xab\xcd\x03\x50\x60",
                b"\xab\xcd\x04\x70\x80",
            ]
        )
        original_support = BIDEracker.MIN_SUPPORT
        co_se_pa = CSP(messages, min_support=0.75)
        frequent = co_se_pa.by_bide_tracker()

        assert BIDEracker.MIN_SUPPORT == original_support
        assert b"\xab\xcd" in frequent
        assert frequent[b"\xab\xcd"][0] == 4

    def test_by_bide_tracker_empty_sequences(self):
        co_se_pa = CSP([])
        assert co_se_pa.by_bide_tracker() == {}
        assert co_se_pa.recursive_csp_by_bide_tracker() == []

    def test_recursive_csp_and_segments_partition_every_message(self):
        messages = _make_messages(
            [
                b"\x11\x22\xaa\x01\x99\x88",
                b"\x11\x22\xaa\x02\x99\x88",
                b"\x11\x22\xaa\x03\x99\x88",
                b"\x11\x22\xbb\x04\x99\x88",
                b"\x11\x22\xbb\x05\x99\x88",
            ]
        )
        co_se_pa = CSP(messages, min_support=0.5)
        fields = co_se_pa.recursive_csp_by_bide_tracker()
        assert len(fields) >= 1
        assert all(isinstance(f, Field) for f in fields)

        segmented = co_se_pa.field_definitions_to_segments(fields)
        assert len(segmented) == len(messages)
        for msg, segs in zip(messages, segmented):
            assert segs, "Non-empty message must produce at least one segment"
            assert segs[0].offset == 0
            assert segs[-1].next_offset == len(msg.data)
            for prev_seg, next_seg in zip(segs[:-1], segs[1:]):
                assert prev_seg.next_offset == next_seg.offset
                assert prev_seg.length > 0
            assert b"".join(seg.bytes for seg in segs) == msg.data

    def test_iterate_occurrences_adds_truncated_sequence_offset(self):
        s_plain = HashableByteSequence(b"\x01\x02\xaa\x03", 10)
        s_trunc = HashableTruncatedByteSequence(b"\xbb\x03", 20, offset=2)
        occ = (2, {s_plain: [2], s_trunc: [0]})

        assert list(CSP.iterate_occurrences(occ)) == [(s_plain, 2), (s_trunc, 2)]
        assert CSP.min_offset(occ) == 2
        assert CSP.max_depth(occ, length=1) == 3
        assert CSP.pos_var(occ) == pytest.approx(0.0)

    def test_recursive_csp_non_zero_offset_multi_iteration_and_segment_boundaries(self):
        # Byte at offset 2 takes three frequent values across 7 messages:
        # 0xaa (3 msgs, level 1), 0xbb (2 msgs, recursion iter 1), 0xcc (2 msgs, recursion iter 2).
        messages = _make_messages(
            [
                b"\x01\x02\xaa\x10\x20",
                b"\x03\x04\xaa\x30\x40",
                b"\x05\x06\xaa\x50\x60",
                b"\x07\x08\xbb\x70\x80",
                b"\x09\x0a\xbb\x90\xa0",
                b"\x0b\x0c\xcc\xb0\xc0",
                b"\x0d\x0e\xcc\xd0\xe0",
            ]
        )
        co_se_pa = CSP(messages, min_support=0.4)
        fields = co_se_pa.recursive_csp_by_bide_tracker()

        assert len(fields) == 1
        field = fields[0]
        assert field.ftype == "DF(v)"
        assert set(field.values.keys()) == {b"\xaa", b"\xbb", b"\xcc"}

        segmented = co_se_pa.field_definitions_to_segments(fields)
        for msg, segs in zip(messages, segmented):
            assert [(seg.offset, seg.length) for seg in segs] == [(0, 2), (2, 1), (3, 2)]
            assert segs[1].bytes == msg.data[2:3]

    def test_recursive_csp_keeps_sf_when_all_messages_match_or_no_recursive_values_found(self):
        # 0x1122 appears in all 5 messages (support 5/5 -> no recursion -> SF(v));
        # separated by a unique byte at offset 2, 0xaa appears in 3/5 messages at offset 3
        # while the remaining 2 messages have distinct bytes (0xbb, 0xcc) that do not meet
        # min_support=0.55 (no recursive values found -> remains SF(v)).
        messages = _make_messages(
            [
                b"\x11\x22\x01\xaa\x10",
                b"\x11\x22\x02\xaa\x20",
                b"\x11\x22\x03\xaa\x30",
                b"\x11\x22\x04\xbb\x40",
                b"\x11\x22\x05\xcc\x50",
            ]
        )
        co_se_pa = CSP(messages, min_support=0.55)
        fields = co_se_pa.recursive_csp_by_bide_tracker()

        by_key = {next(iter(f.values)): f for f in fields}
        assert b"\x11\x22" in by_key
        assert b"\xaa" in by_key
        assert by_key[b"\x11\x22"].ftype == "SF(v)"
        assert by_key[b"\xaa"].ftype == "SF(v)"
        for field in fields:
            assert len(field.values) == 1
            assert field.ftype == "SF(v)"

    def test_field_definitions_to_segments_handles_unmatched_and_empty_messages(self):
        messages = _make_messages([b"\x01\x02\x03\x04", b""])
        co_se_pa = CSP(messages)
        segmented = co_se_pa.field_definitions_to_segments([])

        assert len(segmented) == 2
        assert len(segmented[0]) == 1
        assert segmented[0][0].bytes == b"\x01\x02\x03\x04"
        assert segmented[1] == []


class TestCSPAlgorithm1:
    """Tests for Algorithm 1 (``CSP.by_goo`` and its AprioriTID helpers) from Goo et al. (2019)."""

    def test_by_goo_matches_paper_fig3_example(self):
        # Exact database from Goo et al. (2019), Fig. 3 with Min_Supp = 50%
        messages = _make_messages([b"ACB", b"AC", b"ADB", b"ABCB"])
        co_se_pa = CSP(messages, min_support=0.5)

        # Verify distinct-sequence support counting (B appears twice in ABCB -> 3/4 = 0.75)
        b_occs = [
            (seq, off)
            for seq in co_se_pa.sequences
            for off, val in enumerate(seq.sequence)
            if val == ord("B")
        ]
        assert CSP.calc_support((b"B", b_occs), total_sequences=4) == pytest.approx(0.75)
        assert CSP.calc_support((b"B", b_occs), total_sequences=0) == 0.0

        patterns = co_se_pa.by_goo()
        # Before delete_subset: {A, B, C, AC, CB}; after delete_subset: {AC, CB}
        assert set(patterns.keys()) == {b"AC", b"CB"}
        assert patterns[b"AC"][0] == 2
        assert patterns[b"CB"][0] == 2
        assert patterns[b"AC"][1][co_se_pa.sequences[0]] == [0]
        assert patterns[b"AC"][1][co_se_pa.sequences[1]] == [0]
        assert patterns[b"CB"][1][co_se_pa.sequences[0]] == [1]
        assert patterns[b"CB"][1][co_se_pa.sequences[3]] == [2]

    def test_by_goo_empty_and_overlapping_patterns(self):
        assert CSP([]).by_goo() == {}
        assert CSP(_make_messages([b""])).by_goo() == {}

        messages = _make_messages([b"aaa", b"aaa"])
        patterns = CSP(messages, min_support=0.5).by_goo()
        assert list(patterns.keys()) == [b"aaa"]
        assert patterns[b"aaa"][0] == 2

    def test_recursive_csp_by_goo_extracts_dynamic_and_static_fields(self):
        # Modeled after Goo et al. (2019), Fig. 8 (HTTP-like method DF(v) + static suffix)
        messages = _make_messages(
            [
                b"GET /a HTTP/1.1\r\n",
                b"GET /bb HTTP/1.1\r\n",
                b"GET /ccc HTTP/1.1\r\n",
                b"GET /dddd HTTP/1.1\r\n",
                b"POST /e HTTP/1.1\r\n",
                b"POST /ff HTTP/1.1\r\n",
                b"HEAD /g HTTP/1.1\r\n",
            ]
        )
        co_se_pa = CSP(messages, min_support=0.5)
        fields = co_se_pa.recursive_csp_by_goo()

        df_fields = [f for f in fields if f.ftype == "DF(v)"]
        sf_fields = [f for f in fields if f.ftype == "SF(v)"]
        # Matches Fig. 12: "GET /" (5 bytes) sets the recursion window [0:5] -> "POST ", "HEAD "
        assert any(set(f.values.keys()) == {b"GET /", b"POST ", b"HEAD "} for f in df_fields)
        assert any(b" HTTP/1.1\r\n" in f.values for f in sf_fields)

        segmented = co_se_pa.field_definitions_to_segments(fields)
        for msg, segs in zip(messages, segmented):
            assert b"".join(seg.bytes for seg in segs) == msg.data


class TestCSPAlgorithm4:
    """Tests for 2nd CSP (``extract_message_formats``) and Algorithm 4 (``extract_additional_fields``)."""

    def test_extract_additional_fields_matches_paper_fig9_classifications(self):
        # Exact blank length lists from Goo et al. (2019), Fig. 9:
        #   Blank Part 1 (leading):  (4, 5, 3, 5, 4)        -> var=0.56, max=5   -> DF(v)
        #   Blank Part 2 (interior): (24, 560, 700, 210, 95)-> var=70463.36      -> GAP
        #   Blank Part 3 (interior): (100, 121, 112, 128, 105) -> var=104.56, max=128 -> DF
        #   Blank Part 4 (interior): (3, 3, 3, 3, 3), same bytes -> var=0, 1 val -> SF(v)
        #   Trailing blank:          (0, 0, 0, 0, 0)        -> omitted
        part1 = [b"abcd", b"efghi", b"jkl", b"mnopq", b"rstu"]
        part2_lens = [24, 560, 700, 210, 95]
        part3_lens = [100, 121, 112, 128, 105]
        part4 = [b"XYZ"] * 5

        sf1_b = b"[SF1]"
        dfv1_b = [b"<D1>", b"<D2>", b"<D1>", b"<D2>", b"<D1>"]
        sf2_b = b"[SF2]"
        sf3_b = b"[SF3]"

        seqs = []
        occ_spans = {}
        for idx in range(5):
            b1 = part1[idx]
            b2 = bytes([0x41 + idx]) * part2_lens[idx]
            b3 = bytes([0x61 + idx]) * part3_lens[idx]
            b4 = part4[idx]
            payload = b1 + sf1_b + b2 + dfv1_b[idx] + b3 + sf2_b + b4 + sf3_b

            s1_start = len(b1)
            s1_end = s1_start + len(sf1_b)
            d1_start = s1_end + len(b2)
            d1_end = d1_start + len(dfv1_b[idx])
            s2_start = d1_end + len(b3)
            s2_end = s2_start + len(sf2_b)
            s3_start = s2_end + len(b4)
            s3_end = s3_start + len(sf3_b)

            seq = HashableByteSequence(payload, idx + 1)
            seqs.append(seq)
            occ_spans[seq] = [(s1_start, s1_end), (d1_start, d1_end), (s2_start, s2_end), (s3_start, s3_end)]

        skeleton = MessageFormat(
            fields=[Field("SF(v)"), Field("DF(v)"), Field("SF(v)"), Field("SF(v)")],
            occurrences=occ_spans,
        )
        enriched = CSP.extract_additional_fields([skeleton])
        assert len(enriched) == 1
        # Original skeleton is not mutated
        assert len(skeleton.fields) == 4

        result = enriched[0]
        assert [f.ftype for f in result.fields] == [
            "DF(v)",
            "SF(v)",
            "GAP",
            "DF(v)",
            "DF",
            "SF(v)",
            "SF(v)",
            "SF(v)",
        ]
        # Verify Fig. 9 statistics and Table 3 value-storage rules
        assert result.fields[0].length_var == pytest.approx(0.56)
        assert set(result.fields[0].values.keys()) == set(part1)
        assert result.fields[2].length_var == pytest.approx(70463.36)
        assert result.fields[2].values == {}
        assert result.fields[4].length_var == pytest.approx(104.56)
        assert result.fields[4].max_length == 128
        assert result.fields[4].values == {}
        assert result.fields[6].length_var == pytest.approx(0.0)
        assert list(result.fields[6].values.keys()) == [b"XYZ"]

        # Verify contiguous full-message coverage with zero gaps/overlaps
        for seq in seqs:
            spans = result.occurrences[seq]
            assert len(spans) == len(result.fields)
            assert spans[0][0] == 0
            assert spans[-1][1] == len(seq.sequence)
            for prev_span, next_span in zip(spans[:-1], spans[1:]):
                assert prev_span[1] == next_span[0]

    def test_end_to_end_algorithm1_3_2nd_csp_and_algorithm4_pipeline(self):
        # DNS-query-like binary messages:
        # [2-byte TxID (leading DF(v))] [static flags \x01\x00\x00\x01] [variable query >= 25B (DF)] [static tail \x00\x01\x00\x01] [trailing 2B checksum (DF(v))]
        messages = _make_messages(
            [
                b"\x12\x34\x01\x00\x00\x01" + b"a" * 26 + b"\x00\x01\x00\x01\xde\xad",
                b"\x56\x78\x01\x00\x00\x01" + b"b" * 28 + b"\x00\x01\x00\x01\xbe\xef",
                b"\x9a\xbc\x01\x00\x00\x01" + b"c" * 30 + b"\x00\x01\x00\x01\xca\xfe",
                b"\xde\xf0\x01\x00\x00\x01" + b"d" * 27 + b"\x00\x01\x00\x01\xba\xbe",
            ]
        )
        co_se_pa = CSP(messages, min_support=0.75)
        fields = co_se_pa.recursive_csp_by_goo()
        skeletons = co_se_pa.extract_message_formats(fields)
        assert len(skeletons) == 1
        assert [f.ftype for f in skeletons[0].fields] == ["SF(v)", "SF(v)"]

        filled = CSP.extract_additional_fields(skeletons)
        assert len(filled) == 1
        assert [f.ftype for f in filled[0].fields] == ["DF(v)", "SF(v)", "DF", "SF(v)", "DF(v)"]
        assert filled[0].fields[0].min_length == 2
        assert filled[0].fields[0].max_length == 2
        assert filled[0].fields[2].min_length == 26
        assert filled[0].fields[2].max_length == 30

        segmented = co_se_pa.message_formats_to_segments(filled)
        assert len(segmented) == len(messages)
        for msg, segs in zip(messages, segmented):
            assert len(segs) == 5
            assert segs[0].length == 2
            assert segs[1].bytes == b"\x01\x00\x00\x01"
            assert segs[3].bytes == b"\x00\x01\x00\x01"
            assert segs[4].length == 2
            assert b"".join(seg.bytes for seg in segs) == msg.data

    def test_extract_additional_fields_optional_zero_length_blank_and_empty_format(self):
        # One message has an empty interior blank (length 0), two have non-empty blanks
        s1 = HashableByteSequence(b"AA" + b"" + b"BB", 1)
        s2 = HashableByteSequence(b"AA" + b"x" + b"BB", 2)
        s3 = HashableByteSequence(b"AA" + b"yy" + b"BB", 3)
        skeleton = MessageFormat(
            fields=[Field("SF(v)"), Field("SF(v)")],
            occurrences={
                s1: [(0, 2), (2, 4)],
                s2: [(0, 2), (3, 5)],
                s3: [(0, 2), (4, 6)],
            },
        )
        empty_fmt = MessageFormat(fields=[], occurrences={})
        enriched = CSP.extract_additional_fields([skeleton, empty_fmt])

        assert [f.ftype for f in enriched[0].fields] == ["SF(v)", "DF(v)", "SF(v)"]
        assert enriched[0].fields[1].min_length == 0
        assert enriched[0].fields[1].max_length == 2
        assert set(enriched[0].fields[1].values.keys()) == {b"", b"x", b"yy"}
        assert enriched[1].fields == []
        assert enriched[1].occurrences == {}
