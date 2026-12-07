"""Unit tests for the core CSP inference package (``csp.inference``)."""
from __future__ import annotations

import pytest

from nemere.core.message import RawMessage
from nemere.inference.trackingBIDE import BIDEracker, HashableByteSequence

from csp.inference import CSP, Field, HashableTruncatedByteSequence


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
