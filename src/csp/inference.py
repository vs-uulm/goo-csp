"""
Core Contiguous Sequential Pattern (CSP) inference implementation.

Re-implements the Contiguous Sequential Pattern algorithm (up to 2nd-level
recursive CSP for field and message format extraction) proposed in:

    Goo, Young-Hoon, Kyu-Seok Shim, Min-Seob Lee, and Myung-Sup Kim.
    "Protocol Specification Extraction Based on Contiguous Sequential Pattern Algorithm."
    IEEE Access 7 (2019): 36057-36074.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass
from itertools import chain
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import numpy

from nemere.core.message import AbstractMessage
from nemere.inference.analyzers import Value
from nemere.inference.segments import MessageAnalyzer, MessageSegment
from nemere.inference.trackingBIDE import BIDEracker, HashableByteSequence

OccurrenceMap = Tuple[int, Dict[HashableByteSequence, List[int]]]


@dataclass
class Field:
    """Inferred static (``SF(v)``) or dynamic (``DF(v)``) field definition."""

    ftype: str
    values: Dict[bytes, OccurrenceMap]


class HashableTruncatedByteSequence(HashableByteSequence):
    """A ``HashableByteSequence`` slice carrying its starting offset in the parent sequence."""

    def __init__(self, sequence: bytes, ohash: Optional[int] = None, offset: int = 0):
        super().__init__(sequence, ohash)
        self._offset = offset

    @property
    def offset(self) -> int:
        return self._offset


class CSP:
    """Contiguous Sequential Pattern message format inference."""

    MIN_SUPPORT: float = 0.6

    def __init__(self, messages: Sequence[AbstractMessage], min_support: Optional[float] = None):
        self.messages = messages
        self.min_support = type(self).MIN_SUPPORT if min_support is None else float(min_support)
        self.sequences = [HashableByteSequence(msg.data, hash(msg)) for msg in messages]

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #
    def by_goo(self):
        """Original CSP algorithm for reference (see paper, Algorithm 1)."""
        levels: Dict[int, Dict[bytes, List[Tuple[HashableByteSequence, int]]]] = defaultdict(
            lambda: defaultdict(list)
        )
        # Extract all single bytes as starting set
        for sequence in self.sequences:
            for offset, int_value in enumerate(sequence.sequence):
                byte_value = bytes([int_value])
                levels[1][byte_value].append((sequence, offset))
        k = 2
        while levels[k - 1]:
            for candidate in list(levels[k - 1].items()):
                support = type(self).calc_support(candidate)
                if support < self.min_support:
                    del levels[k - 1][candidate[0]]
                levels[k] = type(self).extract_candidates(levels[k - 1])
            k += 1
        subseq_set: Iterable = chain.from_iterable(levels.values())
        return type(self).delete_subset(subseq_set)

    @staticmethod
    def calc_support(candidate: Tuple[bytes, List]) -> int:
        """:param candidate: Tuple of a byte value and a list of ``(sequence, offset)`` tuples."""
        raise NotImplementedError()

    @staticmethod
    def extract_candidates(
        sequences: Dict[bytes, List[Tuple[HashableByteSequence, int]]],
    ) -> Dict[bytes, List[Tuple[HashableByteSequence, int]]]:
        """The paper is very vague about this function. It works "according to the Apriori strategy",
        probably AprioriTID."""
        raise NotImplementedError()

    @staticmethod
    def delete_subset(subseq_set: Iterable) -> Sequence:
        """Delete all candidates that are subsequences of any other sequence."""
        raise NotImplementedError()

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def by_bide_tracker(
        self,
        sequences: Optional[Sequence[HashableByteSequence]] = None,
    ) -> Dict[bytes, OccurrenceMap]:
        """
        First CSP pass: static fields - ``SF(v)``.

        More efficient BIDE-based alternative to the original CSP (see :meth:`by_goo`).

        We do not count subsequences per flow (see Equations 3-5 in paper;
        would not work for DHCP, DNS, ...) but for the whole trace.
        """
        if sequences is None:
            sequences = self.sequences
        if not sequences:
            return {}

        prev_min_support = BIDEracker.MIN_SUPPORT
        BIDEracker.MIN_SUPPORT = self.min_support
        try:
            # We use self.messages as FlowSequenceSet and as identical MessageSequenceSet
            bide = BIDEracker(sequences)
        finally:
            BIDEracker.MIN_SUPPORT = prev_min_support

        # BIDE returns all locally frequent values also, which we are not interested in here.
        min_count = len(sequences) * self.min_support
        return {
            byte_val: occ
            for byte_val, occ in bide.most_frequent().items()
            if occ[0] > min_count
        }

    def recursive_csp_by_bide_tracker(self) -> List[Field]:
        """
        Recursive CSP for message format inference (see paper, Algorithm 3).
        """
        logger = logging.getLogger(__name__)

        # Needs to hold for each field:
        #   type, values (multiple ones for non-SF(v)), <-- for additional fields (Algo. 4)
        #   occurrences (seq/msg, offset) per value     <-- to generate segments afterwards
        field_definitions: List[Field] = []
        # We use self.messages as MessageSequenceSet in by_bide_tracker() and for recursion afterwards
        csp_level1 = self.by_bide_tracker()
        # (byte_value, occurrences) are the FieldF_i from the paper
        for byte_value, occurrences in csp_level1.items():
            logger.debug("check frequent byte_value %s", byte_value.hex())
            field_definitions.append(Field("SF(v)", {byte_value: occurrences}))
            pos_var = type(self).pos_var(occurrences)
            support = type(self).support(occurrences)
            min_offset = type(self).min_offset(occurrences)
            max_depth = type(self).max_depth(occurrences, len(byte_value))
            logger.debug(
                "pos_var %.1f | support %d (%d/%d msgs) | min_offset %d | max_depth %d",
                pos_var,
                support,
                len(occurrences[1]),
                len(self.sequences),
                min_offset,
                max_depth,
            )
            if pos_var <= 200 and len(occurrences[1]) < len(self.sequences) and max_depth - min_offset <= 40:
                # Remove messages already matched at level 1 and slice the remaining
                # messages to the candidate field window once before iterating.
                message_sequences: Sequence[HashableByteSequence] = type(self).remove_sequences(
                    self.sequences, occurrences[1].keys()
                )
                message_sequences = type(self).truncate_sequences(
                    message_sequences, min_offset, max_depth
                )
                while message_sequences:
                    logger.debug("recurse CSP for %d sequences remaining", len(message_sequences))
                    csp_level_n = self.by_bide_tracker(message_sequences)
                    if not csp_level_n:
                        break
                    max_support = max(occ[0] for occ in csp_level_n.values())
                    new_value_occ = next(
                        bv_occ for bv_occ in csp_level_n.items() if bv_occ[1][0] == max_support
                    )
                    new_val, (new_count, new_occ_map) = new_value_occ
                    if new_val in field_definitions[-1].values:
                        existing_count, existing_occ_map = field_definitions[-1].values[new_val]
                        merged_occ_map = dict(existing_occ_map)
                        merged_occ_map.update(new_occ_map)
                        field_definitions[-1].values[new_val] = (
                            existing_count + new_count,
                            merged_occ_map,
                        )
                        logger.info("collision: duplicate value %s", new_val.hex())
                    else:
                        field_definitions[-1].values[new_val] = new_value_occ[1]
                    message_sequences = type(self).remove_sequences(
                        message_sequences, new_occ_map.keys()
                    )
                    logger.debug("added occurrences for %s", new_val.hex())
                if len(field_definitions[-1].values) > 1:
                    field_definitions[-1].ftype = "DF(v)"
        return field_definitions

    @staticmethod
    def pos_var(occurrences: OccurrenceMap) -> float:
        """Calculate the position variance of all occurrences for the field implicitly described."""
        return float(numpy.var([offset for _msg, offset in CSP.iterate_occurrences(occurrences)]))

    @staticmethod
    def support(occurrences: OccurrenceMap) -> int:
        """Calculate the support for the field implicitly described by the occurrences."""
        return occurrences[0]

    @staticmethod
    def min_offset(occurrences: OccurrenceMap) -> int:
        """Calculate the minimum offset for the field implicitly described by the occurrences."""
        return min(offset for _msg, offset in CSP.iterate_occurrences(occurrences))

    @staticmethod
    def max_depth(occurrences: OccurrenceMap, length: int) -> int:
        """Calculate the maximum of ``offset + length`` for the field implicitly described."""
        return max(offset for _msg, offset in CSP.iterate_occurrences(occurrences)) + length

    @staticmethod
    def remove_sequences(
        byte_seq: Iterable[HashableByteSequence],
        filter_list: Iterable[HashableByteSequence],
    ) -> List[HashableByteSequence]:
        """
        Return a list of sequences in ``byte_seq`` excluding those present in ``filter_list``.

        >>> s1 = HashableByteSequence(b"abc", 1)
        >>> s2 = HashableByteSequence(b"def", 2)
        >>> occurrences = (1, {s1: [0]})
        >>> [s.sequence for s in CSP.remove_sequences([s1, s2], occurrences[1].keys())]
        [b'def']
        """
        filter_set = set(filter_list)
        return [seq for seq in byte_seq if seq not in filter_set]

    @staticmethod
    def truncate_sequences(
        byte_seq: Iterable[HashableByteSequence],
        offset: int,
        depth: int,
    ) -> List[HashableTruncatedByteSequence]:
        """
        Return a list of ``HashableTruncatedByteSequence`` slices ``[offset:depth]`` preserving hashes.

        >>> s1 = HashableByteSequence(b"abcdef", 1)
        >>> truncated = CSP.truncate_sequences([s1], 1, 4)
        >>> [(t.sequence, t.offset) for t in truncated]
        [(b'bcd', 1)]
        """
        return [
            HashableTruncatedByteSequence(
                seq.sequence[offset:depth],
                # Preserve parent sequence hash (rather than a slice-dependent hash) so
                # truncated occurrences still map back to the original message.
                hash(seq),
                offset + seq.offset if isinstance(seq, HashableTruncatedByteSequence) else offset,
            )
            for seq in byte_seq
        ]

    @staticmethod
    def iterate_occurrences(
        occurrences: OccurrenceMap,
    ) -> Iterator[Tuple[HashableByteSequence, int]]:
        """
        Yield ``(sequence, offset)`` pairs for every recorded occurrence.

        For ``HashableTruncatedByteSequence`` keys, the parent sequence's starting
        ``offset`` is added to each local slice offset so yielded offsets are always
        relative to the original message.

        >>> s = HashableTruncatedByteSequence(b"cd", 1, offset=2)
        >>> [off for _seq, off in CSP.iterate_occurrences((1, {s: [0, 1]}))]
        [2, 3]
        """
        for msg, offsets in occurrences[1].items():
            base_offset = msg.offset if isinstance(msg, HashableTruncatedByteSequence) else 0
            for offset in offsets:
                yield msg, base_offset + offset

    def field_definitions_to_segments(
        self,
        field_definitions: Sequence[Field],
    ) -> List[List[MessageSegment]]:
        """Convert inferred ``Field`` definitions into per-message ``MessageSegment`` lists."""
        logger = logging.getLogger(__name__)

        off_sets: Dict[HashableByteSequence, set] = defaultdict(set)
        field_lookup: Dict[Tuple[HashableByteSequence, int], Field] = {}
        for field in field_definitions:
            for byte_val, occurrences in field.values.items():
                length = len(byte_val)
                for msg, offset in type(self).iterate_occurrences(occurrences):
                    off_sets[msg].add(offset)
                    off_sets[msg].add(offset + length)
                    if (msg, offset) in field_lookup:
                        logger.debug(
                            "Field definition of offset %d in message %s collides:\n  %s vs. %s",
                            offset,
                            msg,
                            field_lookup[(msg, offset)].ftype,
                            field.ftype,
                        )
                    field_lookup[(msg, offset)] = field
        off_lists = {msg: sorted(offsets) for msg, offsets in off_sets.items()}

        # Build segments from boundary offset lists
        seg_list: List[List[MessageSegment]] = []
        for msg in self.messages:
            if not msg.data:
                seg_list.append([])
                continue

            msg_len = len(msg.data)
            # Lookup mixes AbstractMessage and HashableByteSequence keys; this works due to
            # the custom __eq__ and __hash__ implementation in HashableByteSequence.
            raw_boundaries = off_lists[msg] if msg in off_lists else []
            boundary_list = [b for b in raw_boundaries if 0 <= b <= msg_len]
            # Add start and end of message if not already contained in offsets
            if not boundary_list or boundary_list[0] != 0:
                boundary_list = [0] + boundary_list
            if boundary_list[-1] != msg_len:
                boundary_list = boundary_list + [msg_len]

            analyzer = MessageAnalyzer.find_existing_analysis(Value, MessageAnalyzer.U_BYTE, msg)
            seg_list.append(
                [
                    # Emit plain MessageSegment (not TypedSegment with SF(v)/DF(v) labels)
                    # so CSP-inferred segments are clustered cleanly in downstream FTR.
                    MessageSegment(analyzer, start, end - start)
                    for start, end in zip(boundary_list[:-1], boundary_list[1:])
                    if end > start
                ]
            )
        return seg_list
