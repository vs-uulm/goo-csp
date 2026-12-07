"""
Core Contiguous Sequential Pattern (CSP) inference implementation.

Re-implements the protocol syntax inference pipeline proposed in:

    Goo, Young-Hoon, Kyu-Seok Shim, Min-Seob Lee, and Myung-Sup Kim.
    "Protocol Specification Extraction Based on Contiguous Sequential Pattern Algorithm."
    IEEE Access 7 (2019): 36057-36074.
    https://doi.org/10.1109/ACCESS.2019.2905353

Implemented components from Goo et al. (2019):
- 1st-level CSP for ``SF(v)`` field format extraction (Section III.A-B, Algorithm 1,
  Fig. 3, Table 2) via :meth:`CSP.by_goo` and a BIDE-backed alternative
  (:meth:`CSP.by_bide_tracker`).
- Recursive CSP for ``DF(v)`` field format extraction (Section IV.B, Algorithm 3,
  Fig. 8) via :meth:`CSP.recursive_csp_by_bide_tracker` and
  :meth:`CSP.recursive_csp_by_goo`.
- 2nd-level CSP for message format skeleton extraction (Section III.B, Eqs. 12-15,
  Table 2, Fig. 5, Fig. 7) via :meth:`CSP.extract_message_formats`.
- Additional field format extraction for blank regions (Section IV.B, Table 3,
  Algorithm 4, Fig. 7, Fig. 9, Fig. 12, Fig. 14) via
  :meth:`CSP.extract_additional_fields`.
"""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

import numpy

from nemere.core.message import AbstractMessage
from nemere.inference.analyzers import Value
from nemere.inference.segments import MessageAnalyzer, MessageSegment
from nemere.inference.trackingBIDE import BIDEracker, HashableByteSequence

OccurrenceMap = Tuple[int, Dict[HashableByteSequence, List[int]]]
CandidateOccurrences = List[Tuple[HashableByteSequence, int]]


def _is_contiguous_subtuple(sub: Tuple[int, ...], full: Tuple[int, ...]) -> bool:
    """Return True if ``sub`` occurs as a contiguous slice of ``full``."""
    sub_len = len(sub)
    if sub_len == 0:
        return True
    if sub_len > len(full):
        return False
    return any(full[i : i + sub_len] == sub for i in range(len(full) - sub_len + 1))


@dataclass
class Field:
    """
    Inferred protocol field format definition (Goo et al. 2019, Section III.B Eq. 11
    and Section IV Table 3, p. 36063).

    Supports all four field format types defined in Table 3:
    - ``SF(v)``: static field (predictable single value, fixed length; stores value).
    - ``DF(v)``: dynamic field with predictable values and length (stores values).
    - ``DF``: dynamic field with unpredictable values and predictable length
      (stores length statistics and spans; ``values`` left empty per Table 3).
    - ``GAP``: dynamic field with unpredictable values and length
      (``values`` left empty per Table 3).
    """

    ftype: str
    values: Dict[bytes, OccurrenceMap] = field(default_factory=dict)
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    avg_length: Optional[float] = None
    length_var: Optional[float] = None
    spans: Dict[HashableByteSequence, List[Tuple[int, int]]] = field(default_factory=dict)


@dataclass
class MessageFormat:
    """
    Inferred message format produced by 2nd-level CSP (Goo et al. 2019, Section III.B,
    Eqs. 14-15, p. 36062) and enriched by Algorithm 4 (Section IV.B, p. 36067, Fig. 9).

    ``fields`` holds the ordered field formats; ``occurrences`` maps each matching
    sequence (``FromMessageIDSet``) to per-field ``(start_offset, end_offset)`` byte
    spans aligned with ``fields``.
    """

    fields: List[Field]
    occurrences: Dict[HashableByteSequence, List[Tuple[int, int]]]


class HashableTruncatedByteSequence(HashableByteSequence):
    """A ``HashableByteSequence`` slice carrying its starting offset in the parent sequence."""

    def __init__(self, sequence: bytes, ohash: Optional[int] = None, offset: int = 0):
        super().__init__(sequence, ohash)
        self._offset = offset

    @property
    def offset(self) -> int:
        return self._offset


class CSP:
    """Contiguous Sequential Pattern protocol syntax inference (Goo et al. 2019)."""

    #: Default minimum support threshold ``Min_Supp`` (Section III.A, p. 36060; Alg. 1).
    MIN_SUPPORT: float = 0.6
    #: Algorithm 3 (p. 36065, Line 2) maximum position variance for recursive CSP.
    DEFAULT_POS_VAR_THRESHOLD: float = 200.0
    #: Algorithm 3 (p. 36065, Line 2) maximum ``max_depth - min_offset`` span for recursive CSP.
    DEFAULT_MAX_SPAN_THRESHOLD: int = 40
    #: Algorithm 4 (p. 36067, Line 8) ``Threshold_1``: blank length variance threshold for ``GAP``.
    DEFAULT_GAP_VAR_THRESHOLD: float = 5000.0
    #: Algorithm 4 (p. 36067, Line 12) ``Threshold_2``: blank max-length threshold for ``DF``.
    DEFAULT_DF_MAX_LEN_THRESHOLD: int = 25

    def __init__(self, messages: Sequence[AbstractMessage], min_support: Optional[float] = None):
        self.messages = messages
        self.min_support = type(self).MIN_SUPPORT if min_support is None else float(min_support)
        self.sequences = [HashableByteSequence(msg.data, hash(msg)) for msg in messages]

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #
    def by_goo(
        self,
        sequences: Optional[Sequence[HashableByteSequence]] = None,
    ) -> Dict[bytes, OccurrenceMap]:
        """
        Original Contiguous Sequential Pattern algorithm (Goo et al. 2019, Section III.A,
        Algorithm 1, p. 36061; Fig. 3, p. 36060; Eqs. 1-2; Table 2, p. 36062).

        Implements modified GSP with zero min/max gap constraints, AprioriTID occurrence
        tracking, hash-indexed candidate generation, and final subsequence pruning
        (:meth:`delete_subset`). Note that the printed pseudocode in Alg. 1 Line 14
        contains a typographical slip (``L_{k-1} = extractCandidate(L_{k-1})``); the
        accompanying text specifies generating length-``k`` candidates ``L_k`` from
        length-``(k - 1)`` candidates ``L_{k-1}``.

        Returns ``{byte_value: (seq_count, {sequence: [offsets]})}`` compatible with
        :meth:`by_bide_tracker`.
        """
        if sequences is None:
            sequences = self.sequences
        total_sequences = len(sequences)
        if total_sequences == 0:
            return {}

        levels: Dict[int, Dict[bytes, CandidateOccurrences]] = defaultdict(
            lambda: defaultdict(list)
        )
        # Extract all single bytes as starting set L_1 (Alg. 1, Lines 1-5)
        for sequence in sequences:
            for offset, int_value in enumerate(sequence.sequence):
                byte_value = bytes([int_value])
                levels[1][byte_value].append((sequence, offset))

        k = 2
        while levels[k - 1]:
            # Prune infrequent candidates in L_{k-1} (Alg. 1, Lines 8-13)
            for candidate in list(levels[k - 1].items()):
                support = type(self).calc_support(candidate, total_sequences)
                if support < self.min_support:
                    del levels[k - 1][candidate[0]]
            # Generate length-k candidates L_k from surviving L_{k-1} (Alg. 1, Line 14)
            levels[k] = type(self).extract_candidates(levels[k - 1])
            k += 1

        # Union all frequent levels and convert to OccurrenceMap (Alg. 1, Line 17)
        subseq_map: Dict[bytes, OccurrenceMap] = {}
        for level_patterns in levels.values():
            for byte_value, occ_list in level_patterns.items():
                occ_by_seq: Dict[HashableByteSequence, List[int]] = defaultdict(list)
                for seq, offset in occ_list:
                    occ_by_seq[seq].append(offset)
                subseq_map[byte_value] = (len(occ_by_seq), dict(occ_by_seq))

        # Remove candidates contained in a longer frequent pattern (Alg. 1, Line 18)
        return type(self).delete_subset(subseq_map)

    @staticmethod
    def calc_support(
        candidate: Tuple[bytes, CandidateOccurrences],
        total_sequences: int,
    ) -> float:
        """
        Calculate relative sequence support for ``candidate`` (Goo et al. 2019,
        Section III.A, p. 36060; Alg. 1, Line 9, p. 36061; Eq. 11 & Table 2, p. 36062).

        Support is the ratio of distinct sequences (``|FromMessageIDSet|``) containing
        ``candidate`` to ``total_sequences``.

        >>> s1 = HashableByteSequence(b"ABCB", 1)
        >>> s2 = HashableByteSequence(b"AC", 2)
        >>> CSP.calc_support((b"B", [(s1, 1), (s1, 3)]), total_sequences=2)
        0.5
        """
        if total_sequences <= 0:
            return 0.0
        unique_sequences = {seq for seq, _offset in candidate[1]}
        return len(unique_sequences) / total_sequences

    @staticmethod
    def extract_candidates(
        sequences: Dict[bytes, CandidateOccurrences],
    ) -> Dict[bytes, CandidateOccurrences]:
        """
        Generate length-``k`` contiguous candidates from frequent length-``(k - 1)``
        patterns using zero-gap GSP with AprioriTID occurrence lists and hash-indexed
        offset lookup (Goo et al. 2019, Section III.A, p. 36060; Alg. 1, Line 14, p. 36061).

        >>> s1 = HashableByteSequence(b"ACB", 1)
        >>> l1 = {b"A": [(s1, 0)], b"C": [(s1, 1)], b"B": [(s1, 2)]}
        >>> sorted(CSP.extract_candidates(l1).keys())
        [b'AC', b'CB']
        """
        if not sequences:
            return {}

        # Each (sequence, offset) has at most one contiguous (k-1)-gram in L_{k-1}
        pos_to_pattern: Dict[Tuple[HashableByteSequence, int], bytes] = {}
        for pattern, occ_list in sequences.items():
            for seq, offset in occ_list:
                pos_to_pattern[(seq, offset)] = pattern

        candidates: Dict[bytes, CandidateOccurrences] = defaultdict(list)
        for pattern, occ_list in sequences.items():
            for seq, offset in occ_list:
                next_pattern = pos_to_pattern.get((seq, offset + 1))
                if next_pattern is not None and pattern[1:] == next_pattern[:-1]:
                    candidates[pattern + next_pattern[-1:]].append((seq, offset))
        return dict(candidates)

    @staticmethod
    def delete_subset(
        subseq_set: Dict[bytes, OccurrenceMap],
    ) -> Dict[bytes, OccurrenceMap]:
        """
        Delete all candidates that are contiguous subsequences included in any longer
        candidate (Goo et al. 2019, Section III.A, Alg. 1, Line 18, p. 36061).

        >>> dummy = (1, {})
        >>> sorted(CSP.delete_subset({b"A": dummy, b"B": dummy, b"C": dummy, b"AC": dummy, b"CB": dummy}))
        [b'AC', b'CB']
        """
        kept: Dict[bytes, OccurrenceMap] = {}
        for candidate in sorted(subseq_set.keys(), key=len, reverse=True):
            if not any(candidate in longer for longer in kept):
                kept[candidate] = subseq_set[candidate]
        return kept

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

    def _recursive_csp(
        self,
        miner: Callable[[Optional[Sequence[HashableByteSequence]]], Dict[bytes, OccurrenceMap]],
    ) -> List[Field]:
        """
        Shared implementation of Algorithm 3 (Recursive CSP; Goo et al. 2019, Section IV.B,
        pp. 36064-36065, Algorithm 3, Fig. 8) for a given 1st-level CSP miner.
        """
        logger = logging.getLogger(__name__)

        # Needs to hold for each field:
        #   type, values (multiple ones for non-SF(v)), <-- for additional fields (Algo. 4)
        #   occurrences (seq/msg, offset) per value     <-- to generate segments afterwards
        field_definitions: List[Field] = []
        # We use self.messages as MessageSequenceSet (Eq. 9) in 1st CSP and for recursion afterwards
        csp_level1 = miner(None)
        # (byte_value, occurrences) are the FieldF_i from the paper (Eq. 11, Alg. 3 Line 1)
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
            # Three recursion conditions (Alg. 3, Line 2, p. 36065):
            # (1) low position variance (<= 200), (2) relative support != 1.0,
            # (3) narrow span max_depth - min_offset <= 40.
            if (
                pos_var <= type(self).DEFAULT_POS_VAR_THRESHOLD
                and len(occurrences[1]) < len(self.sequences)
                and max_depth - min_offset <= type(self).DEFAULT_MAX_SPAN_THRESHOLD
            ):
                # Remove messages matched at level 1 (Alg. 3, Line 6) and slice remaining
                # messages to the seed field window [min_offset:max_depth] once (Alg. 3, Line 8; Fig. 8).
                message_sequences: Sequence[HashableByteSequence] = type(self).remove_sequences(
                    self.sequences, occurrences[1].keys()
                )
                message_sequences = type(self).truncate_sequences(
                    message_sequences, min_offset, max_depth
                )
                while message_sequences:
                    logger.debug("recurse CSP for %d sequences remaining", len(message_sequences))
                    csp_level_n = miner(message_sequences)
                    if not csp_level_n:
                        break
                    # Select highest-support bytestream (Alg. 3, Lines 11-12)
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
                # Convert SF(v) to DF(v) when additional values were extracted (Alg. 3, Line 14)
                if len(field_definitions[-1].values) > 1:
                    field_definitions[-1].ftype = "DF(v)"
        return field_definitions

    def recursive_csp_by_bide_tracker(self) -> List[Field]:
        """
        Recursive CSP for ``SF(v)`` / ``DF(v)`` field format extraction using
        :meth:`by_bide_tracker` (Goo et al. 2019, Section IV.B, Algorithm 3, p. 36065; Fig. 8).
        """
        return self._recursive_csp(self.by_bide_tracker)

    def recursive_csp_by_goo(self) -> List[Field]:
        """
        Recursive CSP for ``SF(v)`` / ``DF(v)`` field format extraction using Algorithm 1
        (:meth:`by_goo`) (Goo et al. 2019, Section III.A Algorithm 1 & Section IV.B Algorithm 3,
        pp. 36061, 36065; Fig. 8).
        """
        return self._recursive_csp(self.by_goo)

    @staticmethod
    def pos_var(occurrences: OccurrenceMap) -> float:
        """Calculate the position variance of all occurrences (Alg. 3, Line 2, p. 36065)."""
        return float(numpy.var([offset for _msg, offset in CSP.iterate_occurrences(occurrences)]))

    @staticmethod
    def support(occurrences: OccurrenceMap) -> int:
        """Return the occurrence/sequence count stored in ``occurrences``."""
        return occurrences[0]

    @staticmethod
    def min_offset(occurrences: OccurrenceMap) -> int:
        """Calculate the minimum starting offset across occurrences (Alg. 3, Line 2 & 8)."""
        return min(offset for _msg, offset in CSP.iterate_occurrences(occurrences))

    @staticmethod
    def max_depth(occurrences: OccurrenceMap, length: int) -> int:
        """Calculate the maximum ``offset + length`` across occurrences (Alg. 3, Line 2 & 8)."""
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

    def extract_message_formats(
        self,
        field_definitions: Sequence[Field],
        min_support: Optional[float] = None,
    ) -> List[MessageFormat]:
        """
        Extract message format skeletons using 2nd-level CSP (Goo et al. 2019,
        Section III.B, Eqs. 12-15 & Table 2, p. 36062; Fig. 5; Section IV.B,
        p. 36065; Fig. 7, p. 36066).

        Each message ``M_i`` is transformed into ``M'_i`` (Eq. 13), its ordered
        non-overlapping sequence of inferred ``Field`` indices, and Algorithm 1 is
        applied at field-format granularity with support
        ``|FromMessageIDSet| / |MessageSequenceSet|`` (Table 2).
        """
        total_sequences = len(self.sequences)
        if total_sequences == 0 or not field_definitions:
            return []

        support_threshold = self.min_support if min_support is None else float(min_support)

        # Index all field occurrences per message sequence (Eq. 13)
        hits_by_seq: Dict[HashableByteSequence, List[Tuple[int, int, int]]] = defaultdict(list)
        for field_idx, field_def in enumerate(field_definitions):
            if field_def.values:
                for byte_val, occurrences in field_def.values.items():
                    length = len(byte_val)
                    if length <= 0:
                        continue
                    for occ_seq, offset in type(self).iterate_occurrences(occurrences):
                        hits_by_seq[occ_seq].append((offset, offset + length, field_idx))
            elif field_def.spans:
                for occ_seq, span_list in field_def.spans.items():
                    for offset, length in span_list:
                        if length > 0:
                            hits_by_seq[occ_seq].append((offset, offset + length, field_idx))

        # Transform MessageSequenceSet -> MessageSequenceSet' (non-overlapping field order)
        seq_items: Dict[HashableByteSequence, List[int]] = {}
        seq_spans: Dict[HashableByteSequence, List[Tuple[int, int]]] = {}
        for seq in self.sequences:
            msg_len = len(seq.sequence)
            raw_hits = hits_by_seq.get(seq, [])
            raw_hits.sort(key=lambda hit: (hit[0], -(hit[1] - hit[0]), hit[2]))
            items: List[int] = []
            spans: List[Tuple[int, int]] = []
            last_end = 0
            for start, end, field_idx in raw_hits:
                if start < last_end or start < 0 or end > msg_len or end <= start:
                    continue
                items.append(field_idx)
                spans.append((start, end))
                last_end = end
            seq_items[seq] = items
            seq_spans[seq] = spans

        # 2nd CSP (Algorithm 1 with item unit = Field index)
        levels: Dict[int, Dict[Tuple[int, ...], CandidateOccurrences]] = defaultdict(
            lambda: defaultdict(list)
        )
        for seq in self.sequences:
            for pos, field_idx in enumerate(seq_items[seq]):
                levels[1][(field_idx,)].append((seq, pos))

        k = 2
        while levels[k - 1]:
            for pattern, occ_list in list(levels[k - 1].items()):
                support = len({seq for seq, _pos in occ_list}) / total_sequences
                if support < support_threshold:
                    del levels[k - 1][pattern]

            pos_to_pattern: Dict[Tuple[HashableByteSequence, int], Tuple[int, ...]] = {}
            for pattern, occ_list in levels[k - 1].items():
                for seq, pos in occ_list:
                    pos_to_pattern[(seq, pos)] = pattern

            next_level: Dict[Tuple[int, ...], CandidateOccurrences] = defaultdict(list)
            for pattern, occ_list in levels[k - 1].items():
                for seq, pos in occ_list:
                    next_pattern = pos_to_pattern.get((seq, pos + 1))
                    if next_pattern is not None and pattern[1:] == next_pattern[:-1]:
                        next_level[pattern + next_pattern[-1:]].append((seq, pos))
            levels[k] = dict(next_level)
            k += 1

        # Union all levels and prune contiguous sub-tuples (Alg. 1, Lines 17-18)
        all_patterns: Dict[Tuple[int, ...], CandidateOccurrences] = {}
        for level_patterns in levels.values():
            all_patterns.update(level_patterns)

        kept_patterns: Dict[Tuple[int, ...], CandidateOccurrences] = {}
        for pattern in sorted(all_patterns.keys(), key=len, reverse=True):
            if not any(_is_contiguous_subtuple(pattern, longer) for longer in kept_patterns):
                kept_patterns[pattern] = all_patterns[pattern]

        message_formats: List[MessageFormat] = []
        for field_tuple, occ_list in kept_patterns.items():
            tuple_len = len(field_tuple)
            msg_occurrences: Dict[HashableByteSequence, List[Tuple[int, int]]] = {}
            for seq, pos in occ_list:
                if seq not in msg_occurrences:
                    msg_occurrences[seq] = seq_spans[seq][pos : pos + tuple_len]
            message_formats.append(
                MessageFormat(
                    fields=[field_definitions[idx] for idx in field_tuple],
                    occurrences=msg_occurrences,
                )
            )
        return message_formats

    @classmethod
    def extract_additional_fields(
        cls,
        message_formats: Sequence[MessageFormat],
        threshold1: float = DEFAULT_GAP_VAR_THRESHOLD,
        threshold2: int = DEFAULT_DF_MAX_LEN_THRESHOLD,
    ) -> List[MessageFormat]:
        """
        Classify and fill all blank parts in each message format (Goo et al. 2019,
        Section IV.B, pp. 36065-36067; Algorithm 4, p. 36067; Table 3, p. 36063;
        Fig. 7, p. 36066; Fig. 9, p. 36068; Fig. 12, p. 36070; Fig. 14, p. 36071).

        Examines leading ``(-1, 0)`` (cf. Fig. 14 ``18:(-1, 0)``), interior
        ``(i, i + 1)``, and trailing ``(last, -2)`` (cf. Fig. 12 ``35:(7, -2)``)
        blank regions around the fields of each :class:`MessageFormat` across its
        matching messages (``FromMessageIDSet``):

        - Slots whose length is ``0`` in all matching messages are omitted
          (cf. Fig. 9 Format 1 & Fig. 14); optional blanks present in some messages
          retain ``0`` lengths in ``LengthList`` (cf. Fig. 12 ``35:(6, 7)``).
        - ``numpy.var(lengths) >= threshold1`` (population variance ``ddof=0``,
          matching Fig. 9; Alg. 4 Line 8, default ``5000``) -> ``GAP``.
        - ``max(lengths) >= threshold2`` (Alg. 4 Line 12, default ``25``) -> ``DF``.
        - Otherwise collects all observed blank bytestreams (Alg. 4 Lines 16-24):
          1 unique value -> ``SF(v)``, multiple unique values -> ``DF(v)``.

        Returns new enriched :class:`MessageFormat` instances without mutating inputs.
        """
        enriched_formats: List[MessageFormat] = []
        for msg_format in message_formats:
            if not msg_format.fields or not msg_format.occurrences:
                enriched_formats.append(
                    MessageFormat(
                        fields=list(msg_format.fields),
                        occurrences={s: list(sp) for s, sp in msg_format.occurrences.items()},
                    )
                )
                continue

            num_fields = len(msg_format.fields)
            new_fields: List[Field] = []
            new_occurrences: Dict[HashableByteSequence, List[Tuple[int, int]]] = {
                seq: [] for seq in msg_format.occurrences
            }

            for slot_idx in range(num_fields + 1):
                slot_entries: List[Tuple[HashableByteSequence, int, int, int]] = []
                for seq, spans in msg_format.occurrences.items():
                    blank_start = 0 if slot_idx == 0 else spans[slot_idx - 1][1]
                    blank_end = len(seq.sequence) if slot_idx == num_fields else spans[slot_idx][0]
                    blank_len = max(0, blank_end - blank_start)
                    slot_entries.append((seq, blank_start, blank_end, blank_len))

                lengths = [entry[3] for entry in slot_entries]
                if lengths and max(lengths) > 0:
                    length_var = float(numpy.var(lengths))
                    min_len = min(lengths)
                    max_len = max(lengths)
                    avg_len = float(numpy.mean(lengths))
                    spans_map = {
                        seq: [(b_start, b_len)]
                        for seq, b_start, _b_end, b_len in slot_entries
                        if b_len > 0
                    }

                    if length_var >= threshold1:
                        blank_field = Field(
                            ftype="GAP",
                            values={},
                            min_length=min_len,
                            max_length=max_len,
                            avg_length=avg_len,
                            length_var=length_var,
                            spans=spans_map,
                        )
                    elif max_len >= threshold2:
                        blank_field = Field(
                            ftype="DF",
                            values={},
                            min_length=min_len,
                            max_length=max_len,
                            avg_length=avg_len,
                            length_var=length_var,
                            spans=spans_map,
                        )
                    else:
                        val_occ: Dict[bytes, Dict[HashableByteSequence, List[int]]] = defaultdict(
                            lambda: defaultdict(list)
                        )
                        for seq, b_start, b_end, _b_len in slot_entries:
                            blank_bytes = seq.sequence[b_start:b_end]
                            val_occ[blank_bytes][seq].append(b_start)
                        values_map: Dict[bytes, OccurrenceMap] = {
                            bv: (len(seq_map), dict(seq_map)) for bv, seq_map in val_occ.items()
                        }
                        ftype = "SF(v)" if len(values_map) == 1 else "DF(v)"
                        blank_field = Field(
                            ftype=ftype,
                            values=values_map,
                            min_length=min_len,
                            max_length=max_len,
                            avg_length=avg_len,
                            length_var=length_var,
                            spans=spans_map,
                        )

                    new_fields.append(blank_field)
                    for seq, b_start, b_end, _b_len in slot_entries:
                        new_occurrences[seq].append((b_start, b_end))

                if slot_idx < num_fields:
                    new_fields.append(msg_format.fields[slot_idx])
                    for seq, spans in msg_format.occurrences.items():
                        new_occurrences[seq].append(spans[slot_idx])

            enriched_formats.append(MessageFormat(fields=new_fields, occurrences=new_occurrences))
        return enriched_formats

    def field_definitions_to_segments(
        self,
        field_definitions: Sequence[Field],
    ) -> List[List[MessageSegment]]:
        """Convert inferred ``Field`` definitions into per-message ``MessageSegment`` lists."""
        logger = logging.getLogger(__name__)

        off_sets: Dict[HashableByteSequence, set] = defaultdict(set)
        field_lookup: Dict[Tuple[HashableByteSequence, int], Field] = {}
        for field_def in field_definitions:
            if field_def.values:
                for byte_val, occurrences in field_def.values.items():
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
                                field_def.ftype,
                            )
                        field_lookup[(msg, offset)] = field_def
            elif field_def.spans:
                for msg, span_list in field_def.spans.items():
                    for offset, length in span_list:
                        off_sets[msg].add(offset)
                        off_sets[msg].add(offset + length)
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

    def message_formats_to_segments(
        self,
        message_formats: Sequence[MessageFormat],
    ) -> List[List[MessageSegment]]:
        """
        Convert inferred ``MessageFormat`` definitions (from 2nd CSP or Algorithm 4)
        into per-message ``MessageSegment`` lists.

        When a message matches multiple formats, the most specific format (most
        non-``GAP`` fields, then most total fields) is used.
        """
        seg_list: List[List[MessageSegment]] = []
        for msg in self.messages:
            if not msg.data:
                seg_list.append([])
                continue

            msg_len = len(msg.data)
            matching_formats = [mf for mf in message_formats if msg in mf.occurrences]
            boundaries = {0, msg_len}
            if matching_formats:
                best_format = max(
                    matching_formats,
                    key=lambda mf: (
                        sum(1 for f in mf.fields if f.ftype != "GAP"),
                        len(mf.fields),
                    ),
                )
                for start, end in best_format.occurrences[msg]:
                    if 0 <= start <= msg_len:
                        boundaries.add(start)
                    if 0 <= end <= msg_len:
                        boundaries.add(end)

            boundary_list = sorted(boundaries)
            analyzer = MessageAnalyzer.find_existing_analysis(Value, MessageAnalyzer.U_BYTE, msg)
            seg_list.append(
                [
                    MessageSegment(analyzer, start, end - start)
                    for start, end in zip(boundary_list[:-1], boundary_list[1:])
                    if end > start
                ]
            )
        return seg_list
