#!/usr/bin/env python3
"""
Contiguous Sequential Pattern (CSP) protocol format inference and evaluation CLI.

Implements the Contiguous Sequential Pattern (CSP) algorithm up to 2nd-level CSP
for reverse engineering field and message formats, evaluates Format Match Score (FMS)
against tshark ground-truth dissectors, and optionally performs Field Type Recognition
(FTR) clustering on the resulting CSP segments.
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from itertools import chain
from os.path import isfile
from time import time
from typing import Dict, List, Optional, Sequence, Tuple

import matplotlib.pyplot as plt
import numpy

from nemere.core.cli import (
    add_debug_argument,
    add_interactive_argument,
    add_layer_argument,
    add_output_dir_argument,
    add_pcap_argument,
    add_plots_argument,
)
from nemere.core.evaluationHelpers import StartupFilecheck, TitleBuilderSens
from nemere.core.loader import SpecimenLoader
from nemere.core.message import AbstractMessage
from nemere.core.pcapImporter import TOP_LAYER
from nemere.core.reportWriter import (
    CombinatorialClustersReport,
    IndividualClusterReport,
    SegmentClusterGroundtruthReport,
    write_field_types_tikz,
    write_report,
    write_semantic_type_hypotheses,
)
from nemere.inference.segments import MessageSegment
from nemere.inference.templates import (
    ClusterAutoconfException,
    DBSCANadjepsClusterer,
    DelegatingDC,
    MemmapDC,
    OPTICSsegmentClusterer,
)
from nemere.validation.clusterInspector import SegmentClusterCauldron
from nemere.validation.dissectorMatcher import (
    BaseDissectorMatcher,
    FormatMatchScore,
    MessageComparator,
    MessageScoreStatistics,
)
from nemere.validation.parsedMessage import ParsedMessage
from nemere.visualization.distancesPlotter import SegmentTopology

from csp.inference import CSP

ANALYSIS_TITLE = "csp-messageformat"
DEFAULT_MIN_SUPPORT = 0.6
ITERATE_MIN_SUPPORTS: Tuple[float, ...] = tuple(a / 10 for a in range(3, 10))
DEFAULT_FTR_SENSITIVITY = 24.0


def resolve_min_supports(
    iterate_min_support: bool,
    min_support: Optional[float] = None,
) -> Tuple[float, ...]:
    """Resolve the sequence of ``min_support`` values to evaluate."""
    # Iterate values for min_support and calculate the FMS for each to find an optimum.
    if iterate_min_support:
        return ITERATE_MIN_SUPPORTS
    if min_support is not None:
        return (float(min_support),)
    return (DEFAULT_MIN_SUPPORT,)


def run_csp_fms(
    messages: Sequence[AbstractMessage],
    comparator: MessageComparator,
    filechecker: StartupFilecheck,
    min_supports: Sequence[float],
) -> Tuple[
    Dict[Tuple[float, AbstractMessage], FormatMatchScore],
    Dict[float, List[List[MessageSegment]]],
    Dict[float, float],
]:
    """
    Run CSP segmentation and FMS evaluation for each support threshold in ``min_supports``.

    Writes one timestamped ``nemere``-standard FMS report folder per support threshold under
    ``filechecker.report_full_path``.
    """
    format_match_metrics: Dict[Tuple[float, AbstractMessage], FormatMatchScore] = {}
    segmented_by_support: Dict[float, List[List[MessageSegment]]] = {}
    runtimes: Dict[float, float] = {}

    for min_support in min_supports:
        print(f"Perform CSP with min support {min_support:g}")
        inference_start = time()

        co_se_pa = CSP(messages, min_support=min_support)
        field_definitions = co_se_pa.recursive_csp_by_bide_tracker()
        segmented_messages = co_se_pa.field_definitions_to_segments(field_definitions)

        inference_duration = time() - inference_start
        print("Contiguous Sequential Pattern inference complete.")

        print("Calculate FMS...")
        message_to_quality = BaseDissectorMatcher.segment_list_fms(comparator, segmented_messages)
        for msg, fms in message_to_quality.items():
            format_match_metrics[(min_support, msg)] = fms

        segmented_by_support[min_support] = segmented_messages
        runtimes[min_support] = inference_duration

        inference_title = f"{ANALYSIS_TITLE}_s{min_support:g}"
        fms_dir = filechecker.report_with_timestamp(inference_title)
        write_report(
            message_to_quality,
            inference_duration,
            comparator,
            inference_title,
            folder=fms_dir,
        )

    return format_match_metrics, segmented_by_support, runtimes


def select_best_support_for_ftr(
    min_supports: Sequence[float],
    format_match_metrics: Dict[Tuple[float, AbstractMessage], FormatMatchScore],
) -> float:
    """Select the ``min_support`` with the highest mean FMS (or the last support if unscored)."""
    if len(min_supports) == 1:
        return min_supports[0]

    best_support = min_supports[-1]
    best_mean = -float("inf")
    for support in min_supports:
        scores = [
            fms.score
            for (sup, _msg), fms in format_match_metrics.items()
            if sup == support and fms.score is not None
        ]
        if scores:
            mean_score = float(numpy.mean(scores))
            if mean_score > best_mean:
                best_mean = mean_score
                best_support = support
    return best_support


def run_field_type_recognition(
    specimens: SpecimenLoader,
    comparator: MessageComparator,
    segmented_messages: List[List[MessageSegment]],
    filechecker: StartupFilecheck,
    min_support: float,
    sensitivity: float = DEFAULT_FTR_SENSITIVITY,
    with_plots: bool = False,
) -> str:
    """
    Cluster CSP-inferred segments for Field Type Recognition (FTR) and write standard
    ``nemere`` FTR evaluation reports into a dedicated timestamped subfolder.
    """
    ftr_title = f"{ANALYSIS_TITLE}-ftr_s{min_support:g}"
    ftr_dir = filechecker.report_with_timestamp(ftr_title)

    chained_segments = list(chain.from_iterable(segmented_messages))
    if len(chained_segments) ** 2 > MemmapDC.max_mem_matrix:
        dc = MemmapDC(chained_segments)
    else:
        dc = DelegatingDC(chained_segments)

    try:
        clusterer = DBSCANadjepsClusterer(dc, chained_segments, S=sensitivity)
    except ClusterAutoconfException as exc:
        print(
            "Initial clustering of CSP segments failed using DBSCAN."
            f" Original exception:\n  {exc}\nFalling back to OPTICS clusterer."
        )
        min_samples = max(2, round(math.sqrt(max(len(chained_segments), 1))))
        clusterer = OPTICSsegmentClusterer(dc, chained_segments, min_samples=min_samples)

    cauldron = SegmentClusterCauldron(clusterer, ANALYSIS_TITLE)
    cauldron.clusters_of_unique_segments()
    f_type_templates = cauldron.export_as_templates()
    inference_params = TitleBuilderSens(
        f"{ANALYSIS_TITLE}-s{min_support:g}", None, None, clusterer
    )

    ft_clusters = {ftc.fieldtype: ftc.base_segments for ftc in f_type_templates}
    # ft_clusters values contain mixed lists of MessageSegment and Template instances
    ft_clusters["Noise"] = cauldron.noise

    # Report: write cluster elements to CSV
    elements_report = SegmentClusterGroundtruthReport(
        comparator, dc.segments, filechecker, reportPath=ftr_dir
    )
    elements_report.write(ft_clusters)

    # Report: overall clustering quality statistics (structured metadata dict)
    combin_report = CombinatorialClustersReport(
        elements_report.groundtruth, filechecker, reportPath=ftr_dir
    )
    combin_report.write(ft_clusters, inference_params.dict)

    # Report: field-type-wise cluster quality statistics
    indiv_report = IndividualClusterReport(
        elements_report.groundtruth, filechecker, reportPath=ftr_dir
    )
    # Add column $d_max$ to report
    clu_dists = {
        lab: clusterer.distance_calculator.distances_subset(clu)
        for lab, clu in ft_clusters.items()
    }
    clu_dists_max = {
        lab: float(clu.max()) if clu.size > 0 else 0.0 for lab, clu in clu_dists.items()
    }
    indiv_report.add_column(clu_dists_max, "$d_max$")
    indiv_report.write(ft_clusters, inference_params.dict)
    cluster_stats = indiv_report.precision_recall_list

    if with_plots:
        # Distance topology plot
        topoplot = SegmentTopology(cluster_stats, f_type_templates, cauldron.noise, dc)
        topoplot.write_figure(
            specimens, inference_params, elements_report, filechecker, output_dir=ftr_dir
        )

    write_field_types_tikz(
        comparator, segmented_messages, f_type_templates, filechecker, output_dir=ftr_dir
    )
    write_semantic_type_hypotheses(cauldron, filechecker, output_dir=ftr_dir)
    return ftr_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Re-implementation of the Contiguous Sequential Pattern (CSP) algorithm."
    )
    add_pcap_argument(parser)
    add_interactive_argument(
        parser,
        help_text="Open IPython prompt after finishing the analysis.",
    )
    add_layer_argument(
        parser,
        default=TOP_LAYER,
        help_text=(
            "Protocol layer to consider. Default is the upmost layer of the trace "
            "(typically the payload of a transport protocol)."
        ),
    )
    parser.add_argument(
        "-s",
        "--iterate-min-support",
        action="store_true",
        help="Iterate min support values from 0.3 to 0.9.",
    )
    parser.add_argument(
        "--min-support",
        type=float,
        default=None,
        help=f"Single min support threshold in (0, 1] (default: {DEFAULT_MIN_SUPPORT}). "
        "Ignored when --iterate-min-support is set.",
    )
    parser.add_argument(
        "-f",
        "--field-type-recognition",
        action="store_true",
        help="Perform Field Type Recognition (FTR) clustering on the CSP-inferred segments.",
    )
    parser.add_argument(
        "--sensitivity",
        type=float,
        default=DEFAULT_FTR_SENSITIVITY,
        help=f"DBSCANadjepsClusterer sensitivity S for FTR (default: {DEFAULT_FTR_SENSITIVITY}).",
    )
    add_plots_argument(
        parser,
        help_text="Generate plots of true field types and their distances (requires -f).",
    )
    add_output_dir_argument(
        parser,
        help_text="Optional output directory for reports (default: reports/<trace>).",
    )
    add_debug_argument(parser)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not isfile(args.pcapfilename):
        print(f"File not found: {args.pcapfilename}", file=sys.stderr)
        return 1

    if args.min_support is not None and not (0.0 < args.min_support <= 1.0):
        print(
            f"Invalid --min-support value {args.min_support}: must be in (0, 1].",
            file=sys.stderr,
        )
        return 1

    if args.output_dir is not None:
        os.makedirs(args.output_dir, exist_ok=True)
    filechecker = StartupFilecheck(args.pcapfilename, reportFullPath=args.output_dir)

    specimens = SpecimenLoader(args.pcapfilename, layer=args.layer)
    messages = list(specimens.message_pool.keys())
    comparator = MessageComparator(
        specimens,
        layer=args.layer,
        failOnUndissectable=False,
        debug=args.debug,
    )
    print("Dissection complete.")

    min_supports = resolve_min_supports(args.iterate_min_support, args.min_support)
    format_match_metrics, segmented_by_support, runtimes = run_csp_fms(
        messages, comparator, filechecker, min_supports
    )
    MessageScoreStatistics.print_min_max(format_match_metrics)

    segmented_messages: List[List[MessageSegment]] = []
    if args.field_type_recognition:
        selected_support = select_best_support_for_ftr(min_supports, format_match_metrics)
        segmented_messages = segmented_by_support[selected_support]
        print(f"Perform FTR on CSP segments (min support {selected_support:g})...")
        run_field_type_recognition(
            specimens,
            comparator,
            segmented_messages,
            filechecker,
            min_support=selected_support,
            sensitivity=args.sensitivity,
            with_plots=args.with_plots,
        )

    total_runtime = sum(runtimes.values()) if runtimes else None
    filechecker.write_report_metadata(None, scriptRuntime=total_runtime)

    ParsedMessage.closetshark()
    if not args.interactive:
        plt.close("all")

    if args.interactive:
        import IPython

        print(
            "Loaded PCAP in: specimens, comparator, messages, format_match_metrics, segmented_by_support"
        )
        IPython.embed()
        plt.close("all")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
