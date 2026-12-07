---
name: goo-csp-conventions
description: >-
  Enforce goo-csp coding style, module/identifier naming conventions,
  nemere API usage, and report/CLI contracts aligned with contrib/nemesys.
  Use this skill whenever creating, renaming, refactoring, or reviewing
  Python modules, CLI scripts, or batch scripts in this repository.
---

# Naming Conventions, Architecture & Contracts

Aligned with `contrib/nemesys/.aiassistant/rules/naming-conventions.md` and `architecture-and-pipelines.md`.

## 1. Directories & Filenames

- **Package (`src/csp/`)**: Lowercase `snake_case` package directory.
- **Library modules (`src/csp/*.py`)**: Use **`lowerCamelCase`** for multi-word module filenames (intentional project convention matching `nemere`) and lowercase for single-word modules (`inference.py`).
- **Scripts (`scripts/*.py`)**: Lowercase `snake_case`, e.g., `csp_eval.py`. Avoid naming a script `scripts/csp.py` because Python prepends `scripts/` to `sys.path`, which shadows the `csp` package.
- **Tests (`tests/test_*.py`)**: Lowercase `snake_case` prefixed with `test_`.

## 2. Python Identifiers (PEP 8)

- **Classes & Exceptions**: `PascalCase` (`CSP`, `Field`, `HashableTruncatedByteSequence`).
- **Functions, Methods, Properties, Parameters, and Public Attributes**: Strict PEP 8 `snake_case` across `src/csp/`, `scripts/`, and `tests/` (e.g., `by_bide_tracker`, `recursive_csp_by_bide_tracker`, `field_definitions_to_segments`, `remove_sequences`, `truncate_sequences`).
- **Private / Internal Helpers & Attributes**: Leading underscore(s) + `snake_case`.
- **No numeric shorthands**: Spell out words such as `to` and `for` instead of `2` or `4` (e.g., `field_definitions_to_segments`).
- **Constants**: `UPPER_SNAKE_CASE` (e.g., `ANALYSIS_TITLE`, `DEFAULT_MIN_SUPPORT`, `ITERATE_MIN_SUPPORTS`, `DEFAULT_FTR_SENSITIVITY`).
- **Tests**: Name test functions and methods `test_<behavior>()` in `snake_case`.

## 3. Architecture & `nemere` API Invariants

- **`nemere` API usage**:
  - Use `nemere`'s current snake_case APIs (`SpecimenLoader.message_pool`, `MessageAnalyzer.find_existing_analysis`, `BIDEracker.most_frequent`, `BaseDissectorMatcher.segment_list_fms`, `StartupFilecheck.report_with_timestamp`, `StartupFilecheck.write_report_metadata`, `TitleBuilderSens`, `SegmentClusterCauldron.clusters_of_unique_segments`, `SegmentClusterCauldron.export_as_templates`, `write_report`, `write_field_types_tikz`, `write_semantic_type_hypotheses`, `nemere.core.cli` helpers).
  - Never import `netzob` directly; use `nemere.core.message.AbstractMessage` and `nemere.core.pcapImporter.TOP_LAYER`.
  - Use `uv run python contrib/nemesys/batch/combine-reports.py nemesys-fms|nemeftr <report_dir>` for report consolidation so `uv` uses the root `.venv`.
- **CLI structure**:
  - Scripts in `scripts/` should expose `build_parser() -> argparse.ArgumentParser` and `main(argv: Optional[Sequence[str]] = None) -> int`, use `from __future__ import annotations`, and reuse `nemere.core.cli` argument helpers.
  - Accept `-o`/`--output-dir` (defaulting to `nemere.core.reportFolder`) so callers and tests never implicitly write into `reports/`.
  - Keep FMS reports (`ScoreStatistics.csv`) and FTR reports (`segment-cluster-statistics.csv`) in separate timestamped run subdirectories so `contrib/nemesys/batch/report-overview.py` discovers both run types.

## 4. Refactoring & Data Contracts

- **No legacy aliases or deprecation wrappers**: When renaming symbols or modules, update all call sites directly instead of keeping compatibility aliases.
- **Preserve external data contracts**: Keep standard `nemere` FMS (`ScoreStatistics.csv`, `FormatMatchMetrics.csv`, `Symbols.csv`) and FTR (`segment-cluster-statistics.csv`, `segment-combined-cluster-statistics.csv`, `segmentclusters-*.csv`) schemas compatible with `contrib/nemesys/batch/combine-reports.py` and `batch/report-overview.py`.
- **Structured run metadata**: Pass structured metadata dictionaries (`TitleBuilderSens(...).dict`) rather than opaque strings to `nemere` `ClusteringReport` subclasses (`IndividualClusterReport`, `CombinatorialClustersReport`).
- **Decouple computation from disk I/O**: Keep `CSP` inference functions in `src/csp/` free of filesystem side effects; pass explicit output directories to report writers.
