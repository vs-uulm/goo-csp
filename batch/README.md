# Batches

Definition of the batch evaluation run configurations for Contiguous Sequential Pattern (CSP) Format Match Score (FMS) and Field Type Recognition (FTR) evaluation.

## Usage

Run the batch evaluation scripts from the project root directory:

### Format Match Score (FMS) Evaluation
```bash
# Run with default configuration (batch/configs/default.env)
batch/eval-csp-fms.sh

# Or specify a specific experiment configuration:
batch/eval-csp-fms.sh batch/configs/woot2018-maxdiff100.env
batch/eval-csp-fms.sh batch/configs/woot2018-maxdiff1000.env
batch/eval-csp-fms.sh batch/configs/woot2018-maxdiff-all.env
batch/eval-csp-fms.sh batch/configs/woot2018-maxdiff-all-goo.env
batch/eval-csp-fms.sh batch/configs/set2025-maxdiff100.env
batch/eval-csp-fms.sh batch/configs/test-ntp-single.env

# Preview execution matrix without executing (dry-run):
batch/eval-csp-fms.sh -n batch/configs/woot2018-maxdiff100.env

# Set concurrency limit explicitly:
batch/eval-csp-fms.sh -j 8 batch/configs/woot2018-maxdiff100.env
```

### Field Type Recognition (FTR) Evaluation
```bash
# Run with default configuration (batch/configs/default.env)
batch/eval-csp-ftr.sh

# Or specify a specific experiment configuration:
batch/eval-csp-ftr.sh batch/configs/woot2018-maxdiff100.env
batch/eval-csp-ftr.sh batch/configs/woot2018-maxdiff-all-goo.env
batch/eval-csp-ftr.sh batch/configs/test-ntp-single.env

# Preview execution matrix without executing (dry-run):
batch/eval-csp-ftr.sh -n batch/configs/woot2018-maxdiff100.env
```

## CLI Options

- `-n`, `--dry-run`: Preview planned execution matrix, detected protocol layers, and target log paths without running jobs.
- `-j <N>`, `--jobs <N>`: Set maximum concurrent background jobs (defaults to `nproc` or 4).
- `-c <FILE>`, `--config <FILE>`: Path to `.env` configuration file.
- `-h`, `--help`: Display usage information and list available `.env` profiles.

## Configuration Variables (`.env`)

Configuration files in `batch/configs/` are sourced by the batch runners and support:

- `input=( ... )` (required): Array of input PCAP/PCAPNG trace paths.
- `DESCRIPTION="..."`: Human-readable experiment description printed in banners and `--help`.
- `BY_GOO=1`: Pass `--by-goo` to `scripts/csp_eval.py` (Goo et al. Algorithm 1 miner instead of `BIDEracker`).
- `ADDITIONAL_FIELDS=1`: Pass `--additional-fields` to `scripts/csp_eval.py` (2nd-level CSP + Algorithm 4 additional field extraction).
- `GAP_VAR_THRESHOLD=<float>`: Pass `--gap-var-threshold` (Algorithm 4 `Threshold_1`, default `5000`).
- `DF_MAX_LEN_THRESHOLD=<int>`: Pass `--df-max-len-threshold` (Algorithm 4 `Threshold_2`, default `25`).
- `MIN_SUPPORT=<float>`: Pass `--min-support` (default `0.6`).
- `ITERATE_MIN_SUPPORT=1` (FMS only): Pass `-s` to iterate `min_support` across `0.3..0.9` (takes precedence over `MIN_SUPPORT`).
- `SENSITIVITY=<float>` (FTR only): Pass `--sensitivity` for DBSCAN clustering.
- `WITH_PLOTS=1` (FTR only): Pass `-p` to generate FTR distance topology plots.

## Available Configurations (`batch/configs/`)

- [`default.env`](configs/default.env): Baseline evaluation run on WOOT maxdiff-100 traces.
- [`woot2018-maxdiff100.env`](configs/woot2018-maxdiff100.env): WOOT 2018 evaluation on maxdiff-100 traces.
- [`woot2018-maxdiff1000.env`](configs/woot2018-maxdiff1000.env): WOOT 2018 evaluation on maxdiff-1000 traces.
- [`woot2018-maxdiff-all.env`](configs/woot2018-maxdiff-all.env): WOOT 2018 evaluation on all maxdiff traces (`*-100` and `*-1000`).
- [`woot2018-maxdiff-all-goo.env`](configs/woot2018-maxdiff-all-goo.env): WOOT 2018 evaluation on all maxdiff traces using the closest Goo et al. (2019) configuration (`--by-goo`, `--additional-fields`, `Threshold_1=5000`, `Threshold_2=25`, `Min_Supp=0.6`).
- [`set2025-maxdiff100.env`](configs/set2025-maxdiff100.env): 2025 dataset evaluation on `-100` traces (`.pcap` and `.pcapng`).
- [`set2025-maxdiff1000.env`](configs/set2025-maxdiff1000.env): 2025 dataset evaluation on `-1000` traces.
- [`test-ntp-single.env`](configs/test-ntp-single.env): Fast single-trace test configuration.

## Provenance, Consolidation & Interactive Overview (`reports/index.html`)

- **Reproducibility**: When batch scripts execute, they copy the active `.env` file into the generated report folder as `experiment.env` and record provenance in `run-metadata.md`.
- **Differentiated Logs**: Each trace logs to a dedicated file named `${trace}.log` inside the report folder, starting with an execution metadata header.
- **Per-Trace Directory Layout**: Matching `contrib/nemesys`, batch runs write into `reports/<batch>/<trace>/<run>/` and automatically run `contrib/nemesys/batch/combine-reports.py` (`ScoreStatistics-combined.xls` for FMS; `scoreTable.csv` and combined segment cluster CSVs for FTR).
- **Interactive HTML Dashboard**: Batch runs automatically refresh `reports/index.html` via [`batch/report-overview.py`](report-overview.py) (which delegates to `contrib/nemesys/batch/report-overview.py`). You can also regenerate or serve it manually:
  ```bash
  uv run python batch/report-overview.py
  uv run python batch/report-overview.py --serve --open
  ```
