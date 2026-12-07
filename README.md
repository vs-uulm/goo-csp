# Contiguous Sequential Pattern Algorithm

Re-implementation of the Contiguous Sequential Pattern Algorithm that is part of the protocol reverse engineering
approach proposed in

> Goo, Young-Hoon, Kyu-Seok Shim, Min-Seob Lee, and Myung-Sup Kim.
> "Protocol Specification Extraction Based on Contiguous Sequential Pattern Algorithm."
> IEEE Access 7 (2019): 36057–36074.
> https://doi.org/10.1109/ACCESS.2019.2905353.

Written by Stephan Kleber <stephan.kleber@rwu.de>

## Setup

Initialize submodules and sync the `uv` environment (Python >= 3.10):

```bash
git submodule update --init --recursive
uv sync
```

System prerequisites on Linux: `tshark` (for ground-truth protocol dissection).

## Usage

Run CSP format inference and Format Match Score (FMS) evaluation:

```bash
uv run scripts/csp_eval.py contrib/nemesys/data/maxdiff-fromOrig/ntp_SMIA-20111010_maxdiff-100.pcap
```

Iterate `min_support` across `0.3..0.9`:

```bash
uv run scripts/csp_eval.py -s contrib/nemesys/data/maxdiff-fromOrig/ntp_SMIA-20111010_maxdiff-100.pcap
```

Run CSP segmentation followed by Field Type Recognition (FTR) clustering and optional plots:

```bash
uv run scripts/csp_eval.py -f -p contrib/nemesys/data/maxdiff-fromOrig/ntp_SMIA-20111010_maxdiff-100.pcap
```

By default, 1st-level and recursive CSP (Algorithm 3) use `BIDEracker`. To run Goo et al.'s original Algorithm 1 miner (`-g` / `--by-goo`) and/or 2nd-level CSP + Algorithm 4 additional field extraction (`-a` / `--additional-fields`):

```bash
uv run scripts/csp_eval.py -g -a contrib/nemesys/data/maxdiff-fromOrig/ntp_SMIA-20111010_maxdiff-100.pcap
```

Use `-o <dir>` to direct report output to a custom directory instead of `reports/<trace>`.

## Batch Evaluation & Dashboard

See [batch/README.md](batch/README.md) for batch FMS and FTR evaluation scripts (`batch/eval-csp-fms.sh`, `batch/eval-csp-ftr.sh`), configurations (`batch/configs/*.env`), and the interactive HTML report overview (`batch/report-overview.py`).

## Testing

```bash
uv run pytest
```

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
