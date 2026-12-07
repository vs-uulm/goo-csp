"""
End-to-end integration tests for goo-csp scripts, batch runners, report consolidation,
and HTML overview generation. All generated artifacts are isolated in ``tmp_path``.
"""
from __future__ import annotations

import csv
import json
import os
import subprocess
from pathlib import Path
from typing import Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
TRACE_DNS_2 = str(
    REPO_ROOT / "contrib" / "nemesys" / "data" / "deduped-orig" / "dns_ictf2010_deduped-2.pcap"
)
TRACE_NTP_100 = str(
    REPO_ROOT / "contrib" / "nemesys" / "data" / "maxdiff-fromOrig" / "ntp_SMIA-20111010_maxdiff-100.pcap"
)


def run_script(
    script_name: str,
    args: Sequence[str],
    input_text: Optional[str] = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    """Run a python script from ``scripts/`` using ``uv run`` in the repo root."""
    script_path = str(REPO_ROOT / "scripts" / script_name)
    env = os.environ.copy()
    env["PYTHONPATH"] = (
        f"{REPO_ROOT / 'src'}:{REPO_ROOT / 'contrib' / 'nemesys' / 'src'}:{env.get('PYTHONPATH', '')}"
    )

    cmd = ["uv", "run", script_path, *args]
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


class TestCspEvalE2E:
    """End-to-end tests for ``scripts/csp_eval.py``."""

    def test_csp_eval_default_trace(self, tmp_path):
        """Test default FMS execution on a lightweight trace with output isolated to tmp_path."""
        res = run_script("csp_eval.py", [TRACE_DNS_2, "-o", str(tmp_path)])
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Overall format matching score statistics:" in res.stdout

        report_dirs = list(tmp_path.glob("csp-messageformat_s0.6_*"))
        assert len(report_dirs) == 1
        assert (report_dirs[0] / "ScoreStatistics.csv").is_file()
        assert (report_dirs[0] / "FormatMatchMetrics.csv").is_file()
        assert (report_dirs[0] / "Symbols.csv").is_file()
        assert (tmp_path / "run-metadata.md").is_file()

    def test_csp_eval_iterate_min_support(self, tmp_path):
        """Test ``-s`` / ``--iterate-min-support`` produces a report for each support 0.3..0.9."""
        res = run_script("csp_eval.py", [TRACE_DNS_2, "-s", "-o", str(tmp_path)])
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Overall format matching score statistics:" in res.stdout

        report_dirs = list(tmp_path.glob("csp-messageformat_s*"))
        assert len(report_dirs) == 7

    def test_csp_eval_field_type_recognition(self, tmp_path):
        """Test ``-f`` FTR mode generates structured segment clustering CSVs and TikZ outputs."""
        res = run_script("csp_eval.py", [TRACE_NTP_100, "-f", "-o", str(tmp_path)])
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

        fms_dirs = list(tmp_path.glob("csp-messageformat_s0.6_*"))
        ftr_dirs = list(tmp_path.glob("csp-messageformat-ftr_s0.6_*"))
        assert len(fms_dirs) == 1
        assert len(ftr_dirs) == 1
        assert (fms_dirs[0] / "example-inference-minmeanmax.tikz").is_file()

        cluster_csv = ftr_dirs[0] / "segment-cluster-statistics.csv"
        combined_csv = ftr_dirs[0] / "segment-combined-cluster-statistics.csv"
        assert cluster_csv.is_file()
        assert combined_csv.is_file()
        assert (ftr_dirs[0] / "example-messages-fieldtypes.tikz").is_file()
        assert list(ftr_dirs[0].glob("semanticTypeHypotheses-*.csv"))
        assert list(ftr_dirs[0].glob("segmentclusters-*.csv"))

        # Verify structured nemere metadata columns
        with open(cluster_csv, newline="", encoding="utf-8") as handle:
            header = next(csv.reader(handle))
        assert header[:4] == ["tokenrefine", "clustering", "postProcess", "trace"]
        assert "$d_max$" in header

    def test_csp_eval_interactive_mode(self, tmp_path):
        """Test interactive mode (``-i``) completes cleanly when given exit on stdin."""
        res = run_script(
            "csp_eval.py",
            [TRACE_DNS_2, "-i", "-o", str(tmp_path)],
            input_text="exit\n",
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Loaded PCAP in:" in res.stdout

    def test_csp_eval_invalid_file(self):
        """Test error exit on missing PCAP file."""
        res = run_script("csp_eval.py", ["nonexistent_path.pcap"])
        assert res.returncode != 0
        assert "File not found" in res.stderr or "File not found" in res.stdout

    def test_csp_eval_invalid_min_support(self):
        """Test error exit on out-of-range --min-support."""
        res = run_script("csp_eval.py", [TRACE_DNS_2, "--min-support", "1.5"])
        assert res.returncode != 0
        assert "Invalid --min-support" in res.stderr


class TestCspBatchScriptsE2E:
    """End-to-end tests for batch scripts, report combining, and HTML overview generation."""

    def test_eval_csp_fms_dry_run(self):
        """Test ``batch/eval-csp-fms.sh --dry-run``."""
        batch_script = REPO_ROOT / "batch" / "eval-csp-fms.sh"
        res = subprocess.run(
            ["bash", str(batch_script), "--dry-run", "-c", "batch/configs/test-ntp-single.env"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Planned Execution Matrix:" in res.stdout
        assert "Dry run complete" in res.stdout

    def test_eval_csp_fms_dry_run_iterate_precedence(self, tmp_path):
        """Test ``eval-csp-fms.sh`` banner matches ``-s`` precedence when both support vars are set."""
        cfg = tmp_path / "both-support.env"
        cfg.write_text(
            'DESCRIPTION="Test iterate precedence"\n'
            "ITERATE_MIN_SUPPORT=1\n"
            "MIN_SUPPORT=0.5\n"
            f"input=( {TRACE_NTP_100} )\n",
            encoding="utf-8",
        )
        batch_script = REPO_ROOT / "batch" / "eval-csp-fms.sh"
        res = subprocess.run(
            ["bash", str(batch_script), "--dry-run", "-c", str(cfg)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Iterate Min Support: yes (0.3..0.9)" in res.stdout
        assert "Min Support        :" not in res.stdout
        assert " -s " in res.stdout
        assert "--min-support" not in res.stdout

    def test_eval_csp_ftr_dry_run(self):
        """Test ``batch/eval-csp-ftr.sh --dry-run``."""
        batch_script = REPO_ROOT / "batch" / "eval-csp-ftr.sh"
        res = subprocess.run(
            ["bash", str(batch_script), "--dry-run", "-c", "batch/configs/test-ntp-single.env"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Planned Execution Matrix:" in res.stdout
        assert "Dry run complete" in res.stdout

    def test_report_combining_and_html_overview(self, tmp_path):
        """Test combine-reports.py (nemesys-fms & nemeftr) and batch/report-overview.py."""
        batch_dir = tmp_path / "csp-206-ftr-abc1234"
        trace_dir = batch_dir / "dns_ictf2010_deduped-2"

        res = run_script("csp_eval.py", [TRACE_DNS_2, "-f", "-o", str(trace_dir)])
        assert res.returncode == 0, f"CSP STDERR:\n{res.stderr}"

        combine_script = str(REPO_ROOT / "contrib" / "nemesys" / "batch" / "combine-reports.py")
        comb_fms = subprocess.run(
            ["uv", "run", "python", combine_script, "nemesys-fms", "--force", str(batch_dir)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert comb_fms.returncode == 0, f"COMB FMS STDERR:\n{comb_fms.stderr}"
        assert (batch_dir / "ScoreStatistics-combined.xls").is_file()

        comb_ftr = subprocess.run(
            ["uv", "run", "python", combine_script, "nemeftr", "--force", str(batch_dir)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert comb_ftr.returncode == 0, f"COMB FTR STDERR:\n{comb_ftr.stderr}"
        assert (batch_dir / "scoreTable.csv").is_file()
        assert (batch_dir / "segment-cluster-statistics-combined.csv").is_file()
        assert (batch_dir / "segment-combined-cluster-statistics-combined.csv").is_file()

        index_html = tmp_path / "index.html"
        json_out = tmp_path / "overview.json"
        overview = subprocess.run(
            [
                "uv",
                "run",
                "python",
                str(REPO_ROOT / "batch" / "report-overview.py"),
                "-r",
                str(tmp_path),
                "-o",
                str(index_html),
                "--json-out",
                str(json_out),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert overview.returncode == 0, f"OVERVIEW STDERR:\n{overview.stderr}"
        assert index_html.is_file()
        html_text = index_html.read_text(encoding="utf-8")
        assert "CSP Evaluation Reports Overview" in html_text
        assert "csp-206-ftr-abc1234" in html_text

        data = json.loads(json_out.read_text(encoding="utf-8"))
        assert data["summary"]["batchCount"] == 1
        assert data["summary"]["runCount"] == 1
        assert data["summary"]["fieldTypeRunCount"] == 1
