---
name: goo-csp-environment
description: >-
  Set up and verify the goo-csp uv environment (.venv with editable nemere
  from contrib/nemesys), run pytest and evaluation scripts, and follow
  repository git hygiene rules. Use this skill whenever running pytest,
  running evaluation scripts, modifying dependencies, or working with git
  history/branches in this repository.
---

# goo-csp Environment & Git Hygiene Runbook

This repository uses a single `uv`-managed environment (`.venv`, Python >= 3.10) declared in `pyproject.toml`, installing `goo-csp` and `nemere` (editable from `contrib/nemesys`).

## Setup Procedure

1. Ensure the `contrib/nemesys` submodule is initialized:
   ```bash
   git submodule update --init --recursive
   ```
2. Sync the virtual environment:
   ```bash
   uv sync
   ```

System prerequisites on Linux: `tshark` (for `MessageComparator` ground-truth dissection).

## Validation Steps

1. Run the full test suite (unit tests, doctests, and E2E script/batch tests):
   ```bash
   uv run pytest
   ```
2. Optional quick CLI smoke test (output isolated to a temporary directory):
   ```bash
   uv run scripts/csp_eval.py contrib/nemesys/data/deduped-orig/dns_ictf2010_deduped-2.pcap -f -o /tmp/goo-csp-smoke
   ```

## Git Hygiene & Cross-Platform Practices

Adopted from `contrib/nemesys/.aiassistant/rules/git-and-environment.md`:

- **Atomic, verified commits**: Commit one logical fix or refactor layer per commit, ensuring `uv run pytest` passes before each commit.
- **Clean working tree**: Never commit generated artifacts from `reports/`, `cache/`, `.pytest_cache/`, `__pycache__/`, `*.egg-info/`, or ad-hoc scratch scripts. Verify `git status -s` is clean after committing.
- **History safety**: Do not push, force-push, rebase, or amend published commits unless the user explicitly asks.
- **Line endings**: Keep LF (`\n`) line endings in Python/shell files; when editing files with existing CRLF (such as `.idea/*.xml`), preserve their existing EOL style to avoid noisy diffs.
- **Case-only renames on case-insensitive filesystems**: Use a two-step `git mv` via a temporary filename if renaming files by case only.
