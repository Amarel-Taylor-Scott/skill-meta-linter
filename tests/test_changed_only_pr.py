"""Tests for deterministic --changed-only git diff linter mode and PR baseline filter."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from skill_meta_linter import (
    GitDiffError,
    collect_changed_paths,
    filter_findings_to_changed_paths,
    filter_pr_baseline,
)
from skill_meta_linter.cli import main


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.org")
    _git(repo, "config", "user.name", "Test Bot")


def test_changed_only_git_diff_and_pr_baseline_filter(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "sample_repo"
    _init_repo(repo)

    # Commit 1: legacy file with an existing SML-BYP-001 finding
    bypass_tok = "sml" + ":ignore"
    (repo / "legacy.md").write_text(f"# Legacy\n\n{bypass_tok}\n", encoding="utf-8")
    (repo / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial legacy commit")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 2 (PR branch change): add a clean doc and a new doc with a new finding
    (repo / "clean_pr.md").write_text("# Clean PR Doc\n\nAll links verified.\n", encoding="utf-8")
    (repo / "pr_notes.md").write_text(f"# PR Notes\n\n{bypass_tok}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "pr additions")

    diff_meta = collect_changed_paths(repo, base_ref=base_sha)
    assert diff_meta["changed_paths"] == ["clean_pr.md", "pr_notes.md"]
    assert diff_meta["changed_count"] == 2

    # Full lint sees both legacy.md and pr_notes.md findings (2 total)
    rc_full = main(["lint", "--target", str(repo), "--format", "json"])
    assert rc_full == 1
    full_report = json.loads(capsys.readouterr().out)
    assert full_report["summary"]["total_findings"] == 2

    # --changed-only --base-ref <base_sha> reports ONLY pr_notes.md (skips legacy.md)
    rc_changed = main([
        "lint",
        "--target",
        str(repo),
        "--changed-only",
        "--base-ref",
        base_sha,
        "--format",
        "json",
    ])
    assert rc_changed == 1
    changed_report = json.loads(capsys.readouterr().out)
    assert changed_report["summary"]["total_findings"] == 1
    assert changed_report["findings"][0]["path"] == "pr_notes.md"
    assert changed_report["changed_only"]["skipped_unchanged_count"] == 1
    assert changed_report["changed_only"]["changed_file_count"] == 2

    # Write baseline from full repo, then combine --changed-only + --baseline-json -> 0 active findings, exit 0
    baseline_path = tmp_path / "pr_baseline.json"
    main(["lint", "--target", str(repo), "--write-baseline", str(baseline_path), "--format", "json"])
    capsys.readouterr()

    rc_pr_pass = main([
        "lint",
        "--target",
        str(repo),
        "--changed-only",
        "--base-ref",
        base_sha,
        "--baseline-json",
        str(baseline_path),
        "--format",
        "text",
    ])
    assert rc_pr_pass == 0
    txt = capsys.readouterr().out
    assert "Changed-only: 2 files" in txt
    assert "Baseline: 1 suppressed, 0 active" in txt
    assert "PASS: No findings." in txt

    # Adding an untracked working-tree file with a new finding fails closed unless --no-untracked is set
    (repo / "untracked_bad.md").write_text(f"# Untracked\n\n{bypass_tok}\n", encoding="utf-8")
    rc_untracked_fail = main([
        "lint",
        "--target",
        str(repo),
        "--changed-only",
        "--base-ref",
        base_sha,
        "--baseline-json",
        str(baseline_path),
        "--format",
        "json",
    ])
    assert rc_untracked_fail == 1
    untracked_rep = json.loads(capsys.readouterr().out)
    assert len(untracked_rep["findings"]) == 1
    assert untracked_rep["findings"][0]["path"] == "untracked_bad.md"

    rc_no_untracked = main([
        "lint",
        "--target",
        str(repo),
        "--changed-only",
        "--base-ref",
        base_sha,
        "--no-untracked",
        "--baseline-json",
        str(baseline_path),
        "--format",
        "json",
    ])
    assert rc_no_untracked == 0
    capsys.readouterr()


def test_changed_only_non_git_dir_and_direct_helpers(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    (non_git / "a.md").write_text("# Hello\n", encoding="utf-8")

    with pytest.raises(GitDiffError):
        collect_changed_paths(non_git)

    rc = main(["lint", "--target", str(non_git), "--changed-only"])
    assert rc == 2
    capsys.readouterr()

    kept, skipped = filter_findings_to_changed_paths(
        [{"path": "a.md", "rule_id": "R1"}, {"path": "b.md", "rule_id": "R2"}],
        ["./a.md"],
    )
    assert len(kept) == 1 and skipped == 1

    composed = filter_pr_baseline(
        [{"path": "a.md", "rule_id": "R1", "snippet": "x"}, {"path": "b.md", "rule_id": "R2", "snippet": "y"}],
        changed_paths=["a.md"],
        baseline_fingerprints=[],
    )
    assert composed["active_count"] == 1
    assert composed["skipped_unchanged_count"] == 1
