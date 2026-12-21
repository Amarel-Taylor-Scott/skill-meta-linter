"""Deterministic git-diff changed-file collector and PR baseline filter."""

from __future__ import annotations

import posixpath
import subprocess
from pathlib import Path
from typing import Any, Iterable, Mapping

from .baseline import filter_against_baseline
from .grid_runtime import ResolvedConfig, load_config


class GitDiffError(ValueError):
    """Raised when git diff discovery fails for a --changed-only lint invocation."""


def _normalize_rel(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    while cleaned.startswith("./"):
        cleaned = cleaned.removeprefix("./")
    norm = posixpath.normpath(cleaned)
    return "" if norm == "." else norm


def _run_git(repo_dir: Path, args: list[str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitDiffError(f"Failed executing git {' '.join(args)}: {exc}") from exc


def collect_changed_paths(
    target: str | Path,
    *,
    base_ref: str | None = None,
    include_untracked: bool = True,
    cfg: ResolvedConfig | None = None,
) -> dict[str, Any]:
    """Collect deterministic sorted paths changed in git relative to target."""
    resolved_cfg = cfg if cfg is not None else load_config()
    timeout_sec = int(resolved_cfg.const("git_command_timeout_seconds"))
    diff_filter = str(resolved_cfg.const("git_diff_filter"))

    target_path = Path(target).expanduser().resolve()
    probe_dir = target_path.parent if target_path.is_file() else target_path
    if not probe_dir.exists():
        raise GitDiffError(f"Target path does not exist: {target_path}")

    top_proc = _run_git(probe_dir, ["rev-parse", "--show-toplevel"], timeout_sec)
    if top_proc.returncode != 0 or not top_proc.stdout.strip():
        raise GitDiffError(f"Not inside a git working tree: {probe_dir}")
    repo_root = Path(top_proc.stdout.strip()).resolve()

    raw_repo_paths: set[str] = set()
    effective_base = base_ref.strip() if isinstance(base_ref, str) and base_ref.strip() else None

    if effective_base is not None:
        # Try merge-base triple-dot diff first (PR branch style), falling back to two-dot diff.
        diff_proc = _run_git(
            repo_root,
            ["diff", "--name-only", f"--diff-filter={diff_filter}", f"{effective_base}...HEAD"],
            timeout_sec,
        )
        if diff_proc.returncode != 0:
            diff_proc = _run_git(
                repo_root,
                ["diff", "--name-only", f"--diff-filter={diff_filter}", effective_base],
                timeout_sec,
            )
        if diff_proc.returncode != 0:
            raise GitDiffError(
                f"Unable to compute git diff against base ref '{effective_base}': {diff_proc.stderr.strip()}"
            )
        for line in diff_proc.stdout.splitlines():
            norm = _normalize_rel(line)
            if norm:
                raw_repo_paths.add(norm)

    # Always include staged and unstaged working-tree edits.
    for extra_args in (
        ["diff", "--name-only", f"--diff-filter={diff_filter}"],
        ["diff", "--cached", "--name-only", f"--diff-filter={diff_filter}"],
    ):
        proc = _run_git(repo_root, extra_args, timeout_sec)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                norm = _normalize_rel(line)
                if norm:
                    raw_repo_paths.add(norm)

    if include_untracked:
        untracked_proc = _run_git(
            repo_root,
            ["ls-files", "--others", "--exclude-standard"],
            timeout_sec,
        )
        if untracked_proc.returncode == 0:
            for line in untracked_proc.stdout.splitlines():
                norm = _normalize_rel(line)
                if norm:
                    raw_repo_paths.add(norm)

    # If no explicit base_ref and working tree is clean, fall back to HEAD~1..HEAD when available.
    fallback_head_diff = False
    if effective_base is None and not raw_repo_paths:
        head_proc = _run_git(
            repo_root,
            ["diff", "--name-only", f"--diff-filter={diff_filter}", "HEAD~1", "HEAD"],
            timeout_sec,
        )
        if head_proc.returncode == 0:
            fallback_head_diff = True
            for line in head_proc.stdout.splitlines():
                norm = _normalize_rel(line)
                if norm:
                    raw_repo_paths.add(norm)

    # Map repo-relative paths into target-relative paths.
    base_dir = target_path.parent if target_path.is_file() else target_path
    target_rel_paths: list[str] = []
    for repo_rel in sorted(raw_repo_paths):
        abs_file = (repo_root / repo_rel).resolve()
        if target_path.is_file():
            if abs_file == target_path:
                target_rel_paths.append(target_path.name)
            continue
        try:
            rel_to_target = abs_file.relative_to(base_dir).as_posix()
        except ValueError:
            continue
        norm = _normalize_rel(rel_to_target)
        if norm:
            target_rel_paths.append(norm)

    unique_sorted = sorted(set(target_rel_paths))
    return {
        "repo_root": str(repo_root),
        "base_ref": effective_base or ("HEAD~1" if fallback_head_diff else "working_tree"),
        "include_untracked": include_untracked,
        "changed_count": len(unique_sorted),
        "changed_paths": unique_sorted,
    }


def filter_findings_to_changed_paths(
    findings: Iterable[Mapping[str, Any]],
    changed_paths: Iterable[str],
) -> tuple[list[dict[str, Any]], int]:
    """Filter lint findings strictly to those whose normalized relative path is in changed_paths."""
    allowed = {_normalize_rel(str(p)) for p in changed_paths if _normalize_rel(str(p))}
    kept: list[dict[str, Any]] = []
    skipped = 0
    for finding in findings:
        rel = _normalize_rel(str(finding.get("path", "")))
        if rel in allowed:
            kept.append(dict(finding))
        else:
            skipped += 1
    return kept, skipped


def filter_pr_baseline(
    findings: Iterable[Mapping[str, Any]],
    *,
    changed_paths: Iterable[str] | None = None,
    baseline_fingerprints: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Compose deterministic --changed-only path scoping and PR baseline fingerprint suppression."""
    raw_list = [dict(item) for item in findings]
    if changed_paths is not None:
        scoped, skipped_unchanged = filter_findings_to_changed_paths(raw_list, changed_paths)
    else:
        scoped = raw_list
        skipped_unchanged = 0

    if baseline_fingerprints is not None:
        active = filter_against_baseline(scoped, baseline_fingerprints)
        suppressed_by_baseline = len(scoped) - len(active)
    else:
        active = scoped
        suppressed_by_baseline = 0

    return {
        "raw_count": len(raw_list),
        "skipped_unchanged_count": skipped_unchanged,
        "suppressed_by_baseline_count": suppressed_by_baseline,
        "active_count": len(active),
        "active_findings": active,
    }
