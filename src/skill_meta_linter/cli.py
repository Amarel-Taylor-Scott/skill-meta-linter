"""Command-line interface for skill-meta-linter."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from .baseline import filter_against_baseline, load_baseline, write_baseline
from .checks import _build_summary, analyze_token_budget, lint_target
from .git_diff import GitDiffError, collect_changed_paths, filter_pr_baseline
from .grid_runtime import ConfigError, ResolvedConfig, get_grid_status, load_config
from .sarif import (
    format_grid_status_text,
    format_text,
    format_token_budget_text,
    to_sarif,
)


def _write_output(rendered: str, output_path: str | None) -> None:
    if output_path:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def _resolve_target(args: argparse.Namespace) -> str:
    if args.target_flag:
        return str(args.target_flag)
    if args.target_pos:
        return str(args.target_pos)
    return "."


def _should_fail(findings: list[dict[str, Any]], threshold: str, cfg: ResolvedConfig) -> bool:
    ranks: dict[str, int] = cfg.const("severity_rank")
    threshold_rank = int(ranks.get(threshold, 0))
    if threshold_rank <= 0:
        return False
    for item in findings:
        if int(ranks.get(str(item["severity"]), 0)) >= threshold_rank:
            return True
    return False


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--regime", default=None, help="Grid regime name.")
    parser.add_argument("--config-dir", default=None, help="Override config directory path.")
    parser.add_argument("--output", default=None, help="Write rendered output to file.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-meta-linter",
        description=(
            "Pure-stdlib static spec, supply-chain pinning, license consistency, "
            "bypass justification, manifest parity, markdown integrity, and token-budget linter."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    lint_cmd = sub.add_parser("lint", help="Run all static lint checks on a file or directory.")
    lint_cmd.add_argument("target_pos", nargs="?", default=None, help="Target file or directory.")
    lint_cmd.add_argument("--target", dest="target_flag", default=None, help="Target file or directory.")
    lint_cmd.add_argument("--format", choices=("json", "sarif", "text"), default="text")
    lint_cmd.add_argument("--fail-on", choices=("none", "info", "warning", "error"), default=None)
    lint_cmd.add_argument(
        "--write-baseline",
        dest="write_baseline",
        default=None,
        help="Write deduplicated finding fingerprints JSON to this path.",
    )
    lint_cmd.add_argument(
        "--baseline-json",
        dest="baseline_json",
        default=None,
        help="Suppress findings whose fingerprints appear in this baseline JSON file.",
    )
    lint_cmd.add_argument(
        "--changed-only",
        dest="changed_only",
        action="store_true",
        help="Restrict reported findings strictly to files changed in git.",
    )
    lint_cmd.add_argument(
        "--base-ref",
        dest="base_ref",
        default=None,
        help="Optional git base ref (e.g. origin/main or HEAD~1) for --changed-only diffing.",
    )
    lint_cmd.add_argument(
        "--no-untracked",
        dest="no_untracked",
        action="store_true",
        help="Exclude untracked working-tree files when --changed-only is active.",
    )
    _add_common_flags(lint_cmd)

    budget_cmd = sub.add_parser("token-budget", help="Measure progressive-disclosure token budgets.")
    budget_cmd.add_argument("target_pos", nargs="?", default=None, help="Target file or directory.")
    budget_cmd.add_argument("--target", dest="target_flag", default=None, help="Target file or directory.")
    budget_cmd.add_argument("--format", choices=("json", "sarif", "text"), default="text")
    _add_common_flags(budget_cmd)

    grid_cmd = sub.add_parser("grid-status", help="Display configuration settings grid status.")
    grid_cmd.add_argument("--format", choices=("json", "text"), default="text")
    _add_common_flags(grid_cmd)

    return parser


def _render_json(payload: dict[str, Any], cfg: ResolvedConfig) -> str:
    return json.dumps(payload, indent=int(cfg.const("json_indent")), sort_keys=False)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(regime=args.regime, config_dir=args.config_dir)
    except (ConfigError, OSError, json.JSONDecodeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    exit_ok = int(cfg.const("exit_code_ok"))
    exit_findings = int(cfg.const("exit_code_findings"))
    exit_error = int(cfg.const("exit_code_error"))

    try:
        if args.command == "lint":
            target = _resolve_target(args)
            report = lint_target(target, regime=args.regime, config_dir=args.config_dir)
            raw_findings = list(report["findings"])
            if args.write_baseline:
                write_baseline(
                    raw_findings,
                    args.write_baseline,
                    indent=int(cfg.const("json_indent")),
                )
            changed_meta: dict[str, Any] | None = None
            changed_paths: list[str] | None = None
            if args.changed_only:
                changed_meta = collect_changed_paths(
                    target,
                    base_ref=args.base_ref,
                    include_untracked=not args.no_untracked,
                    cfg=cfg,
                )
                changed_paths = list(changed_meta["changed_paths"])
            baseline_fps: set[str] | None = None
            if args.baseline_json:
                baseline_fps = load_baseline(args.baseline_json)
            if changed_paths is not None or baseline_fps is not None:
                filtered = filter_pr_baseline(
                    raw_findings,
                    changed_paths=changed_paths,
                    baseline_fingerprints=baseline_fps,
                )
                active_findings = list(filtered["active_findings"])
                report["findings"] = active_findings
                report["summary"] = _build_summary(active_findings, cfg)
                if changed_meta is not None:
                    report["changed_only"] = {
                        "base_ref": changed_meta["base_ref"],
                        "changed_file_count": changed_meta["changed_count"],
                        "skipped_unchanged_count": filtered["skipped_unchanged_count"],
                        "changed_paths": changed_meta["changed_paths"],
                    }
                if args.baseline_json:
                    report["baseline"] = {
                        "path": str(args.baseline_json),
                        "suppressed_count": filtered["suppressed_by_baseline_count"],
                        "active_count": filtered["active_count"],
                    }
            if args.format == "json":
                rendered = _render_json(report, cfg)
            elif args.format == "sarif":
                rendered = _render_json(to_sarif(report, cfg), cfg)
            else:
                rendered = format_text(report)
            _write_output(rendered, args.output)
            fail_on = args.fail_on if args.fail_on is not None else str(cfg.param("fail_on_severity"))
            return exit_findings if _should_fail(report["findings"], fail_on, cfg) else exit_ok

        if args.command == "token-budget":
            target = _resolve_target(args)
            budget = analyze_token_budget(target, regime=args.regime, config_dir=args.config_dir)
            if args.format == "json":
                rendered = _render_json(budget, cfg)
            elif args.format == "sarif":
                rendered = _render_json(to_sarif(budget, cfg), cfg)
            else:
                rendered = format_token_budget_text(budget)
            _write_output(rendered, args.output)
            return exit_ok if budget["within_budget"] else exit_findings

        if args.command == "grid-status":
            status = get_grid_status(regime=args.regime, config_dir=args.config_dir)
            if args.format == "json":
                rendered = _render_json(status, cfg)
            else:
                rendered = format_grid_status_text(status)
            _write_output(rendered, args.output)
            return exit_ok
    except (ConfigError, GitDiffError, ValueError, FileNotFoundError, OSError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return exit_error

    return exit_error
