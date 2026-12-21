"""SARIF 2.1.0 and plain-text formatters for linter, budget, and grid reports."""

from __future__ import annotations

from typing import Any

from .grid_runtime import ResolvedConfig


def to_sarif(report: dict[str, Any], cfg: ResolvedConfig) -> dict[str, Any]:
    """Convert a lint or token-budget report dict into SARIF 2.1.0 JSON structure."""
    level_map: dict[str, str] = cfg.const("sarif_level_map")
    rules_taxonomy: dict[str, dict[str, Any]] = cfg.taxonomy["rules"]
    sarif_rules: list[dict[str, Any]] = []
    for rule_id in sorted(rules_taxonomy.keys()):
        meta = rules_taxonomy[rule_id]
        severity = str(meta["severity"])
        sarif_rules.append(
            {
                "id": rule_id,
                "name": str(meta["check_name"]),
                "shortDescription": {"text": str(meta["short_description"])},
                "help": {"text": str(meta["remediation"])},
                "defaultConfiguration": {"level": level_map.get(severity, "warning")},
            }
        )

    results: list[dict[str, Any]] = []
    for finding in report.get("findings", []):
        severity = str(finding["severity"])
        results.append(
            {
                "ruleId": str(finding["rule_id"]),
                "level": level_map.get(severity, "warning"),
                "message": {"text": str(finding["message"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(finding["path"])},
                            "region": {
                                "startLine": int(finding["line"]),
                                "startColumn": int(finding["column"]),
                            },
                        }
                    }
                ],
                "properties": {
                    "check_name": str(finding["check_name"]),
                    "weight": int(finding["weight"]),
                },
            }
        )

    return {
        "$schema": str(cfg.const("sarif_schema_uri")),
        "version": str(cfg.const("sarif_version")),
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": str(cfg.const("tool_name")),
                        "version": str(cfg.const("tool_version")),
                        "rules": sarif_rules,
                    }
                },
                "results": results,
                "properties": {
                    "target": str(report.get("target", "")),
                    "regime": str(report.get("regime", cfg.regime)),
                },
            }
        ],
    }


def format_text(report: dict[str, Any]) -> str:
    """Format a full lint report as readable ASCII text."""
    summary = report["summary"]
    metrics = report["metrics"]
    lines = [
        f"{report['tool']} {report['version']} (regime={report['regime']}, grid={report['grid_id']} gen={report['grid_generation']})",
        f"Target: {report['target']}",
        f"Files scanned: {report['files_scanned']}",
        (
            f"Findings: {summary['total_findings']} "
            f"(error={summary['error_count']}, warning={summary['warning_count']}, info={summary['info_count']}, weight={summary['total_weight']})"
        ),
        (
            f"GitHub URLs: {metrics['github_urls_pinned']}/{metrics['github_urls_total']} pinned "
            f"(ratio={metrics['pinned_github_url_ratio']}); "
            f"Actions uses: {metrics['actions_uses_pinned']}/{metrics['actions_uses_total']} pinned "
            f"(ratio={metrics['pinned_action_ratio']})"
        ),
    ]
    changed_info = report.get("changed_only")
    if isinstance(changed_info, dict):
        lines.append(
            f"Changed-only: {changed_info['changed_file_count']} files "
            f"(base={changed_info['base_ref']}, skipped_unchanged={changed_info['skipped_unchanged_count']})"
        )
    baseline_info = report.get("baseline")
    if isinstance(baseline_info, dict):
        lines.append(
            f"Baseline: {baseline_info['suppressed_count']} suppressed, "
            f"{baseline_info['active_count']} active ({baseline_info['path']})"
        )
    findings = report.get("findings", [])
    if not findings:
        lines.append("PASS: No findings.")
    else:
        lines.append("")
        for item in findings:
            lines.append(
                f"[{item['severity'].upper()}] {item['rule_id']} "
                f"{item['path']}:{item['line']}:{item['column']} - {item['message']}"
            )
    return "\n".join(lines)


def format_token_budget_text(budget: dict[str, Any]) -> str:
    """Format a progressive-disclosure token budget report as ASCII text."""
    status = "PASS" if budget["within_budget"] else "OVER_BUDGET"
    lines = [
        f"{budget['tool']} {budget['version']} token-budget [{status}] (regime={budget['regime']})",
        f"Target: {budget['target']}",
    ]
    if not budget["applicable"]:
        lines.append("No entry document found; budget check not applicable.")
        return "\n".join(lines)
    lines.append(
        f"Entry document: {budget['entry_document']} "
        f"(frontmatter={budget['has_frontmatter']}, chars_per_token={budget['approx_chars_per_token']})"
    )
    for tier_name, tier in budget["tiers"].items():
        tier_status = "OK" if tier["within_budget"] else "EXCEEDED"
        byte_part = (
            f"bytes={tier['bytes']}/{tier['limit_bytes']}"
            if "limit_bytes" in tier
            else f"bytes={tier['bytes']}"
        )
        lines.append(
            f"  - {tier_name}: {tier_status} {byte_part}, "
            f"approx_tokens={tier['approx_tokens']}/{tier['limit_tokens']}, "
            f"share={tier['share_ratio']}"
        )
    ref_files = budget.get("reference_files", [])
    if ref_files:
        lines.append(f"Reference files ({len(ref_files)}):")
        for ref in ref_files:
            lines.append(
                f"  - {ref['path']}: bytes={ref['bytes']}, approx_tokens={ref['approx_tokens']}"
            )
    return "\n".join(lines)


def format_grid_status_text(status: dict[str, Any]) -> str:
    """Format a configuration settings grid status summary as ASCII text."""
    lines = [
        f"{status['tool']} {status['version']} grid-status",
        f"Grid: {status['grid_id']} (generation={status['generation']}, schema={status['schema_id']})",
        f"Config dir: {status['config_dir']}",
        f"Active regime: {status['active_regime']} (default={status['default_regime']})",
        f"Axes: {status['axes_count']}, Constraints: {status['constraints_count']}, Rules: {status['rules_count']}",
        "Regimes:",
    ]
    for name, info in status["regimes"].items():
        sat = ", ".join(info["saturated_axes"]) if info["saturated_axes"] else "none"
        lines.append(f"  - {name}: stage={info['stage']}, saturated_axes=[{sat}]")
    return "\n".join(lines)
