"""Tests for CLI subcommands, output formats, exit codes, and grid runtime."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from skill_meta_linter.cli import main
from skill_meta_linter.grid_runtime import (
    ConfigError,
    GridLedger,
    ParameterBounds,
    get_grid_status,
    load_config,
)


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_cli_lint_json_sarif_text_and_fail_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path / "README.md", "# Demo\n\nLicensed under MIT.\n")
    # Missing LICENSE => SML-LIC-001 (error)
    assert main(["lint", "--target", str(tmp_path), "--format", "json"]) == 1
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["summary"]["error_count"] == 1
    assert json_out["findings"][0]["rule_id"] == "SML-LIC-001"

    assert main(["lint", "--target", str(tmp_path), "--format", "sarif", "--fail-on", "none"]) == 0
    sarif_out = json.loads(capsys.readouterr().out)
    assert sarif_out["version"] == "2.1.0"
    assert sarif_out["$schema"].endswith("sarif-2.1.0.json")
    assert len(sarif_out["runs"][0]["results"]) == 1
    assert sarif_out["runs"][0]["results"][0]["ruleId"] == "SML-LIC-001"
    assert len(sarif_out["runs"][0]["tool"]["driver"]["rules"]) >= 8

    out_file = tmp_path / "out" / "report.txt"
    assert main(["lint", str(tmp_path), "--format", "text", "--output", str(out_file)]) == 1
    rendered = out_file.read_text(encoding="utf-8")
    assert "SML-LIC-001" in rendered


def test_cli_token_budget_formats(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write(tmp_path / "SKILL.md", "---\nname: tiny\ndescription: ok\n---\n\n# Body\n")
    assert main(["token-budget", "--target", str(tmp_path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["within_budget"] is True

    assert main(["token-budget", "--target", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []

    assert main(["token-budget", "--target", str(tmp_path), "--format", "text"]) == 0
    text = capsys.readouterr().out
    assert "token-budget [PASS]" in text


def test_cli_grid_status_and_missing_target(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["grid-status", "--format", "json"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["grid_id"] == "static-spec-linter-grid"
    assert "default" in status["regimes"]
    assert "strict" in status["regimes"]
    assert "permissive" in status["regimes"]

    assert main(["grid-status", "--format", "text"]) == 0
    assert "static-spec-linter-grid" in capsys.readouterr().out

    assert main(["lint", "--target", str(tmp_path / "missing")]) == 2


def test_grid_runtime_bounds_ledger_and_constraints() -> None:
    bounds = ParameterBounds(name="cap", kind="integer_range", low=10, high=20, step=5)
    assert bounds.clamp(5) == 10
    assert bounds.clamp(99) == 20
    assert bounds.is_saturated(10) is True
    assert bounds.is_saturated(15) is False

    ledger = GridLedger(lifecycle_order=("represented", "evaluated", "verified", "promoted"))
    assert ledger.advance("cell-a", "verified") == "verified"
    with pytest.raises(ConfigError):
        ledger.advance("cell-a", "evaluated")

    with pytest.raises(ConfigError):
        load_config(regime="nonexistent")

    clamped_cfg = load_config(overrides={"frontmatter_max_tokens": 10000})
    assert clamped_cfg.param("frontmatter_max_tokens") == 1024
    assert "frontmatter_max_tokens" in clamped_cfg.saturated_axes

    with pytest.raises(ConfigError):
        load_config(overrides={"body_max_tokens": 16000, "total_max_tokens": 12000})

    summary = get_grid_status(regime="strict")
    assert summary["active_regime"] == "strict"
    assert summary["rules_count"] >= 8
