"""Tests for deterministic baseline fingerprinting and CLI baseline flags."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from skill_meta_linter import (
    compute_finding_fingerprint,
    filter_against_baseline,
    load_baseline,
    write_baseline,
)
from skill_meta_linter.cli import main


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_compute_finding_fingerprint_stability_and_normalization() -> None:
    sample_url_a = "https://github.com/" + "org/repo/blob/" + "main/file.txt"
    sample_url_b = "https://github.com/" + "org/repo/blob/" + "dev/other.txt"
    base = {
        "rule_id": "SML-URL-001",
        "path": "docs/guide.md",
        "line": 10,
        "column": 5,
        "snippet": sample_url_a,
        "message": "Unpinned GitHub URL at line 10",
    }
    shifted = {
        "rule_id": "SML-URL-001",
        "path": "./docs/../docs\\guide.md",
        "line": 42,
        "column": 1,
        "snippet": f"  {sample_url_a}  ",
        "message": "Unpinned GitHub URL at line 42",
    }
    different_rule = dict(base, rule_id="SML-DUP-001")
    different_snippet = dict(base, snippet=sample_url_b)
    fallback_msg_a = {"rule_id": "SML-MAN-001", "path": "registry.json", "snippet": "", "message": "drift A"}
    fallback_msg_b = {"rule_id": "SML-MAN-001", "path": "registry.json", "snippet": "", "message": "drift B"}

    fp_base = compute_finding_fingerprint(base)
    assert fp_base == compute_finding_fingerprint(shifted)
    assert fp_base != compute_finding_fingerprint(different_rule)
    assert fp_base != compute_finding_fingerprint(different_snippet)
    assert compute_finding_fingerprint(fallback_msg_a) != compute_finding_fingerprint(fallback_msg_b)


def test_write_load_and_filter_baseline(tmp_path: Path) -> None:
    legacy = {
        "rule_id": "SML-LIC-001",
        "path": "README.md",
        "line": 3,
        "column": 1,
        "snippet": "MIT",
        "message": "Missing LICENSE file.",
    }
    duplicate_legacy = dict(legacy, line=9)
    bypass_token = "sml" + ":ignore"
    new_finding = {
        "rule_id": "SML-BYP-001",
        "path": "notes.md",
        "line": 1,
        "column": 1,
        "snippet": bypass_token,
        "message": "Bypass lacks justification.",
    }

    baseline_path = tmp_path / "nested" / "baseline.json"
    written = write_baseline([legacy, duplicate_legacy], baseline_path, indent=2)
    assert written["schema_id"] == "urn:universal:baseline:static-spec-linter:v1"
    assert written["version"] == 1
    assert written["finding_count"] == 1
    assert len(written["fingerprints"]) == 1

    loaded_fps = load_baseline(baseline_path)
    assert loaded_fps == set(written["fingerprints"])

    remaining = filter_against_baseline([legacy, new_finding], loaded_fps)
    assert len(remaining) == 1
    assert remaining[0]["rule_id"] == "SML-BYP-001"


def test_cli_write_baseline_and_baseline_json_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "project"
    readme = _write(target / "README.md", "# Demo\n\nLicensed under MIT.\n")
    baseline_file = tmp_path / "baselines" / "sml_baseline.json"

    # Initial run captures the legacy SML-LIC-001 finding into baseline_file.
    rc_write = main(
        [
            "lint",
            "--target",
            str(target),
            "--write-baseline",
            str(baseline_file),
            "--format",
            "json",
        ]
    )
    assert rc_write == 1
    initial_report = json.loads(capsys.readouterr().out)
    assert initial_report["summary"]["total_findings"] == 1
    assert baseline_file.is_file()

    # Re-run with the baseline: legacy finding suppressed, exit code 0.
    rc_suppressed = main(
        [
            "lint",
            "--target",
            str(target),
            "--baseline-json",
            str(baseline_file),
            "--format",
            "json",
        ]
    )
    assert rc_suppressed == 0
    suppressed_report = json.loads(capsys.readouterr().out)
    assert suppressed_report["summary"]["total_findings"] == 0
    assert suppressed_report["findings"] == []
    assert suppressed_report["baseline"]["suppressed_count"] == 1
    assert suppressed_report["baseline"]["active_count"] == 0

    # Text format shows baseline summary and PASS.
    rc_text = main(
        [
            "lint",
            "--target",
            str(target),
            "--baseline-json",
            str(baseline_file),
            "--format",
            "text",
        ]
    )
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "Baseline: 1 suppressed, 0 active" in text_out
    assert "PASS: No findings." in text_out

    # Adding unrelated blank lines keeps the legacy finding suppressed.
    _write(readme, "\n\n\n# Demo\n\nLicensed under MIT.\n")
    rc_shifted = main(
        [
            "lint",
            "--target",
            str(target),
            "--baseline-json",
            str(baseline_file),
            "--format",
            "json",
        ]
    )
    assert rc_shifted == 0
    capsys.readouterr()

    # Adding a brand-new finding fails closed and reports only the new finding.
    bypass_token = "sml" + ":ignore"
    _write(target / "notes.md", f"# Notes\n\n{bypass_token}\n")
    rc_new = main(
        [
            "lint",
            "--target",
            str(target),
            "--baseline-json",
            str(baseline_file),
            "--format",
            "json",
        ]
    )
    assert rc_new == 1
    new_report = json.loads(capsys.readouterr().out)
    assert new_report["baseline"]["suppressed_count"] == 1
    assert new_report["baseline"]["active_count"] == 1
    assert len(new_report["findings"]) == 1
    assert new_report["findings"][0]["rule_id"] == "SML-BYP-001"

    # Malformed baseline JSON returns exit code 2.
    bad_baseline = tmp_path / "bad.json"
    bad_baseline.write_text('{"fingerprints": [123]}', encoding="utf-8")
    rc_bad = main(
        [
            "lint",
            "--target",
            str(target),
            "--baseline-json",
            str(bad_baseline),
        ]
    )
    assert rc_bad == 2
