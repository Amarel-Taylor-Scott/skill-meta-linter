"""Mechanical conformance gates and real smoke checks."""

from __future__ import annotations

from pathlib import Path

from skill_meta_linter.checks import analyze_token_budget, lint_target
from skill_meta_linter.gates import (
    scan_ast_numeric_literals,
    scan_domain_agnostic_naming,
    scan_forbidden_dashes,
    scan_forbidden_static_phrasing,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src" / "skill_meta_linter"
SKILL_DIR = Path.home() / ".agents" / "skills" / "skill-meta-linter"


def _all_repo_text_files() -> list[Path]:
    excluded = {".git", "__pycache__", ".pytest_cache", "dist", "build", ".egg-info"}
    paths: list[Path] = []
    for item in REPO_ROOT.rglob("*"):
        if not item.is_file():
            continue
        if any(part in excluded or part.endswith(".egg-info") for part in item.parts):
            continue
        paths.append(item)
    return sorted(paths)


def test_zero_hardcoded_numeric_literals_gate() -> None:
    src_files = sorted(SRC_DIR.glob("*.py"))
    assert len(src_files) == 8
    violations = scan_ast_numeric_literals(src_files)
    assert violations == [], f"Unexpected magic numeric literals: {violations}"


def test_zero_hardcoded_numeric_literals_gate_catches_bad(tmp_path: Path) -> None:
    bad = tmp_path / "sample.py"
    bad.write_text(
        "OK = (0, 1, -1, 0.0, 1.0, True, False)\nBAD_A = 42\nBAD_B = 0.8\nBAD_C = -5\n",
        encoding="utf-8",
    )
    violations = scan_ast_numeric_literals([bad])
    values = [item["value"] for item in violations]
    assert values == [42, 0.8, 5]


def test_domain_agnostic_naming_gate() -> None:
    targets = _all_repo_text_files()
    violations = scan_domain_agnostic_naming(targets)
    assert violations == [], f"Domain-specific names detected: {violations}"


def test_domain_agnostic_naming_gate_catches_bad(tmp_path: Path) -> None:
    bad = tmp_path / "healthcare_router.py"
    bad.write_text("class MortgagePipeline:\n    pass\n", encoding="utf-8")
    violations = scan_domain_agnostic_naming([bad])
    tokens = {item["token"] for item in violations}
    assert "healthcare" in tokens
    assert "mortgage" in tokens


def test_zero_em_dash_gate() -> None:
    targets = _all_repo_text_files()
    if SKILL_DIR.is_dir():
        targets.extend(sorted(p for p in SKILL_DIR.rglob("*") if p.is_file()))
    violations = scan_forbidden_dashes(targets)
    assert violations == [], f"Forbidden dash codepoints found: {violations}"


def test_zero_em_dash_gate_catches_bad(tmp_path: Path) -> None:
    bad = tmp_path / "dash.md"
    bad.write_text("Title " + chr(0x2014) + " Subtitle\n", encoding="utf-8")
    violations = scan_forbidden_dashes([bad])
    assert len(violations) == 1
    assert violations[0]["codepoint"] == "U+2014"


def test_smoke_lint_self_package() -> None:
    report = lint_target(REPO_ROOT, regime="default")
    assert report["findings"] == [], f"Self-lint findings: {report['findings']}"
    assert report["metrics"]["actions_uses_unpinned"] == 0
    assert report["metrics"]["actions_uses_pinned"] == 2


def test_smoke_lint_installed_skill() -> None:
    if not SKILL_DIR.is_dir():
        return
    default_report = lint_target(SKILL_DIR, regime="default")
    strict_report = lint_target(SKILL_DIR, regime="strict")
    assert default_report["findings"] == [], f"Skill lint findings: {default_report['findings']}"
    assert strict_report["findings"] == [], f"Skill strict lint findings: {strict_report['findings']}"
    budget = analyze_token_budget(SKILL_DIR, regime="strict")
    assert budget["within_budget"] is True


def test_forbidden_static_binary_phrasing_gate_and_lint_rule(tmp_path: Path) -> None:
    targets = _all_repo_text_files()
    assert scan_forbidden_static_phrasing(targets) == []

    bad = tmp_path / "README.md"
    w_rb = "rule" + "book"
    w_rbt = "rule" + "boot"
    w_ai = "approved" + " " + "items"
    bad.write_text(
        f"# Sample\nLicensed under MIT.\nOpen {w_rb} or {w_rbt} for {w_ai}.\n",
        encoding="utf-8",
    )
    (tmp_path / "LICENSE").write_text("MIT License\n", encoding="utf-8")
    hits = scan_forbidden_static_phrasing([bad])
    assert len(hits) == 1
    report = lint_target(tmp_path, regime="default")
    rule_ids = [f["rule_id"] for f in report["findings"]]
    assert "SML-CPY-001" in rule_ids

