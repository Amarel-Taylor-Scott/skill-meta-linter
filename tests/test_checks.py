"""Fixture tests for all seven static checks (positive and negative cases)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from skill_meta_linter.checks import analyze_token_budget, lint_target

PINNED_SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"
PINNED_SHA_2 = "42375524e23c412d93fb67b49958b491fce71c38"
DOCKER_DIGEST = "a" * 64
GH_HOST = "github.com"
RAW_HOST = "raw.githubusercontent.com"
EX_HOST = "example.org"
BYPASS_PRIMARY = "skillscan" + ":allow"
BYPASS_ALT = "meta-lint" + ":allow"


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _rule_ids(report: dict) -> list[str]:
    return [item["rule_id"] for item in report["findings"]]


def test_github_urls_pinned_pass(tmp_path: Path) -> None:
    _write(
        tmp_path / "doc.md",
        "\n".join(
            [
                f"See https://{GH_HOST}/org/repo/blob/{PINNED_SHA}/README.md",
                f"Raw https://{RAW_HOST}/org/repo/{PINNED_SHA_2}/script.py",
                f"Archive https://{GH_HOST}/org/repo/archive/{PINNED_SHA}.tar.gz",
                f"Home https://{GH_HOST}/org/repo",
            ]
        ),
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []
    assert report["metrics"]["github_urls_total"] == 3
    assert report["metrics"]["github_urls_pinned"] == 3
    assert report["metrics"]["github_urls_unpinned"] == 0
    assert report["metrics"]["pinned_github_url_ratio"] == 1.0


def test_github_urls_mutable_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path / "links.md",
        "\n".join(
            [
                f"Blob main: https://{GH_HOST}/org/a/blob/main/file.md",
                f"Raw master: https://{GH_HOST}/org/b/raw/master/file.sh",
                f"Tree dev: https://{GH_HOST}/org/c/tree/dev/src",
                f"Raw host: https://{RAW_HOST}/org/d/main/index.json",
                f"Archive branch: https://{GH_HOST}/org/e/archive/refs/heads/main.tar.gz",
                f"Tag blob: https://{GH_HOST}/org/f/blob/v1.2.3/lib.py",
                f"Git ref: git+https://{GH_HOST}/org/g.git@dev",
            ]
        ),
    )
    report = lint_target(tmp_path)
    url_findings = [item for item in report["findings"] if item["rule_id"] == "SML-URL-001"]
    assert len(url_findings) == 7
    assert report["metrics"]["github_urls_pinned"] == 0
    assert report["metrics"]["github_urls_unpinned"] == 7


def test_actions_uses_pinned_pass(tmp_path: Path) -> None:
    _write(
        tmp_path / ".github/workflows/ci.yml",
        "\n".join(
            [
                "name: CI",
                "jobs:",
                "  test:",
                "    steps:",
                f"      - uses: actions/checkout@{PINNED_SHA} # v4.2.2",
                f"      - uses: actions/setup-python@{PINNED_SHA_2} # v5.4.0",
                "      - uses: ./.github/actions/local-helper",
                f"      - uses: docker://alpine@sha256:{DOCKER_DIGEST}",
            ]
        ),
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []
    assert report["metrics"]["actions_uses_total"] == 3
    assert report["metrics"]["actions_uses_pinned"] == 3


def test_actions_uses_unpinned_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path / ".github/workflows/release.yml",
        "\n".join(
            [
                "jobs:",
                "  build:",
                "    steps:",
                "      - uses: actions/checkout@v4",
                "      - uses: actions/setup-python@v5",
                "      - uses: org/custom-action@main",
                "      - uses: docker://alpine:3.19",
            ]
        ),
    )
    report = lint_target(tmp_path)
    act_findings = [item for item in report["findings"] if item["rule_id"] == "SML-ACT-001"]
    assert len(act_findings) == 4
    assert report["metrics"]["actions_uses_unpinned"] == 4


def test_license_matching_pass(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Tool\n\n## License\n\nReleased under the MIT License.\n")
    _write(tmp_path / "LICENSE", "MIT License\nCopyright (c) 2026 Author\n")
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []
    assert report["metrics"]["license"]["license_file_found"] is True


def test_license_claim_missing_file_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path / "README.md",
        "# Tool\n\n![License](https://img.shields.io/badge/license-MIT-blue.svg)\n\nLicensed under MIT.\n",
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == ["SML-LIC-001"]


def test_license_claim_mismatch_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Tool\n\nLicensed under Apache 2.0.\n")
    _write(tmp_path / "LICENSE", "MIT License\nPermission is hereby granted.\n")
    report = lint_target(tmp_path)
    assert _rule_ids(report) == ["SML-LIC-002"]


def test_license_negative_phrase_ignored(tmp_path: Path) -> None:
    _write(tmp_path / "README.md", "# Draft\n\nNo license is granted yet.\n")
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []


def test_bypass_justified_passes_and_suppresses(tmp_path: Path) -> None:
    _write(
        tmp_path / "notes.py",
        "\n".join(
            [
                f"REF = 'https://{GH_HOST}/org/repo/blob/main/a.txt'  # {BYPASS_PRIMARY}=SML-URL-001:vendor mirror awaiting immutable SHA",
            ]
        ),
    )
    _write(
        tmp_path / "doc.md",
        f"<!-- {BYPASS_PRIMARY}=SML-DUP-001:intentional repeated link --> https://example.org/item\n",
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []


def test_bypass_unjustified_flagged_and_does_not_suppress(tmp_path: Path) -> None:
    _write(
        tmp_path / "bad.py",
        "\n".join(
            [
                f"URL = 'https://{GH_HOST}/org/repo/blob/main/x.py'  # {BYPASS_PRIMARY}",
                f"# {BYPASS_ALT}=SML-URL-001",
                f"# {BYPASS_PRIMARY}=SML-URL-001:ok",
            ]
        ),
    )
    report = lint_target(tmp_path)
    byp = [item for item in report["findings"] if item["rule_id"] == "SML-BYP-001"]
    urls = [item for item in report["findings"] if item["rule_id"] == "SML-URL-001"]
    assert len(byp) == 3
    assert len(urls) == 1


def test_bypass_strict_min_reason_length(tmp_path: Path) -> None:
    _write(tmp_path / "check.py", f"# {BYPASS_PRIMARY}=SML-URL-001:short\n")
    assert _rule_ids(lint_target(tmp_path, regime="default")) == []
    assert _rule_ids(lint_target(tmp_path, regime="strict")) == ["SML-BYP-001"]


def test_manifest_parity_aligned_pass(tmp_path: Path) -> None:
    _write(
        tmp_path / "registry.json",
        json.dumps(
            {
                "version": "1.0.0",
                "entries": [
                    {"id": "alpha", "version": "1.0.0", "path": "./modules/alpha"},
                    {"id": "beta", "version": "2.0.0", "path": "modules/beta/"},
                ],
            }
        ),
    )
    _write(
        tmp_path / ".claude-plugin/marketplace.json",
        json.dumps(
            {
                "version": "1.0.0",
                "plugins": [
                    {"name": "alpha", "version": "1.0.0", "source": "modules/alpha"},
                    {"name": "beta", "version": "2.0.0", "source": "./modules/beta"},
                ],
            }
        ),
    )
    _write(
        tmp_path / ".cursor-plugin/marketplace.json",
        json.dumps(
            {
                "version": "1.0.0",
                "plugins": [
                    {"slug": "alpha", "version": "1.0.0", "location": "modules/alpha"},
                    {"slug": "beta", "version": "2.0.0", "location": "modules/beta"},
                ],
            }
        ),
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []
    assert report["metrics"]["manifests"]["manifest_count"] == 3


def test_manifest_parity_drift_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path / "registry.json",
        json.dumps(
            {
                "version": "1.0.0",
                "entries": [
                    {"id": "alpha", "version": "1.0.0", "path": "modules/alpha"},
                    {"id": "beta", "version": "2.0.0", "path": "modules/beta"},
                ],
            }
        ),
    )
    _write(
        tmp_path / ".claude-plugin/marketplace.json",
        json.dumps(
            {
                "version": "1.1.0",
                "plugins": [
                    {"name": "alpha", "version": "1.2.0", "source": "other/alpha"},
                    {"name": "gamma", "version": "0.1.0", "source": "modules/gamma"},
                ],
            }
        ),
    )
    report = lint_target(tmp_path)
    man_findings = [item for item in report["findings"] if item["rule_id"] == "SML-MAN-001"]
    # top-level version + missing beta + extra gamma + alpha version + alpha path = 5
    assert len(man_findings) == 5


def test_manifest_invalid_json_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "registry.json", "{not valid json")
    report = lint_target(tmp_path)
    assert _rule_ids(report) == ["SML-MAN-002"]


def test_markdown_table_valid_and_escaped_pipes_pass(tmp_path: Path) -> None:
    _write(
        tmp_path / "table.md",
        "\n".join(
            [
                "| Name | Expr | Note |",
                "| --- | --- | --- |",
                r"| a | `x\|y` | ok |",
                "| b | `p|q` | fine |",
                "",
                "```markdown",
                "| A | B |",
                "| --- | --- |",
                "| only_one |",
                "```",
            ]
        ),
    )
    report = lint_target(tmp_path)
    assert _rule_ids(report) == []


def test_markdown_table_mismatch_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path / "bad_table.md",
        "\n".join(
            [
                "| Col1 | Col2 | Col3 |",
                "| --- | --- | --- |",
                "| a | b |",
                "| a | b | c | d |",
            ]
        ),
    )
    report = lint_target(tmp_path)
    tbl = [item for item in report["findings"] if item["rule_id"] == "SML-TBL-001"]
    assert len(tbl) == 2


def test_duplicate_urls_same_file_and_cross_file(tmp_path: Path) -> None:
    lower_url = f"https://{EX_HOST}/resource"
    upper_url = f"https://{EX_HOST.upper()}/resource"
    _write(
        tmp_path / "a.md",
        f"First {upper_url}.\nSecond {lower_url}\n",
    )
    _write(
        tmp_path / "b.md",
        f"Third {lower_url}\n",
    )
    default_report = lint_target(tmp_path, regime="default")
    default_dupes = [item for item in default_report["findings"] if item["rule_id"] == "SML-DUP-001"]
    assert len(default_dupes) == 1

    strict_report = lint_target(tmp_path, regime="strict")
    strict_dupes = [item for item in strict_report["findings"] if item["rule_id"] == "SML-DUP-001"]
    assert len(strict_dupes) == 2


def test_token_budget_pass_and_math(tmp_path: Path) -> None:
    fm = "---\nname: demo\ndescription: compact description\n---\n"
    body = "# Demo\n\nShort progressive body.\n"
    ref = "Reference detail text.\n" * 4
    _write(tmp_path / "SKILL.md", fm + body)
    _write(tmp_path / "references/guide.md", ref)

    budget = analyze_token_budget(tmp_path, regime="default")
    assert budget["applicable"] is True
    assert budget["within_budget"] is True
    assert budget["has_frontmatter"] is True
    assert budget["tiers"]["frontmatter"]["bytes"] == len(fm.encode("utf-8"))
    assert budget["tiers"]["body"]["bytes"] == len(body.encode("utf-8"))
    assert budget["tiers"]["references"]["bytes"] == len(ref.encode("utf-8"))
    assert budget["findings"] == []


def test_token_budget_exceeded_flagged(tmp_path: Path) -> None:
    fm = "---\nname: huge\ndescription: " + ("x" * 900) + "\n---\n"
    body = "word " * 3000
    _write(tmp_path / "SKILL.md", fm + body)

    budget = analyze_token_budget(tmp_path, regime="strict")
    assert budget["within_budget"] is False
    tok_findings = [item for item in budget["findings"] if item["rule_id"] == "SML-TOK-001"]
    assert len(tok_findings) >= 2


def test_single_file_and_missing_target(tmp_path: Path) -> None:
    single = _write(tmp_path / "workflow.yml", "steps:\n  - uses: actions/checkout@v4\n")
    report = lint_target(single)
    assert _rule_ids(report) == ["SML-ACT-001"]

    with pytest.raises(FileNotFoundError):
        lint_target(tmp_path / "does-not-exist")
