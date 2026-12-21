# skill-meta-linter

Pure Python 3.10+ stdlib static linter for skill packs, repositories, workflow specs, manifests, and progressive-disclosure documentation budgets. Zero third-party runtime dependencies, zero network calls, zero local model dependencies.

## Checks Implemented

| Rule ID | Check Name | Default Severity | What It Detects |
| --- | --- | --- | --- |
| `SML-URL-001` | `unpinned_github_url` | error | GitHub blob, raw, tree, archive, or git ref URLs pointing to mutable refs (`main`, `master`, `dev`, tags) instead of a full commit SHA |
| `SML-ACT-001` | `unpinned_action_ref` | error | Workflow `uses:` references pinned to mutable tags/branches instead of a full commit SHA (or `@sha256:` digest for container refs) |
| `SML-LIC-001` | `license_claim_missing_file` | error | README license claim or badge present when no `LICENSE` file exists at the target root |
| `SML-LIC-002` | `license_claim_mismatch` | warning | README license claim conflicts with the detected `LICENSE` file family |
| `SML-BYP-001` | `unjustified_bypass_comment` | error | Inline bypass or allow directive lacking `=<RULE>:<reason>` with sufficient reason length |
| `SML-MAN-001` | `manifest_parity_drift` | error | Cross-manifest drift (missing entries, version mismatch, or normalized path mismatch) across `registry.json` and optional `.claude-plugin/marketplace.json` / `.cursor-plugin/marketplace.json` |
| `SML-MAN-002` | `manifest_parse_error` | error | Malformed JSON manifest file |
| `SML-TBL-001` | `markdown_table_column_mismatch` | warning | Markdown table separator or body row column count differs from the header row |
| `SML-DUP-001` | `duplicate_url` | warning | Normalized `http(s)://` URL duplicated beyond the regime cap |
| `SML-TOK-001` | `token_budget_exceeded` | warning | Frontmatter, body, references, or total bytes/approx tokens exceed progressive-disclosure regime budgets |

## Installation

From the repository root:

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
```

## CLI Usage

```bash
# Full static lint (text, JSON, or SARIF 2.1.0)
skill-meta-linter lint --target . --format text
skill-meta-linter lint --target /path/to/pack --format json --regime strict
skill-meta-linter lint --target /path/to/pack --format sarif --output report.sarif

# Deterministic PR / git-diff mode with baseline fingerprint suppression
skill-meta-linter lint --target . --changed-only --base-ref origin/main --baseline-json .sml-baseline.json --format text

# Progressive-disclosure token budget breakdown
skill-meta-linter token-budget --target /path/to/skill --format text
skill-meta-linter token-budget --target /path/to/skill --format json --regime strict

# Configuration settings grid status
skill-meta-linter grid-status --format json
```

Module invocation works identically via `python3 -m skill_meta_linter`.

## Configuration Settings Grid

All thresholds, SHA lengths, token-budget caps, regex patterns, severity weights, license aliases, and conformance gate token lists live outside source code in:

- `config/linter_grid.json` (axes, bounds, constraints, regimes: `default`, `strict`, `permissive`, and lifecycle ledger)
- `config/rules_taxonomy.json` (rule metadata, regex patterns, license families, and gate token lists)

## Inline Suppression Policy

Inline suppressions are accepted only when justified with both a rule identifier and a non-trivial reason (length governed by the active regime's `min_reason_chars` axis):

```text
# Valid (passes SML-BYP-001 and suppresses SML-URL-001 on the same line):
# skillscan:allow=SML-URL-001:vendor mirror awaiting immutable commit SHA

# Invalid (emits SML-BYP-001 and does not suppress findings):
# skillscan:allow
# meta-lint:allow=SML-URL-001
```

Supported marker prefixes are declared in `config/rules_taxonomy.json` (`skillscan:*`, `meta-lint:*`, `sml:*` for `allow`, `ignore`, `disable`, `skip`). Unjustified bypass comments emit `SML-BYP-001` and do not suppress findings.

## Conformance & Testing

```bash
PYTHONPATH=src python3 -m pytest -q
```

The test suite covers positive and negative fixtures for every rule, CLI format modes (`json`, `sarif`, `text`), grid lifecycle and constraint validation, an AST numeric-literal gate, a domain-agnostic naming gate, a forbidden-dash gate, and a live smoke lint against the companion skill directory.

## License

Licensed under the MIT License. See [LICENSE](LICENSE).
