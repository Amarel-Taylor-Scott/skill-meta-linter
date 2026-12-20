---
name: skill-meta-linter
description: Pure-stdlib static linter for skill packs, repositories, pinned GitHub and action refs, license consistency, bypass comments, manifest parity, tables, and token budgets.
---

# skill-meta-linter

Audit skill directories, markdown docs, manifests, and workflow YAML offline with zero third-party runtime dependencies, emitting text, JSON, or SARIF 2.1.0 reports governed by `config/linter_grid.json` and `config/rules_taxonomy.json`.

## Guardrails
- Pin GitHub blob/raw/tree/archive URLs (`SML-URL-001`) and workflow `uses:` refs (`SML-ACT-001`) to full commit SHAs or `@sha256:` digests.
- Justify inline suppressions with `=<RULE>:<reason>` meeting the active regime's `min_reason_chars` (`SML-BYP-001`); unjustified bypass comments do not suppress findings.
- Keep `README.md` license claims aligned with the root `LICENSE` file (`SML-LIC-001`, `SML-LIC-002`) and keep multi-manifest versions/paths synchronized (`SML-MAN-001`).
- Keep frontmatter, body, references, and total token budgets within regime caps (`default`, `strict`, `permissive`).

## Workflow
1. Install editable (optional): `python3 -m pip install --no-build-isolation --no-deps -e .`.
2. Lint a file or repo: `skill-meta-linter lint --target . --format text` (or `--format json --regime strict`, `--format sarif --output report.sarif`, `--fail-on warning`).
3. Inspect progressive-disclosure budgets: `skill-meta-linter token-budget --target ./skill --format text` (or `--format json --regime strict`).
4. Inspect configuration settings grid status: `skill-meta-linter grid-status --format json`.
5. Run test suite: `PYTHONPATH=src python3 -m pytest -q`.
