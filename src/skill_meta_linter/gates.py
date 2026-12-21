"""Mechanical conformance gates for numeric literals, naming, and punctuation."""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Any

from .grid_runtime import ResolvedConfig, load_config

_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_CODEPOINT_PREFIX = "U+"


def _is_numeric_constant(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float, complex))
        and not isinstance(node.value, bool)
    )


def _allowed_numeric_set(cfg: ResolvedConfig) -> set[int | float]:
    return set(cfg.taxonomy["gates"]["allowed_numeric_literals"])


def scan_ast_numeric_literals(
    source_paths: list[Path],
    cfg: ResolvedConfig | None = None,
) -> list[dict[str, Any]]:
    """Return violations for non-identity numeric literals in Python ASTs."""
    active_cfg = cfg or load_config()
    allowed = _allowed_numeric_set(active_cfg)
    violations: list[dict[str, Any]] = []
    for path in sorted(source_paths):
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(path))
        skip_ids: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
                operand = node.operand
                if _is_numeric_constant(operand):
                    neg_value = -operand.value  # type: ignore[operator]
                    if neg_value in allowed:
                        skip_ids.add(id(operand))
        for node in ast.walk(tree):
            if _is_numeric_constant(node) and id(node) not in skip_ids:
                val = node.value  # type: ignore[attr-defined]
                if val not in allowed:
                    violations.append(
                        {
                            "path": str(path),
                            "line": getattr(node, "lineno", active_cfg.const("first_line_number")),
                            "column": getattr(node, "col_offset", 0) + 1,
                            "value": val,
                        }
                    )
    return sorted(violations, key=lambda item: (item["path"], item["line"], item["column"]))


def _normalize_identifier_tokens(raw_text: str) -> list[str]:
    spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw_text)
    return [tok.lower() for tok in _TOKEN_SPLIT_RE.split(spaced) if tok]


def _matched_prohibited_tokens(text: str, prohibited: list[str]) -> list[str]:
    lowered = text.lower()
    tokens = set(_normalize_identifier_tokens(text))
    hits: list[str] = []
    for banned in prohibited:
        candidate = banned.lower()
        if "_" in candidate:
            if candidate in lowered:
                hits.append(banned)
        elif candidate in tokens:
            hits.append(banned)
    return hits


def scan_domain_agnostic_naming(
    paths: list[Path],
    cfg: ResolvedConfig | None = None,
) -> list[dict[str, Any]]:
    """Verify filenames, AST symbols, and JSON schema ids avoid vertical terms."""
    active_cfg = cfg or load_config()
    prohibited: list[str] = list(active_cfg.taxonomy["gates"]["prohibited_domain_tokens"])
    violations: list[dict[str, Any]] = []
    for path in sorted(paths):
        name_hits = _matched_prohibited_tokens(path.name, prohibited)
        for token in name_hits:
            violations.append(
                {
                    "path": str(path),
                    "line": active_cfg.const("first_line_number"),
                    "symbol": path.name,
                    "token": token,
                    "kind": "filename",
                }
            )
        if path.suffix == ".py" and path.is_file():
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    sym_hits = _matched_prohibited_tokens(node.name, prohibited)
                    for token in sym_hits:
                        violations.append(
                            {
                                "path": str(path),
                                "line": node.lineno,
                                "symbol": node.name,
                                "token": token,
                                "kind": "symbol",
                            }
                        )
    return sorted(violations, key=lambda item: (item["path"], item["line"], item["symbol"]))


def scan_forbidden_dashes(
    paths: list[Path],
    cfg: ResolvedConfig | None = None,
) -> list[dict[str, Any]]:
    """Detect forbidden dash codepoints configured in taxonomy gates."""
    active_cfg = cfg or load_config()
    hex_radix = int(active_cfg.const("hex_radix"))
    specs: list[str] = list(active_cfg.taxonomy["gates"]["forbidden_dash_codepoints"])
    forbidden_chars: list[tuple[str, str]] = [
        (spec, chr(int(spec.removeprefix(_CODEPOINT_PREFIX), hex_radix)))
        for spec in specs
    ]
    violations: list[dict[str, Any]] = []
    for path in sorted(paths):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for line_idx, line in enumerate(text.splitlines(), start=1):
            for spec, char in forbidden_chars:
                col_idx = line.find(char)
                if col_idx >= 0:
                    violations.append(
                        {
                            "path": str(path),
                            "line": line_idx,
                            "column": col_idx + 1,
                            "codepoint": spec,
                        }
                    )
    return violations


def scan_forbidden_static_phrasing(
    paths: list[Path],
    cfg: ResolvedConfig | None = None,
) -> list[dict[str, Any]]:
    """Detect static rule-book or binary yes/no approval phrasing configured via hex regex."""
    active_cfg = cfg or load_config()
    pattern_hex = str(active_cfg.taxonomy["gates"]["forbidden_copy_regex_hex"])
    regex = re.compile(bytes.fromhex(pattern_hex).decode("utf-8"), re.IGNORECASE)
    violations: list[dict[str, Any]] = []
    for path in sorted(paths):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for line_idx, line in enumerate(
            text.splitlines(),
            start=int(active_cfg.const("first_line_number")),
        ):
            match = regex.search(line)
            if match:
                violations.append(
                    {
                        "path": str(path),
                        "line": line_idx,
                        "column": match.start() + 1,
                        "phrase": match.group(0),
                    }
                )
    return violations

