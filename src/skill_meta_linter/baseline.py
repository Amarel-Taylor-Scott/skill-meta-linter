"""Incremental baseline fingerprinting for deterministic suppression of known findings."""

from __future__ import annotations

import hashlib
import json
import posixpath
from pathlib import Path
from typing import Any, Iterable, Mapping

BASELINE_SCHEMA_ID = "urn:universal:baseline:static-spec-linter:v1"
BASELINE_VERSION = 1


def _normalize_relative_path(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    while cleaned.startswith("./"):
        cleaned = cleaned.removeprefix("./")
    normalized = posixpath.normpath(cleaned)
    if normalized == ".":
        return ""
    return normalized


def compute_finding_fingerprint(finding: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a lint finding.

    Incorporates rule_id, normalized relative path, and the SHA-256 hash of
    the trimmed snippet (falling back to message when snippet is empty) so
    unrelated line shifts do not invalidate baseline entries.
    """
    rule_id = str(finding.get("rule_id", "")).strip()
    rel_path = _normalize_relative_path(str(finding.get("path", "")))
    snippet = str(finding.get("snippet", "")).strip()
    message = str(finding.get("message", "")).strip()
    content_basis = snippet if snippet else message
    content_sha256 = hashlib.sha256(content_basis.encode("utf-8")).hexdigest()
    canonical = json.dumps(
        {
            "content_sha256": content_sha256,
            "path": rel_path,
            "rule_id": rule_id,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def write_baseline(
    findings: Iterable[Mapping[str, Any]],
    path: str | Path,
    *,
    indent: int | None = None,
) -> dict[str, Any]:
    """Serialize deduplicated finding fingerprints to a deterministic JSON baseline file."""
    entries_by_fp: dict[str, dict[str, str]] = {}
    for finding in findings:
        fp = compute_finding_fingerprint(finding)
        if fp not in entries_by_fp:
            entries_by_fp[fp] = {
                "fingerprint": fp,
                "path": _normalize_relative_path(str(finding.get("path", ""))),
                "rule_id": str(finding.get("rule_id", "")).strip(),
            }
    sorted_fps = sorted(entries_by_fp.keys())
    payload: dict[str, Any] = {
        "schema_id": BASELINE_SCHEMA_ID,
        "version": BASELINE_VERSION,
        "finding_count": len(sorted_fps),
        "fingerprints": sorted_fps,
        "entries": [entries_by_fp[fp] for fp in sorted_fps],
    }
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if indent is None or indent <= 0:
        rendered = json.dumps(payload, sort_keys=False, ensure_ascii=False)
    else:
        rendered = json.dumps(payload, indent=int(indent), sort_keys=False, ensure_ascii=False)
    dest.write_text(rendered + "\n", encoding="utf-8")
    return payload


def load_baseline(path: str | Path) -> set[str]:
    """Load baseline finding fingerprints from a baseline JSON file."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, list):
        if not all(isinstance(item, str) for item in raw):
            raise ValueError("Baseline fingerprint list must contain only strings.")
        return {item.strip() for item in raw if item.strip()}
    if not isinstance(raw, dict):
        raise ValueError("Baseline file must be a JSON object or list of fingerprint strings.")
    fps = raw.get("fingerprints")
    if not isinstance(fps, list) or not all(isinstance(item, str) for item in fps):
        raise ValueError("Baseline JSON object must contain a 'fingerprints' list of strings.")
    return {item.strip() for item in fps if item.strip()}


def filter_against_baseline(
    findings: Iterable[Mapping[str, Any]],
    baseline_fingerprints: Iterable[str],
) -> list[dict[str, Any]]:
    """Return findings whose deterministic fingerprint is absent from baseline_fingerprints."""
    suppressed = {str(fp).strip() for fp in baseline_fingerprints if str(fp).strip()}
    return [
        dict(finding)
        for finding in findings
        if compute_finding_fingerprint(finding) not in suppressed
    ]
