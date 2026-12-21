"""Deterministic static checks for specs, supply-chain pinning, parity, and budgets."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .grid_runtime import ResolvedConfig, load_config


@dataclass(frozen=True)
class _FileContext:
    abs_path: Path
    rel_path: str
    text: str
    lines: list[str]
    in_code_fence: list[bool]
    suppressions: dict[int, set[str]]


def _is_binary_file(path: Path, probe_bytes: int) -> bool:
    with path.open("rb") as handle:
        chunk = handle.read(probe_bytes)
    return b"\x00" in chunk


def _collect_target_files(target: Path, cfg: ResolvedConfig) -> tuple[Path, list[Path]]:
    excluded = set(cfg.const("excluded_dir_names"))
    text_exts = {ext.lower() for ext in cfg.const("text_extensions")}
    max_file_bytes = int(cfg.const("max_file_bytes"))
    max_files = int(cfg.const("max_files_scanned"))
    probe_bytes = int(cfg.const("binary_probe_bytes"))
    license_names = {name.lower() for name in cfg.const("license_filenames")}
    readme_names = {name.lower() for name in cfg.const("readme_filenames")}

    if target.is_file():
        return target.parent, [target]

    collected: list[Path] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(name for name in dirs if name not in excluded)
        root_path = Path(root)
        for filename in sorted(files):
            if len(collected) >= max_files:
                return target, collected
            candidate = root_path / filename
            lower_name = filename.lower()
            suffix = candidate.suffix.lower()
            if (
                suffix not in text_exts
                and lower_name not in license_names
                and lower_name not in readme_names
            ):
                continue
            try:
                size = candidate.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes:
                continue
            if _is_binary_file(candidate, probe_bytes):
                continue
            collected.append(candidate)
    return target, collected


def _compute_code_fence_flags(lines: list[str], markers: list[str]) -> list[bool]:
    flags: list[bool] = []
    active_marker = ""
    for line in lines:
        stripped = line.lstrip()
        matched_marker = ""
        for marker in markers:
            if stripped.startswith(marker):
                matched_marker = marker
                break
        if matched_marker:
            if not active_marker:
                active_marker = matched_marker
                flags.append(True)
                continue
            if matched_marker == active_marker:
                flags.append(True)
                active_marker = ""
                continue
        flags.append(bool(active_marker))
    return flags


def _snippet(text: str, cfg: ResolvedConfig) -> str:
    max_chars = int(cfg.const("line_snippet_max_chars"))
    compact = text.strip()
    if len(compact) <= max_chars:
        return compact
    return compact[:max_chars]


def _make_finding(
    cfg: ResolvedConfig,
    rule_id: str,
    rel_path: str,
    line: int,
    column: int,
    message: str,
    snippet: str = "",
) -> dict[str, Any]:
    meta = cfg.rule(rule_id)
    severity = str(meta["severity"])
    weights = cfg.const("severity_weights")
    return {
        "rule_id": rule_id,
        "check_name": str(meta["check_name"]),
        "severity": severity,
        "weight": int(weights.get(severity, 0)),
        "path": rel_path,
        "line": int(line),
        "column": int(column),
        "message": message,
        "snippet": _snippet(snippet, cfg),
        "remediation": str(meta["remediation"]),
    }


def _scan_bypass_comments(
    ctx_lines: list[str],
    rel_path: str,
    in_code_fence: list[bool],
    is_markdown: bool,
    cfg: ResolvedConfig,
) -> tuple[dict[int, set[str]], list[dict[str, Any]]]:
    directive_re = re.compile(cfg.pattern("bypass_directive"), re.IGNORECASE)
    justified_re = re.compile(cfg.pattern("bypass_justified_tail"))
    end_strip_re = re.compile(cfg.pattern("bypass_reason_end_strip"))
    min_reason_chars = int(cfg.param("min_reason_chars"))
    skip_fences = bool(cfg.param("ignore_code_fences_for_bypass_comments")) and is_markdown

    suppressions: dict[int, set[str]] = {}
    findings: list[dict[str, Any]] = []
    for line_no, (line, fenced) in enumerate(
        zip(ctx_lines, in_code_fence),
        start=int(cfg.const("first_line_number")),
    ):
        if skip_fences and fenced:
            continue
        for match in directive_re.finditer(line):
            marker = match.group("marker")
            tail_raw = match.group("tail")
            tail_clean = end_strip_re.sub("", tail_raw).strip()
            justified = justified_re.match(tail_clean)
            if justified:
                rule_id = justified.group("rule").strip()
                reason = justified.group("reason").strip()
                if len(reason) >= min_reason_chars:
                    suppressions.setdefault(line_no, set()).add(rule_id)
                    continue
            findings.append(
                _make_finding(
                    cfg=cfg,
                    rule_id="SML-BYP-001",
                    rel_path=rel_path,
                    line=line_no,
                    column=match.start() + 1,
                    message=(
                        f"Bypass directive '{marker}' must specify "
                        f"'=<RULE>:<reason>' with at least {min_reason_chars} reason characters."
                    ),
                    snippet=line,
                )
            )
    return suppressions, findings


def _is_suppressed(ctx: _FileContext, line_no: int, rule_id: str) -> bool:
    allowed = ctx.suppressions.get(line_no, set())
    return rule_id in allowed or "ALL" in allowed


def _normalize_url(raw_url: str, trailing_punct: str) -> str:
    cleaned = raw_url.rstrip(trailing_punct)
    parts = urlsplit(cleaned)
    if not parts.scheme or not parts.netloc:
        return cleaned
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment)
    )


def _is_full_hex_sha(candidate: str, hex_re: re.Pattern[str], expected_len: int) -> bool:
    return len(candidate) == expected_len and bool(hex_re.match(candidate))


def _is_markdown_path(path: Path, cfg: ResolvedConfig) -> bool:
    md_exts = {ext.lower() for ext in cfg.const("markdown_extensions")}
    return path.suffix.lower() in md_exts


def _is_workflow_path(path: Path, root: Path, single_file_mode: bool, cfg: ResolvedConfig) -> bool:
    wf_exts = {ext.lower() for ext in cfg.const("workflow_extensions")}
    if path.suffix.lower() not in wf_exts:
        return False
    if single_file_mode:
        return True
    try:
        rel_parts = tuple(part.lower() for part in path.relative_to(root).parts)
    except ValueError:
        return False
    wf_segments = tuple(seg.lower() for seg in cfg.const("workflow_dir_segments"))
    seg_len = len(wf_segments)
    if len(rel_parts) <= seg_len:
        return False
    return rel_parts[:seg_len] == wf_segments


def _check_github_urls_and_duplicates(
    contexts: list[_FileContext],
    cfg: ResolvedConfig,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    http_re = re.compile(cfg.pattern("http_url"))
    gh_path_re = re.compile(cfg.pattern("github_path_ref_url"), re.IGNORECASE)
    gh_raw_re = re.compile(cfg.pattern("github_raw_host_url"), re.IGNORECASE)
    gh_git_re = re.compile(cfg.pattern("github_git_ref_url"), re.IGNORECASE)
    archive_re = re.compile(cfg.pattern("archive_suffix"), re.IGNORECASE)
    hex_re = re.compile(cfg.pattern("hex_sha"))
    mutable_refs = {name.lower() for name in cfg.pattern("mutable_ref_names")}
    trailing_punct = str(cfg.const("trailing_url_punctuation"))
    sha_len = int(cfg.param("sha_hex_length"))
    max_dupes = int(cfg.param("max_duplicate_url_occurrences"))
    cross_file = bool(cfg.param("check_duplicate_urls_across_files"))
    ignore_fences = bool(cfg.param("ignore_code_fences_for_urls"))
    ignore_dup_tests_cfg = bool(cfg.param("ignore_duplicate_url_in_tests_and_config"))
    md_self_link_re = re.compile(r"\[(?P<lbl>https?://[^\]\s]+)\]\((?P=lbl)\)")
    exempt_dup_parts = {"test", "tests", "config", "schema"}

    findings: list[dict[str, Any]] = []
    metrics = {
        "github_urls_total": 0,
        "github_urls_pinned": 0,
        "github_urls_unpinned": 0,
        "urls_total": 0,
        "duplicate_urls_found": 0,
    }
    global_seen: dict[str, list[tuple[str, int]]] = {}

    for ctx in contexts:
        is_md = _is_markdown_path(ctx.abs_path, cfg)
        rel_parts_lower = {p.lower() for p in Path(ctx.rel_path).parts}
        skip_dup_for_file = ignore_dup_tests_cfg and bool(rel_parts_lower & exempt_dup_parts)
        local_seen: dict[str, list[tuple[str, int]]] = {}
        seen_store = global_seen if cross_file else local_seen
        for line_no, (line, fenced) in enumerate(
            zip(ctx.lines, ctx.in_code_fence),
            start=int(cfg.const("first_line_number")),
        ):
            if ignore_fences and is_md and fenced:
                continue
            scan_line = md_self_link_re.sub(lambda m: m.group("lbl"), line) if is_md else line
            for match in http_re.finditer(scan_line):
                norm_url = _normalize_url(match.group(0), trailing_punct)
                if not norm_url:
                    continue
                metrics["urls_total"] += 1
                col_no = match.start() + 1

                # Check 6b: duplicate HTTP(S) URLs
                if not skip_dup_for_file:
                    prior = seen_store.setdefault(norm_url, [])
                    prior.append((ctx.rel_path, line_no))
                    if len(prior) > max_dupes:
                        metrics["duplicate_urls_found"] += 1
                        if not _is_suppressed(ctx, line_no, "SML-DUP-001"):
                            first_path, first_line = prior[0]
                            loc_hint = (
                                f"{first_path}:{first_line}"
                                if first_path != ctx.rel_path
                                else f"line {first_line}"
                            )
                            findings.append(
                                _make_finding(
                                    cfg=cfg,
                                    rule_id="SML-DUP-001",
                                    rel_path=ctx.rel_path,
                                    line=line_no,
                                    column=col_no,
                                    message=(
                                        f"Duplicate URL '{norm_url}' "
                                        f"(occurrence {len(prior)}, first seen at {loc_hint})."
                                    ),
                                    snippet=line,
                                )
                            )

                # Check 1: unpinned GitHub blob/raw/tree/archive/git URLs
                ref_value = ""
                is_archive = False
                for pattern in (gh_path_re, gh_raw_re, gh_git_re):
                    ref_match = pattern.match(norm_url)
                    if ref_match:
                        ref_value = ref_match.group("ref")
                        if pattern is gh_path_re and "/archive/" in norm_url.lower():
                            is_archive = True
                        break
                if not ref_value:
                    continue
                if is_archive:
                    ref_value = archive_re.sub("", ref_value)
                metrics["github_urls_total"] += 1
                if _is_full_hex_sha(ref_value, hex_re, sha_len):
                    metrics["github_urls_pinned"] += 1
                else:
                    metrics["github_urls_unpinned"] += 1
                    if not _is_suppressed(ctx, line_no, "SML-URL-001"):
                        ref_kind = (
                            "mutable branch/tag ref"
                            if ref_value.lower() in mutable_refs
                            else "non-SHA ref"
                        )
                        findings.append(
                            _make_finding(
                                cfg=cfg,
                                rule_id="SML-URL-001",
                                rel_path=ctx.rel_path,
                                line=line_no,
                                column=col_no,
                                message=(
                                    f"Unpinned GitHub URL uses {ref_kind} '{ref_value}' "
                                    f"(expected {sha_len}-char commit SHA): {norm_url}"
                                ),
                                snippet=line,
                            )
                        )
    return findings, metrics


def _check_actions_uses(
    contexts: list[_FileContext],
    root: Path,
    single_file_mode: bool,
    cfg: ResolvedConfig,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    uses_re = re.compile(cfg.pattern("action_uses_line"))
    hex_re = re.compile(cfg.pattern("hex_sha"))
    docker_prefix = str(cfg.pattern("docker_ref_prefix"))
    docker_digest_marker = str(cfg.pattern("docker_digest_marker"))
    local_prefix = str(cfg.pattern("local_action_prefix"))
    sha_len = int(cfg.param("sha_hex_length"))
    docker_hex_len = int(cfg.param("docker_digest_hex_length"))

    findings: list[dict[str, Any]] = []
    metrics = {
        "actions_uses_total": 0,
        "actions_uses_pinned": 0,
        "actions_uses_unpinned": 0,
    }
    for ctx in contexts:
        if not _is_workflow_path(ctx.abs_path, root, single_file_mode, cfg):
            continue
        for line_no, line in enumerate(ctx.lines, start=int(cfg.const("first_line_number"))):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            match = uses_re.match(line)
            if not match:
                continue
            spec = match.group("spec")
            if spec.startswith(local_prefix):
                continue
            if spec.startswith(docker_prefix):
                metrics["actions_uses_total"] += 1
                pinned = False
                if docker_digest_marker in spec:
                    _, digest = spec.rsplit(docker_digest_marker, 1)
                    pinned = _is_full_hex_sha(digest, hex_re, docker_hex_len)
                if pinned:
                    metrics["actions_uses_pinned"] += 1
                else:
                    metrics["actions_uses_unpinned"] += 1
                    if not _is_suppressed(ctx, line_no, "SML-ACT-001"):
                        findings.append(
                            _make_finding(
                                cfg=cfg,
                                rule_id="SML-ACT-001",
                                rel_path=ctx.rel_path,
                                line=line_no,
                                column=match.start("spec") + 1,
                                message=(
                                    f"Unpinned container action ref '{spec}' "
                                    f"(expected @sha256:{docker_hex_len}-char digest)."
                                ),
                                snippet=line,
                            )
                        )
                continue
            if "@" not in spec:
                continue
            metrics["actions_uses_total"] += 1
            _, ref = spec.rsplit("@", 1)
            if _is_full_hex_sha(ref, hex_re, sha_len):
                metrics["actions_uses_pinned"] += 1
            else:
                metrics["actions_uses_unpinned"] += 1
                if not _is_suppressed(ctx, line_no, "SML-ACT-001"):
                    findings.append(
                        _make_finding(
                            cfg=cfg,
                            rule_id="SML-ACT-001",
                            rel_path=ctx.rel_path,
                            line=line_no,
                            column=match.start("spec") + 1,
                            message=(
                                f"Unpinned workflow action ref '{spec}' "
                                f"(expected {sha_len}-char commit SHA)."
                            ),
                            snippet=line,
                        )
                    )
    return findings, metrics


def _detect_license_families(text: str, cfg: ResolvedConfig) -> set[str]:
    lowered = text.lower()
    detected: set[str] = set()
    families: dict[str, list[str]] = cfg.taxonomy["license_families"]
    for family, aliases in families.items():
        for alias in aliases:
            pattern = r"(?<![a-z0-9])" + re.escape(alias.lower()) + r"(?![a-z0-9])"
            if re.search(pattern, lowered):
                detected.add(family)
                break
    return detected


def _extract_readme_license_claims(
    readme_text: str,
    cfg: ResolvedConfig,
) -> tuple[set[str], int]:
    negatives = [phrase.lower() for phrase in cfg.taxonomy.get("license_negative_phrases", [])]
    badge_re = re.compile(cfg.pattern("readme_license_badge"))
    phrase_re = re.compile(cfg.pattern("readme_license_phrase"))
    heading_re = re.compile(cfg.pattern("readme_license_heading"))
    any_heading_re = re.compile(cfg.pattern("markdown_heading"))

    claims: set[str] = set()
    first_claim_line = int(cfg.const("first_line_number"))
    found_line = False
    lines = readme_text.splitlines()

    def _record_hits(snippet_text: str, line_no: int) -> None:
        nonlocal first_claim_line, found_line
        lower_snip = snippet_text.lower()
        if any(neg in lower_snip for neg in negatives):
            return
        hits = _detect_license_families(snippet_text, cfg)
        if hits:
            claims.update(hits)
            if not found_line:
                first_claim_line = line_no
                found_line = True

    in_license_section = False
    for line_no, line in enumerate(lines, start=int(cfg.const("first_line_number"))):
        if heading_re.match(line):
            in_license_section = True
            continue
        if in_license_section:
            if any_heading_re.match(line):
                in_license_section = False
            else:
                _record_hits(line, line_no)
        for match in badge_re.finditer(line):
            _record_hits(match.group("claim"), line_no)
        for match in phrase_re.finditer(line):
            _record_hits(match.group("claim"), line_no)
    return claims, first_claim_line


def _find_root_file(root: Path, candidate_names: list[str]) -> Path | None:
    if not root.is_dir():
        return None
    wanted = {name.lower() for name in candidate_names}
    entries = sorted(root.iterdir(), key=lambda item: item.name)
    for entry in entries:
        if entry.is_file() and entry.name.lower() in wanted:
            return entry
    return None


def _check_license_consistency(
    root: Path,
    single_file_mode: bool,
    contexts_by_path: dict[Path, _FileContext],
    cfg: ResolvedConfig,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta = {
        "readme_found": False,
        "license_file_found": False,
        "readme_license_claims": [],
        "license_file_families": [],
    }
    if single_file_mode or not root.is_dir():
        return [], meta

    readme_path = _find_root_file(root, list(cfg.const("readme_filenames")))
    license_path = _find_root_file(root, list(cfg.const("license_filenames")))
    meta["readme_found"] = readme_path is not None
    meta["license_file_found"] = license_path is not None

    if readme_path is None:
        return [], meta

    readme_ctx = contexts_by_path.get(readme_path)
    readme_text = readme_ctx.text if readme_ctx else readme_path.read_text(encoding="utf-8", errors="replace")
    claims, claim_line = _extract_readme_license_claims(readme_text, cfg)
    meta["readme_license_claims"] = sorted(claims)

    rel_readme = readme_path.relative_to(root).as_posix()
    if claims and license_path is None:
        if readme_ctx and _is_suppressed(readme_ctx, claim_line, "SML-LIC-001"):
            return [], meta
        claim_list = ", ".join(sorted(claims))
        return (
            [
                _make_finding(
                    cfg=cfg,
                    rule_id="SML-LIC-001",
                    rel_path=rel_readme,
                    line=claim_line,
                    column=int(cfg.const("first_column_number")),
                    message=(
                        f"README claims license ({claim_list}) "
                        f"but no LICENSE file exists at target root."
                    ),
                    snippet=claim_list,
                )
            ],
            meta,
        )

    if claims and license_path is not None:
        license_text = license_path.read_text(encoding="utf-8", errors="replace")
        file_families = _detect_license_families(license_text, cfg)
        meta["license_file_families"] = sorted(file_families)
        if file_families and not (claims & file_families):
            if readme_ctx and _is_suppressed(readme_ctx, claim_line, "SML-LIC-002"):
                return [], meta
            return (
                [
                    _make_finding(
                        cfg=cfg,
                        rule_id="SML-LIC-002",
                        rel_path=rel_readme,
                        line=claim_line,
                        column=int(cfg.const("first_column_number")),
                        message=(
                            f"README license claim ({', '.join(sorted(claims))}) conflicts "
                            f"with {license_path.name} ({', '.join(sorted(file_families))})."
                        ),
                        snippet=f"README={sorted(claims)} FILE={sorted(file_families)}",
                    )
                ],
                meta,
            )
    return [], meta


def _extract_manifest_records(
    raw: Any,
    cfg: ResolvedConfig,
) -> tuple[str, dict[str, dict[str, str]]]:
    collection_keys = list(cfg.const("manifest_collection_keys"))
    id_keys = list(cfg.const("manifest_id_keys"))
    version_keys = list(cfg.const("manifest_version_keys"))
    path_keys = list(cfg.const("manifest_path_keys"))

    top_version = ""
    items: list[Any] = []
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict):
        for key in version_keys:
            if isinstance(raw.get(key), str):
                top_version = raw[key].strip()
                break
        found_collection = False
        for key in collection_keys:
            if isinstance(raw.get(key), list):
                items = raw[key]
                found_collection = True
                break
        if not found_collection:
            if any(isinstance(raw.get(k), str) for k in id_keys):
                items = [raw]

    records: dict[str, dict[str, str]] = {}
    for entry in items:
        if not isinstance(entry, dict):
            continue
        entry_id = ""
        for key in id_keys:
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                entry_id = val.strip().lower()
                break
        if not entry_id:
            continue
        version_val = ""
        for key in version_keys:
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                version_val = val.strip()
                break
        path_val = ""
        for key in path_keys:
            val = entry.get(key)
            if isinstance(val, str) and val.strip():
                path_val = val.strip().removeprefix("./").rstrip("/")
                break
        records[entry_id] = {"version": version_val, "path": path_val}
    return top_version, records


def _check_manifest_parity(
    root: Path,
    single_file_mode: bool,
    cfg: ResolvedConfig,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    meta: dict[str, Any] = {"manifests_found": [], "manifest_count": 0}
    if single_file_mode or not root.is_dir():
        return [], meta

    primary_rels = list(cfg.const("primary_manifest_relpaths"))
    secondary_rels = list(cfg.const("secondary_manifest_relpaths"))
    ordered_rels = primary_rels + secondary_rels
    findings: list[dict[str, Any]] = []
    parsed: list[tuple[str, str, dict[str, dict[str, str]]]] = []

    for rel in ordered_rels:
        candidate = root / rel
        if not candidate.is_file():
            continue
        meta["manifests_found"].append(rel)
        try:
            raw = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(
                _make_finding(
                    cfg=cfg,
                    rule_id="SML-MAN-002",
                    rel_path=rel,
                    line=int(cfg.const("first_line_number")),
                    column=int(cfg.const("first_column_number")),
                    message=f"Failed to parse manifest '{rel}': {exc}",
                )
            )
            continue
        if not isinstance(raw, (dict, list)):
            findings.append(
                _make_finding(
                    cfg=cfg,
                    rule_id="SML-MAN-002",
                    rel_path=rel,
                    line=int(cfg.const("first_line_number")),
                    column=int(cfg.const("first_column_number")),
                    message=f"Manifest '{rel}' root must be a JSON object or array.",
                )
            )
            continue
        top_ver, recs = _extract_manifest_records(raw, cfg)
        parsed.append((rel, top_ver, recs))

    meta["manifest_count"] = len(meta["manifests_found"])
    min_count = int(cfg.const("min_manifest_count_for_parity"))
    if len(parsed) < min_count:
        return findings, meta

    base_rel, base_ver, base_recs = parsed[0]
    for other_rel, other_ver, other_recs in parsed[1:]:
        if base_ver and other_ver and base_ver != other_ver:
            findings.append(
                _make_finding(
                    cfg=cfg,
                    rule_id="SML-MAN-001",
                    rel_path=other_rel,
                    line=int(cfg.const("first_line_number")),
                    column=int(cfg.const("first_column_number")),
                    message=(
                        f"Top-level manifest version drift: '{base_rel}' has "
                        f"'{base_ver}' while '{other_rel}' has '{other_ver}'."
                    ),
                )
            )
        all_ids = sorted(set(base_recs.keys()) | set(other_recs.keys()))
        for entry_id in all_ids:
            in_base = entry_id in base_recs
            in_other = entry_id in other_recs
            if in_base and not in_other:
                findings.append(
                    _make_finding(
                        cfg=cfg,
                        rule_id="SML-MAN-001",
                        rel_path=other_rel,
                        line=int(cfg.const("first_line_number")),
                        column=int(cfg.const("first_column_number")),
                        message=(
                            f"Manifest drift: entry '{entry_id}' exists in "
                            f"'{base_rel}' but is missing from '{other_rel}'."
                        ),
                    )
                )
            elif in_other and not in_base:
                findings.append(
                    _make_finding(
                        cfg=cfg,
                        rule_id="SML-MAN-001",
                        rel_path=other_rel,
                        line=int(cfg.const("first_line_number")),
                        column=int(cfg.const("first_column_number")),
                        message=(
                            f"Manifest drift: entry '{entry_id}' exists in "
                            f"'{other_rel}' but is missing from '{base_rel}'."
                        ),
                    )
                )
            else:
                b_rec = base_recs[entry_id]
                o_rec = other_recs[entry_id]
                if b_rec["version"] and o_rec["version"] and b_rec["version"] != o_rec["version"]:
                    findings.append(
                        _make_finding(
                            cfg=cfg,
                            rule_id="SML-MAN-001",
                            rel_path=other_rel,
                            line=int(cfg.const("first_line_number")),
                            column=int(cfg.const("first_column_number")),
                            message=(
                                f"Manifest version drift for '{entry_id}': "
                                f"'{base_rel}'={b_rec['version']} vs '{other_rel}'={o_rec['version']}."
                            ),
                        )
                    )
                if b_rec["path"] and o_rec["path"] and b_rec["path"] != o_rec["path"]:
                    findings.append(
                        _make_finding(
                            cfg=cfg,
                            rule_id="SML-MAN-001",
                            rel_path=other_rel,
                            line=int(cfg.const("first_line_number")),
                            column=int(cfg.const("first_column_number")),
                            message=(
                                f"Manifest path drift for '{entry_id}': "
                                f"'{base_rel}'={b_rec['path']} vs '{other_rel}'={o_rec['path']}."
                            ),
                        )
                    )
    return findings, meta


def _split_table_cells(line: str, inline_code_re: re.Pattern[str]) -> list[str]:
    masked = inline_code_re.sub(lambda m: "x" * len(m.group(0)), line)
    masked = masked.replace(r"\|", "ESCAPEDPIPE")
    stripped = masked.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _has_unescaped_pipe(line: str, inline_code_re: re.Pattern[str]) -> bool:
    masked = inline_code_re.sub("", line).replace(r"\|", "")
    return "|" in masked


def _check_markdown_tables(
    contexts: list[_FileContext],
    cfg: ResolvedConfig,
) -> list[dict[str, Any]]:
    inline_code_re = re.compile(cfg.pattern("inline_code_span"))
    min_dashes = int(cfg.const("min_table_separator_dashes"))
    min_cols = int(cfg.const("min_table_columns"))
    sep_template = str(cfg.pattern("table_separator_cell"))
    sep_re = re.compile(sep_template.replace("min_dashes", str(min_dashes)))
    ignore_fences = bool(cfg.param("ignore_code_fences_for_tables"))
    first_line = int(cfg.const("first_line_number"))

    findings: list[dict[str, Any]] = []
    for ctx in contexts:
        if not _is_markdown_path(ctx.abs_path, cfg):
            continue
        idx = 0
        total = len(ctx.lines)
        while idx + 1 < total:
            if ignore_fences and (ctx.in_code_fence[idx] or ctx.in_code_fence[idx + 1]):
                idx += 1
                continue
            header_line = ctx.lines[idx]
            sep_line = ctx.lines[idx + 1]
            if not _has_unescaped_pipe(header_line, inline_code_re) or not _has_unescaped_pipe(
                sep_line, inline_code_re
            ):
                idx += 1
                continue
            sep_cells = _split_table_cells(sep_line, inline_code_re)
            if len(sep_cells) < min_cols or not all(sep_re.match(cell) for cell in sep_cells):
                idx += 1
                continue
            header_cells = _split_table_cells(header_line, inline_code_re)
            expected_cols = len(header_cells)
            if len(sep_cells) != expected_cols:
                sep_line_no = idx + 1 + first_line
                if not _is_suppressed(ctx, sep_line_no, "SML-TBL-001"):
                    findings.append(
                        _make_finding(
                            cfg=cfg,
                            rule_id="SML-TBL-001",
                            rel_path=ctx.rel_path,
                            line=sep_line_no,
                            column=int(cfg.const("first_column_number")),
                            message=(
                                f"Markdown table separator has {len(sep_cells)} columns; "
                                f"header has {expected_cols}."
                            ),
                            snippet=sep_line,
                        )
                    )
            row_idx = idx + 1 + 1
            while row_idx < total:
                if ignore_fences and ctx.in_code_fence[row_idx]:
                    break
                row_line = ctx.lines[row_idx]
                if not row_line.strip() or not _has_unescaped_pipe(row_line, inline_code_re):
                    break
                row_cells = _split_table_cells(row_line, inline_code_re)
                if len(row_cells) != expected_cols:
                    row_line_no = row_idx + first_line
                    if not _is_suppressed(ctx, row_line_no, "SML-TBL-001"):
                        findings.append(
                            _make_finding(
                                cfg=cfg,
                                rule_id="SML-TBL-001",
                                rel_path=ctx.rel_path,
                                line=row_line_no,
                                column=int(cfg.const("first_column_number")),
                                message=(
                                    f"Markdown table row has {len(row_cells)} columns; "
                                    f"header has {expected_cols}."
                                ),
                                snippet=row_line,
                            )
                        )
                row_idx += 1
            idx = row_idx
    return findings


def _approx_tokens(byte_count: int, chars_per_token: int) -> int:
    if byte_count <= 0:
        return 0
    return (byte_count + chars_per_token - 1) // chars_per_token


def _split_frontmatter_and_body(text: str, delimiter: str) -> tuple[str, str, bool]:
    clean = text.lstrip("\ufeff")
    lines = clean.splitlines(keepends=True)
    if not lines:
        return "", "", False
    if lines[0].strip() != delimiter:
        return "", clean, False
    for idx in range(1, len(lines)):
        if lines[idx].strip() == delimiter:
            frontmatter = "".join(lines[: idx + 1])
            body = "".join(lines[idx + 1 :])
            return frontmatter, body, True
    return "", clean, False


def _locate_entry_document(target: Path, cfg: ResolvedConfig) -> tuple[Path, Path | None]:
    if target.is_file():
        return target.parent, target
    entry_names = list(cfg.const("entry_document_names"))
    found = _find_root_file(target, entry_names)
    if found is not None:
        return target, found
    readme = _find_root_file(target, list(cfg.const("readme_filenames")))
    return target, readme


def _collect_reference_files(root: Path, entry_doc: Path | None, cfg: ResolvedConfig) -> list[Path]:
    if not root.is_dir():
        return []
    ref_dir_names = {name.lower() for name in cfg.const("references_dir_names")}
    excluded = set(cfg.const("excluded_dir_names"))
    max_file_bytes = int(cfg.const("max_file_bytes"))
    probe_bytes = int(cfg.const("binary_probe_bytes"))
    refs: list[Path] = []
    for child in sorted(root.iterdir(), key=lambda item: item.name):
        if not child.is_dir() or child.name.lower() not in ref_dir_names:
            continue
        for walk_root, dirs, files in os.walk(child):
            dirs[:] = sorted(name for name in dirs if name not in excluded)
            walk_path = Path(walk_root)
            for filename in sorted(files):
                candidate = walk_path / filename
                if entry_doc is not None and candidate.resolve() == entry_doc.resolve():
                    continue
                try:
                    size = candidate.stat().st_size
                except OSError:
                    continue
                if size > max_file_bytes or _is_binary_file(candidate, probe_bytes):
                    continue
                refs.append(candidate)
    return refs


def _safe_ratio(numerator: int, denominator: int, precision: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, precision)


def _evaluate_token_budget(
    target: Path,
    cfg: ResolvedConfig,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    root, entry_doc = _locate_entry_document(target, cfg)
    chars_per_token = int(cfg.param("approx_chars_per_token"))
    delimiter = str(cfg.const("frontmatter_delimiter"))
    precision = int(cfg.const("ratio_precision"))
    fm_max_b = int(cfg.param("frontmatter_max_bytes"))
    fm_max_t = int(cfg.param("frontmatter_max_tokens"))
    body_max_b = int(cfg.param("body_max_bytes"))
    body_max_t = int(cfg.param("body_max_tokens"))
    ref_max_b = int(cfg.param("references_max_bytes"))
    ref_max_t = int(cfg.param("references_max_tokens"))
    total_max_t = int(cfg.param("total_max_tokens"))

    if entry_doc is None or not entry_doc.is_file():
        return (
            {
                "tool": cfg.const("tool_name"),
                "version": cfg.const("tool_version"),
                "target": str(target),
                "regime": cfg.regime,
                "applicable": False,
                "entry_document": None,
                "has_frontmatter": False,
                "approx_chars_per_token": chars_per_token,
                "tiers": {},
                "reference_files": [],
                "within_budget": True,
            },
            [],
        )

    doc_text = entry_doc.read_text(encoding="utf-8", errors="replace")
    fm_text, body_text, has_fm = _split_frontmatter_and_body(doc_text, delimiter)
    fm_bytes = len(fm_text.encode("utf-8"))
    body_bytes = len(body_text.encode("utf-8"))
    fm_tokens = _approx_tokens(fm_bytes, chars_per_token)
    body_tokens = _approx_tokens(body_bytes, chars_per_token)

    ref_files = (
        _collect_reference_files(root, entry_doc, cfg)
        if (target.is_dir() or entry_doc.name.lower() in {n.lower() for n in cfg.const("entry_document_names")})
        else []
    )
    ref_details: list[dict[str, Any]] = []
    ref_bytes = 0
    ref_chars = 0
    for ref_path in ref_files:
        raw_ref = ref_path.read_text(encoding="utf-8", errors="replace")
        r_bytes = len(raw_ref.encode("utf-8"))
        r_chars = len(raw_ref)
        ref_bytes += r_bytes
        ref_chars += r_chars
        ref_details.append(
            {
                "path": ref_path.relative_to(root).as_posix(),
                "bytes": r_bytes,
                "chars": r_chars,
                "approx_tokens": _approx_tokens(r_bytes, chars_per_token),
            }
        )
    ref_tokens = _approx_tokens(ref_bytes, chars_per_token)
    total_bytes = fm_bytes + body_bytes + ref_bytes
    total_chars = len(fm_text) + len(body_text) + ref_chars
    total_tokens = fm_tokens + body_tokens + ref_tokens

    tiers = {
        "frontmatter": {
            "bytes": fm_bytes,
            "chars": len(fm_text),
            "approx_tokens": fm_tokens,
            "limit_bytes": fm_max_b,
            "limit_tokens": fm_max_t,
            "share_ratio": _safe_ratio(fm_tokens, total_tokens, precision),
            "within_budget": fm_bytes <= fm_max_b and fm_tokens <= fm_max_t,
        },
        "body": {
            "bytes": body_bytes,
            "chars": len(body_text),
            "approx_tokens": body_tokens,
            "limit_bytes": body_max_b,
            "limit_tokens": body_max_t,
            "share_ratio": _safe_ratio(body_tokens, total_tokens, precision),
            "within_budget": body_bytes <= body_max_b and body_tokens <= body_max_t,
        },
        "references": {
            "bytes": ref_bytes,
            "chars": ref_chars,
            "approx_tokens": ref_tokens,
            "limit_bytes": ref_max_b,
            "limit_tokens": ref_max_t,
            "share_ratio": _safe_ratio(ref_tokens, total_tokens, precision),
            "within_budget": ref_bytes <= ref_max_b and ref_tokens <= ref_max_t,
        },
        "total": {
            "bytes": total_bytes,
            "chars": total_chars,
            "approx_tokens": total_tokens,
            "limit_tokens": total_max_t,
            "share_ratio": 1.0 if total_tokens > 0 else 0.0,
            "within_budget": total_tokens <= total_max_t,
        },
    }

    rel_entry = entry_doc.relative_to(root).as_posix()
    findings: list[dict[str, Any]] = []
    for tier_name, tier in tiers.items():
        if tier["within_budget"]:
            continue
        limit_parts: list[str] = []
        if "limit_bytes" in tier and tier["bytes"] > tier["limit_bytes"]:
            limit_parts.append(f"{tier['bytes']} bytes > {tier['limit_bytes']}")
        if tier["approx_tokens"] > tier["limit_tokens"]:
            limit_parts.append(f"{tier['approx_tokens']} approx tokens > {tier['limit_tokens']}")
        findings.append(
            _make_finding(
                cfg=cfg,
                rule_id="SML-TOK-001",
                rel_path=rel_entry,
                line=int(cfg.const("first_line_number")),
                column=int(cfg.const("first_column_number")),
                message=f"Token budget exceeded for tier '{tier_name}': {', '.join(limit_parts)}.",
                snippet=f"regime={cfg.regime} tier={tier_name}",
            )
        )

    all_within = all(bool(tier["within_budget"]) for tier in tiers.values())
    budget_report = {
        "tool": cfg.const("tool_name"),
        "version": cfg.const("tool_version"),
        "target": str(target),
        "regime": cfg.regime,
        "applicable": True,
        "entry_document": rel_entry,
        "has_frontmatter": has_fm,
        "approx_chars_per_token": chars_per_token,
        "tiers": tiers,
        "reference_files": ref_details,
        "within_budget": all_within,
    }
    return budget_report, findings


def analyze_token_budget(
    target_path: str | Path,
    regime: str | None = None,
    config_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Compute progressive-disclosure byte and approx-token budget breakdown."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    cfg = load_config(regime=regime, config_dir=config_dir)
    budget, findings = _evaluate_token_budget(target, cfg)
    budget["findings"] = findings
    return budget


def _build_summary(findings: list[dict[str, Any]], cfg: ResolvedConfig) -> dict[str, Any]:
    counts: dict[str, int] = {"error": 0, "warning": 0, "info": 0}
    by_rule: dict[str, int] = {}
    total_weight = 0
    for item in findings:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1
        rule_id = item["rule_id"]
        by_rule[rule_id] = by_rule.get(rule_id, 0) + 1
        total_weight += int(item["weight"])
    return {
        "total_findings": len(findings),
        "error_count": counts.get("error", 0),
        "warning_count": counts.get("warning", 0),
        "info_count": counts.get("info", 0),
        "total_weight": total_weight,
        "by_rule": dict(sorted(by_rule.items())),
    }


def lint_target(
    target_path: str | Path,
    regime: str | None = None,
    config_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run all deterministic static checks on a file or directory target."""
    target = Path(target_path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    cfg = load_config(regime=regime, config_dir=config_dir)
    single_file_mode = target.is_file()
    root, files = _collect_target_files(target, cfg)
    fence_markers = list(cfg.const("code_fence_markers"))
    precision = int(cfg.const("ratio_precision"))

    contexts: list[_FileContext] = []
    contexts_by_path: dict[Path, _FileContext] = {}
    findings: list[dict[str, Any]] = []

    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        rel_path = path.relative_to(root).as_posix()
        in_fence = _compute_code_fence_flags(lines, fence_markers)
        suppressions, bypass_findings = _scan_bypass_comments(
            lines,
            rel_path,
            in_fence,
            _is_markdown_path(path, cfg),
            cfg,
        )
        findings.extend(bypass_findings)
        ctx = _FileContext(
            abs_path=path,
            rel_path=rel_path,
            text=text,
            lines=lines,
            in_code_fence=in_fence,
            suppressions=suppressions,
        )
        contexts.append(ctx)
        contexts_by_path[path] = ctx

    url_findings, url_metrics = _check_github_urls_and_duplicates(contexts, cfg)
    findings.extend(url_findings)

    action_findings, action_metrics = _check_actions_uses(contexts, root, single_file_mode, cfg)
    findings.extend(action_findings)

    license_findings, license_meta = _check_license_consistency(
        root, single_file_mode, contexts_by_path, cfg
    )
    findings.extend(license_findings)

    manifest_findings, manifest_meta = _check_manifest_parity(root, single_file_mode, cfg)
    findings.extend(manifest_findings)

    table_findings = _check_markdown_tables(contexts, cfg)
    findings.extend(table_findings)

    copy_findings = _check_forbidden_static_phrasing(contexts, cfg)
    findings.extend(copy_findings)

    budget_report, budget_findings = _evaluate_token_budget(target, cfg)
    findings.extend(budget_findings)

    findings.sort(
        key=lambda item: (item["path"], item["line"], item["column"], item["rule_id"], item["message"])
    )
    summary = _build_summary(findings, cfg)
    metrics: dict[str, Any] = {}
    metrics.update(url_metrics)
    metrics.update(action_metrics)
    metrics["pinned_github_url_ratio"] = _safe_ratio(
        url_metrics["github_urls_pinned"],
        url_metrics["github_urls_total"],
        precision,
    )
    metrics["pinned_action_ratio"] = _safe_ratio(
        action_metrics["actions_uses_pinned"],
        action_metrics["actions_uses_total"],
        precision,
    )
    metrics["license"] = license_meta
    metrics["manifests"] = manifest_meta

    return {
        "tool": cfg.const("tool_name"),
        "version": cfg.const("tool_version"),
        "target": str(target),
        "regime": cfg.regime,
        "grid_id": cfg.grid.grid_id,
        "grid_generation": cfg.grid.generation,
        "saturated_axes": list(cfg.saturated_axes),
        "files_scanned": len(contexts),
        "metrics": metrics,
        "summary": summary,
        "token_budget": budget_report,
        "findings": findings,
    }


def _check_forbidden_static_phrasing(
    contexts: list[_FileContext],
    cfg: ResolvedConfig,
) -> list[dict[str, Any]]:
    pattern_hex = str(cfg.taxonomy["gates"]["forbidden_copy_regex_hex"])
    regex = re.compile(bytes.fromhex(pattern_hex).decode("utf-8"), re.IGNORECASE)
    rule_id = "SML-CPY-001"
    start_line = int(cfg.const("first_line_number"))
    findings: list[dict[str, Any]] = []
    for ctx in contexts:
        for line_no, line in enumerate(ctx.lines, start=start_line):
            if rule_id in ctx.suppressions.get(line_no, set()):
                continue
            match = regex.search(line)
            if match:
                findings.append(
                    _make_finding(
                        cfg=cfg,
                        rule_id=rule_id,
                        rel_path=ctx.rel_path,
                        line=line_no,
                        column=match.start() + 1,
                        message=f"Banned static/binary phrasing '{match.group(0)}' detected.",
                        snippet=line,
                    )
                )
    return findings

