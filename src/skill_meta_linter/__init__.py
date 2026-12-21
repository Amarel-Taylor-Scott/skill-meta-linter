"""Pure-stdlib static specification, supply-chain pinning, and budget linter."""

from .baseline import (
    compute_finding_fingerprint,
    filter_against_baseline,
    load_baseline,
    write_baseline,
)
from .checks import analyze_token_budget, lint_target
from .git_diff import (
    GitDiffError,
    collect_changed_paths,
    filter_findings_to_changed_paths,
    filter_pr_baseline,
)
from .grid_runtime import (
    GridLedger,
    NodeGrid,
    ParameterBounds,
    ResolvedConfig,
    get_grid_status,
    load_config,
)
from .sarif import format_text, to_sarif

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "GitDiffError",
    "GridLedger",
    "NodeGrid",
    "ParameterBounds",
    "ResolvedConfig",
    "analyze_token_budget",
    "collect_changed_paths",
    "compute_finding_fingerprint",
    "filter_against_baseline",
    "filter_findings_to_changed_paths",
    "filter_pr_baseline",
    "format_text",
    "get_grid_status",
    "lint_target",
    "load_baseline",
    "load_config",
    "to_sarif",
    "write_baseline",
]
