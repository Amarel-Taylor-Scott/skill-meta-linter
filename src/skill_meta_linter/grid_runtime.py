"""Configuration settings grid runtime with bounds clamping and ledger tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import sys
from typing import Any

GRID_FILENAME = "linter_grid.json"
TAXONOMY_FILENAME = "rules_taxonomy.json"
SHARE_SUBPATH_PARTS = ("share", "skill_meta_linter", "config")


class ConfigError(ValueError):
    """Raised when grid or taxonomy configuration is missing or invalid."""


@dataclass(frozen=True)
class ParameterBounds:
    """Declared axis bounds supporting clamping and saturation checks."""

    name: str
    kind: str
    low: int | float | None = None
    high: int | float | None = None
    step: int | float | None = None
    choices: tuple[Any, ...] = ()

    def clamp(self, value: Any) -> Any:
        if self.kind == "boolean":
            return bool(value)
        if self.kind == "choice":
            if value not in self.choices:
                raise ConfigError(
                    f"Axis '{self.name}' value {value!r} not in {self.choices!r}"
                )
            return value
        if self.kind == "integer_range":
            num = int(value)
            if self.low is not None and num < int(self.low):
                return int(self.low)
            if self.high is not None and num > int(self.high):
                return int(self.high)
            return num
        if self.kind == "float_range":
            num_f = float(value)
            if self.low is not None and num_f < float(self.low):
                return float(self.low)
            if self.high is not None and num_f > float(self.high):
                return float(self.high)
            return num_f
        raise ConfigError(f"Unsupported axis kind '{self.kind}' on '{self.name}'")

    def is_saturated(self, value: Any) -> bool:
        if self.kind in {"integer_range", "float_range"}:
            return (self.low is not None and value == self.low) or (
                self.high is not None and value == self.high
            )
        return False


@dataclass
class GridLedger:
    """Tracks lifecycle progression for named configuration grid cells."""

    lifecycle_order: tuple[str, ...]
    states: dict[str, list[str]] = field(default_factory=dict)

    def current_stage(self, cell_name: str) -> str:
        history = self.states.get(cell_name, [])
        if not history:
            return self.lifecycle_order[0]
        return history[-1]

    def advance(self, cell_name: str, target_stage: str) -> str:
        if target_stage not in self.lifecycle_order:
            raise ConfigError(f"Unknown lifecycle stage '{target_stage}'")
        history = self.states.setdefault(cell_name, [])
        current_idx = -1
        if history:
            current_idx = self.lifecycle_order.index(history[-1])
        target_idx = self.lifecycle_order.index(target_stage)
        if target_idx < current_idx:
            raise ConfigError(
                f"Cannot regress cell '{cell_name}' from '{history[-1]}' to '{target_stage}'"
            )
        for stage in self.lifecycle_order[current_idx + 1 : target_idx + 1]:
            history.append(stage)
        return self.current_stage(cell_name)

    def as_dict(self) -> dict[str, dict[str, Any]]:
        return {
            name: {"stage": self.current_stage(name), "history": list(history)}
            for name, history in sorted(self.states.items())
        }


@dataclass(frozen=True)
class NodeGrid:
    """Multi-dimensional configuration settings grid loaded from JSON."""

    schema_id: str
    grid_id: str
    generation: int
    default_regime: str
    lifecycle_order: tuple[str, ...]
    axes: dict[str, ParameterBounds]
    constraints: tuple[dict[str, Any], ...]
    boundary_expansion_policy: dict[str, Any]
    constants: dict[str, Any]
    regimes: dict[str, dict[str, Any]]
    ledger: GridLedger

    def resolve_cell(
        self,
        regime: str | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> tuple[str, dict[str, Any], list[str]]:
        selected = regime or self.default_regime
        if selected not in self.regimes:
            valid = ", ".join(sorted(self.regimes.keys()))
            raise ConfigError(f"Unknown regime '{selected}'. Valid regimes: {valid}")
        raw_cell = dict(self.regimes[selected])
        raw_cell.pop("status", None)
        if overrides:
            raw_cell.update(overrides)
        clamped: dict[str, Any] = {}
        saturated: list[str] = []
        for axis_name, bounds in self.axes.items():
            if axis_name not in raw_cell:
                raise ConfigError(f"Regime '{selected}' missing axis '{axis_name}'")
            value = bounds.clamp(raw_cell[axis_name])
            clamped[axis_name] = value
            if bounds.is_saturated(value):
                saturated.append(axis_name)
        self._check_constraints(clamped)
        return selected, clamped, sorted(saturated)

    def _check_constraints(self, cell: dict[str, Any]) -> None:
        for rule in self.constraints:
            ctype = rule.get("type")
            left = rule.get("left")
            right = rule.get("right")
            cid = rule.get("id", "unnamed")
            if left not in cell or right not in cell:
                raise ConfigError(f"Constraint '{cid}' references unknown axis")
            lval = cell[left]
            rval = cell[right]
            if ctype == "lt" and not (lval < rval):
                raise ConfigError(f"Constraint '{cid}' failed: {left} ({lval}) < {right} ({rval})")
            if ctype == "lte" and not (lval <= rval):
                raise ConfigError(f"Constraint '{cid}' failed: {left} ({lval}) <= {right} ({rval})")
            if ctype == "gt" and not (lval > rval):
                raise ConfigError(f"Constraint '{cid}' failed: {left} ({lval}) > {right} ({rval})")
            if ctype == "gte" and not (lval >= rval):
                raise ConfigError(f"Constraint '{cid}' failed: {left} ({lval}) >= {right} ({rval})")


@dataclass(frozen=True)
class ResolvedConfig:
    """Active grid cell paired with global constants and rules taxonomy."""

    config_dir: Path
    grid: NodeGrid
    regime: str
    params: dict[str, Any]
    saturated_axes: tuple[str, ...]
    constants: dict[str, Any]
    taxonomy: dict[str, Any]

    def const(self, key: str) -> Any:
        return self.constants[key]

    def param(self, key: str) -> Any:
        return self.params[key]

    def rule(self, rule_id: str) -> dict[str, Any]:
        return self.taxonomy["rules"][rule_id]

    def pattern(self, key: str) -> Any:
        return self.taxonomy["patterns"][key]


def discover_config_dir(explicit: str | Path | None = None) -> Path:
    """Locate configuration directory from override, source tree, or install prefix."""
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    package_root = Path(__file__).resolve().parent.parent.parent
    candidates.append(package_root / "config")
    share_dir = Path(sys.prefix)
    for part in SHARE_SUBPATH_PARTS:
        share_dir = share_dir / part
    candidates.append(share_dir)
    for candidate in candidates:
        if (candidate / GRID_FILENAME).is_file() and (candidate / TAXONOMY_FILENAME).is_file():
            return candidate
    searched = ", ".join(str(path) for path in candidates)
    raise ConfigError(f"Could not locate config files. Searched: {searched}")


def _load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ConfigError(f"Expected JSON object in {path}")
    return data


def _build_grid(raw: dict[str, Any]) -> NodeGrid:
    axes: dict[str, ParameterBounds] = {}
    for axis_name, spec in raw["axes"].items():
        axes[axis_name] = ParameterBounds(
            name=axis_name,
            kind=spec["kind"],
            low=spec.get("low"),
            high=spec.get("high"),
            step=spec.get("step"),
            choices=tuple(spec.get("choices", ())),
        )
    lifecycle = tuple(raw["lifecycle_order"])
    states: dict[str, list[str]] = {}
    for name, entry in raw.get("ledger", {}).items():
        states[name] = list(entry.get("history", []))
    ledger = GridLedger(lifecycle_order=lifecycle, states=states)
    return NodeGrid(
        schema_id=raw["schema_id"],
        grid_id=raw["grid_id"],
        generation=int(raw["generation"]),
        default_regime=raw["default_regime"],
        lifecycle_order=lifecycle,
        axes=axes,
        constraints=tuple(raw.get("constraints", ())),
        boundary_expansion_policy=dict(raw.get("boundary_expansion_policy", {})),
        constants=dict(raw["constants"]),
        regimes={k: dict(v) for k, v in raw["regimes"].items()},
        ledger=ledger,
    )


def load_config(
    regime: str | None = None,
    config_dir: str | Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> ResolvedConfig:
    """Load grid and taxonomy JSON files and resolve an active regime cell."""
    resolved_dir = discover_config_dir(config_dir)
    raw_grid = _load_json(resolved_dir / GRID_FILENAME)
    taxonomy = _load_json(resolved_dir / TAXONOMY_FILENAME)
    grid = _build_grid(raw_grid)
    selected_regime, clamped, saturated = grid.resolve_cell(
        regime=regime,
        overrides=overrides,
    )
    return ResolvedConfig(
        config_dir=resolved_dir,
        grid=grid,
        regime=selected_regime,
        params=clamped,
        saturated_axes=tuple(saturated),
        constants=grid.constants,
        taxonomy=taxonomy,
    )


def get_grid_status(
    regime: str | None = None,
    config_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Return structured status summary for the configuration settings grid."""
    cfg = load_config(regime=regime, config_dir=config_dir)
    regime_summaries: dict[str, dict[str, Any]] = {}
    for name in sorted(cfg.grid.regimes.keys()):
        _, cell, saturated = cfg.grid.resolve_cell(regime=name)
        regime_summaries[name] = {
            "stage": cfg.grid.ledger.current_stage(name),
            "saturated_axes": saturated,
            "parameters": cell,
        }
    return {
        "tool": cfg.const("tool_name"),
        "version": cfg.const("tool_version"),
        "schema_id": cfg.grid.schema_id,
        "grid_id": cfg.grid.grid_id,
        "generation": cfg.grid.generation,
        "config_dir": str(cfg.config_dir),
        "default_regime": cfg.grid.default_regime,
        "active_regime": cfg.regime,
        "lifecycle_order": list(cfg.grid.lifecycle_order),
        "axes_count": len(cfg.grid.axes),
        "constraints_count": len(cfg.grid.constraints),
        "rules_count": len(cfg.taxonomy["rules"]),
        "boundary_expansion_policy": cfg.grid.boundary_expansion_policy,
        "regimes": regime_summaries,
        "ledger": cfg.grid.ledger.as_dict(),
    }
