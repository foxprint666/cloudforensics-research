"""Shared statistics, determinism, and JSON/CSV/JSONL output helpers for Stage 7 experiments."""

from __future__ import annotations

import csv
import json
import math
import os
from pathlib import Path
from typing import Any


def percentile(values: list[float], p: float) -> float:
    """Compute percentile p in [0, 100] using linear interpolation."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (p / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return float(ordered[lo])
    frac = rank - lo
    return float(ordered[lo] + frac * (ordered[hi] - ordered[lo]))


def summarize_latencies_ms(values_ms: list[float]) -> dict[str, float | int]:
    """Return count, min, median (p50), p95, p99, max, and mean in milliseconds."""
    if not values_ms:
        return {
            "count": 0,
            "min_ms": 0.0,
            "median_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
            "mean_ms": 0.0,
        }
    ordered = sorted(values_ms)
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 4),
        "median_ms": round(percentile(ordered, 50.0), 4),
        "p95_ms": round(percentile(ordered, 95.0), 4),
        "p99_ms": round(percentile(ordered, 99.0), 4),
        "max_ms": round(ordered[-1], 4),
        "mean_ms": round(sum(ordered) / len(ordered), 4),
    }


def get_results_dir(override: str | None = None) -> Path:
    """Resolve writable results directory (container /results or repo results/)."""
    candidates = []
    if override:
        candidates.append(Path(override))
    env_dir = os.getenv("EXPERIMENT_RESULTS_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    repo_results = Path(__file__).resolve().parents[1] / "results"
    candidates.append(repo_results)

    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            return candidate
        except OSError:
            continue
    repo_results.mkdir(parents=True, exist_ok=True)
    return repo_results


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def write_csv(
    path: Path,
    rows: list[dict[str, Any]],
    fieldnames: list[str] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows and not fieldnames:
        path.write_text("", encoding="utf-8")
        return path
    cols = fieldnames or list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in cols})
    return path


def append_jsonl(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, default=str) + "\n")
    return path
