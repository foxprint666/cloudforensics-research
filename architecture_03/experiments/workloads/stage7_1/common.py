"""Shared utilities for Stage 7.1 hardening experiments (results, Docker control, stats)."""

from __future__ import annotations

import asyncio
import math
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.metrics import (
    percentile,
    summarize_latencies_ms,
    write_csv,
    write_json,
)
from app.orchestrator import MultiAgentOrchestrator

# Two-sided 95% Student-t critical values (alpha = 0.05) for df = 1..30
_T_CRIT_95: dict[int, float] = {
    1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
    6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
    11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
    16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
    21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
    26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
}


def get_stage71_results_dir(override: str | None = None) -> Path:
    """Resolve Stage 7.1 results directory (`results/stage7_1_hardening/`)."""
    if override:
        out = Path(override)
        out.mkdir(parents=True, exist_ok=True)
        return out
    env_dir = os.getenv("STAGE71_RESULTS_DIR")
    if env_dir:
        out = Path(env_dir)
        out.mkdir(parents=True, exist_ok=True)
        return out
    default_dir = (
        Path(__file__).resolve().parents[2] / "results" / "stage7_1_hardening"
    )
    default_dir.mkdir(parents=True, exist_ok=True)
    return default_dir


def mean_ci95(values: list[float]) -> dict[str, float]:
    """Compute sample mean, sample std, and 95% confidence interval."""
    n = len(values)
    if n == 0:
        return {
            "n": 0,
            "mean": 0.0,
            "std": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
            "ci95_half_width": 0.0,
        }
    mean_val = sum(values) / n
    if n == 1:
        return {
            "n": 1,
            "mean": round(mean_val, 4),
            "std": 0.0,
            "ci95_low": round(mean_val, 4),
            "ci95_high": round(mean_val, 4),
            "ci95_half_width": 0.0,
        }
    var = sum((x - mean_val) ** 2 for x in values) / (n - 1)
    std = math.sqrt(var)
    t_crit = _T_CRIT_95.get(n - 1, 1.96)
    half_width = t_crit * (std / math.sqrt(n))
    return {
        "n": n,
        "mean": round(mean_val, 4),
        "std": round(std, 4),
        "ci95_low": round(mean_val - half_width, 4),
        "ci95_high": round(mean_val + half_width, 4),
        "ci95_half_width": round(half_width, 4),
    }


def run_docker_cmd(args: list[str], timeout_s: float = 30.0) -> tuple[int, str, str]:
    """Run a docker CLI command synchronously and return (returncode, stdout, stderr)."""
    proc = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def docker_network_disconnect(
    network: str, container: str, force: bool = True
) -> tuple[int, str, str]:
    args = ["network", "disconnect"]
    if force:
        args.append("-f")
    args.extend([network, container])
    return run_docker_cmd(args)


def docker_network_connect(network: str, container: str) -> tuple[int, str, str]:
    return run_docker_cmd(["network", "connect", network, container])


def docker_restart(container: str, timeout_s: float = 30.0) -> tuple[int, str, str]:
    return run_docker_cmd(["restart", container], timeout_s=timeout_s)


async def wait_for_http_ready(url: str, timeout_s: float = 30.0) -> bool:
    """Poll an HTTP health endpoint until it returns 2xx or timeout expires."""
    deadline = time.monotonic() + timeout_s
    async with httpx.AsyncClient(timeout=2.0) as client:
        while time.monotonic() < deadline:
            try:
                resp = await client.get(url)
                if 200 <= resp.status_code < 300:
                    return True
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.25)
    return False


async def wait_for_gateway_seq(
    sim: MultiAgentOrchestrator, target_seq: int, timeout_s: float = 10.0
) -> dict[str, Any]:
    """Poll gateway /api/v1/gateway/status until head_seq >= target_seq."""
    deadline = time.monotonic() + timeout_s
    last_status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last_status = await sim.gateway.get_status()
            if int(last_status.get("head_seq", 0)) >= target_seq:
                return last_status
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.05)
    return last_status


async def wait_for_gateway_stale(
    sim: MultiAgentOrchestrator,
    min_staleness_ms: int,
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Poll gateway status until stale is True or cache age exceeds min_staleness_ms."""
    deadline = time.monotonic() + timeout_s
    last_status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last_status = await sim.gateway.get_status()
            stale = bool(last_status.get("stale", False))
            age_ms = float(last_status.get("cache_age_ms", 0.0) or 0.0)
            if stale or age_ms > min_staleness_ms:
                return last_status
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.25)
    return last_status


__all__ = [
    "docker_network_connect",
    "docker_network_disconnect",
    "docker_restart",
    "get_stage71_results_dir",
    "mean_ci95",
    "percentile",
    "run_docker_cmd",
    "summarize_latencies_ms",
    "wait_for_gateway_seq",
    "wait_for_gateway_stale",
    "wait_for_http_ready",
    "write_csv",
    "write_json",
]
