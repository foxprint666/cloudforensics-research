"""
Stage 10.1 Experiment B4: Multi-Token E4 Comparison (K in {1, 50, 500}).

Addresses Stage 9 E4 single-token cache limitation (A6.3) by evaluating:
  - sse_local (ENFORCEMENT_MODE=sse_local)
  - rfc7662_introspect (ENFORCEMENT_MODE=rfc7662_introspect, TTL=0ms)
  - rfc7662_cached_1000ms (ENFORCEMENT_MODE=rfc7662_cached, TTL=1000ms)
  - rfc7662_cached_5000ms (ENFORCEMENT_MODE=rfc7662_cached, TTL=5000ms)

Across token cardinalities K in {1, 50, 500} distinct active tokens/agents:
  1. Multi-token steady-state workload: N=500 requests x 3 repetitions (1,500 reqs
     per (mode, K) cell, concurrency=10), timed with time.perf_counter_ns().
  2. Revocation-under-load trials: 3 trials per (mode, K) revoking a delegated
     branch while background multi-token traffic is active, measuring
     revocation_visibility_delay_ms and stale_accepts_after_revoke.
  3. Gateway resource telemetry: docker stats --no-stream sampled during each
     (mode, K) run.

Outputs:
  - research-project/10_1_remediation/07_raw_results/b4_multi_token_raw.json
  - research-project/10_1_remediation/07_raw_results/b4_multi_token_summary.json
  - research-project/10_1_remediation/07_raw_results/b4_multi_token_summary.csv
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import os
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

_PARENTS = Path(__file__).resolve().parents
REPO_ROOT = _PARENTS[3] if len(_PARENTS) > 3 else Path("/app")
SIM_ROOT = REPO_ROOT / "architecture_03" / "agent-simulator"
for _p in (str(REPO_ROOT), str(SIM_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.config import SimulatorConfig  # noqa: E402
from app.orchestrator import DelegationNode, MultiAgentOrchestrator  # noqa: E402
from architecture_03.shared.models.events import RevocationReason  # noqa: E402


COMPOSE_FILE = str(REPO_ROOT / "infrastructure" / "compose" / "arch03.compose.yaml")
ENV_FILE = str(REPO_ROOT / ".env")
SIM_RESULTS_DIR = REPO_ROOT / "architecture_03" / "experiments" / "results"
OUT_RESULTS_DIR = REPO_ROOT / "research-project" / "10_1_remediation" / "07_raw_results"

MODES: list[dict[str, str]] = [
    {
        "label": "sse_local",
        "ENFORCEMENT_MODE": "sse_local",
        "INTROSPECT_CACHE_TTL_MS": "0",
        "MAX_STALENESS_MS": "5000",
        "SSE_HEARTBEAT_SEC": "2",
    },
    {
        "label": "rfc7662_introspect",
        "ENFORCEMENT_MODE": "rfc7662_introspect",
        "INTROSPECT_CACHE_TTL_MS": "0",
        "MAX_STALENESS_MS": "5000",
        "SSE_HEARTBEAT_SEC": "2",
    },
    {
        "label": "rfc7662_cached_1000ms",
        "ENFORCEMENT_MODE": "rfc7662_cached",
        "INTROSPECT_CACHE_TTL_MS": "1000",
        "MAX_STALENESS_MS": "5000",
        "SSE_HEARTBEAT_SEC": "2",
    },
    {
        "label": "rfc7662_cached_5000ms",
        "ENFORCEMENT_MODE": "rfc7662_cached",
        "INTROSPECT_CACHE_TTL_MS": "5000",
        "MAX_STALENESS_MS": "5000",
        "SSE_HEARTBEAT_SEC": "2",
    },
]

CARDINALITIES: list[int] = [1, 50, 500]


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f))


def _summarize_ms(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {
            "count": 0,
            "min_ms": 0.0,
            "mean_ms": 0.0,
            "std_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    s = sorted(vals)
    mean_v = sum(s) / len(s)
    std_v = statistics.stdev(s) if len(s) > 1 else 0.0
    return {
        "count": len(s),
        "min_ms": round(s[0], 4),
        "mean_ms": round(mean_v, 4),
        "std_ms": round(std_v, 4),
        "p50_ms": round(_percentile(s, 50.0), 4),
        "p95_ms": round(_percentile(s, 95.0), 4),
        "p99_ms": round(_percentile(s, 99.0), 4),
        "max_ms": round(s[-1], 4),
    }


def _summarize_scalar(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"count": 0, "min": 0.0, "mean": 0.0, "std": 0.0, "median": 0.0, "max": 0.0}
    s = sorted(vals)
    mean_v = sum(s) / len(s)
    std_v = statistics.stdev(s) if len(s) > 1 else 0.0
    return {
        "count": len(s),
        "min": round(s[0], 4),
        "mean": round(mean_v, 4),
        "std": round(std_v, 4),
        "median": round(_percentile(s, 50.0), 4),
        "max": round(s[-1], 4),
    }


async def _wait_gw_ready(sim: MultiAgentOrchestrator, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st = await sim.gateway.get_status()
            if st.get("enforcement_mode") != "broker_sse" or not st.get("stale", True):
                return
        except Exception:
            pass
        await asyncio.sleep(0.1)
    raise TimeoutError("Gateway did not become ready in time")


async def _mint_token_pool(
    sim: MultiAgentOrchestrator,
    k: int,
    correlation_prefix: str,
) -> list[DelegationNode]:
    """Mint K distinct active leaf tokens/delegations under a shared root."""
    tree = await sim.build_delegation_tree(correlation_id=f"{correlation_prefix}-root")
    if k <= 1:
        return [tree.agent_d]

    pool: list[DelegationNode] = [tree.agent_d]
    sem = asyncio.Semaphore(10)

    async def mint_one(idx: int) -> DelegationNode:
        async with sem:
            child_id = uuid4()
            tok = await sim.keycloak.exchange_token(
                acting_client_id="agent-a",
                subject_token=tree.agent_a.token.raw_token,
                target_audience="agent-d",
                dpop_key=tree.agent_a.dpop_key,
            )
            return await sim._register_hop(
                actor_name=f"agent-d-{idx:04d}",
                token=tok,
                delegation_id=child_id,
                parent_delegation_id=tree.agent_a.delegation_id,
                root_delegation_id=tree.human.delegation_id,
                act_chain=[sim.config.human_username, "agent-a", f"agent-d-{idx:04d}"],
                correlation_id=f"{correlation_prefix}-{idx:04d}",
                register_with_broker=True,
                dpop_key=tree.agent_a.dpop_key,
            )

    extra = await asyncio.gather(*(mint_one(i) for i in range(1, k)))
    pool.extend(extra)
    return pool


async def run_worker_cell(
    mode_label: str,
    k: int,
    requests_per_rep: int,
    repetitions: int,
    concurrency: int,
    rev_trials: int,
    out_path: Path,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    async with MultiAgentOrchestrator(cfg) as sim:
        await _wait_gw_ready(sim, timeout_s=30.0)
        t_mint0 = time.perf_counter_ns()
        pool = await _mint_token_pool(sim, k=k, correlation_prefix=f"b4-{mode_label}-k{k}")
        mint_elapsed_ms = round((time.perf_counter_ns() - t_mint0) / 1_000_000.0, 2)
        print(
            f"[worker] mode={mode_label} K={k} minted {len(pool)} tokens in {mint_elapsed_ms} ms",
            flush=True,
        )

        # Warmup (small fixed warmup so connection pool is warm)
        warmup_n = min(50, max(10, k))
        sem_wu = asyncio.Semaphore(concurrency)

        async def wu_call(i: int) -> None:
            node = pool[i % len(pool)]
            async with sem_wu:
                await sim.call_tool_as(node, "get_status", correlation_id=f"b4-wu-{mode_label}-k{k}-{i}")

        await asyncio.gather(*(wu_call(i) for i in range(warmup_n)))

        st_before = await sim.gateway.get_status()
        hits_before = int(st_before.get("introspect_cache_hits", 0))
        misses_before = int(st_before.get("introspect_cache_misses", 0))

        pooled_rtts_ms: list[float] = []
        pooled_gw_ms: list[float] = []
        rep_throughputs: list[float] = []
        rep_summaries: list[dict[str, Any]] = []
        total_errors = 0

        for rep in range(repetitions):
            sem = asyncio.Semaphore(concurrency)
            rep_rtts: list[float] = []
            rep_gw: list[float] = []
            rep_errs = 0

            async def timed_call(i: int) -> None:
                nonlocal rep_errs
                node = pool[i % len(pool)]
                async with sem:
                    t0 = time.perf_counter_ns()
                    out = await sim.call_tool_as(
                        node,
                        "get_status",
                        correlation_id=f"b4-{mode_label}-k{k}-r{rep}-{i}",
                    )
                    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                    rep_rtts.append(round(dt_ms, 4))
                    if out.response and out.response.gateway_overhead_ns is not None:
                        rep_gw.append(round(out.response.gateway_overhead_ns / 1_000_000.0, 4))
                    if out.http_status != 200:
                        rep_errs += 1

            t_rep0 = time.perf_counter_ns()
            await asyncio.gather(*(timed_call(i) for i in range(requests_per_rep)))
            elapsed_s = max((time.perf_counter_ns() - t_rep0) / 1_000_000_000.0, 1e-9)
            rps = round(requests_per_rep / elapsed_s, 4)

            pooled_rtts_ms.extend(rep_rtts)
            pooled_gw_ms.extend(rep_gw)
            rep_throughputs.append(rps)
            total_errors += rep_errs
            rep_summaries.append(
                {
                    "rep": rep,
                    "requests": requests_per_rep,
                    "elapsed_s": round(elapsed_s, 4),
                    "throughput_rps": rps,
                    "errors": rep_errs,
                }
            )
            print(
                f"[worker] mode={mode_label} K={k} rep={rep}: rps={rps:.2f}, errs={rep_errs}",
                flush=True,
            )

        st_after = await sim.gateway.get_status()
        hits_delta = int(st_after.get("introspect_cache_hits", 0)) - hits_before
        misses_delta = int(st_after.get("introspect_cache_misses", 0)) - misses_before
        total_cache_lookups = hits_delta + misses_delta
        hit_ratio = round(hits_delta / total_cache_lookups, 4) if total_cache_lookups > 0 else 0.0

        # Revocation-under-load trials
        revocation_trials: list[dict[str, Any]] = []
        for trial_idx in range(rev_trials):
            rev_tree = await sim.build_delegation_tree(
                correlation_id=f"b4-rev-{mode_label}-k{k}-t{trial_idx}"
            )
            # Prime target token (and pool if K>1) so cache is warm before revocation
            await sim.call_tool_as(
                rev_tree.agent_c,
                "get_status",
                correlation_id=f"b4-rev-prime-{mode_label}-k{k}-t{trial_idx}",
            )

            stop_bg = asyncio.Event()
            bg_calls = 0
            bg_errors = 0

            async def bg_worker(wid: int) -> None:
                nonlocal bg_calls, bg_errors
                idx = wid
                while not stop_bg.is_set():
                    node = pool[idx % len(pool)]
                    idx += 8
                    out = await sim.call_tool_as(
                        node,
                        "get_status",
                        correlation_id=f"b4-bg-{mode_label}-k{k}-t{trial_idx}-{idx}",
                    )
                    bg_calls += 1
                    if out.http_status != 200:
                        bg_errors += 1

            bg_tasks = [asyncio.create_task(bg_worker(w)) for w in range(8)]
            await asyncio.sleep(0.25)

            t_rev0 = time.perf_counter_ns()
            rev_resp = await sim.revoke_node(
                rev_tree.agent_b, reason=RevocationReason.PROMPT_INJECTION
            )
            ack_ms = round((time.perf_counter_ns() - t_rev0) / 1_000_000.0, 4)

            stale_accepts = 0
            vis_delay_ms = -1.0
            deadline_vis = time.monotonic() + 10.0
            while time.monotonic() < deadline_vis:
                v_out = await sim.call_tool_as(
                    rev_tree.agent_c,
                    "get_status",
                    correlation_id=f"b4-poll-{mode_label}-k{k}-t{trial_idx}",
                )
                if v_out.http_status in (401, 403):
                    vis_delay_ms = round((time.perf_counter_ns() - t_rev0) / 1_000_000.0, 4)
                    break
                if v_out.http_status == 200:
                    stale_accepts += 1
                await asyncio.sleep(0.02)

            stop_bg.set()
            await asyncio.gather(*bg_tasks, return_exceptions=True)

            revocation_trials.append(
                {
                    "trial": trial_idx,
                    "rev_seq": rev_resp.seq,
                    "broker_ack_ms": ack_ms,
                    "revocation_visibility_delay_ms": vis_delay_ms,
                    "stale_accepts_after_revoke": stale_accepts,
                    "bg_sibling_calls": bg_calls,
                    "bg_sibling_errors": bg_errors,
                }
            )
            print(
                f"[worker] mode={mode_label} K={k} rev_trial={trial_idx}: "
                f"vis={vis_delay_ms}ms stale_accepts={stale_accepts} bg_calls={bg_calls} bg_errs={bg_errors}",
                flush=True,
            )

        total_reqs = repetitions * requests_per_rep
        vis_vals = [t["revocation_visibility_delay_ms"] for t in revocation_trials if t["revocation_visibility_delay_ms"] >= 0]
        stale_vals = [float(t["stale_accepts_after_revoke"]) for t in revocation_trials]

        cell_result = {
            "mode": mode_label,
            "k": k,
            "mint_elapsed_ms": mint_elapsed_ms,
            "repetitions": repetitions,
            "requests_per_rep": requests_per_rep,
            "total_requests": total_reqs,
            "concurrency": concurrency,
            "total_errors": total_errors,
            "error_rate": round(total_errors / total_reqs, 6),
            "throughput_rps": _summarize_scalar(rep_throughputs),
            "rep_summaries": rep_summaries,
            "client_rtt_ms": _summarize_ms(pooled_rtts_ms),
            "gateway_overhead_ms": _summarize_ms(pooled_gw_ms),
            "cache_hits": hits_delta,
            "cache_misses": misses_delta,
            "cache_hit_ratio": hit_ratio,
            "revocation_trials": revocation_trials,
            "revocation_visibility_delay_summary_ms": _summarize_scalar(vis_vals),
            "stale_accepts_summary": _summarize_scalar(stale_vals),
            "raw_rtts_ms": pooled_rtts_ms,
            "raw_gw_overhead_ms": pooled_gw_ms,
            "gateway_status_after": st_after,
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(cell_result, indent=2), encoding="utf-8")
        return cell_result


def _parse_mem_mib(mem_usage_str: str) -> float:
    # e.g., "74.5MiB / 384MiB" or "1.02GiB / 384MiB"
    part = mem_usage_str.split("/")[0].strip()
    m = re.match(r"([0-9.]+)\s*([A-Za-z]+)", part)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit in ("kib", "kb"):
        return round(val / 1024.0, 2)
    if unit in ("mib", "mb"):
        return round(val, 2)
    if unit in ("gib", "gb"):
        return round(val * 1024.0, 2)
    return round(val, 2)


def _parse_cpu_pct(cpu_str: str) -> float:
    return float(cpu_str.strip().rstrip("%") or "0.0")


def _sample_gateway_stats() -> dict[str, Any] | None:
    proc = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", "arch03-mcp-gateway"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        raw = json.loads(proc.stdout.strip().splitlines()[0])
        return {
            "cpu_pct": _parse_cpu_pct(raw.get("CPUPerc", "0%")),
            "mem_usage_raw": raw.get("MemUsage", ""),
            "mem_mib": _parse_mem_mib(raw.get("MemUsage", "0MiB")),
            "mem_pct": _parse_cpu_pct(raw.get("MemPerc", "0%")),
        }
    except Exception:
        return None


def _compose_gateway_up(mode_cfg: dict[str, str]) -> None:
    env = os.environ.copy()
    env.update(mode_cfg)
    cmd = [
        "docker",
        "compose",
        "--env-file",
        ENV_FILE,
        "-f",
        COMPOSE_FILE,
        "up",
        "-d",
        "--wait",
        "mcp-gateway",
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(f"gateway up failed: {proc.stderr or proc.stdout}")


def run_host_orchestrator(
    requests_per_rep: int,
    repetitions: int,
    concurrency: int,
    rev_trials: int,
) -> None:
    OUT_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    SIM_RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    # Build agent-simulator with this script included
    print("[orchestrator] Building arch03-agent-simulator image...", flush=True)
    build_proc = subprocess.run(
        [
            "docker",
            "compose",
            "--env-file",
            ENV_FILE,
            "-f",
            COMPOSE_FILE,
            "build",
            "agent-simulator",
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if build_proc.returncode != 0:
        raise RuntimeError(f"agent-simulator build failed: {build_proc.stderr or build_proc.stdout}")

    all_cells: list[dict[str, Any]] = []
    for mode_cfg in MODES:
        mode_label = mode_cfg["label"]
        print(f"\n[orchestrator] === Switching mcp-gateway to {mode_label} ===", flush=True)
        _compose_gateway_up(mode_cfg)
        time.sleep(1.5)

        for k in CARDINALITIES:
            rel_name = f"b4_cell_{mode_label}_k{k}.json"
            container_out = f"/results/{rel_name}"
            host_out = SIM_RESULTS_DIR / rel_name
            if host_out.exists():
                host_out.unlink()

            cmd = [
                "docker",
                "compose",
                "--env-file",
                ENV_FILE,
                "-f",
                COMPOSE_FILE,
                "run",
                "--rm",
                "--no-deps",
                "agent-simulator",
                "python",
                "-m",
                "architecture_03.experiments.workloads.b4_multi_token_benchmark",
                "--worker",
                "--mode-label",
                mode_label,
                "--k",
                str(k),
                "--requests",
                str(requests_per_rep),
                "--reps",
                str(repetitions),
                "--concurrency",
                str(concurrency),
                "--rev-trials",
                str(rev_trials),
                "--out-file",
                container_out,
            ]
            print(f"[orchestrator] Running cell ({mode_label}, K={k})...", flush=True)
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            docker_samples: list[dict[str, Any]] = []
            while proc.poll() is None:
                sample = _sample_gateway_stats()
                if sample is not None:
                    docker_samples.append(sample)
                time.sleep(2.0)

            stdout_txt, _ = proc.communicate()
            if proc.returncode != 0:
                print(stdout_txt, flush=True)
                raise RuntimeError(f"Worker failed for ({mode_label}, K={k}) rc={proc.returncode}")
            print(stdout_txt.strip(), flush=True)

            cell = json.loads(host_out.read_text(encoding="utf-8"))
            cpus = [s["cpu_pct"] for s in docker_samples]
            mems = [s["mem_mib"] for s in docker_samples]
            cell["gateway_docker_stats"] = {
                "samples": docker_samples,
                "cpu_pct_mean": round(sum(cpus) / len(cpus), 2) if cpus else 0.0,
                "cpu_pct_max": round(max(cpus), 2) if cpus else 0.0,
                "mem_mib_mean": round(sum(mems) / len(mems), 2) if mems else 0.0,
                "mem_mib_max": round(max(mems), 2) if mems else 0.0,
            }
            all_cells.append(cell)

    raw_payload = {
        "experiment": "stage10_1_b4_multi_token_e4_comparison",
        "timestamp_ns": time.time_ns(),
        "config": {
            "modes": [m["label"] for m in MODES],
            "cardinalities": CARDINALITIES,
            "requests_per_rep": requests_per_rep,
            "repetitions": repetitions,
            "concurrency": concurrency,
            "rev_trials": rev_trials,
        },
        "cells": all_cells,
    }
    raw_path = OUT_RESULTS_DIR / "b4_multi_token_raw.json"
    raw_path.write_text(json.dumps(raw_payload, indent=2), encoding="utf-8")

    summary_rows: list[dict[str, Any]] = []
    for c in all_cells:
        summary_rows.append(
            {
                "mode": c["mode"],
                "k": c["k"],
                "total_requests": c["total_requests"],
                "error_rate": c["error_rate"],
                "rps_mean": c["throughput_rps"]["mean"],
                "rps_std": c["throughput_rps"]["std"],
                "rtt_mean_ms": c["client_rtt_ms"]["mean_ms"],
                "rtt_std_ms": c["client_rtt_ms"]["std_ms"],
                "rtt_p50_ms": c["client_rtt_ms"]["p50_ms"],
                "rtt_p95_ms": c["client_rtt_ms"]["p95_ms"],
                "rtt_p99_ms": c["client_rtt_ms"]["p99_ms"],
                "gw_mean_ms": c["gateway_overhead_ms"]["mean_ms"],
                "gw_std_ms": c["gateway_overhead_ms"]["std_ms"],
                "gw_p50_ms": c["gateway_overhead_ms"]["p50_ms"],
                "gw_p95_ms": c["gateway_overhead_ms"]["p95_ms"],
                "gw_p99_ms": c["gateway_overhead_ms"]["p99_ms"],
                "cache_hits": c["cache_hits"],
                "cache_misses": c["cache_misses"],
                "cache_hit_ratio": c["cache_hit_ratio"],
                "vis_delay_mean_ms": c["revocation_visibility_delay_summary_ms"]["mean"],
                "vis_delay_max_ms": c["revocation_visibility_delay_summary_ms"]["max"],
                "stale_accepts_mean": c["stale_accepts_summary"]["mean"],
                "stale_accepts_max": c["stale_accepts_summary"]["max"],
                "gw_cpu_pct_mean": c["gateway_docker_stats"]["cpu_pct_mean"],
                "gw_cpu_pct_max": c["gateway_docker_stats"]["cpu_pct_max"],
                "gw_mem_mib_mean": c["gateway_docker_stats"]["mem_mib_mean"],
                "gw_mem_mib_max": c["gateway_docker_stats"]["mem_mib_max"],
            }
        )

    summary_payload = {
        "experiment": "stage10_1_b4_multi_token_e4_comparison",
        "timestamp_ns": time.time_ns(),
        "config": raw_payload["config"],
        "rows": summary_rows,
    }
    (OUT_RESULTS_DIR / "b4_multi_token_summary.json").write_text(
        json.dumps(summary_payload, indent=2), encoding="utf-8"
    )
    with (OUT_RESULTS_DIR / "b4_multi_token_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)

    print(f"\n[orchestrator] Saved raw results to {raw_path}", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage 10.1 B4 Multi-Token E4 Comparison")
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--mode-label", default="sse_local")
    parser.add_argument("--k", type=int, default=1)
    parser.add_argument("--requests", type=int, default=500)
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--rev-trials", type=int, default=3)
    parser.add_argument("--out-file", default="/results/b4_cell.json")
    args = parser.parse_args()

    if args.worker:
        asyncio.run(
            run_worker_cell(
                mode_label=args.mode_label,
                k=args.k,
                requests_per_rep=args.requests,
                repetitions=args.reps,
                concurrency=args.concurrency,
                rev_trials=args.rev_trials,
                out_path=Path(args.out_file),
            )
        )
        return 0

    run_host_orchestrator(
        requests_per_rep=args.requests,
        repetitions=args.reps,
        concurrency=args.concurrency,
        rev_trials=args.rev_trials,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
