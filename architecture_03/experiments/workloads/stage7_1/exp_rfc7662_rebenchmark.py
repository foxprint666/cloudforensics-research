"""
Work Package D + I: Rigorous RFC 7662 vs Broker SSE Re-Benchmark (Stage 7.1).

Methodology:
  - Uses `time.perf_counter_ns()` for all client-side timing.
  - Excludes warmup requests from all statistics.
  - Randomizes (requests, concurrency) configuration order within each mode pass.
  - Runs 5 repetitions per (requests, concurrency) configuration across:
      requests: 100, 500, 1000
      concurrency: 1, 5, 10, 25
  - Computes raw speedup, 95% confidence intervals, p50/p95/p99/max, and error rate.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any

from architecture_03.experiments.workloads.stage7_1.common import (
    get_stage71_results_dir,
    mean_ci95,
    summarize_latencies_ms,
    write_csv,
    write_json,
)
from app.config import SimulatorConfig
from app.orchestrator import DelegationTree, MultiAgentOrchestrator


async def run_single_repetition(
    sim: MultiAgentOrchestrator,
    tree: DelegationTree,
    mode_label: str,
    requests_count: int,
    concurrency: int,
    warmup_requests: int = 20,
    rep_index: int = 0,
) -> dict[str, Any]:
    """Execute warmup (excluded) + timed workload using time.perf_counter_ns()."""
    sem = asyncio.Semaphore(concurrency)

    # Warmup phase (excluded from measurements)
    async def warmup_call(idx: int) -> None:
        node = tree.agent_c if idx % 2 == 0 else tree.agent_d
        async with sem:
            await sim.call_tool_as(
                node,
                tool_name="read_mock_record",
                arguments={"idx": idx, "warmup": True},
                correlation_id=f"warmup-{mode_label}-r{rep_index}-{idx:03d}",
            )

    if warmup_requests > 0:
        await asyncio.gather(*(warmup_call(i) for i in range(warmup_requests)))

    client_rtts_ms: list[float] = []
    gateway_overheads_ms: list[float] = []
    errors = 0

    async def measured_call(idx: int) -> None:
        nonlocal errors
        node = tree.agent_c if idx % 2 == 0 else tree.agent_d
        async with sem:
            t0_ns = time.perf_counter_ns()
            outcome = await sim.call_tool_as(
                node,
                tool_name="read_mock_record",
                arguments={"idx": idx},
                correlation_id=f"bench-{mode_label}-r{rep_index}-{idx:04d}",
            )
            t1_ns = time.perf_counter_ns()

        if outcome.http_status != 200:
            errors += 1
        client_rtts_ms.append((t1_ns - t0_ns) / 1_000_000.0)
        if outcome.response is not None:
            gateway_overheads_ms.append(outcome.response.gateway_overhead_ns / 1_000_000.0)

    t_start_ns = time.perf_counter_ns()
    await asyncio.gather(*(measured_call(i) for i in range(requests_count)))
    elapsed_s = max((time.perf_counter_ns() - t_start_ns) / 1_000_000_000.0, 1e-6)

    return {
        "mode": mode_label,
        "rep": rep_index,
        "requests": requests_count,
        "concurrency": concurrency,
        "warmup_excluded": warmup_requests,
        "elapsed_s": round(elapsed_s, 4),
        "throughput_rps": round(requests_count / elapsed_s, 2),
        "errors": errors,
        "error_rate": round(errors / max(requests_count, 1), 6),
        "client_rtt_stats": summarize_latencies_ms(client_rtts_ms),
        "gateway_overhead_stats": summarize_latencies_ms(gateway_overheads_ms),
    }


def aggregate_repetitions(reps: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate 5 repetitions into mean + 95% CI summaries."""
    throughputs = [float(r["throughput_rps"]) for r in reps]
    gw_p50s = [float(r["gateway_overhead_stats"]["median_ms"]) for r in reps]
    gw_p95s = [float(r["gateway_overhead_stats"]["p95_ms"]) for r in reps]
    gw_p99s = [float(r["gateway_overhead_stats"]["p99_ms"]) for r in reps]
    gw_maxs = [float(r["gateway_overhead_stats"]["max_ms"]) for r in reps]
    rtt_p50s = [float(r["client_rtt_stats"]["median_ms"]) for r in reps]
    rtt_p95s = [float(r["client_rtt_stats"]["p95_ms"]) for r in reps]
    rtt_p99s = [float(r["client_rtt_stats"]["p99_ms"]) for r in reps]
    err_rates = [float(r["error_rate"]) for r in reps]

    return {
        "repetitions": len(reps),
        "throughput_rps_ci95": mean_ci95(throughputs),
        "gw_p50_ms_ci95": mean_ci95(gw_p50s),
        "gw_p95_ms_ci95": mean_ci95(gw_p95s),
        "gw_p99_ms_ci95": mean_ci95(gw_p99s),
        "gw_max_ms_ci95": mean_ci95(gw_maxs),
        "rtt_p50_ms_ci95": mean_ci95(rtt_p50s),
        "rtt_p95_ms_ci95": mean_ci95(rtt_p95s),
        "rtt_p99_ms_ci95": mean_ci95(rtt_p99s),
        "error_rate_mean": round(sum(err_rates) / max(len(err_rates), 1), 6),
    }


def compute_mode_comparison(
    sse_agg: dict[str, Any], rfc_agg: dict[str, Any]
) -> dict[str, Any]:
    """Compute raw speedup ratios from aggregated SSE vs RFC 7662 stats."""
    def _ratio(num: float, den: float) -> float | None:
        return round(num / den, 2) if den > 0 else None

    return {
        "gw_p50_speedup_x": _ratio(rfc_agg["gw_p50_ms_ci95"]["mean"], sse_agg["gw_p50_ms_ci95"]["mean"]),
        "gw_p95_speedup_x": _ratio(rfc_agg["gw_p95_ms_ci95"]["mean"], sse_agg["gw_p95_ms_ci95"]["mean"]),
        "gw_p99_speedup_x": _ratio(rfc_agg["gw_p99_ms_ci95"]["mean"], sse_agg["gw_p99_ms_ci95"]["mean"]),
        "rtt_p50_speedup_x": _ratio(rfc_agg["rtt_p50_ms_ci95"]["mean"], sse_agg["rtt_p50_ms_ci95"]["mean"]),
        "rtt_p99_speedup_x": _ratio(rfc_agg["rtt_p99_ms_ci95"]["mean"], sse_agg["rtt_p99_ms_ci95"]["mean"]),
        "throughput_speedup_x": _ratio(sse_agg["throughput_rps_ci95"]["mean"], rfc_agg["throughput_rps_ci95"]["mean"]),
    }


async def run_rebenchmark_for_active_mode(
    request_counts: list[int] | None = None,
    concurrencies: list[int] | None = None,
    repetitions: int = 5,
    warmup_requests: int = 20,
    mode_label: str | None = None,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    req_list = request_counts or [100, 500, 1000]
    conc_list = concurrencies or [1, 5, 10, 25]
    rng = random.Random(cfg.random_seed)

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        gw_status = await sim.gateway.get_status()
        active_mode = mode_label or str(gw_status.get("enforcement_mode", "unknown"))
        tree = await sim.build_delegation_tree(correlation_id=f"wp-d-{active_mode}")

        configs = [(req_n, conc) for req_n in req_list for conc in conc_list]
        rng.shuffle(configs)

        matrix_rows: list[dict[str, Any]] = []
        raw_reps: list[dict[str, Any]] = []

        for req_n, conc in configs:
            reps_for_cfg: list[dict[str, Any]] = []
            for rep_idx in range(repetitions):
                rep_res = await run_single_repetition(
                    sim=sim,
                    tree=tree,
                    mode_label=active_mode,
                    requests_count=req_n,
                    concurrency=conc,
                    warmup_requests=warmup_requests,
                    rep_index=rep_idx,
                )
                reps_for_cfg.append(rep_res)
                raw_reps.append(rep_res)

            agg = aggregate_repetitions(reps_for_cfg)
            matrix_rows.append({
                "mode": active_mode,
                "requests": req_n,
                "concurrency": conc,
                "repetitions": repetitions,
                "throughput_rps_mean": agg["throughput_rps_ci95"]["mean"],
                "throughput_rps_ci95_hw": agg["throughput_rps_ci95"]["ci95_half_width"],
                "gw_p50_ms_mean": agg["gw_p50_ms_ci95"]["mean"],
                "gw_p95_ms_mean": agg["gw_p95_ms_ci95"]["mean"],
                "gw_p99_ms_mean": agg["gw_p99_ms_ci95"]["mean"],
                "gw_max_ms_mean": agg["gw_max_ms_ci95"]["mean"],
                "rtt_p50_ms_mean": agg["rtt_p50_ms_ci95"]["mean"],
                "rtt_p99_ms_mean": agg["rtt_p99_ms_ci95"]["mean"],
                "error_rate_mean": agg["error_rate_mean"],
                "aggregated": agg,
            })

    out_dir = get_stage71_results_dir(results_dir)
    mode_payload = {
        "experiment": "wp_d_i_rfc7662_rebenchmark",
        "mode": active_mode,
        "repetitions": repetitions,
        "warmup_excluded": warmup_requests,
        "randomized_config_order": True,
        "matrix": matrix_rows,
        "raw_repetitions": raw_reps,
        "timestamp_ns": time.time_ns(),
    }
    write_json(out_dir / f"exp_rebenchmark_{active_mode}.json", mode_payload)
    csv_rows = [
        {k: v for k, v in row.items() if k != "aggregated"}
        for row in matrix_rows
    ]
    write_csv(out_dir / f"exp_rebenchmark_{active_mode}.csv", csv_rows)
    combine_rebenchmark_modes(out_dir)
    return mode_payload


def combine_rebenchmark_modes(out_dir: Path) -> dict[str, Any] | None:
    """Combine broker_sse and rfc7662_introspect rebenchmark outputs if both exist."""
    sse_path = next(
        (
            p
            for p in (
                out_dir / "exp_rebenchmark_broker_sse.json",
                out_dir / "exp_rebenchmark_sse_local.json",
            )
            if p.exists()
        ),
        None,
    )
    rfc_path = out_dir / "exp_rebenchmark_rfc7662_introspect.json"
    if not sse_path or not rfc_path.exists():
        return None

    sse_data = json.loads(sse_path.read_text(encoding="utf-8"))
    rfc_data = json.loads(rfc_path.read_text(encoding="utf-8"))
    sse_by_key = {(r["requests"], r["concurrency"]): r for r in sse_data["matrix"]}
    rfc_by_key = {(r["requests"], r["concurrency"]): r for r in rfc_data["matrix"]}

    cmp_rows: list[dict[str, Any]] = []
    for key in sorted(set(sse_by_key) & set(rfc_by_key)):
        req_n, conc = key
        s_row = sse_by_key[key]
        r_row = rfc_by_key[key]
        speedups = compute_mode_comparison(s_row["aggregated"], r_row["aggregated"])
        cmp_rows.append({
            "requests": req_n,
            "concurrency": conc,
            "sse_rps_mean": s_row["throughput_rps_mean"],
            "rfc_rps_mean": r_row["throughput_rps_mean"],
            "sse_gw_p99_ms": s_row["gw_p99_ms_mean"],
            "rfc_gw_p99_ms": r_row["gw_p99_ms_mean"],
            **speedups,
        })

    combined = {
        "experiment": "wp_d_i_rfc7662_vs_broker_sse_comparison",
        "comparisons": cmp_rows,
        "timestamp_ns": time.time_ns(),
    }
    write_json(out_dir / "exp_rfc7662_rebenchmark_comparison.json", combined)
    write_csv(out_dir / "exp_rfc7662_rebenchmark_comparison.csv", cmp_rows)
    return combined


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package D+I: RFC 7662 vs SSE Re-Benchmark")
    parser.add_argument("--requests", type=int, nargs="+", default=[100, 500, 1000])
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 5, 10, 25])
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--mode-label", default=None)
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()

    res = asyncio.run(
        run_rebenchmark_for_active_mode(
            request_counts=args.requests,
            concurrencies=args.concurrency,
            repetitions=args.repetitions,
            warmup_requests=args.warmup,
            mode_label=args.mode_label,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps({"mode": res["mode"], "configs": len(res["matrix"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
