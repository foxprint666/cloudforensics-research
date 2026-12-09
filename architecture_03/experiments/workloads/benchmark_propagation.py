"""
Propagation Latency & Sibling Isolation Benchmark (N >= 50 trials).

Measures T0 (t0_committed_ns), T1 (t1_generated_ns), T2 (t2_received_ns),
T3 (t3_updated_ns), T4 (t4_enforced_ns) across N trials, computing median,
p95, p99, max, failure rate (> 1,000 ms or unblocked), and sibling isolation.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.metrics import (
    get_results_dir,
    summarize_latencies_ms,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


async def run_single_trial(
    sim: MultiAgentOrchestrator,
    trial_id: int,
    poll_interval_s: float = 0.01,
    max_wait_s: float = 5.0,
) -> dict[str, Any]:
    tree = await sim.build_delegation_tree(correlation_id=f"prop-t{trial_id:03d}")

    stop_event = asyncio.Event()
    first_401_ns: int | None = None
    first_401_status: int | None = None
    sibling_total = 0
    sibling_errors = 0
    c_calls_before_401 = 0

    async def poll_agent_c() -> None:
        nonlocal first_401_ns, first_401_status, c_calls_before_401
        while not stop_event.is_set():
            outcome = await sim.call_tool_as(
                tree.agent_c,
                tool_name="read_mock_record",
                arguments={"trial_id": trial_id},
                correlation_id=f"prop-t{trial_id:03d}-c-{c_calls_before_401}",
            )
            if outcome.http_status in (401, 403):
                first_401_ns = (
                    outcome.response.t4_enforced_ns
                    if outcome.response and outcome.response.t4_enforced_ns
                    else outcome.t_client_end_ns
                )
                first_401_status = outcome.http_status
                stop_event.set()
                return
            c_calls_before_401 += 1
            await asyncio.sleep(poll_interval_s)

    async def poll_agent_d() -> None:
        nonlocal sibling_total, sibling_errors
        while not stop_event.is_set():
            outcome = await sim.call_tool_as(
                tree.agent_d,
                tool_name="get_status",
                arguments={"trial_id": trial_id},
                correlation_id=f"prop-t{trial_id:03d}-d-{sibling_total}",
            )
            sibling_total += 1
            if outcome.http_status != 200:
                sibling_errors += 1
            await asyncio.sleep(poll_interval_s)

    c_task = asyncio.create_task(poll_agent_c())
    d_task = asyncio.create_task(poll_agent_d())

    # Let streams warm up briefly before triggering revocation
    await asyncio.sleep(0.05)
    rev_resp = await sim.revoke_node(
        tree.agent_b,
        reason=RevocationReason.PROMPT_INJECTION,
        initiated_by="benchmark_propagation",
        include_target=True,
    )

    try:
        await asyncio.wait_for(stop_event.wait(), timeout=max_wait_s)
    except asyncio.TimeoutError:
        stop_event.set()

    await asyncio.gather(c_task, d_task, return_exceptions=True)
    gw_status = await sim.gateway.get_status()

    t0 = rev_resp.t0_committed_ns
    t1 = rev_resp.t1_generated_ns
    t2 = gw_status.get("t2_received_ns")
    t3 = gw_status.get("t3_updated_ns")
    t4 = first_401_ns

    l_prop_ms = ((t4 - t0) / 1_000_000.0) if (t4 is not None and t0 > 0) else None
    t1_t0_ms = ((t1 - t0) / 1_000_000.0) if (t1 >= t0) else 0.0
    t3_t0_ms = ((int(t3) - t0) / 1_000_000.0) if (t3 is not None and int(t3) >= t0) else None

    failed = l_prop_ms is None or l_prop_ms > 1000.0

    return {
        "trial_id": trial_id,
        "revocation_seq": rev_resp.seq,
        "t0_committed_ns": t0,
        "t1_generated_ns": t1,
        "t2_received_ns": t2,
        "t3_updated_ns": t3,
        "t4_enforced_ns": t4,
        "l_prop_ms": round(l_prop_ms, 4) if l_prop_ms is not None else None,
        "broker_set_gen_ms": round(t1_t0_ms, 4),
        "gateway_sync_ms": round(t3_t0_ms, 4) if t3_t0_ms is not None else None,
        "first_401_status": first_401_status,
        "c_calls_before_401": c_calls_before_401,
        "sibling_total": sibling_total,
        "sibling_errors": sibling_errors,
        "failed_or_over_1000ms": failed,
    }


async def run_benchmark(
    trials: int = 50,
    poll_interval_s: float = 0.01,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    rows: list[dict[str, Any]] = []
    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        for trial_id in range(trials):
            row = await run_single_trial(sim, trial_id, poll_interval_s=poll_interval_s)
            rows.append(row)

    valid_latencies = [float(r["l_prop_ms"]) for r in rows if r["l_prop_ms"] is not None]
    failed_count = sum(1 for r in rows if r["failed_or_over_1000ms"])
    total_sibling = sum(int(r["sibling_total"]) for r in rows)
    total_sibling_errors = sum(int(r["sibling_errors"]) for r in rows)

    summary = {
        "benchmark": "propagation_latency",
        "trials_requested": trials,
        "trials_completed": len(rows),
        "l_prop_stats": summarize_latencies_ms(valid_latencies),
        "failure_count": failed_count,
        "failure_rate": round(failed_count / len(rows), 6) if rows else 0.0,
        "sibling_requests_total": total_sibling,
        "sibling_errors_total": total_sibling_errors,
        "sibling_disruption_rate": round(total_sibling_errors / total_sibling, 6)
        if total_sibling
        else 0.0,
        "timestamp_ns": time.time_ns(),
    }

    out_dir = get_results_dir(results_dir)
    write_json(out_dir / "benchmark_propagation.json", {"summary": summary, "trials": rows})
    write_csv(out_dir / "benchmark_propagation_trials.csv", rows)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Stage 7 propagation benchmark")
    parser.add_argument("--trials", type=int, default=50)
    parser.add_argument("--poll-interval-ms", type=float, default=10.0)
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    summary = asyncio.run(
        run_benchmark(
            trials=args.trials,
            poll_interval_s=args.poll_interval_ms / 1000.0,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
