"""
Fair Comparison Harness: SSE Local (broker_sse / sse_local) vs RFC 7662 Introspection.

Runs an identical concurrent MCP tools/call workload against mcp-gateway,
records per-request gateway overhead and client RTT, saves per-mode telemetry,
and produces a combined comparison report when both modes have been measured.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import Any

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.metrics import (
    get_results_dir,
    summarize_latencies_ms,
    write_csv,
    write_json,
)
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


async def run_mode_workload(
    requests_count: int = 200,
    concurrency: int = 10,
    results_dir: str | None = None,
    mode_label: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        gw_status = await sim.gateway.get_status()
        active_mode = mode_label or str(gw_status.get("enforcement_mode", "unknown"))

        tree = await sim.build_delegation_tree(correlation_id=f"cmp-{active_mode}")
        sem = asyncio.Semaphore(concurrency)

        client_rtts_ms: list[float] = []
        gateway_overheads_ms: list[float] = []
        errors = 0

        async def one_call(idx: int) -> None:
            nonlocal errors
            node = tree.agent_c if idx % 2 == 0 else tree.agent_d
            async with sem:
                outcome = await sim.call_tool_as(
                    node,
                    tool_name="read_mock_record",
                    arguments={"idx": idx},
                    correlation_id=f"cmp-{active_mode}-{idx:04d}",
                )
            if outcome.http_status != 200:
                errors += 1
            client_rtts_ms.append(outcome.client_rtt_ns / 1_000_000.0)
            if outcome.response is not None:
                gateway_overheads_ms.append(outcome.response.gateway_overhead_ns / 1_000_000.0)

        t_start = time.monotonic()
        await asyncio.gather(*(one_call(i) for i in range(requests_count)))
        elapsed_s = max(time.monotonic() - t_start, 1e-6)

        result = {
            "mode": active_mode,
            "requests": requests_count,
            "concurrency": concurrency,
            "elapsed_s": round(elapsed_s, 4),
            "throughput_rps": round(requests_count / elapsed_s, 2),
            "errors": errors,
            "client_rtt_stats": summarize_latencies_ms(client_rtts_ms),
            "gateway_overhead_stats": summarize_latencies_ms(gateway_overheads_ms),
            "timestamp_ns": time.time_ns(),
        }

        out_dir = get_results_dir(results_dir)
        write_json(out_dir / f"benchmark_mode_{active_mode}.json", result)
        compare_existing_modes(out_dir)
        return result


def compare_existing_modes(out_dir: Path) -> dict[str, Any] | None:
    """Combine SSE and RFC 7662 mode files if both exist in out_dir."""
    sse_candidates = [
        out_dir / "benchmark_mode_sse_local.json",
        out_dir / "benchmark_mode_broker_sse.json",
    ]
    sse_path = next((p for p in sse_candidates if p.exists()), None)
    rfc_path = out_dir / "benchmark_mode_rfc7662_introspect.json"
    if not sse_path or not rfc_path.exists():
        return None

    sse_data = json.loads(sse_path.read_text(encoding="utf-8"))
    rfc_data = json.loads(rfc_path.read_text(encoding="utf-8"))

    sse_p99 = sse_data["gateway_overhead_stats"]["p99_ms"] or sse_data["client_rtt_stats"]["p99_ms"]
    rfc_p99 = rfc_data["gateway_overhead_stats"]["p99_ms"] or rfc_data["client_rtt_stats"]["p99_ms"]
    speedup = round(rfc_p99 / sse_p99, 2) if sse_p99 > 0 else None

    comparison = {
        "benchmark": "rfc7662_vs_sse",
        "sse": sse_data,
        "rfc7662": rfc_data,
        "p99_speedup_x": speedup,
    }
    write_json(out_dir / "benchmark_rfc7662_vs_sse.json", comparison)
    rows = [
        {
            "mode": sse_data["mode"],
            "requests": sse_data["requests"],
            "concurrency": sse_data["concurrency"],
            "throughput_rps": sse_data["throughput_rps"],
            "gw_p50_ms": sse_data["gateway_overhead_stats"]["median_ms"],
            "gw_p95_ms": sse_data["gateway_overhead_stats"]["p95_ms"],
            "gw_p99_ms": sse_data["gateway_overhead_stats"]["p99_ms"],
            "gw_max_ms": sse_data["gateway_overhead_stats"]["max_ms"],
            "rtt_p50_ms": sse_data["client_rtt_stats"]["median_ms"],
            "rtt_p99_ms": sse_data["client_rtt_stats"]["p99_ms"],
        },
        {
            "mode": rfc_data["mode"],
            "requests": rfc_data["requests"],
            "concurrency": rfc_data["concurrency"],
            "throughput_rps": rfc_data["throughput_rps"],
            "gw_p50_ms": rfc_data["gateway_overhead_stats"]["median_ms"],
            "gw_p95_ms": rfc_data["gateway_overhead_stats"]["p95_ms"],
            "gw_p99_ms": rfc_data["gateway_overhead_stats"]["p99_ms"],
            "gw_max_ms": rfc_data["gateway_overhead_stats"]["max_ms"],
            "rtt_p50_ms": rfc_data["client_rtt_stats"]["median_ms"],
            "rtt_p99_ms": rfc_data["client_rtt_stats"]["p99_ms"],
        },
    ]
    write_csv(out_dir / "benchmark_rfc7662_vs_sse.csv", rows)
    return comparison


def main() -> int:
    parser = argparse.ArgumentParser(description="Fair RFC 7662 vs SSE workload benchmark")
    parser.add_argument("--requests", type=int, default=200)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--mode-label", default=None)
    parser.add_argument("--results-dir", default=None)
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()

    if args.compare_only:
        cmp_res = compare_existing_modes(get_results_dir(args.results_dir))
        print(json.dumps(cmp_res or {"status": "waiting_for_both_modes"}, indent=2))
        return 0

    res = asyncio.run(
        run_mode_workload(
            requests_count=args.requests,
            concurrency=args.concurrency,
            results_dir=args.results_dir,
            mode_label=args.mode_label,
        )
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
