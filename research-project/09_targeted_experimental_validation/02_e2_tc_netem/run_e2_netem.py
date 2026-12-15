"""
Stage 9 E2: Kernel-Level Network Fault Injection Using Linux `tc netem`.

Runs 10 scenarios across delay (0..500 ms), packet loss (1%, 5%), combined
delay+loss, and jitter (50 ms +/- 10 ms), capturing:
  - Full raw per-request RTT vectors (time.perf_counter_ns()) -> p50/p95/p99/max
  - Revocation propagation latency (ms)
  - Gateway staleness / HTTP 503 frequency
  - SSE disconnect/reconnect recovery time (ms)
  - Unauthorized acceptance count & legitimate denial count
  - Linux /proc/net/snmp Tcp RetransSegs delta on broker and gateway
"""

from __future__ import annotations

import asyncio
import csv
import json
import math
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SIM_ROOT = REPO_ROOT / "architecture_03" / "agent-simulator"
for p in (str(REPO_ROOT), str(SIM_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.config import SimulatorConfig  # noqa: E402
from app.orchestrator import MultiAgentOrchestrator  # noqa: E402
from architecture_03.shared.models.events import RevocationReason  # noqa: E402


BROKER_CONTAINER = "arch03-revocation-broker"
GATEWAY_CONTAINER = "arch03-mcp-gateway"
RESULTS_DIR = REPO_ROOT / "research-project" / "09_targeted_experimental_validation" / "09_raw_results"


@dataclass(frozen=True)
class NetemScenario:
    name: str
    delay_ms: int
    jitter_ms: int
    loss_pct: float
    requests: int
    concurrency: int
    prop_trials: int = 5


SCENARIOS: tuple[NetemScenario, ...] = (
    NetemScenario("delay_0ms_loss_0pct", 0, 0, 0.0, 100, 10),
    NetemScenario("delay_50ms_loss_0pct", 50, 0, 0.0, 100, 10),
    NetemScenario("delay_100ms_loss_0pct", 100, 0, 0.0, 100, 10),
    NetemScenario("delay_250ms_loss_0pct", 250, 0, 0.0, 100, 10),
    NetemScenario("delay_500ms_loss_0pct", 500, 0, 0.0, 100, 10),
    NetemScenario("delay_0ms_loss_1pct", 0, 0, 1.0, 500, 20),
    NetemScenario("delay_0ms_loss_5pct", 0, 0, 5.0, 500, 20),
    NetemScenario("delay_100ms_loss_1pct", 100, 0, 1.0, 500, 20),
    NetemScenario("delay_250ms_loss_5pct", 250, 0, 5.0, 500, 20),
    NetemScenario("delay_50ms_jitter_10ms", 50, 10, 0.0, 100, 10),
)


def _run_cmd(args: list[str], timeout_s: float = 30.0) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _docker_exec(container: str, cmd: str) -> tuple[int, str, str]:
    return _run_cmd(["docker", "exec", container, "sh", "-c", cmd])


def _read_tcp_retrans_segs(container: str) -> int:
    rc, out, _ = _docker_exec(container, "cat /proc/net/snmp")
    if rc != 0:
        return -1
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("Tcp:") and i + 1 < len(lines) and lines[i + 1].startswith("Tcp:"):
            headers = line.split()[1:]
            values = lines[i + 1].split()[1:]
            mapping = dict(zip(headers, values))
            if "RetransSegs" in mapping:
                return int(mapping["RetransSegs"])
    return -1


def _clear_netem(container: str) -> None:
    _docker_exec(container, "tc qdisc del dev eth0 root 2>/dev/null || true")


def _apply_netem(container: str, scen: NetemScenario) -> str:
    if scen.delay_ms == 0 and scen.jitter_ms == 0 and scen.loss_pct == 0.0:
        _clear_netem(container)
        return "none (baseline)"
    parts = ["tc qdisc replace dev eth0 root netem"]
    if scen.delay_ms > 0 or scen.jitter_ms > 0:
        if scen.jitter_ms > 0:
            parts.append(f"delay {scen.delay_ms}ms {scen.jitter_ms}ms")
        else:
            parts.append(f"delay {scen.delay_ms}ms")
    if scen.loss_pct > 0.0:
        parts.append(f"loss {scen.loss_pct}%")
    cmd = " ".join(parts)
    rc, out, err = _docker_exec(container, cmd)
    if rc != 0:
        raise RuntimeError(f"Failed applying netem on {container} ({cmd}): {err or out}")
    _, qshow, _ = _docker_exec(container, "tc qdisc show dev eth0")
    return qshow


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _summarize(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"count": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    s = sorted(vals)
    return {
        "count": len(s),
        "min_ms": round(s[0], 4),
        "p50_ms": round(_percentile(s, 50.0), 4),
        "p95_ms": round(_percentile(s, 95.0), 4),
        "p99_ms": round(_percentile(s, 99.0), 4),
        "max_ms": round(s[-1], 4),
        "mean_ms": round(sum(s) / len(s), 4),
    }


async def _wait_gateway_seq(sim: MultiAgentOrchestrator, target_seq: int, timeout_s: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last = await sim.gateway.get_status()
            if int(last.get("head_seq", 0)) >= target_seq and not last.get("stale", True):
                return last
        except Exception:
            pass
        await asyncio.sleep(0.01)
    raise TimeoutError(f"Gateway did not reach seq={target_seq} within {timeout_s}s: {last}")


async def run_scenario(sim: MultiAgentOrchestrator, scen: NetemScenario) -> dict[str, Any]:
    q_broker = _apply_netem(BROKER_CONTAINER, scen)
    q_gw = _apply_netem(GATEWAY_CONTAINER, scen)
    await asyncio.sleep(0.3)

    retrans_b_start = _read_tcp_retrans_segs(BROKER_CONTAINER)
    retrans_g_start = _read_tcp_retrans_segs(GATEWAY_CONTAINER)

    # 1. Build delegation tree and run N tool calls
    tree = await sim.build_delegation_tree(correlation_id=f"e2-{scen.name}")
    sem = asyncio.Semaphore(scen.concurrency)
    rtts_ms: list[float] = []
    http_200 = 0
    http_503 = 0
    http_other_err = 0

    async def one_call(idx: int) -> None:
        nonlocal http_200, http_503, http_other_err
        async with sem:
            t0 = time.perf_counter_ns()
            try:
                out = await sim.call_tool_as(
                    tree.agent_d,
                    tool_name="get_status",
                    arguments={"idx": idx, "scenario": scen.name},
                    correlation_id=f"e2-{scen.name}-{idx:04d}",
                )
                dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                rtts_ms.append(round(dt, 4))
                if out.http_status == 200:
                    http_200 += 1
                elif out.http_status == 503:
                    http_503 += 1
                else:
                    http_other_err += 1
            except Exception:
                dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                rtts_ms.append(round(dt, 4))
                http_other_err += 1

    await asyncio.gather(*(one_call(i) for i in range(scen.requests)))

    # 2. Revocation propagation trials under this netem condition
    prop_latencies_ms: list[float] = []
    unauthorized_accepted = 0
    legitimate_denied = 0

    for t_idx in range(scen.prop_trials):
        for attempt in range(3):
            try:
                t_tree = await sim.build_delegation_tree(correlation_id=f"e2-{scen.name}-prop-{t_idx}-a{attempt}")
                break
            except Exception:
                if attempt == 2:
                    raise
                await asyncio.sleep(0.2)
        t0 = time.perf_counter_ns()
        rev = await sim.revoke_node(t_tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)
        await _wait_gateway_seq(sim, rev.seq, timeout_s=20.0)
        c_out = await sim.call_tool_as(t_tree.agent_c, "get_status", correlation_id=f"e2-{scen.name}-c-{t_idx}")
        t4 = time.perf_counter_ns()
        prop_latencies_ms.append(round((t4 - t0) / 1_000_000.0, 4))
        if c_out.http_status == 200:
            unauthorized_accepted += 1
        d_out = await sim.call_tool_as(t_tree.agent_d, "get_status", correlation_id=f"e2-{scen.name}-d-{t_idx}")
        if d_out.http_status != 200:
            legitimate_denied += 1

    # 3. SSE disconnect/reconnect measurement (pause broker 1s, unpause, revoke & measure convergence)
    _run_cmd(["docker", "pause", BROKER_CONTAINER])
    await asyncio.sleep(1.0)
    _run_cmd(["docker", "unpause", BROKER_CONTAINER])
    await asyncio.sleep(0.2)
    for attempt in range(3):
        try:
            sse_tree = await sim.build_delegation_tree(correlation_id=f"e2-{scen.name}-sse-a{attempt}")
            break
        except Exception:
            if attempt == 2:
                raise
            await asyncio.sleep(0.2)
    t_sse0 = time.perf_counter_ns()
    rev_sse = await sim.revoke_node(sse_tree.agent_c, reason=RevocationReason.PROMPT_INJECTION)
    await _wait_gateway_seq(sim, rev_sse.seq, timeout_s=20.0)
    sse_rec_ms = round((time.perf_counter_ns() - t_sse0) / 1_000_000.0, 4)

    retrans_b_end = _read_tcp_retrans_segs(BROKER_CONTAINER)
    retrans_g_end = _read_tcp_retrans_segs(GATEWAY_CONTAINER)

    return {
        "scenario": scen.name,
        "delay_ms": scen.delay_ms,
        "jitter_ms": scen.jitter_ms,
        "loss_pct": scen.loss_pct,
        "requests": scen.requests,
        "concurrency": scen.concurrency,
        "qdisc_broker": q_broker,
        "qdisc_gateway": q_gw,
        "http_200": http_200,
        "http_503": http_503,
        "http_other_err": http_other_err,
        "stale_503_rate": round(http_503 / scen.requests, 6),
        "rtt_summary_ms": _summarize(rtts_ms),
        "revocation_prop_summary_ms": _summarize(prop_latencies_ms),
        "sse_reconnect_ms": sse_rec_ms,
        "unauthorized_accepted": unauthorized_accepted,
        "legitimate_denied": legitimate_denied,
        "tcp_retrans_delta_broker": max(0, retrans_b_end - retrans_b_start) if retrans_b_start >= 0 and retrans_b_end >= 0 else -1,
        "tcp_retrans_delta_gateway": max(0, retrans_g_end - retrans_g_start) if retrans_g_start >= 0 and retrans_g_end >= 0 else -1,
        "raw_rtts_ms": rtts_ms,
        "raw_prop_latencies_ms": prop_latencies_ms,
    }


async def main_async() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    cfg = SimulatorConfig()
    results: list[dict[str, Any]] = []
    try:
        async with MultiAgentOrchestrator(cfg) as sim:
            await sim.broker.healthz()
            await sim.gateway.healthz()
            for scen in SCENARIOS:
                print(f"[run] {scen.name} (delay={scen.delay_ms}ms, jitter={scen.jitter_ms}ms, loss={scen.loss_pct}%, N={scen.requests})...", flush=True)
                res = await run_scenario(sim, scen)
                results.append(res)
                print(
                    f"[done] {scen.name}: rtt_p50={res['rtt_summary_ms']['p50_ms']}ms "
                    f"rtt_p99={res['rtt_summary_ms']['p99_ms']}ms "
                    f"prop_p50={res['revocation_prop_summary_ms']['p50_ms']}ms "
                    f"503s={res['http_503']} retrans_gw={res['tcp_retrans_delta_gateway']} "
                    f"unauth={res['unauthorized_accepted']}",
                    flush=True,
                )
    finally:
        _clear_netem(BROKER_CONTAINER)
        _clear_netem(GATEWAY_CONTAINER)

    payload = {
        "experiment": "stage9_e2_tc_netem",
        "scenarios_count": len(results),
        "all_zero_unauthorized": all(r["unauthorized_accepted"] == 0 for r in results),
        "results": results,
        "timestamp_ns": time.time_ns(),
    }
    json_path = RESULTS_DIR / "e2_netem_results.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    csv_path = RESULTS_DIR / "e2_netem_results.csv"
    fieldnames = [
        "scenario", "delay_ms", "jitter_ms", "loss_pct", "requests", "concurrency",
        "http_200", "http_503", "http_other_err", "stale_503_rate",
        "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms", "rtt_max_ms",
        "prop_p50_ms", "prop_p95_ms", "prop_p99_ms",
        "sse_reconnect_ms", "unauthorized_accepted", "legitimate_denied",
        "tcp_retrans_delta_broker", "tcp_retrans_delta_gateway",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            writer.writerow({
                "scenario": r["scenario"],
                "delay_ms": r["delay_ms"],
                "jitter_ms": r["jitter_ms"],
                "loss_pct": r["loss_pct"],
                "requests": r["requests"],
                "concurrency": r["concurrency"],
                "http_200": r["http_200"],
                "http_503": r["http_503"],
                "http_other_err": r["http_other_err"],
                "stale_503_rate": r["stale_503_rate"],
                "rtt_p50_ms": r["rtt_summary_ms"]["p50_ms"],
                "rtt_p95_ms": r["rtt_summary_ms"]["p95_ms"],
                "rtt_p99_ms": r["rtt_summary_ms"]["p99_ms"],
                "rtt_max_ms": r["rtt_summary_ms"]["max_ms"],
                "prop_p50_ms": r["revocation_prop_summary_ms"]["p50_ms"],
                "prop_p95_ms": r["revocation_prop_summary_ms"]["p95_ms"],
                "prop_p99_ms": r["revocation_prop_summary_ms"]["p99_ms"],
                "sse_reconnect_ms": r["sse_reconnect_ms"],
                "unauthorized_accepted": r["unauthorized_accepted"],
                "legitimate_denied": r["legitimate_denied"],
                "tcp_retrans_delta_broker": r["tcp_retrans_delta_broker"],
                "tcp_retrans_delta_gateway": r["tcp_retrans_delta_gateway"],
            })

    print(f"[saved] {json_path} & {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async()))
