"""
Stage 9 E4: MAX_STALENESS_MS Sweep (Part A) & Cached RFC 7662 vs SSE Comparison (Parts B & C).

Saves:
  - 09_raw_results/e4_staleness_sweep.json & .csv
  - 09_raw_results/e4_cached_introspection_comparison.json & .csv
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_parents = Path(__file__).resolve().parents
REPO_ROOT = _parents[3] if len(_parents) > 3 else Path("/app")
SIM_ROOT = REPO_ROOT / "architecture_03" / "agent-simulator"
for p in (str(REPO_ROOT), str(SIM_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.config import SimulatorConfig  # noqa: E402
from app.orchestrator import MultiAgentOrchestrator  # noqa: E402
from architecture_03.shared.models.events import RevocationReason  # noqa: E402


COMPOSE_FILE = str(REPO_ROOT / "infrastructure" / "compose" / "arch03.compose.yaml")
ENV_FILE = str(REPO_ROOT / ".env")
RESULTS_DIR = REPO_ROOT / "research-project" / "09_targeted_experimental_validation" / "09_raw_results"
T_CRIT_95_DF9 = 2.262  # Student-t critical value for n=10 (df=9), 95% CI


def _compose_up(env_overrides: dict[str, str], build: bool = False) -> None:
    env = os.environ.copy()
    env.update(env_overrides)
    cmd = ["docker", "compose", "--env-file", ENV_FILE, "-f", COMPOSE_FILE, "up", "-d", "--wait"]
    if build:
        cmd.append("--build")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(f"compose up failed: {proc.stderr or proc.stdout}")


def _docker_cmd(args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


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


def _ci95(vals: list[float]) -> dict[str, float]:
    n = len(vals)
    m = sum(vals) / n
    var = sum((x - m) ** 2 for x in vals) / (n - 1) if n > 1 else 0.0
    std = math.sqrt(var)
    hw = T_CRIT_95_DF9 * (std / math.sqrt(n)) if n == 10 else 1.96 * (std / math.sqrt(n))
    return {"mean": round(m, 4), "std": round(std, 4), "ci95_low": round(m - hw, 4), "ci95_high": round(m + hw, 4), "ci95_hw": round(hw, 4)}


async def _wait_gw_ready(sim: MultiAgentOrchestrator, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            st = await sim.gateway.get_status()
            if st.get("enforcement_mode") != "broker_sse" or not st.get("stale", True):
                return
        except Exception:
            pass
        await asyncio.sleep(0.05)
    raise TimeoutError("Gateway did not become ready")


async def run_part_a_staleness_sweep(cfg: SimulatorConfig) -> list[dict[str, Any]]:
    sweep_configs: list[tuple[int, float, str]] = [
        (500, 0.2, "500ms_hb0.2s"),
        (1000, 0.2, "1000ms_hb0.2s"),
        (2000, 0.2, "2000ms_hb0.2s"),
        (3000, 0.2, "3000ms_hb0.2s"),
        (5000, 0.2, "5000ms_hb0.2s"),
        (500, 2.0, "500ms_hb2.0s_mismatch"),
    ]
    rows: list[dict[str, Any]] = []

    for max_stale_ms, hb_sec, label in sweep_configs:
        print(f"[E4-PartA] {label} (MAX_STALENESS_MS={max_stale_ms}, SSE_HEARTBEAT_SEC={hb_sec})...", flush=True)
        _compose_up({"MAX_STALENESS_MS": str(max_stale_ms), "SSE_HEARTBEAT_SEC": str(hb_sec), "ENFORCEMENT_MODE": "broker_sse"})
        async with MultiAgentOrchestrator(cfg) as sim:
            if max_stale_ms / 1000.0 >= hb_sec:
                await _wait_gw_ready(sim, timeout_s=20.0)
            else:
                await asyncio.sleep(2.5)
            tree = await sim.build_delegation_tree(correlation_id=f"e4-a-{label}")

            # 1. Connected false-503 check over 2.5s (50 calls spaced 50ms apart)
            conn_200 = 0
            conn_503 = 0
            gw_lats: list[float] = []
            for i in range(50):
                out = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id=f"e4-conn-{label}-{i}")
                if out.response and out.response.gateway_overhead_ns is not None:
                    gw_lats.append(round(out.response.gateway_overhead_ns / 1_000_000.0, 4))
                if out.http_status == 200:
                    conn_200 += 1
                elif out.http_status == 503:
                    conn_503 += 1
                await asyncio.sleep(0.05)

            # 2. Propagation delay (if connected & not mismatched)
            prop_ms = -1.0
            if conn_503 == 0:
                t0 = time.perf_counter_ns()
                rev = await sim.revoke_node(tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    st = await sim.gateway.get_status()
                    if int(st.get("head_seq", 0)) >= rev.seq:
                        break
                    await asyncio.sleep(0.005)
                c_out = await sim.call_tool_as(tree.agent_c, "get_status", correlation_id=f"e4-prop-{label}")
                if c_out.http_status == 401:
                    prop_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)

            # 3. Disconnect (pause broker) -> measure observed stale window until 503 + recovery time
            _docker_cmd(["pause", "arch03-revocation-broker"])
            t_pause = time.perf_counter_ns()
            stale_window_ms = -1.0
            deadline_503 = time.monotonic() + (max_stale_ms / 1000.0) + 3.0
            while time.monotonic() < deadline_503:
                out = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id=f"e4-stale-{label}")
                if out.http_status == 503:
                    stale_window_ms = round((time.perf_counter_ns() - t_pause) / 1_000_000.0, 4)
                    break
                await asyncio.sleep(0.02)

            _docker_cmd(["unpause", "arch03-revocation-broker"])
            t_unpause = time.perf_counter_ns()
            recovery_ms = -1.0
            deadline_rec = time.monotonic() + 10.0
            while time.monotonic() < deadline_rec:
                out = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id=f"e4-rec-{label}")
                if out.http_status == 200:
                    recovery_ms = round((time.perf_counter_ns() - t_unpause) / 1_000_000.0, 4)
                    break
                await asyncio.sleep(0.02)

            # Wait for Docker healthcheck on broker to return to 'healthy' after pause
            hc_deadline = time.monotonic() + 20.0
            while time.monotonic() < hc_deadline:
                _, hc_state, _ = _docker_cmd(["inspect", "-f", "{{.State.Health.Status}}", "arch03-revocation-broker"])
                if hc_state == "healthy":
                    break
                await asyncio.sleep(1.0)

            rows.append({
                "label": label,
                "max_staleness_ms": max_stale_ms,
                "sse_heartbeat_sec": hb_sec,
                "connected_calls": 50,
                "connected_200": conn_200,
                "connected_false_503": conn_503,
                "false_rejection_rate": round(conn_503 / 50.0, 4),
                "gw_overhead_p50_ms": _summarize(gw_lats)["p50_ms"],
                "gw_overhead_p99_ms": _summarize(gw_lats)["p99_ms"],
                "prop_delay_ms": prop_ms,
                "observed_stale_window_ms": stale_window_ms,
                "recovery_time_ms": recovery_ms,
            })

    return rows


async def run_single_mode_bc(cfg: SimulatorConfig, mode_name: str) -> dict[str, Any]:
    repetitions = 10
    requests_n = 200
    warmup_n = 20
    concurrency = 10

    print(f"[E4-PartB/C] Mode: {mode_name} (10 reps x {requests_n} reqs, conc={concurrency})...", flush=True)
    async with MultiAgentOrchestrator(cfg) as sim:
        await _wait_gw_ready(sim, timeout_s=20.0)
        tree = await sim.build_delegation_tree(correlation_id=f"e4-cmp-{mode_name}")

        pooled_rtts_ms: list[float] = []
        pooled_gw_ms: list[float] = []
        rep_throughputs: list[float] = []
        total_errors = 0

        st_before = await sim.gateway.get_status()
        hits_before = int(st_before.get("introspect_cache_hits", 0))
        misses_before = int(st_before.get("introspect_cache_misses", 0))

        for rep in range(repetitions):
            sem = asyncio.Semaphore(concurrency)

            async def warmup_call(i: int) -> None:
                async with sem:
                    await sim.call_tool_as(tree.agent_d, "get_status", correlation_id=f"e4-wu-{mode_name}-{rep}-{i}")

            await asyncio.gather(*(warmup_call(i) for i in range(warmup_n)))

            rep_rtts: list[float] = []
            rep_errs = 0

            async def timed_call(i: int) -> None:
                nonlocal rep_errs
                async with sem:
                    t0 = time.perf_counter_ns()
                    out = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id=f"e4-{mode_name}-{rep}-{i}")
                    dt = (time.perf_counter_ns() - t0) / 1_000_000.0
                    rep_rtts.append(round(dt, 4))
                    if out.response and out.response.gateway_overhead_ns is not None:
                        pooled_gw_ms.append(round(out.response.gateway_overhead_ns / 1_000_000.0, 4))
                    if out.http_status != 200:
                        rep_errs += 1

            t_rep0 = time.perf_counter_ns()
            await asyncio.gather(*(timed_call(i) for i in range(requests_n)))
            elapsed_s = (time.perf_counter_ns() - t_rep0) / 1_000_000_000.0
            pooled_rtts_ms.extend(rep_rtts)
            rep_throughputs.append(round(requests_n / elapsed_s, 4))
            total_errors += rep_errs

        st_after = await sim.gateway.get_status()
        hits_delta = int(st_after.get("introspect_cache_hits", 0)) - hits_before
        misses_delta = int(st_after.get("introspect_cache_misses", 0)) - misses_before
        hit_ratio = round(hits_delta / (hits_delta + misses_delta), 4) if (hits_delta + misses_delta) > 0 else 0.0

        # Revocation visibility delay test
        rev_tree = await sim.build_delegation_tree(correlation_id=f"e4-vis-{mode_name}")
        await sim.call_tool_as(rev_tree.agent_b, "get_status", correlation_id=f"e4-vis-prime-{mode_name}")
        t_rev0 = time.perf_counter_ns()
        await sim.revoke_node(rev_tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)
        stale_accepts = 0
        vis_delay_ms = -1.0
        deadline_vis = time.monotonic() + 10.0
        while time.monotonic() < deadline_vis:
            v_out = await sim.call_tool_as(rev_tree.agent_b, "get_status", correlation_id=f"e4-vis-poll-{mode_name}")
            if v_out.http_status in (401, 403):
                vis_delay_ms = round((time.perf_counter_ns() - t_rev0) / 1_000_000.0, 4)
                break
            if v_out.http_status == 200:
                stale_accepts += 1
            await asyncio.sleep(0.02)

        return {
            "mode": mode_name,
            "repetitions": repetitions,
            "requests_per_rep": requests_n,
            "total_requests": repetitions * requests_n,
            "error_rate": round(total_errors / (repetitions * requests_n), 6),
            "throughput_rps_ci95": _ci95(rep_throughputs),
            "pooled_rtt_ms": _summarize(pooled_rtts_ms),
            "pooled_gw_overhead_ms": _summarize(pooled_gw_ms),
            "cache_hits": hits_delta,
            "cache_misses": misses_delta,
            "cache_hit_ratio": hit_ratio,
            "revocation_visibility_delay_ms": vis_delay_ms,
            "stale_accepts_after_revoke": stale_accepts,
            "raw_rtts_ms": pooled_rtts_ms,
            "raw_gw_overhead_ms": pooled_gw_ms,
        }


async def main_async() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--part-a", action="store_true")
    parser.add_argument("--part-bc", action="store_true")
    parser.add_argument("--mode-label", default="")
    parser.add_argument("--results-dir", default="")
    args = parser.parse_args()

    out_dir = Path(args.results_dir) if args.results_dir else RESULTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    cfg = SimulatorConfig()

    if args.part_a:
        part_a = await run_part_a_staleness_sweep(cfg)
        sweep_payload = {"experiment": "stage9_e4_staleness_sweep", "rows": part_a, "timestamp_ns": time.time_ns()}
        (out_dir / "e4_staleness_sweep.json").write_text(json.dumps(sweep_payload, indent=2), encoding="utf-8")
        with (out_dir / "e4_staleness_sweep.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(part_a[0].keys()))
            w.writeheader()
            w.writerows(part_a)
        print("[E4-PartA] Saved e4_staleness_sweep.")

    if args.part_bc and args.mode_label:
        mode_res = await run_single_mode_bc(cfg, args.mode_label)
        cmp_json = out_dir / "e4_cached_introspection_comparison.json"
        if cmp_json.exists():
            existing = json.loads(cmp_json.read_text(encoding="utf-8"))
            modes_list = [m for m in existing.get("modes", []) if m["mode"] != args.mode_label]
        else:
            modes_list = []
        modes_list.append(mode_res)
        cmp_payload = {"experiment": "stage9_e4_cached_introspection_comparison", "modes": modes_list, "timestamp_ns": time.time_ns()}
        cmp_json.write_text(json.dumps(cmp_payload, indent=2), encoding="utf-8")
        with (out_dir / "e4_cached_introspection_comparison.csv").open("w", newline="", encoding="utf-8") as fh:
            fields = [
                "mode", "total_requests", "error_rate",
                "throughput_rps_mean", "throughput_rps_ci95_low", "throughput_rps_ci95_high",
                "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms",
                "gw_p50_ms", "gw_p95_ms", "gw_p99_ms",
                "cache_hit_ratio", "revocation_visibility_delay_ms", "stale_accepts_after_revoke",
            ]
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for m in modes_list:
                w.writerow({
                    "mode": m["mode"],
                    "total_requests": m["total_requests"],
                    "error_rate": m["error_rate"],
                    "throughput_rps_mean": m["throughput_rps_ci95"]["mean"],
                    "throughput_rps_ci95_low": m["throughput_rps_ci95"]["ci95_low"],
                    "throughput_rps_ci95_high": m["throughput_rps_ci95"]["ci95_high"],
                    "rtt_p50_ms": m["pooled_rtt_ms"]["p50_ms"],
                    "rtt_p95_ms": m["pooled_rtt_ms"]["p95_ms"],
                    "rtt_p99_ms": m["pooled_rtt_ms"]["p99_ms"],
                    "gw_p50_ms": m["pooled_gw_overhead_ms"]["p50_ms"],
                    "gw_p95_ms": m["pooled_gw_overhead_ms"]["p95_ms"],
                    "gw_p99_ms": m["pooled_gw_overhead_ms"]["p99_ms"],
                    "cache_hit_ratio": m["cache_hit_ratio"],
                    "revocation_visibility_delay_ms": m["revocation_visibility_delay_ms"],
                    "stale_accepts_after_revoke": m["stale_accepts_after_revoke"],
                })
        print(f"[E4-PartB/C] Saved {args.mode_label}: error_rate={mode_res['error_rate']}, rps={mode_res['throughput_rps_ci95']['mean']}, hit_ratio={mode_res['cache_hit_ratio']}, vis_delay={mode_res['revocation_visibility_delay_ms']}ms")

    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async()))
