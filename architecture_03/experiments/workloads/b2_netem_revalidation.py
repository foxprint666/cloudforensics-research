"""
Stage 10.1 Experiment B2: Improved Kernel `tc netem` Network Fault Revalidation.

Addresses Stage 9 E2 limitations:
  1. High-N propagation trials: N >= 100 per delay/jitter/loss condition so
     p50/p95/p99 propagation percentiles are statistically valid.
  2. Link-isolated `tc netem`: Uses `prio` + `u32` filter on `eth0` targeting
     only the peer IP between `arch03-revocation-broker` and `arch03-mcp-gateway`
     so host<->container API calls and Keycloak/mock-resource calls are not
     artificially shaped.
  3. SSE-port-isolated TCP retransmission measurement: Uses `ss -ti` filtered
     specifically to port 8001 between `BROKER_IP` and `GATEWAY_IP` (parsing
     `retrans:curr/total`), NOT container-wide `/proc/net/snmp` `TcpRetransSegs`.
  4. Separate Disconnection & SSE Reconnection recovery trials (N=10), reporting
     all individual values + min/median/max (no p95/p99 for N < 100).

Outputs:
  - research-project/10_1_remediation/07_raw_results/b2_netem_raw.json
  - research-project/10_1_remediation/07_raw_results/b2_netem_summary.json
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import statistics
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

import httpx
from app.config import SimulatorConfig  # noqa: E402
from app.orchestrator import MultiAgentOrchestrator  # noqa: E402
from architecture_03.shared.models.events import RevocationReason  # noqa: E402


BROKER_CONTAINER = "arch03-revocation-broker"
GATEWAY_CONTAINER = "arch03-mcp-gateway"
RESULTS_DIR = REPO_ROOT / "research-project" / "10_1_remediation" / "07_raw_results"

RETRANS_RE = re.compile(r"\bretrans:(\d+)/(\d+)\b")
ADDR_PORT_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+:\d+)\s+(\d+\.\d+\.\d+\.\d+:\d+)")


@dataclass(frozen=True)
class NetemCondition:
    name: str
    delay_ms: int
    jitter_ms: int
    distribution: str
    loss_pct: float
    prop_trials: int = 100


CONDITIONS: tuple[NetemCondition, ...] = (
    NetemCondition("baseline_0ms_0pct", 0, 0, "", 0.0, 100),
    NetemCondition("delay_50ms", 50, 0, "", 0.0, 100),
    NetemCondition("delay_100ms", 100, 0, "", 0.0, 100),
    NetemCondition("delay_250ms", 250, 0, "", 0.0, 100),
    NetemCondition("delay_500ms", 500, 0, "", 0.0, 100),
    NetemCondition("jitter_100ms_25ms_normal", 100, 25, "normal", 0.0, 100),
    NetemCondition("loss_1pct", 0, 0, "", 1.0, 100),
    NetemCondition("loss_5pct", 0, 0, "", 5.0, 100),
)

RECONNECT_TRIALS = 10


def _load_dotenv_defaults() -> None:
    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def _run_cmd(args: list[str], timeout_s: float = 30.0) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _docker_exec(container: str, cmd: str) -> tuple[int, str, str]:
    return _run_cmd(["docker", "exec", container, "sh", "-c", cmd])


def _get_container_ip(container: str) -> str:
    rc, out, err = _run_cmd(
        ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container]
    )
    if rc != 0 or not out:
        raise RuntimeError(f"Cannot resolve IP for {container}: {err}")
    return out.strip()


def _clear_netem(container: str) -> str:
    _docker_exec(container, "tc qdisc del dev eth0 root 2>/dev/null || true")
    _, qshow, _ = _docker_exec(container, "tc qdisc show dev eth0")
    return qshow


def _apply_netem_to_peer(container: str, peer_ip: str, cond: NetemCondition) -> str:
    if cond.delay_ms == 0 and cond.jitter_ms == 0 and cond.loss_pct == 0.0:
        return _clear_netem(container)

    netem_parts = ["tc qdisc add dev eth0 parent 1:3 handle 30: netem"]
    if cond.delay_ms > 0 or cond.jitter_ms > 0:
        if cond.jitter_ms > 0:
            if cond.distribution:
                netem_parts.append(f"delay {cond.delay_ms}ms {cond.jitter_ms}ms distribution {cond.distribution}")
            else:
                netem_parts.append(f"delay {cond.delay_ms}ms {cond.jitter_ms}ms")
        else:
            netem_parts.append(f"delay {cond.delay_ms}ms")
    if cond.loss_pct > 0.0:
        netem_parts.append(f"loss {cond.loss_pct}%")

    cmd = (
        "tc qdisc del dev eth0 root 2>/dev/null || true; "
        "tc qdisc add dev eth0 root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 && "
        + " ".join(netem_parts)
        + f" && tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dst {peer_ip}/32 flowid 1:3"
    )
    rc, out, err = _docker_exec(container, cmd)
    if rc != 0:
        raise RuntimeError(f"Failed applying netem on {container} ({cmd}): {err or out}")
    _, qshow, _ = _docker_exec(container, "tc qdisc show dev eth0")
    return qshow


def _capture_sse_ss(container: str, filter_expr: str) -> dict[str, Any]:
    cmd = f'ss -ti "{filter_expr}"'
    rc, out, err = _docker_exec(container, cmd)
    if rc != 0:
        return {"ok": False, "error": err or out, "sockets": [], "total_retrans": 0, "raw": out}

    lines = out.splitlines()
    sockets: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line.startswith(("ESTAB", "SYN-", "FIN-", "TIME-WAIT", "CLOSE-WAIT", "LAST-ACK")):
            m_addr = ADDR_PORT_RE.search(line)
            local_addr = m_addr.group(1) if m_addr else ""
            peer_addr = m_addr.group(2) if m_addr else ""
            detail = lines[i + 1].strip() if i + 1 < len(lines) else ""
            m_ret = RETRANS_RE.search(detail)
            retrans_curr = int(m_ret.group(1)) if m_ret else 0
            retrans_total = int(m_ret.group(2)) if m_ret else 0
            sockets.append({
                "state": line.split()[0],
                "local": local_addr,
                "peer": peer_addr,
                "retrans_curr": retrans_curr,
                "retrans_total": retrans_total,
            })
            i += 2
        else:
            i += 1

    total_retrans = sum(s["retrans_total"] for s in sockets)
    return {
        "ok": True,
        "cmd": cmd,
        "sockets": sockets,
        "total_retrans": total_retrans,
        "raw": out,
    }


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


def _summarize_high_n(vals: list[float]) -> dict[str, Any]:
    s = sorted(vals)
    if not s:
        return {"count": 0}
    out: dict[str, Any] = {
        "count": len(s),
        "min_ms": round(s[0], 4),
        "p50_ms": round(_percentile(s, 50.0), 4),
        "max_ms": round(s[-1], 4),
        "mean_ms": round(sum(s) / len(s), 4),
    }
    if len(s) >= 100:
        out["p95_ms"] = round(_percentile(s, 95.0), 4)
        out["p99_ms"] = round(_percentile(s, 99.0), 4)
    return out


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
        await asyncio.sleep(0.005)
    raise TimeoutError(f"Gateway did not reach seq={target_seq} within {timeout_s}s: {last}")


async def _build_tree_with_retry(sim: MultiAgentOrchestrator, corr: str) -> Any:
    for attempt in range(3):
        try:
            return await sim.build_delegation_tree(correlation_id=corr)
        except Exception:
            if attempt == 2:
                raise
            await asyncio.sleep(0.15)


async def run_condition(
    sim: MultiAgentOrchestrator,
    cond: NetemCondition,
    broker_ip: str,
    gateway_ip: str,
) -> dict[str, Any]:
    q_broker = _apply_netem_to_peer(BROKER_CONTAINER, gateway_ip, cond)
    q_gw = _apply_netem_to_peer(GATEWAY_CONTAINER, broker_ip, cond)
    await asyncio.sleep(0.3)

    ss_b_filter = f"sport = :8001 and dst {gateway_ip}"
    ss_g_filter = f"dport = :8001 and dst {broker_ip}"

    ss_b_before = _capture_sse_ss(BROKER_CONTAINER, ss_b_filter)
    ss_g_before = _capture_sse_ss(GATEWAY_CONTAINER, ss_g_filter)

    trials: list[dict[str, Any]] = []
    revoke_ack_ms_list: list[float] = []
    sse_converge_ms_list: list[float] = []
    total_prop_ms_list: list[float] = []
    c_status_counts: dict[str, int] = {}
    d_status_counts: dict[str, int] = {}
    unauthorized_accepted = 0
    false_503_agent_d = 0
    legitimate_denied = 0
    stale_observations = 0
    max_observed_staleness_ms = 0.0

    for idx in range(cond.prop_trials):
        tree = await _build_tree_with_retry(sim, f"b2-{cond.name}-{idx:03d}")

        t0 = time.perf_counter_ns()
        rev = await sim.revoke_node(tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)
        t1 = time.perf_counter_ns()
        gw_status = await _wait_gateway_seq(sim, rev.seq, timeout_s=25.0)
        t2 = time.perf_counter_ns()
        c_out = await sim.call_tool_as(
            tree.agent_c,
            tool_name="get_status",
            arguments={"trial": idx, "condition": cond.name},
            correlation_id=f"b2-{cond.name}-c-{idx:03d}",
        )
        t3 = time.perf_counter_ns()
        d_out = await sim.call_tool_as(
            tree.agent_d,
            tool_name="get_status",
            arguments={"trial": idx, "condition": cond.name},
            correlation_id=f"b2-{cond.name}-d-{idx:03d}",
        )

        revoke_ack_ms = round((t1 - t0) / 1_000_000.0, 4)
        sse_converge_ms = round((t2 - t1) / 1_000_000.0, 4)
        total_prop_ms = round((t3 - t0) / 1_000_000.0, 4)

        revoke_ack_ms_list.append(revoke_ack_ms)
        sse_converge_ms_list.append(sse_converge_ms)
        total_prop_ms_list.append(total_prop_ms)

        c_code = str(c_out.http_status)
        d_code = str(d_out.http_status)
        c_status_counts[c_code] = c_status_counts.get(c_code, 0) + 1
        d_status_counts[d_code] = d_status_counts.get(d_code, 0) + 1

        unauth = c_out.http_status == 200
        f503 = d_out.http_status == 503
        legit_den = d_out.http_status != 200
        if unauth:
            unauthorized_accepted += 1
        if f503:
            false_503_agent_d += 1
        if legit_den:
            legitimate_denied += 1

        gw_stale = bool(gw_status.get("stale", False))
        gw_staleness_ms = float(gw_status.get("staleness_ms", 0.0))
        if gw_stale:
            stale_observations += 1
        if gw_staleness_ms > max_observed_staleness_ms:
            max_observed_staleness_ms = gw_staleness_ms

        trials.append({
            "trial": idx,
            "rev_seq": rev.seq,
            "revoke_ack_ms": revoke_ack_ms,
            "sse_converge_ms": sse_converge_ms,
            "total_prop_ms": total_prop_ms,
            "c_status": c_out.http_status,
            "d_status": d_out.http_status,
            "gw_stale": gw_stale,
            "gw_staleness_ms": gw_staleness_ms,
            "unauthorized_accepted": unauth,
            "false_503_agent_d": f503,
            "legitimate_denied": legit_den,
        })

    ss_b_after = _capture_sse_ss(BROKER_CONTAINER, ss_b_filter)
    ss_g_after = _capture_sse_ss(GATEWAY_CONTAINER, ss_g_filter)

    b_before_ports = {s["peer"] for s in ss_b_before["sockets"]}
    b_after_ports = {s["peer"] for s in ss_b_after["sockets"]}
    reconnected = b_before_ports != b_after_ports

    retrans_b_delta = (
        ss_b_after["total_retrans"]
        if reconnected
        else max(0, ss_b_after["total_retrans"] - ss_b_before["total_retrans"])
    )
    retrans_g_delta = (
        ss_g_after["total_retrans"]
        if reconnected
        else max(0, ss_g_after["total_retrans"] - ss_g_before["total_retrans"])
    )

    q_broker_after_del = _clear_netem(BROKER_CONTAINER)
    q_gw_after_del = _clear_netem(GATEWAY_CONTAINER)

    return {
        "condition": cond.name,
        "delay_ms": cond.delay_ms,
        "jitter_ms": cond.jitter_ms,
        "distribution": cond.distribution,
        "loss_pct": cond.loss_pct,
        "prop_trials": cond.prop_trials,
        "qdisc_broker": q_broker,
        "qdisc_gateway": q_gw,
        "qdisc_broker_cleared": q_broker_after_del,
        "qdisc_gateway_cleared": q_gw_after_del,
        "revoke_ack_summary_ms": _summarize_high_n(revoke_ack_ms_list),
        "sse_converge_summary_ms": _summarize_high_n(sse_converge_ms_list),
        "total_prop_summary_ms": _summarize_high_n(total_prop_ms_list),
        "c_status_counts": c_status_counts,
        "d_status_counts": d_status_counts,
        "unauthorized_accepted": unauthorized_accepted,
        "false_503_agent_d": false_503_agent_d,
        "false_503_rate_agent_d": round(false_503_agent_d / cond.prop_trials, 6),
        "legitimate_denied": legitimate_denied,
        "stale_observations": stale_observations,
        "max_observed_staleness_ms": round(max_observed_staleness_ms, 3),
        "sse_socket_reconnected": reconnected,
        "sse_retrans_broker_before": ss_b_before["total_retrans"],
        "sse_retrans_broker_after": ss_b_after["total_retrans"],
        "sse_retrans_broker_delta": retrans_b_delta,
        "sse_retrans_gateway_before": ss_g_before["total_retrans"],
        "sse_retrans_gateway_after": ss_g_after["total_retrans"],
        "sse_retrans_gateway_delta": retrans_g_delta,
        "ss_broker_before": ss_b_before,
        "ss_broker_after": ss_b_after,
        "ss_gateway_before": ss_g_before,
        "ss_gateway_after": ss_g_after,
        "trials": trials,
    }


async def run_reconnect_recovery(
    sim: MultiAgentOrchestrator,
    broker_ip: str,
    gateway_ip: str,
    num_trials: int = RECONNECT_TRIALS,
) -> dict[str, Any]:
    _clear_netem(BROKER_CONTAINER)
    _clear_netem(GATEWAY_CONTAINER)

    ss_b_filter = f"sport = :8001 and dst {gateway_ip}"
    ss_g_filter = f"dport = :8001 and dst {broker_ip}"
    ss_b_before = _capture_sse_ss(BROKER_CONTAINER, ss_b_filter)
    ss_g_before = _capture_sse_ss(GATEWAY_CONTAINER, ss_g_filter)

    trials: list[dict[str, Any]] = []
    rec_vals: list[float] = []
    unauth_count = 0
    false_503_count = 0

    for idx in range(num_trials):
        tree = await _build_tree_with_retry(sim, f"b2-reconnect-{idx:02d}")
        _run_cmd(["docker", "pause", BROKER_CONTAINER])
        await asyncio.sleep(1.0)
        _run_cmd(["docker", "unpause", BROKER_CONTAINER])
        await asyncio.sleep(0.1)

        t0 = time.perf_counter_ns()
        rev = await sim.revoke_node(tree.agent_c, reason=RevocationReason.PROMPT_INJECTION)
        gw_status = await _wait_gateway_seq(sim, rev.seq, timeout_s=25.0)
        c_out = await sim.call_tool_as(
            tree.agent_c,
            tool_name="get_status",
            arguments={"reconnect_trial": idx},
            correlation_id=f"b2-reconnect-c-{idx:02d}",
        )
        t_done = time.perf_counter_ns()
        d_out = await sim.call_tool_as(
            tree.agent_d,
            tool_name="get_status",
            arguments={"reconnect_trial": idx},
            correlation_id=f"b2-reconnect-d-{idx:02d}",
        )
        rec_ms = round((t_done - t0) / 1_000_000.0, 4)
        rec_vals.append(rec_ms)
        if c_out.http_status == 200:
            unauth_count += 1
        if d_out.http_status == 503:
            false_503_count += 1

        trials.append({
            "trial": idx,
            "rev_seq": rev.seq,
            "recovery_ms": rec_ms,
            "c_status": c_out.http_status,
            "d_status": d_out.http_status,
            "gw_stale": bool(gw_status.get("stale", False)),
            "gw_staleness_ms": float(gw_status.get("staleness_ms", 0.0)),
        })

    ss_b_after = _capture_sse_ss(BROKER_CONTAINER, ss_b_filter)
    ss_g_after = _capture_sse_ss(GATEWAY_CONTAINER, ss_g_filter)

    return {
        "condition": "sse_pause_unpause_recovery",
        "num_trials": num_trials,
        "all_values_ms": rec_vals,
        "min_ms": round(min(rec_vals), 4),
        "median_ms": round(statistics.median(rec_vals), 4),
        "max_ms": round(max(rec_vals), 4),
        "mean_ms": round(statistics.mean(rec_vals), 4),
        "unauthorized_accepted": unauth_count,
        "false_503_agent_d": false_503_count,
        "ss_broker_before": ss_b_before,
        "ss_broker_after": ss_b_after,
        "ss_gateway_before": ss_g_before,
        "ss_gateway_after": ss_g_after,
        "trials": trials,
    }


async def main_async() -> int:
    _load_dotenv_defaults()
    os.environ.setdefault("KEYCLOAK_TOKEN_URL", "http://127.0.0.1:8080/realms/arch03/protocol/openid-connect/token")
    os.environ.setdefault("GATEWAY_URL", "http://127.0.0.1:8002")
    os.environ.setdefault("BROKER_URL", "http://127.0.0.1:8001")
    os.environ.setdefault("MOCK_RESOURCE_URL", "http://127.0.0.1:8003")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    broker_ip = _get_container_ip(BROKER_CONTAINER)
    gateway_ip = _get_container_ip(GATEWAY_CONTAINER)
    print(f"[init] broker_ip={broker_ip}, gateway_ip={gateway_ip}", flush=True)

    cfg = SimulatorConfig()
    condition_results: list[dict[str, Any]] = []
    reconnect_result: dict[str, Any] = {}

    try:
        async with httpx.AsyncClient(timeout=cfg.request_timeout_s, trust_env=False) as http_client, MultiAgentOrchestrator(cfg, http_client=http_client) as sim:
            await sim.broker.healthz()
            await sim.gateway.healthz()

            for cond in CONDITIONS:
                print(
                    f"[run] {cond.name} (delay={cond.delay_ms}ms, jitter={cond.jitter_ms}ms, "
                    f"dist={cond.distribution or 'none'}, loss={cond.loss_pct}%, N={cond.prop_trials})...",
                    flush=True,
                )
                res = await run_condition(sim, cond, broker_ip, gateway_ip)
                condition_results.append(res)
                tp = res["total_prop_summary_ms"]
                print(
                    f"[done] {cond.name}: total_prop p50={tp['p50_ms']}ms p95={tp['p95_ms']}ms "
                    f"p99={tp['p99_ms']}ms | unauth={res['unauthorized_accepted']} "
                    f"false_503={res['false_503_agent_d']} | "
                    f"sse_retrans(B/G)={res['sse_retrans_broker_delta']}/{res['sse_retrans_gateway_delta']}",
                    flush=True,
                )

            print(f"[run] sse_pause_unpause_recovery (N={RECONNECT_TRIALS})...", flush=True)
            reconnect_result = await run_reconnect_recovery(sim, broker_ip, gateway_ip, RECONNECT_TRIALS)
            print(
                f"[done] reconnect: median={reconnect_result['median_ms']}ms "
                f"min={reconnect_result['min_ms']}ms max={reconnect_result['max_ms']}ms "
                f"unauth={reconnect_result['unauthorized_accepted']}",
                flush=True,
            )
    finally:
        _clear_netem(BROKER_CONTAINER)
        _clear_netem(GATEWAY_CONTAINER)

    raw_payload = {
        "experiment": "stage10_1_b2_tc_netem",
        "broker_ip": broker_ip,
        "gateway_ip": gateway_ip,
        "conditions_count": len(condition_results),
        "total_propagation_trials": sum(r["prop_trials"] for r in condition_results),
        "all_zero_unauthorized": all(r["unauthorized_accepted"] == 0 for r in condition_results)
        and reconnect_result.get("unauthorized_accepted", 0) == 0,
        "conditions": condition_results,
        "reconnect_recovery": reconnect_result,
        "timestamp_ns": time.time_ns(),
    }

    raw_path = RESULTS_DIR / "b2_netem_raw.json"
    raw_path.write_text(json.dumps(raw_payload, indent=2), encoding="utf-8")

    summary_conditions = []
    for r in condition_results:
        summary_conditions.append({
            k: v for k, v in r.items() if k not in ("trials", "ss_broker_before", "ss_broker_after", "ss_gateway_before", "ss_gateway_after")
        })
    summary_payload = {
        "experiment": "stage10_1_b2_tc_netem_summary",
        "broker_ip": broker_ip,
        "gateway_ip": gateway_ip,
        "conditions_count": len(summary_conditions),
        "total_propagation_trials": raw_payload["total_propagation_trials"],
        "all_zero_unauthorized": raw_payload["all_zero_unauthorized"],
        "conditions": summary_conditions,
        "reconnect_recovery": {
            k: v for k, v in reconnect_result.items() if k not in ("trials", "ss_broker_before", "ss_broker_after", "ss_gateway_before", "ss_gateway_after")
        },
        "timestamp_ns": raw_payload["timestamp_ns"],
    }
    summary_path = RESULTS_DIR / "b2_netem_summary.json"
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")
    print(f"[saved] {raw_path} & {summary_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async()))
