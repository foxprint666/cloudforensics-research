"""
Work Package B: Network Resilience & Fault-Injection Suite (Stage 7.1).

Single-variable experiments:
  1. Network latency injection: 50 ms, 100 ms, 250 ms, 500 ms
  2. Packet loss injection: 1%, 5%
     Uses `tc netem` inside the container when available; falls back cleanly to a
     controlled in-process async TCP fault-injection proxy when `tc` / NET_ADMIN
     is unavailable in slim containers, recording the exact mechanism used.
  3. SSE drop / reconnect recovery
  4. Duplicate revocation & out-of-order child registration
  5. Broker restart & Gateway restart recovery
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import time
from typing import Any

import httpx

from architecture_03.experiments.workloads.stage7_1.common import (
    docker_network_connect,
    docker_network_disconnect,
    docker_restart,
    get_stage71_results_dir,
    run_docker_cmd,
    summarize_latencies_ms,
    wait_for_gateway_seq,
    wait_for_http_ready,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import DelegationStatus, RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


class AsyncFaultProxy:
    """Controlled single-variable TCP fault-injection proxy (latency / drop)."""

    def __init__(
        self,
        target_host: str,
        target_port: int,
        latency_ms: float = 0.0,
        drop_prob: float = 0.0,
        seed: int = 42,
    ) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.latency_ms = latency_ms
        self.drop_prob = drop_prob
        self._rng = random.Random(seed)
        self._server: asyncio.AbstractServer | None = None
        self.listen_port: int = 0
        self.connections_total = 0
        self.connections_dropped = 0

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections_total += 1
        if self.drop_prob > 0.0 and self._rng.random() < self.drop_prob:
            self.connections_dropped += 1
            writer.close()
            await writer.wait_closed()
            return
        if self.latency_ms > 0.0:
            await asyncio.sleep(self.latency_ms / 1000.0)
        try:
            up_reader, up_writer = await asyncio.open_connection(
                self.target_host, self.target_port
            )
        except OSError:
            writer.close()
            await writer.wait_closed()
            return

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    if self.latency_ms > 0.0:
                        await asyncio.sleep(self.latency_ms / 1000.0)
                    dst.write(data)
                    await dst.drain()
            except (OSError, asyncio.CancelledError):
                pass
            finally:
                try:
                    dst.close()
                except OSError:
                    pass

        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    async def __aenter__(self) -> AsyncFaultProxy:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.listen_port = int(sock.getsockname()[1])
        return self

    async def __aexit__(self, *_: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


def _tc_available(container: str) -> bool:
    rc, _, _ = run_docker_cmd(["exec", container, "sh", "-c", "command -v tc >/dev/null 2>&1"])
    return rc == 0


def _apply_tc_netem(container: str, netem_args: str) -> tuple[bool, str]:
    rc, out, err = run_docker_cmd(
        ["exec", container, "sh", "-c", f"tc qdisc replace dev eth0 root netem {netem_args}"]
    )
    return rc == 0, out or err


def _clear_tc_netem(container: str) -> None:
    run_docker_cmd(["exec", container, "sh", "-c", "tc qdisc del dev eth0 root >/dev/null 2>&1 || true"])


async def _measure_calls(
    sim: MultiAgentOrchestrator,
    gateway_url_override: str | None,
    node: Any,
    count: int,
    prefix: str,
) -> dict[str, Any]:
    rtts_ms: list[float] = []
    errors = 0
    orig_gw = sim.gateway._gateway_url
    if gateway_url_override:
        sim.gateway._gateway_url = gateway_url_override
    try:
        for i in range(count):
            try:
                out = await sim.call_tool_as(node, "get_status", correlation_id=f"{prefix}-{i:03d}")
                rtts_ms.append(out.client_rtt_ns / 1_000_000.0)
                if out.http_status != 200:
                    errors += 1
            except httpx.HTTPError:
                errors += 1
    finally:
        sim.gateway._gateway_url = orig_gw

    return {
        "requests": count,
        "errors": errors,
        "error_rate": round(errors / max(count, 1), 4),
        "rtt_stats_ms": summarize_latencies_ms(rtts_ms),
    }


async def run_network_resilience(
    gateway_container: str = "arch03-mcp-gateway",
    broker_container: str = "arch03-revocation-broker",
    network_name: str = "arch03_isolated_net",
    calls_per_condition: int = 30,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    rows: list[dict[str, Any]] = []
    use_tc = _tc_available(gateway_container)
    mechanism_default = "tc_netem" if use_tc else "async_fault_proxy"

    # Parse host:port from cfg.gateway_url for proxy fallback
    gw_host_port = cfg.gateway_url.split("://", 1)[-1].split("/", 1)[0]
    gw_host, gw_port_str = (gw_host_port.split(":") + ["8002"])[:2]
    gw_port = int(gw_port_str)

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        tree = await sim.build_delegation_tree(correlation_id="wp-b-netres")

        # 1. Single-variable latency tests: 50, 100, 250, 500 ms
        latency_results: list[dict[str, Any]] = []
        for lat_ms in (50, 100, 250, 500):
            mech = mechanism_default
            if use_tc:
                ok, _ = _apply_tc_netem(gateway_container, f"delay {lat_ms}ms")
                if ok:
                    try:
                        m = await _measure_calls(sim, None, tree.agent_d, calls_per_condition, f"lat-{lat_ms}")
                    finally:
                        _clear_tc_netem(gateway_container)
                else:
                    mech = "async_fault_proxy"
                    use_tc = False
            if mech == "async_fault_proxy":
                async with AsyncFaultProxy(gw_host, gw_port, latency_ms=float(lat_ms), seed=cfg.random_seed) as px:
                    m = await _measure_calls(sim, f"http://127.0.0.1:{px.listen_port}", tree.agent_d, calls_per_condition, f"lat-{lat_ms}")

            entry = {"condition": f"latency_{lat_ms}ms", "variable": "latency_ms", "value": lat_ms, "mechanism": mech, **m}
            latency_results.append(entry)
            rows.append({
                "condition": entry["condition"],
                "mechanism": mech,
                "requests": m["requests"],
                "errors": m["errors"],
                "p50_ms": m["rtt_stats_ms"]["median_ms"],
                "p95_ms": m["rtt_stats_ms"]["p95_ms"],
                "p99_ms": m["rtt_stats_ms"]["p99_ms"],
            })

        # 2. Single-variable packet loss tests: 1%, 5%
        loss_results: list[dict[str, Any]] = []
        for loss_pct in (1, 5):
            mech = "tc_netem" if use_tc else "async_fault_proxy"
            if mech == "tc_netem":
                ok, _ = _apply_tc_netem(gateway_container, f"loss {loss_pct}%")
                if ok:
                    try:
                        m = await _measure_calls(sim, None, tree.agent_d, calls_per_condition, f"loss-{loss_pct}")
                    finally:
                        _clear_tc_netem(gateway_container)
                else:
                    mech = "async_fault_proxy"
            if mech == "async_fault_proxy":
                async with AsyncFaultProxy(gw_host, gw_port, drop_prob=loss_pct / 100.0, seed=cfg.random_seed + loss_pct) as px:
                    m = await _measure_calls(sim, f"http://127.0.0.1:{px.listen_port}", tree.agent_d, calls_per_condition, f"loss-{loss_pct}")

            entry = {"condition": f"packet_loss_{loss_pct}pct", "variable": "loss_pct", "value": loss_pct, "mechanism": mech, **m}
            loss_results.append(entry)
            rows.append({
                "condition": entry["condition"],
                "mechanism": mech,
                "requests": m["requests"],
                "errors": m["errors"],
                "p50_ms": m["rtt_stats_ms"]["median_ms"],
                "p95_ms": m["rtt_stats_ms"]["p95_ms"],
                "p99_ms": m["rtt_stats_ms"]["p99_ms"],
            })

        # 3. SSE drop & reconnect recovery
        run_docker_cmd(["pause", broker_container])
        await asyncio.sleep(1.5)
        run_docker_cmd(["unpause", broker_container])
        await wait_for_http_ready(f"{cfg.broker_url}/health/ready", timeout_s=15.0)
        rev_during_drop = await sim.revoke_node(tree.agent_c, reason=RevocationReason.PROMPT_INJECTION)
        t_rec_start = time.perf_counter_ns()
        gw_after_rec = await wait_for_gateway_seq(sim, rev_during_drop.seq, timeout_s=15.0)
        sse_recovery_ms = round((time.perf_counter_ns() - t_rec_start) / 1_000_000.0, 3)
        post_drop_c = await sim.call_tool_as(tree.agent_c, "get_status", correlation_id="wp-b-sse-rec-c")
        sse_drop_test = {
            "sse_recovery_ms": sse_recovery_ms,
            "gateway_head_seq": gw_after_rec.get("head_seq"),
            "target_seq": rev_during_drop.seq,
            "revoked_c_status": post_drop_c.http_status,
            "passed": int(gw_after_rec.get("head_seq", 0)) >= rev_during_drop.seq and post_drop_c.http_status in (401, 403),
        }

        # 4. Duplicate revocation & out-of-order child registration
        idem_key = f"wp-b-idem-{tree.agent_b.delegation_id}"
        rev_1 = await sim.revoke_node(tree.agent_b, idempotency_key=idem_key)
        rev_2 = await sim.revoke_node(tree.agent_b, idempotency_key=idem_key)
        await wait_for_gateway_seq(sim, rev_1.seq, timeout_s=5.0)
        ooo_passed = False
        ooo_detail: str = ""
        try:
            late = await sim.exchange_child_branch(
                parent_node=tree.agent_b,
                acting_client_id="agent-b",
                child_name="agent-c-ooo",
                target_audience="agent-c",
                correlation_id="wp-b-ooo",
                register_with_broker=True,
            )
            late_out = await sim.call_tool_as(late, "get_status", correlation_id="wp-b-ooo-call")
            ooo_passed = late.record.status == DelegationStatus.REVOKED or late_out.http_status in (401, 403)
            ooo_detail = f"status={late.record.status},gw={late_out.http_status}"
        except httpx.HTTPStatusError as exc:
            ooo_passed = exc.response.status_code in (403, 409)
            ooo_detail = f"http_{exc.response.status_code}"

        dup_ooo_test = {
            "duplicate_idempotent_replay": rev_2.idempotent_replay,
            "out_of_order_passed": ooo_passed,
            "out_of_order_detail": ooo_detail,
            "passed": rev_2.idempotent_replay is True and ooo_passed,
        }

        # 5. Broker restart & Gateway restart
        rc_b_rst, _, _ = docker_restart(broker_container)
        broker_up = await wait_for_http_ready(f"{cfg.broker_url}/health/ready", timeout_s=30.0)
        rc_g_rst, _, _ = docker_restart(gateway_container)
        gateway_up = await wait_for_http_ready(f"{cfg.gateway_url}/healthz", timeout_s=30.0)
        await wait_for_gateway_seq(sim, rev_1.seq, timeout_s=15.0)
        post_rst_b = await sim.call_tool_as(tree.agent_b, "get_status", correlation_id="wp-b-rst-b")
        post_rst_d = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-b-rst-d")
        restart_test = {
            "broker_restart_rc": rc_b_rst,
            "broker_healthy": broker_up,
            "gateway_restart_rc": rc_g_rst,
            "gateway_healthy": gateway_up,
            "revoked_b_status": post_rst_b.http_status,
            "healthy_d_status": post_rst_d.http_status,
            "passed": (
                broker_up
                and gateway_up
                and post_rst_b.http_status in (401, 403)
                and post_rst_d.http_status == 200
            ),
        }

    payload = {
        "experiment": "wp_b_network_resilience",
        "passed": (
            sse_drop_test["passed"]
            and dup_ooo_test["passed"]
            and restart_test["passed"]
            and all(r["errors"] == 0 for r in latency_results)
        ),
        "latency_tests": latency_results,
        "packet_loss_tests": loss_results,
        "sse_drop_reconnect": sse_drop_test,
        "duplicate_and_out_of_order": dup_ooo_test,
        "service_restarts": restart_test,
        "timestamp_ns": time.time_ns(),
    }
    out_dir = get_stage71_results_dir(results_dir)
    write_json(out_dir / "exp_network_resilience.json", payload)
    write_csv(out_dir / "exp_network_resilience.csv", rows)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package B: Network Resilience Suite")
    parser.add_argument("--gateway-container", default=os.getenv("ARCH03_GATEWAY_CONTAINER", "arch03-mcp-gateway"))
    parser.add_argument("--broker-container", default=os.getenv("ARCH03_BROKER_CONTAINER", "arch03-revocation-broker"))
    parser.add_argument("--network", default=os.getenv("ARCH03_DOCKER_NET", "arch03_isolated_net"))
    parser.add_argument("--calls", type=int, default=30)
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    res = asyncio.run(
        run_network_resilience(
            gateway_container=args.gateway_container,
            broker_container=args.broker_container,
            network_name=args.network,
            calls_per_condition=args.calls,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
