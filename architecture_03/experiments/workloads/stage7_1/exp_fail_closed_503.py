"""
Work Package A: Real Fail-Closed HTTP 503 Verification (Stage 7.1).

Scenarios:
  A. Normal operation: broker connected, SSE active -> tool call returns 200 ALLOW.
  B. Broker disconnected & wait > MAX_STALENESS_MS -> gateway returns HTTP 503
     and mock-mcp-server receives 0 upstream hits.
  C. Broker reconnected -> gateway recovers SSE sync -> healthy Agent D returns 200,
     previously revoked Agent C stays denied (401/403).
  D. While broker is still paused/stale -> gateway stays fail-closed (503) with 0
     mock-resource hits -> unpause broker -> wait for sync -> revoke Agent B ->
     wait for sync -> Agent B/C denied (401), healthy sibling Agent D allowed (200).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from typing import Any

from architecture_03.experiments.workloads.stage7_1.common import (
    get_stage71_results_dir,
    run_docker_cmd,
    wait_for_gateway_seq,
    wait_for_gateway_stale,
    wait_for_http_ready,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


async def run_fail_closed_503(
    network_name: str = "arch03_isolated_net",
    broker_container: str = "arch03-revocation-broker",
    max_staleness_ms: int = 5000,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    rows: list[dict[str, Any]] = []
    scenarios: dict[str, Any] = {}

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        await sim.gateway.clear_audit_logs()

        tree = await sim.build_delegation_tree(correlation_id="wp-a-fail-closed")

        # Scenario A: Normal operation
        pre_d = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-a-normal-d")
        pre_c = await sim.call_tool_as(tree.agent_c, "get_status", correlation_id="wp-a-normal-c")
        scen_a = {
            "scenario": "A_normal_operation",
            "agent_d_status": pre_d.http_status,
            "agent_c_status": pre_c.http_status,
            "passed": pre_d.http_status == 200 and pre_c.http_status == 200,
        }
        scenarios["A_normal_operation"] = scen_a
        rows.append({"scenario": "A_normal_operation", "actor": "agent-d", "http_status": pre_d.http_status, "passed": scen_a["passed"]})

        # Revoke Agent C before disconnect so we can verify persistence across recovery in Scenario C
        rev_c = await sim.revoke_node(tree.agent_c, reason=RevocationReason.PROMPT_INJECTION)
        await wait_for_gateway_seq(sim, rev_c.seq, timeout_s=5.0)

        # Scenario B: Pause broker container and wait > MAX_STALENESS_MS so gateway fails closed (503)
        await sim.gateway.clear_audit_logs()
        rc_disc, out_disc, err_disc = run_docker_cmd(["pause", broker_container])
        wait_s = (max_staleness_ms / 1000.0) + 1.5
        await wait_for_gateway_stale(sim, max_staleness_ms, timeout_s=wait_s + 5.0)
        await asyncio.sleep(wait_s)

        stale_status = await sim.gateway.get_status()
        stale_d = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-a-stale-d")
        audit_during_stale = await sim.gateway.get_audit_logs()
        stale_hits = [
            e for e in audit_during_stale if e.get("correlation_id") == "wp-a-stale-d"
        ]

        scen_b = {
            "scenario": "B_broker_disconnected_fail_closed_503",
            "disconnect_rc": rc_disc,
            "disconnect_msg": out_disc or err_disc,
            "gateway_status_snapshot": stale_status,
            "agent_d_http_status": stale_d.http_status,
            "mock_resource_hits": len(stale_hits),
            "passed": stale_d.http_status == 503 and len(stale_hits) == 0,
        }
        scenarios["B_broker_disconnected_fail_closed_503"] = scen_b
        rows.append({"scenario": "B_broker_disconnected_fail_closed_503", "actor": "agent-d", "http_status": stale_d.http_status, "passed": scen_b["passed"]})

        # Scenario D (part 1): While revocation-broker is still paused/stale, verify
        # mcp-gateway fails closed (503) with 0 mock-resource hits.
        while_disc_b = await sim.call_tool_as(tree.agent_b, "get_status", correlation_id="wp-a-disc-b")
        while_disc_d = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-a-disc-d")
        audit_during_disc = await sim.gateway.get_audit_logs()
        disc_hits = [
            e
            for e in audit_during_disc
            if e.get("correlation_id") in ("wp-a-disc-b", "wp-a-disc-d")
        ]

        # Unpause broker, wait for readiness & gateway SSE sync, then revoke Agent B and wait for sync.
        rc_conn, out_conn, err_conn = run_docker_cmd(["unpause", broker_container])
        await wait_for_http_ready(f"{cfg.broker_url}/health/ready", timeout_s=15.0)
        await wait_for_gateway_seq(sim, rev_c.seq, timeout_s=15.0)
        rev_b = await sim.revoke_node(tree.agent_b, reason=RevocationReason.MANUAL_INCIDENT_RESPONSE)
        scen_d_disc = {
            "agent_b_http_status_while_disconnected": while_disc_b.http_status,
            "agent_d_http_status_while_disconnected": while_disc_d.http_status,
            "mock_resource_hits_while_stale": len(disc_hits),
            "rev_b_seq": rev_b.seq,
        }

        # Scenario C + D (part 2): Verify gateway SSE recovery + revocation enforcement
        recovered_gw = await wait_for_gateway_seq(sim, rev_b.seq, timeout_s=15.0)

        post_c = await sim.call_tool_as(tree.agent_c, "get_status", correlation_id="wp-a-rec-c")
        post_b = await sim.call_tool_as(tree.agent_b, "get_status", correlation_id="wp-a-rec-b")
        post_d = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-a-rec-d")

        scen_c = {
            "scenario": "C_restore_and_verify_recovery",
            "connect_rc": rc_conn,
            "connect_msg": out_conn or err_conn,
            "gateway_status_recovered": recovered_gw,
            "agent_d_http_status": post_d.http_status,
            "agent_c_http_status": post_c.http_status,
            "passed": post_d.http_status == 200 and post_c.http_status in (401, 403),
        }
        scenarios["C_restore_and_verify_recovery"] = scen_c
        rows.append({"scenario": "C_restore_and_verify_recovery", "actor": "agent-c", "http_status": post_c.http_status, "passed": scen_c["passed"]})

        scen_d = {
            "scenario": "D_revoke_while_disconnected_then_restore",
            **scen_d_disc,
            "agent_b_http_status_after_restore": post_b.http_status,
            "agent_d_http_status_after_restore": post_d.http_status,
            "passed": (
                while_disc_b.http_status == 503
                and while_disc_d.http_status == 503
                and len(disc_hits) == 0
                and post_b.http_status == 401
                and post_d.http_status == 200
            ),
        }
        scenarios["D_revoke_while_disconnected_then_restore"] = scen_d
        rows.append({"scenario": "D_revoke_while_disconnected_then_restore", "actor": "agent-b", "http_status": post_b.http_status, "passed": scen_d["passed"]})

    all_passed = all(s["passed"] for s in scenarios.values())
    payload = {
        "experiment": "wp_a_fail_closed_503",
        "max_staleness_ms": max_staleness_ms,
        "passed": all_passed,
        "scenarios": scenarios,
        "timestamp_ns": time.time_ns(),
    }
    out_dir = get_stage71_results_dir(results_dir)
    write_json(out_dir / "exp_fail_closed_503.json", payload)
    write_csv(out_dir / "exp_fail_closed_503.csv", rows)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package A: Fail-closed 503 verification")
    parser.add_argument("--network", default=os.getenv("ARCH03_DOCKER_NET", "arch03_isolated_net"))
    parser.add_argument("--broker-container", default=os.getenv("ARCH03_BROKER_CONTAINER", "arch03-revocation-broker"))
    parser.add_argument("--max-staleness-ms", type=int, default=int(os.getenv("MAX_STALENESS_MS", "5000")))
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()

    res = asyncio.run(
        run_fail_closed_503(
            network_name=args.network,
            broker_container=args.broker_container,
            max_staleness_ms=args.max_staleness_ms,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
