"""
Milestone 5 End-to-End 12-Step Verification Scenario.

Executes:
  1. Healthcheck broker, gateway, and mock-mcp-server.
  2. Clear mock-mcp-server audit logs.
  3. Authenticate Human (alice) via Keycloak OIDC.
  4. Exchange alice -> Agent A (RFC 8693) & register with broker.
  5. Exchange Agent A -> Agent B & Agent D (sibling branches) & register.
  6. Exchange Agent B -> Agent C (descendant of Agent B) & register.
  7. Pre-revocation tool calls for Human, Agent A, Agent B, Agent C, Agent D (expect 200).
  8. Revoke Agent B branch (include_target=True, reason=prompt_injection).
  9. Wait for gateway SSE sync (head_seq >= revoke.seq).
 10. Post-revocation tool calls for Agent B & Agent C (expect 401/403).
 11. Post-revocation tool calls for Agent D & Human (expect 200).
 12. Verify mock-mcp-server independent audit logs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.metrics import get_results_dir, write_json
from architecture_03.shared.models.events import RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


async def wait_for_gateway_seq(
    sim: MultiAgentOrchestrator, target_seq: int, timeout_s: float = 5.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last_status: dict[str, Any] = {}
    while time.monotonic() < deadline:
        last_status = await sim.gateway.get_status()
        if int(last_status.get("head_seq", 0)) >= target_seq:
            return last_status
        await asyncio.sleep(0.02)
    return last_status


async def run_e2e(results_dir: str | None = None) -> dict[str, Any]:
    cfg = SimulatorConfig()
    async with MultiAgentOrchestrator(cfg) as sim:
        # Step 1 & 2: Healthcheck + clean audit logs
        broker_health = await sim.broker.healthz()
        gateway_health = await sim.gateway.healthz()
        await sim.gateway.clear_audit_logs()

        # Steps 3-6: Build 5-node delegation tree
        tree = await sim.build_delegation_tree(correlation_id="e2e-milestone5")

        # Step 7: Pre-revocation tool calls (all 5 actors should succeed)
        pre_calls = {}
        tools = {
            "alice": ("get_status", {}),
            "agent-a": ("get_status", {}),
            "agent-b": ("read_mock_record", {"record_id": "rec-001"}),
            "agent-c": ("execute_mock_action", {"action": "export_logs"}),
            "agent-d": ("read_mock_record", {"record_id": "rec-002"}),
        }
        for node in tree.all_nodes():
            tool_name, args = tools[node.actor_name]
            outcome = await sim.call_tool_as(
                node, tool_name=tool_name, arguments=args, correlation_id=f"{tree.correlation_id}-pre-{node.actor_name}"
            )
            pre_calls[node.actor_name] = {
                "http_status": outcome.http_status,
                "decision": outcome.response.decision if outcome.response else None,
            }

        # Step 8: Revoke Agent B branch
        rev_resp = await sim.revoke_node(
            tree.agent_b,
            reason=RevocationReason.PROMPT_INJECTION,
            initiated_by="soc-analyst",
            include_target=True,
        )

        # Step 9: Wait for gateway SSE sync
        gw_status = await wait_for_gateway_seq(sim, rev_resp.seq)

        # Steps 10 & 11: Post-revocation tool calls
        post_calls = {}
        for node in [tree.agent_b, tree.agent_c, tree.agent_d, tree.human]:
            tool_name, args = tools[node.actor_name]
            outcome = await sim.call_tool_as(
                node, tool_name=tool_name, arguments=args, correlation_id=f"{tree.correlation_id}-post-{node.actor_name}"
            )
            post_calls[node.actor_name] = {
                "http_status": outcome.http_status,
                "decision": outcome.response.decision if outcome.response else None,
                "t4_enforced_ns": outcome.response.t4_enforced_ns if outcome.response else None,
            }

        # Step 12: Verify mock-mcp-server audit logs
        audit_logs = await sim.gateway.get_audit_logs()
        post_b_or_c_accepted = [
            entry
            for entry in audit_logs
            if entry.get("correlation_id") in {
                f"{tree.correlation_id}-post-agent-b",
                f"{tree.correlation_id}-post-agent-c",
            }
            and entry.get("http_status") == 200
        ]
        post_d_accepted = [
            entry
            for entry in audit_logs
            if entry.get("correlation_id") == f"{tree.correlation_id}-post-agent-d"
            and entry.get("http_status") == 200
        ]
        post_human_accepted = [
            entry
            for entry in audit_logs
            if entry.get("correlation_id") == f"{tree.correlation_id}-post-{tree.human.actor_name}"
            and entry.get("http_status") == 200
        ]

        assertions = {
            "pre_all_200": all(v["http_status"] == 200 for v in pre_calls.values()),
            "agent_b_post_rejected": post_calls["agent-b"]["http_status"] in (401, 403),
            "agent_c_post_rejected": post_calls["agent-c"]["http_status"] in (401, 403),
            "agent_d_post_200": post_calls["agent-d"]["http_status"] == 200,
            "human_post_200": post_calls[tree.human.actor_name]["http_status"] == 200,
            "audit_zero_post_b_c": len(post_b_or_c_accepted) == 0,
            "audit_d_recorded": len(post_d_accepted) == 1,
            "audit_human_recorded": len(post_human_accepted) == 1,
        }
        passed = all(assertions.values())

        report = {
            "scenario": "e2e_milestone5",
            "passed": passed,
            "broker_health": broker_health,
            "gateway_health": gateway_health,
            "gateway_status_after_sync": gw_status,
            "revocation": rev_resp.model_dump(mode="json"),
            "pre_calls": pre_calls,
            "post_calls": post_calls,
            "audit_log_count": len(audit_logs),
            "assertions": assertions,
        }
        out_path = get_results_dir(results_dir) / "e2e_milestone5.json"
        write_json(out_path, report)
        return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Milestone 5 E2E verification")
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    report = asyncio.run(run_e2e(args.results_dir))
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
