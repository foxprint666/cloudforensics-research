"""
100-Trial Concurrent Mint-versus-Revoke Race Benchmark (Scenario 9).

Runs N = 100 concurrent trials where Agent B -> Agent C token exchange
races within +/- 50 ms of POST /api/v1/revocations/branch(Agent B).
Records:
  - unauthorized_accepted (post-sync Agent C call accepted)
  - legitimate_rejected (sibling Agent D call rejected)
  - inconsistent_records (broker state != gateway enforcement)
  - failed_revocations (revocation endpoint error)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import time
from typing import Any

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.e2e_milestone5 import wait_for_gateway_seq
from architecture_03.experiments.workloads.metrics import (
    get_results_dir,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import DelegationStatus, RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import DelegationNode, MultiAgentOrchestrator


async def run_race_trial(
    sim: MultiAgentOrchestrator,
    trial_id: int,
    seed: int,
) -> dict[str, Any]:
    rng = random.Random(seed + trial_id)
    offset_ms = rng.uniform(-50.0, 50.0)
    corr = f"race-t{trial_id:03d}"

    # Build base tree up to Agent B and sibling Agent D
    human_id = await sim.keycloak.authenticate_human()
    from uuid import uuid4

    h_uuid = uuid4()
    human_node = await sim._register_hop(
        actor_name=sim.config.human_username,
        token=human_id,
        delegation_id=h_uuid,
        parent_delegation_id=None,
        root_delegation_id=h_uuid,
        act_chain=[sim.config.human_username],
        correlation_id=corr,
        register_with_broker=True,
    )
    a_tok = await sim.keycloak.exchange_token("agent-a", human_id.raw_token, "mcp-gateway")
    agent_a = await sim._register_hop(
        actor_name="agent-a",
        token=a_tok,
        delegation_id=uuid4(),
        parent_delegation_id=human_node.delegation_id,
        root_delegation_id=h_uuid,
        act_chain=[sim.config.human_username, "agent-a"],
        correlation_id=corr,
        register_with_broker=True,
    )
    b_tok = await sim.keycloak.exchange_token("agent-a", a_tok.raw_token, "agent-b")
    agent_b = await sim._register_hop(
        actor_name="agent-b",
        token=b_tok,
        delegation_id=uuid4(),
        parent_delegation_id=agent_a.delegation_id,
        root_delegation_id=h_uuid,
        act_chain=[sim.config.human_username, "agent-a", "agent-b"],
        correlation_id=corr,
        register_with_broker=True,
    )
    d_tok = await sim.keycloak.exchange_token("agent-a", a_tok.raw_token, "agent-d")
    agent_d = await sim._register_hop(
        actor_name="agent-d",
        token=d_tok,
        delegation_id=uuid4(),
        parent_delegation_id=agent_a.delegation_id,
        root_delegation_id=h_uuid,
        act_chain=[sim.config.human_username, "agent-a", "agent-d"],
        correlation_id=corr,
        register_with_broker=True,
    )

    agent_c: DelegationNode | None = None
    mint_error: str | None = None
    revoke_error: str | None = None
    rev_seq = 0

    async def do_mint() -> None:
        nonlocal agent_c, mint_error
        if offset_ms > 0:
            await asyncio.sleep(offset_ms / 1000.0)
        try:
            agent_c = await sim.exchange_child_branch(
                parent_node=agent_b,
                acting_client_id="agent-b",
                child_name="agent-c",
                target_audience="agent-c",
                correlation_id=corr,
                register_with_broker=True,
            )
        except Exception as exc:
            mint_error = str(exc)

    async def do_revoke() -> None:
        nonlocal revoke_error, rev_seq
        if offset_ms < 0:
            await asyncio.sleep(abs(offset_ms) / 1000.0)
        try:
            rev_resp = await sim.revoke_node(
                agent_b,
                reason=RevocationReason.PROMPT_INJECTION,
                initiated_by="race_benchmark",
                include_target=True,
            )
            rev_seq = rev_resp.seq
        except Exception as exc:
            revoke_error = str(exc)

    await asyncio.gather(do_mint(), do_revoke())

    if rev_seq > 0:
        await wait_for_gateway_seq(sim, rev_seq, timeout_s=5.0)

    unauthorized_accepted = False
    inconsistent = False
    post_c_status: int | None = None

    if agent_c is not None:
        c_outcome = await sim.call_tool_as(
            agent_c,
            tool_name="execute_mock_action",
            arguments={"trial_id": trial_id},
            correlation_id=f"{corr}-post-c",
        )
        post_c_status = c_outcome.http_status
        if post_c_status == 200:
            unauthorized_accepted = True

        try:
            rec = await sim.broker.get_delegation(agent_c.delegation_id)
            if rec.status != DelegationStatus.REVOKED or post_c_status == 200:
                inconsistent = True
        except Exception:
            inconsistent = True

    d_outcome = await sim.call_tool_as(
        agent_d,
        tool_name="get_status",
        arguments={"trial_id": trial_id},
        correlation_id=f"{corr}-post-d",
    )
    legitimate_rejected = d_outcome.http_status != 200

    return {
        "trial_id": trial_id,
        "offset_ms": round(offset_ms, 3),
        "rev_seq": rev_seq,
        "mint_error": mint_error,
        "revoke_error": revoke_error,
        "post_c_status": post_c_status,
        "post_d_status": d_outcome.http_status,
        "unauthorized_accepted": unauthorized_accepted,
        "legitimate_rejected": legitimate_rejected,
        "inconsistent_records": inconsistent,
        "failed_revocations": revoke_error is not None,
    }


async def run_race_benchmark(
    trials: int = 100,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    rows: list[dict[str, Any]] = []
    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        for trial_id in range(trials):
            row = await run_race_trial(sim, trial_id, cfg.random_seed)
            rows.append(row)

    summary = {
        "benchmark": "concurrent_mint_vs_revoke_race",
        "trials": len(rows),
        "unauthorized_accepted": sum(1 for r in rows if r["unauthorized_accepted"]),
        "legitimate_rejected": sum(1 for r in rows if r["legitimate_rejected"]),
        "inconsistent_records": sum(1 for r in rows if r["inconsistent_records"]),
        "failed_revocations": sum(1 for r in rows if r["failed_revocations"]),
        "timestamp_ns": time.time_ns(),
    }
    summary["passed"] = (
        summary["unauthorized_accepted"] == 0
        and summary["legitimate_rejected"] == 0
        and summary["inconsistent_records"] == 0
        and summary["failed_revocations"] == 0
    )

    out_dir = get_results_dir(results_dir)
    write_json(out_dir / "benchmark_race_100.json", {"summary": summary, "trials": rows})
    write_csv(out_dir / "benchmark_race_100_trials.csv", rows)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 100-trial mint vs revoke race")
    parser.add_argument("--trials", type=int, default=100)
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    summary = asyncio.run(run_race_benchmark(trials=args.trials, results_dir=args.results_dir))
    print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
