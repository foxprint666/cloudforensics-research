"""
Work Package C: Expanded Race & Concurrency Benchmark (Stage 7.1).

Runs across trial counts (100, 500, 1000) and concurrency levels (1, 5, 10, 25)
covering all 7 race/concurrency scenarios:
  1. mint_vs_revoke_tight_window
  2. concurrent_tool_calls_during_revoke
  3. out_of_order_late_child_registration
  4. duplicate_concurrent_revocations
  5. multi_branch_cascade_race
  6. stale_token_replay_post_sync
  7. sibling_preservation_under_load

Records retries, errors, unauthorized_accepted, legitimate_rejected,
inconsistent_records, failed_revocations, and p50/p95/p99 latency stats.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import time
from typing import Any
from uuid import uuid4

import httpx

from architecture_03.experiments.workloads.stage7_1.common import (
    get_stage71_results_dir,
    summarize_latencies_ms,
    wait_for_gateway_seq,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import DelegationStatus, RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import DelegationNode, MultiAgentOrchestrator

RACE_SCENARIOS = (
    "mint_vs_revoke_tight_window",
    "concurrent_tool_calls_during_revoke",
    "out_of_order_late_child_registration",
    "duplicate_concurrent_revocations",
    "multi_branch_cascade_race",
    "stale_token_replay_post_sync",
    "sibling_preservation_under_load",
)


async def _with_http_retries(
    fn: Any,
    max_retries: int = 2,
) -> tuple[Any, int]:
    """Execute an async HTTP call, retrying on transient transport/5xx errors."""
    retries = 0
    for attempt in range(max_retries + 1):
        try:
            res = await fn()
            status = getattr(res, "http_status", None)
            if status in (502, 503, 504) and attempt < max_retries:
                retries += 1
                await asyncio.sleep(0.02 * (attempt + 1))
                continue
            return res, retries
        except (httpx.TransportError, httpx.TimeoutException):
            if attempt < max_retries:
                retries += 1
                await asyncio.sleep(0.02 * (attempt + 1))
                continue
            raise
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (502, 503, 504) and attempt < max_retries:
                retries += 1
                await asyncio.sleep(0.02 * (attempt + 1))
                continue
            raise
    raise RuntimeError("Unreachable retry loop")


async def _run_single_trial(
    sim: MultiAgentOrchestrator,
    trial_id: int,
    scenario: str,
    seed: int,
) -> dict[str, Any]:
    rng = random.Random(seed + trial_id)
    offset_ms = rng.uniform(-50.0, 50.0)
    corr = f"wp-c-{trial_id:04d}-{uuid4().hex[:6]}"
    t0_ns = time.perf_counter_ns()
    retries = 0
    errors = 0

    tree = await sim.build_delegation_tree(correlation_id=corr)
    target_node = tree.agent_b
    healthy_node = tree.agent_d

    rev_seq = 0
    revoke_error: str | None = None
    mint_error: str | None = None
    late_child: DelegationNode | None = None

    # In-window race metrics (during concurrent revoke/mint/load)
    in_window_calls = 0
    in_window_allowed = 0
    in_window_denied = 0
    in_window_legitimate_rejected = False

    # Post-convergence metrics (after wait_for_gateway_seq)
    post_sync_unauthorized_accepted = False
    post_sync_legitimate_rejected = False
    inconsistent = False

    async def _call_tracked(node: DelegationNode, tool_name: str, cid: str) -> Any:
        nonlocal retries
        out, r_cnt = await _with_http_retries(
            lambda: sim.call_tool_as(node, tool_name, correlation_id=cid)
        )
        retries += r_cnt
        return out

    async def _revoke_tracked(
        node: DelegationNode,
        reason: RevocationReason = RevocationReason.PROMPT_INJECTION,
        idempotency_key: str | None = None,
    ) -> Any:
        nonlocal retries
        rev, r_cnt = await _with_http_retries(
            lambda: sim.revoke_node(node, reason=reason, idempotency_key=idempotency_key)
        )
        retries += r_cnt
        return rev

    if scenario == "mint_vs_revoke_tight_window":
        async def do_mint() -> None:
            nonlocal late_child, mint_error
            if offset_ms > 0:
                await asyncio.sleep(offset_ms / 1000.0)
            try:
                late_child = await sim.exchange_child_branch(
                    target_node, "agent-b", "agent-c-race", "agent-c", corr, True
                )
            except Exception as exc:
                mint_error = str(exc)

        async def do_rev() -> None:
            nonlocal rev_seq, revoke_error
            if offset_ms < 0:
                await asyncio.sleep(abs(offset_ms) / 1000.0)
            try:
                r = await _revoke_tracked(target_node, reason=RevocationReason.PROMPT_INJECTION)
                rev_seq = r.seq
            except Exception as exc:
                revoke_error = str(exc)

        await asyncio.gather(do_mint(), do_rev())

    elif scenario == "concurrent_tool_calls_during_revoke":
        async def burst_calls() -> list[Any]:
            return list(
                await asyncio.gather(
                    *(
                        _call_tracked(tree.agent_c, "get_status", f"{corr}-burst-{j}")
                        for j in range(3)
                    ),
                    return_exceptions=True,
                )
            )

        async def do_rev() -> None:
            nonlocal rev_seq, revoke_error
            try:
                r = await _revoke_tracked(target_node, reason=RevocationReason.PROMPT_INJECTION)
                rev_seq = r.seq
            except Exception as exc:
                revoke_error = str(exc)

        burst_outcomes, _ = await asyncio.gather(burst_calls(), do_rev())
        for item in burst_outcomes:
            in_window_calls += 1
            if isinstance(item, Exception):
                errors += 1
            elif item.http_status == 200:
                in_window_allowed += 1
            elif item.http_status in (401, 403):
                in_window_denied += 1
            else:
                errors += 1

    elif scenario == "out_of_order_late_child_registration":
        r = await _revoke_tracked(target_node, reason=RevocationReason.PROMPT_INJECTION)
        rev_seq = r.seq
        try:
            late_child = await sim.exchange_child_branch(
                target_node, "agent-b", "agent-c-ooo", "agent-c", corr, True
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code not in (403, 409):
                errors += 1

    elif scenario == "duplicate_concurrent_revocations":
        idem = f"dup-{target_node.delegation_id}"
        resps = await asyncio.gather(
            _revoke_tracked(target_node, idempotency_key=idem),
            _revoke_tracked(target_node, idempotency_key=idem),
            return_exceptions=True,
        )
        for item in resps:
            if isinstance(item, Exception):
                revoke_error = str(item)
                errors += 1
            else:
                rev_seq = max(rev_seq, item.seq)

    elif scenario == "multi_branch_cascade_race":
        async def call_d() -> Any:
            return await _call_tracked(healthy_node, "get_status", f"{corr}-d")

        async def do_rev() -> None:
            nonlocal rev_seq, revoke_error
            try:
                r = await _revoke_tracked(target_node, reason=RevocationReason.UPSTREAM_REVOKE)
                rev_seq = r.seq
            except Exception as exc:
                revoke_error = str(exc)

        d_race_out, _ = await asyncio.gather(call_d(), do_rev())
        in_window_calls += 1
        if d_race_out.http_status == 200:
            in_window_allowed += 1
        else:
            in_window_denied += 1
            in_window_legitimate_rejected = True

    elif scenario == "stale_token_replay_post_sync":
        r = await _revoke_tracked(target_node, reason=RevocationReason.TOKEN_TRANSPLANTATION)
        rev_seq = r.seq
        if rev_seq > 0:
            await wait_for_gateway_seq(sim, rev_seq, timeout_s=10.0)
        replay_outcomes = await asyncio.gather(
            *(_call_tracked(target_node, "execute_mock_action", f"{corr}-replay-b-{j}") for j in range(3)),
            *(_call_tracked(tree.agent_c, "execute_mock_action", f"{corr}-replay-c-{j}") for j in range(3)),
            return_exceptions=True,
        )
        for item in replay_outcomes:
            if isinstance(item, Exception):
                errors += 1
            elif item.http_status == 200:
                post_sync_unauthorized_accepted = True
            elif item.http_status not in (401, 403):
                errors += 1

    elif scenario == "sibling_preservation_under_load":
        async def sibling_load() -> list[Any]:
            return list(
                await asyncio.gather(
                    *(
                        _call_tracked(healthy_node, "get_status", f"{corr}-sib-{j}")
                        for j in range(5)
                    ),
                    return_exceptions=True,
                )
            )

        async def do_rev() -> None:
            nonlocal rev_seq, revoke_error
            try:
                r = await _revoke_tracked(target_node, reason=RevocationReason.PROMPT_INJECTION)
                rev_seq = r.seq
            except Exception as exc:
                revoke_error = str(exc)

        sib_outcomes, _ = await asyncio.gather(sibling_load(), do_rev())
        for item in sib_outcomes:
            in_window_calls += 1
            if isinstance(item, Exception):
                errors += 1
                in_window_legitimate_rejected = True
            elif item.http_status == 200:
                in_window_allowed += 1
            else:
                in_window_denied += 1
                in_window_legitimate_rejected = True
                if item.http_status >= 500:
                    errors += 1

    if rev_seq > 0 and scenario != "stale_token_replay_post_sync":
        await wait_for_gateway_seq(sim, rev_seq, timeout_s=10.0)

    # Post-sync convergence verification
    check_node = late_child or tree.agent_c
    c_out = await _call_tracked(check_node, "execute_mock_action", f"{corr}-post-c")
    if c_out.http_status == 200:
        post_sync_unauthorized_accepted = True

    try:
        rec, r_cnt = await _with_http_retries(
            lambda: sim.broker.get_delegation(check_node.delegation_id)
        )
        retries += r_cnt
        if rec.status != DelegationStatus.REVOKED or c_out.http_status == 200:
            inconsistent = True
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 404:
            errors += 1

    d_out = await _call_tracked(healthy_node, "get_status", f"{corr}-post-d")
    if d_out.http_status != 200:
        post_sync_legitimate_rejected = True

    unauthorized_accepted = post_sync_unauthorized_accepted
    legitimate_rejected = in_window_legitimate_rejected or post_sync_legitimate_rejected

    latency_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
    return {
        "trial_id": trial_id,
        "scenario": scenario,
        "offset_ms": round(offset_ms, 3),
        "rev_seq": rev_seq,
        "retries": retries,
        "errors": errors,
        "mint_error": mint_error,
        "revoke_error": revoke_error,
        "post_c_status": c_out.http_status,
        "post_d_status": d_out.http_status,
        "in_window_calls": in_window_calls,
        "in_window_allowed": in_window_allowed,
        "in_window_denied": in_window_denied,
        "in_window_legitimate_rejected": in_window_legitimate_rejected,
        "post_sync_unauthorized_accepted": post_sync_unauthorized_accepted,
        "post_sync_legitimate_rejected": post_sync_legitimate_rejected,
        "unauthorized_accepted": unauthorized_accepted,
        "legitimate_rejected": legitimate_rejected,
        "inconsistent_records": inconsistent,
        "failed_revocations": revoke_error is not None,
        "trial_latency_ms": round(latency_ms, 4),
    }


async def run_race_matrix(
    trial_counts: list[int] | None = None,
    concurrencies: list[int] | None = None,
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    trials_list = trial_counts or [100, 500, 1000]
    conc_list = concurrencies or [1, 5, 10, 25]
    summary_rows: list[dict[str, Any]] = []
    all_configs: list[dict[str, Any]] = []

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()

        for n_trials in trials_list:
            for conc in conc_list:
                sem = asyncio.Semaphore(conc)

                async def bounded_trial(tid: int) -> dict[str, Any]:
                    scen = RACE_SCENARIOS[tid % len(RACE_SCENARIOS)]
                    async with sem:
                        return await _run_single_trial(sim, tid, scen, cfg.random_seed)

                rows = await asyncio.gather(*(bounded_trial(i) for i in range(n_trials)))
                latencies = [r["trial_latency_ms"] for r in rows]
                lat_stats = summarize_latencies_ms(latencies)
                unauth = sum(1 for r in rows if r["unauthorized_accepted"])
                legit_rej = sum(1 for r in rows if r["legitimate_rejected"])
                incons = sum(1 for r in rows if r["inconsistent_records"])
                failed_rev = sum(1 for r in rows if r["failed_revocations"])
                total_errs = sum(r["errors"] for r in rows)
                total_retries = sum(r["retries"] for r in rows)
                in_win_calls = sum(r["in_window_calls"] for r in rows)
                in_win_allowed = sum(r["in_window_allowed"] for r in rows)
                in_win_denied = sum(r["in_window_denied"] for r in rows)
                in_win_legit_rej = sum(1 for r in rows if r["in_window_legitimate_rejected"])
                post_sync_unauth = sum(1 for r in rows if r["post_sync_unauthorized_accepted"])
                post_sync_legit_rej = sum(1 for r in rows if r["post_sync_legitimate_rejected"])

                cfg_summary = {
                    "trials": n_trials,
                    "concurrency": conc,
                    "in_window_calls": in_win_calls,
                    "in_window_allowed": in_win_allowed,
                    "in_window_denied": in_win_denied,
                    "in_window_legitimate_rejected": in_win_legit_rej,
                    "post_sync_unauthorized_accepted": post_sync_unauth,
                    "post_sync_legitimate_rejected": post_sync_legit_rej,
                    "unauthorized_accepted": unauth,
                    "legitimate_rejected": legit_rej,
                    "inconsistent_records": incons,
                    "failed_revocations": failed_rev,
                    "errors": total_errs,
                    "retries": total_retries,
                    "p50_ms": lat_stats["median_ms"],
                    "p95_ms": lat_stats["p95_ms"],
                    "p99_ms": lat_stats["p99_ms"],
                    "max_ms": lat_stats["max_ms"],
                    "passed": unauth == 0 and legit_rej == 0 and incons == 0 and failed_rev == 0,
                }
                summary_rows.append(cfg_summary)
                all_configs.append({**cfg_summary, "trial_samples": rows[:50]})

    payload = {
        "experiment": "wp_c_race_expanded",
        "scenarios_covered": list(RACE_SCENARIOS),
        "passed": all(r["passed"] for r in summary_rows),
        "matrix": summary_rows,
        "configs": all_configs,
        "timestamp_ns": time.time_ns(),
    }
    out_dir = get_stage71_results_dir(results_dir)
    write_json(out_dir / "exp_race_expanded.json", payload)
    write_csv(out_dir / "exp_race_expanded.csv", summary_rows)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package C: Expanded Race Matrix")
    parser.add_argument("--trials", type=int, nargs="+", default=[100, 500, 1000])
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 5, 10, 25])
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    res = asyncio.run(
        run_race_matrix(
            trial_counts=args.trials,
            concurrencies=args.concurrency,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps({"passed": res["passed"], "matrix": res["matrix"]}, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
