"""
Stage 9 E3: Multi-Gateway Consistency Skew (Parts A & B) & Deep/Wide Tree FOR UPDATE Contention (Part C).

Saves:
  - 09_raw_results/e3_multigw_results.json & .csv
  - 09_raw_results/e3_tree_scaling_results.json & .csv
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import math
import subprocess
import sys
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx

REPO_ROOT = Path(__file__).resolve().parents[3]
SIM_ROOT = REPO_ROOT / "architecture_03" / "agent-simulator"
for p in (str(REPO_ROOT), str(SIM_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.config import SimulatorConfig  # noqa: E402
from app.gateway_client import GatewayClient  # noqa: E402
from app.orchestrator import MultiAgentOrchestrator  # noqa: E402
from architecture_03.shared.models.events import (  # noqa: E402
    DelegationCreateRequest,
    DelegationStatus,
    RevocationReason,
    RevokeBranchRequest,
)


GW1_URL = "http://127.0.0.1:8002"
GW2_URL = "http://127.0.0.1:8004"
GW1_CONTAINER = "arch03-mcp-gateway"
GW2_CONTAINER = "arch03-mcp-gateway-2"
BROKER_CONTAINER = "arch03-revocation-broker"
RESULTS_DIR = REPO_ROOT / "research-project" / "09_targeted_experimental_validation" / "09_raw_results"


def _run_cmd(args: list[str], timeout_s: float = 30.0) -> tuple[int, str, str]:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout_s)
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


async def _wait_gw_seq(gw: GatewayClient, target_seq: int, timeout_s: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            last = await gw.get_status()
            if int(last.get("head_seq", 0)) >= target_seq and not last.get("stale", True):
                return last
        except Exception:
            pass
        await asyncio.sleep(0.005)
    raise TimeoutError(f"Gateway did not reach seq={target_seq}: {last}")


async def _poll_until_denied(
    gw: GatewayClient,
    raw_token: str,
    correlation_id: str,
    timeout_s: float = 10.0,
) -> tuple[int, int, int]:
    """Poll gateway until HTTP 401/403; return (t4_ns, accepted_during_skew, total_polls)."""
    deadline = time.monotonic() + timeout_s
    accepted = 0
    polls = 0
    while time.monotonic() < deadline:
        polls += 1
        out = await gw.call_tool(raw_token, "get_status", {}, f"{correlation_id}-{polls}")
        if out.http_status in (401, 403):
            return time.perf_counter_ns(), accepted, polls
        if out.http_status == 200:
            accepted += 1
        await asyncio.sleep(0.002)
    raise TimeoutError(f"Gateway did not deny within {timeout_s}s")


async def run_parts_a_b(sim: MultiAgentOrchestrator, gw1: GatewayClient, gw2: GatewayClient, trials: int = 25) -> dict[str, Any]:
    skew_rows: list[dict[str, Any]] = []
    skews_ms: list[float] = []
    t4_gw1_rel_ms: list[float] = []
    t4_gw2_rel_ms: list[float] = []
    inversions = 0
    total_accepted_during_skew = 0
    sibling_errors = 0

    for idx in range(trials):
        tree = await sim.build_delegation_tree(correlation_id=f"e3-skew-{idx:02d}")
        pre1 = await gw1.call_tool(tree.agent_b.token.raw_token, "get_status", {}, f"e3-pre1-{idx}")
        pre2 = await gw2.call_tool(tree.agent_b.token.raw_token, "get_status", {}, f"e3-pre2-{idx}")
        if pre1.http_status != 200 or pre2.http_status != 200:
            raise RuntimeError(f"Pre-revocation call failed: gw1={pre1.http_status}, gw2={pre2.http_status}")

        t0_ns = time.perf_counter_ns()
        rev = await sim.revoke_node(tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)

        # Concurrently race both gateways to detect exact convergence & skew
        (t4_1, acc_1, polls_1), (t4_2, acc_2, polls_2) = await asyncio.gather(
            _poll_until_denied(gw1, tree.agent_b.token.raw_token, f"e3-p1-{idx}"),
            _poll_until_denied(gw2, tree.agent_b.token.raw_token, f"e3-p2-{idx}"),
        )
        skew_ms = round(abs(t4_1 - t4_2) / 1_000_000.0, 4)
        gw1_ms = round((t4_1 - t0_ns) / 1_000_000.0, 4)
        gw2_ms = round((t4_2 - t0_ns) / 1_000_000.0, 4)
        skews_ms.append(skew_ms)
        t4_gw1_rel_ms.append(gw1_ms)
        t4_gw2_rel_ms.append(gw2_ms)
        if acc_1 > 0 or acc_2 > 0:
            inversions += 1
        total_accepted_during_skew += acc_1 + acc_2

        d1 = await gw1.call_tool(tree.agent_d.token.raw_token, "get_status", {}, f"e3-d1-{idx}")
        d2 = await gw2.call_tool(tree.agent_d.token.raw_token, "get_status", {}, f"e3-d2-{idx}")
        if d1.http_status != 200 or d2.http_status != 200:
            sibling_errors += 1

        skew_rows.append({
            "trial": idx,
            "seq": rev.seq,
            "t4_gw1_ms": gw1_ms,
            "t4_gw2_ms": gw2_ms,
            "skew_ms": skew_ms,
            "accepted_during_skew_gw1": acc_1,
            "accepted_during_skew_gw2": acc_2,
            "d_gw1_status": d1.http_status,
            "d_gw2_status": d2.http_status,
        })

    # Part B.1: Restart GW1 during revocation
    rst_tree = await sim.build_delegation_tree(correlation_id="e3-gw1-restart")
    _run_cmd(["docker", "restart", GW1_CONTAINER])
    rev_rst = await sim.revoke_node(rst_tree.agent_b, reason=RevocationReason.MANUAL_INCIDENT_RESPONSE)
    await _wait_gw_seq(gw1, rev_rst.seq, timeout_s=20.0)
    await _wait_gw_seq(gw2, rev_rst.seq, timeout_s=20.0)
    rst_b1 = await gw1.call_tool(rst_tree.agent_b.token.raw_token, "get_status", {}, "e3-rst-b1")
    rst_b2 = await gw2.call_tool(rst_tree.agent_b.token.raw_token, "get_status", {}, "e3-rst-b2")
    rst_d1 = await gw1.call_tool(rst_tree.agent_d.token.raw_token, "get_status", {}, "e3-rst-d1")
    rst_d2 = await gw2.call_tool(rst_tree.agent_d.token.raw_token, "get_status", {}, "e3-rst-d2")
    gw1_restart_check = {
        "b_gw1_status": rst_b1.http_status,
        "b_gw2_status": rst_b2.http_status,
        "d_gw1_status": rst_d1.http_status,
        "d_gw2_status": rst_d2.http_status,
        "passed": rst_b1.http_status == 401 and rst_b2.http_status == 401 and rst_d1.http_status == 200 and rst_d2.http_status == 200,
    }

    # Part B.2: Isolate GW2 from revocation-broker only using tc u32 filter (> MAX_STALENESS_MS=5000ms)
    _, broker_ip, _ = _run_cmd(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", BROKER_CONTAINER])
    _run_cmd([
        "docker", "exec", GW2_CONTAINER, "sh", "-c",
        f"tc qdisc replace dev eth0 root handle 1: prio && "
        f"tc qdisc add dev eth0 parent 1:3 handle 30: netem loss 100% && "
        f"tc filter add dev eth0 protocol ip parent 1:0 prio 3 u32 match ip dst {broker_ip}/32 flowid 1:3"
    ])
    iso_tree = await sim.build_delegation_tree(correlation_id="e3-gw2-iso")
    await asyncio.sleep(6.2)  # > MAX_STALENESS_MS (5000ms)
    rev_iso = await sim.revoke_node(iso_tree.agent_b, reason=RevocationReason.MANUAL_INCIDENT_RESPONSE)
    await _wait_gw_seq(gw1, rev_iso.seq, timeout_s=10.0)
    iso_gw1_b = await gw1.call_tool(iso_tree.agent_b.token.raw_token, "get_status", {}, "e3-iso-gw1-b")
    iso_gw2_b = await gw2.call_tool(iso_tree.agent_b.token.raw_token, "get_status", {}, "e3-iso-gw2-b")
    iso_gw2_d = await gw2.call_tool(iso_tree.agent_d.token.raw_token, "get_status", {}, "e3-iso-gw2-d")

    # Restore GW2 network & verify reconciliation
    _run_cmd(["docker", "exec", GW2_CONTAINER, "sh", "-c", "tc qdisc del dev eth0 root 2>/dev/null || true"])
    await _wait_gw_seq(gw2, rev_iso.seq, timeout_s=15.0)
    rec_gw2_b = await gw2.call_tool(iso_tree.agent_b.token.raw_token, "get_status", {}, "e3-rec-gw2-b")
    rec_gw2_d = await gw2.call_tool(iso_tree.agent_d.token.raw_token, "get_status", {}, "e3-rec-gw2-d")

    gw2_isolation_check = {
        "broker_ip": broker_ip,
        "during_isolation_gw1_b": iso_gw1_b.http_status,
        "during_isolation_gw2_b": iso_gw2_b.http_status,
        "during_isolation_gw2_d": iso_gw2_d.http_status,
        "after_reconcile_gw2_b": rec_gw2_b.http_status,
        "after_reconcile_gw2_d": rec_gw2_d.http_status,
        "passed": (
            iso_gw1_b.http_status == 401
            and iso_gw2_b.http_status == 503
            and iso_gw2_d.http_status == 503
            and rec_gw2_b.http_status == 401
            and rec_gw2_d.http_status == 200
        ),
    }

    return {
        "trials": trials,
        "skew_summary_ms": _summarize(skews_ms),
        "gw1_t4_summary_ms": _summarize(t4_gw1_rel_ms),
        "gw2_t4_summary_ms": _summarize(t4_gw2_rel_ms),
        "inversion_trials": inversions,
        "total_accepted_during_skew": total_accepted_during_skew,
        "sibling_errors": sibling_errors,
        "gw1_restart_check": gw1_restart_check,
        "gw2_isolation_check": gw2_isolation_check,
        "trials_detail": skew_rows,
    }


async def _register_synthetic(
    http: httpx.AsyncClient,
    broker_url: str,
    headers: dict[str, str],
    delegation_id: UUID,
    parent_id: UUID | None,
    root_id: UUID,
    child_identity: str,
) -> httpx.Response:
    now = int(time.time())
    jti = f"e3-syn-{uuid4()}"
    req = DelegationCreateRequest(
        delegation_id=delegation_id,
        parent_delegation_id=parent_id,
        root_delegation_id=root_id,
        child_identity=child_identity,
        subject="alice",
        issuer="http://keycloak:8080/realms/arch03",
        audience="mcp-gateway",
        token_jti=jti,
        token_fingerprint_sha256=hashlib.sha256(jti.encode()).hexdigest(),
        issued_at=datetime.fromtimestamp(now, tz=timezone.utc),
        expires_at=datetime.fromtimestamp(now + 900, tz=timezone.utc),
        correlation_id="e3-tree-scaling",
    )
    return await http.post(f"{broker_url}/api/v1/delegations", json=req.model_dump(mode="json"), headers=headers)


async def _revoke_synthetic(
    http: httpx.AsyncClient,
    broker_url: str,
    headers: dict[str, str],
    target_id: UUID,
    idem_key: str,
) -> tuple[int, float, dict[str, Any]]:
    req = RevokeBranchRequest(
        target_delegation_id=target_id,
        reason=RevocationReason.MANUAL_INCIDENT_RESPONSE,
        initiated_by="e3_tree_benchmark",
        idempotency_key=idem_key,
        correlation_id=idem_key,
        include_target=True,
    )
    t0 = time.perf_counter_ns()
    resp = await http.post(f"{broker_url}/api/v1/revocations/branch", json=req.model_dump(mode="json"), headers=headers)
    dt_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
    return resp.status_code, dt_ms, resp.json() if resp.content else {}


async def run_part_c(broker_url: str, admin_key: str) -> dict[str, Any]:
    headers = {"X-Broker-Admin-Key": admin_key}
    cases: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=30.0) as http:
        # 1. Shallow-wide (1 root -> 50 children)
        r1 = uuid4()
        await _register_synthetic(http, broker_url, headers, r1, None, r1, "root")
        for i in range(50):
            await _register_synthetic(http, broker_url, headers, uuid4(), r1, r1, f"child-{i}")
        sc, dt, body = await _revoke_synthetic(http, broker_url, headers, r1, f"e3-wide50-{r1}")
        cases.append({"case": "shallow_wide_50", "status": sc, "revoked_count": len(body.get("revoked_delegation_ids", [])), "latency_ms": dt, "passed": sc == 200 and len(body.get("revoked_delegation_ids", [])) == 51})

        # 2 & 3. Deep chains (depth 10 & depth 20)
        for depth in (10, 20):
            root = uuid4()
            await _register_synthetic(http, broker_url, headers, root, None, root, "n0")
            prev = root
            for d in range(1, depth):
                nxt = uuid4()
                await _register_synthetic(http, broker_url, headers, nxt, prev, root, f"n{d}")
                prev = nxt
            sc, dt, body = await _revoke_synthetic(http, broker_url, headers, root, f"e3-deep{depth}-{root}")
            cases.append({"case": f"deep_{depth}", "status": sc, "revoked_count": len(body.get("revoked_delegation_ids", [])), "latency_ms": dt, "passed": sc == 200 and len(body.get("revoked_delegation_ids", [])) == depth})

        # 4. Large descendant count (1 -> 5 -> 24 = 126 nodes)
        r_lg = uuid4()
        await _register_synthetic(http, broker_url, headers, r_lg, None, r_lg, "root")
        for i in range(5):
            mid = uuid4()
            await _register_synthetic(http, broker_url, headers, mid, r_lg, r_lg, f"mid-{i}")
            for j in range(24):
                await _register_synthetic(http, broker_url, headers, uuid4(), mid, r_lg, f"leaf-{i}-{j}")
        sc, dt, body = await _revoke_synthetic(http, broker_url, headers, r_lg, f"e3-large126-{r_lg}")
        cases.append({"case": "large_126_nodes", "status": sc, "revoked_count": len(body.get("revoked_delegation_ids", [])), "latency_ms": dt, "passed": sc == 200 and len(body.get("revoked_delegation_ids", [])) == 126})

        # 5. Multi-branch isolation under 1 root (1 -> b1 (50) + b2 (50))
        r_mb = uuid4()
        b1, b2 = uuid4(), uuid4()
        await _register_synthetic(http, broker_url, headers, r_mb, None, r_mb, "root")
        await _register_synthetic(http, broker_url, headers, b1, r_mb, r_mb, "b1")
        await _register_synthetic(http, broker_url, headers, b2, r_mb, r_mb, "b2")
        b2_leaves: list[UUID] = []
        for i in range(49):
            await _register_synthetic(http, broker_url, headers, uuid4(), b1, r_mb, f"b1-{i}")
            lf = uuid4()
            await _register_synthetic(http, broker_url, headers, lf, b2, r_mb, f"b2-{i}")
            b2_leaves.append(lf)
        sc, dt, body = await _revoke_synthetic(http, broker_url, headers, b1, f"e3-mb-{b1}")
        chk_b2 = await http.get(f"{broker_url}/api/v1/delegations/{b2_leaves[-1]}", headers=headers)
        b2_active = chk_b2.status_code == 200 and chk_b2.json().get("status") == DelegationStatus.ACTIVE.value
        cases.append({"case": "multi_branch_1_root_101_nodes", "status": sc, "revoked_count": len(body.get("revoked_delegation_ids", [])), "unaffected_b2_leaf_active": b2_active, "latency_ms": dt, "passed": sc == 200 and len(body.get("revoked_delegation_ids", [])) == 50 and b2_active})

        # 6. Concurrent child registration + revocation under same root (20 reg + 1 revoke)
        r_cr = uuid4()
        await _register_synthetic(http, broker_url, headers, r_cr, None, r_cr, "root")
        child_ids = [uuid4() for _ in range(20)]
        reg_tasks = [_register_synthetic(http, broker_url, headers, cid, r_cr, r_cr, f"cr-{i}") for i, cid in enumerate(child_ids)]
        rev_task = _revoke_synthetic(http, broker_url, headers, r_cr, f"e3-cr-{r_cr}")
        res_all = await asyncio.gather(rev_task, *reg_tasks)
        rev_sc, rev_dt, _ = res_all[0]
        active_leaks = 0
        for cid in child_ids:
            g = await http.get(f"{broker_url}/api/v1/delegations/{cid}", headers=headers)
            if g.status_code == 200 and g.json().get("status") == DelegationStatus.ACTIVE.value:
                active_leaks += 1
        cases.append({"case": "concurrent_20_reg_plus_revoke", "status": rev_sc, "active_leaks": active_leaks, "latency_ms": rev_dt, "passed": rev_sc == 200 and active_leaks == 0})

        # 7. Concurrent revocations on SAME root (10 branches under 1 root -> measures FOR UPDATE serialization)
        r_sr = uuid4()
        await _register_synthetic(http, broker_url, headers, r_sr, None, r_sr, "root")
        branches_sr = [uuid4() for _ in range(10)]
        for i, bid in enumerate(branches_sr):
            await _register_synthetic(http, broker_url, headers, bid, r_sr, r_sr, f"sr-{i}")
        sr_res = await asyncio.gather(*(_revoke_synthetic(http, broker_url, headers, bid, f"e3-sr-{bid}") for bid in branches_sr))
        sr_lats = [x[1] for x in sr_res]
        sr_errs = sum(1 for x in sr_res if x[0] != 200)
        cases.append({"case": "concurrent_10_revokes_same_root", "errors": sr_errs, "latency_summary_ms": _summarize(sr_lats), "passed": sr_errs == 0})

        # 8. Concurrent revocations across 10 DIFFERENT roots (no FOR UPDATE cross-root contention)
        roots_xr = [uuid4() for _ in range(10)]
        for i, rid in enumerate(roots_xr):
            await _register_synthetic(http, broker_url, headers, rid, None, rid, f"xr-{i}")
        xr_res = await asyncio.gather(*(_revoke_synthetic(http, broker_url, headers, rid, f"e3-xr-{rid}") for rid in roots_xr))
        xr_lats = [x[1] for x in xr_res]
        xr_errs = sum(1 for x in xr_res if x[0] != 200)
        cases.append({"case": "concurrent_10_revokes_cross_root", "errors": xr_errs, "latency_summary_ms": _summarize(xr_lats), "passed": xr_errs == 0})

    return {"cases": cases, "passed": all(c["passed"] for c in cases)}


async def main_async() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    cfg = SimulatorConfig()
    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        async with httpx.AsyncClient(timeout=15.0) as gw_http:
            gw1 = GatewayClient(replace(cfg, gateway_url=GW1_URL), gw_http)
            gw2 = GatewayClient(replace(cfg, gateway_url=GW2_URL), gw_http)
            await gw1.healthz()
            await gw2.healthz()
            ab = await run_parts_a_b(sim, gw1, gw2, trials=25)
        part_c = await run_part_c(cfg.broker_url, cfg.broker_admin_key)

    multigw_payload = {
        "experiment": "stage9_e3_multi_gateway",
        "passed": ab["gw1_restart_check"]["passed"] and ab["gw2_isolation_check"]["passed"] and ab["sibling_errors"] == 0,
        **ab,
        "timestamp_ns": time.time_ns(),
    }
    (RESULTS_DIR / "e3_multigw_results.json").write_text(json.dumps(multigw_payload, indent=2), encoding="utf-8")
    with (RESULTS_DIR / "e3_multigw_results.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["trial", "seq", "t4_gw1_ms", "t4_gw2_ms", "skew_ms", "accepted_during_skew_gw1", "accepted_during_skew_gw2", "d_gw1_status", "d_gw2_status"])
        w.writeheader()
        w.writerows(ab["trials_detail"])

    (RESULTS_DIR / "e3_tree_scaling_results.json").write_text(json.dumps({"experiment": "stage9_e3_tree_scaling", **part_c, "timestamp_ns": time.time_ns()}, indent=2), encoding="utf-8")
    with (RESULTS_DIR / "e3_tree_scaling_results.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["case", "passed", "latency_or_p50_ms", "p95_ms", "max_ms", "revoked_count"])
        w.writeheader()
        for c in part_c["cases"]:
            ls = c.get("latency_summary_ms")
            w.writerow({
                "case": c["case"],
                "passed": c["passed"],
                "latency_or_p50_ms": ls["p50_ms"] if ls else c.get("latency_ms", 0.0),
                "p95_ms": ls["p95_ms"] if ls else c.get("latency_ms", 0.0),
                "max_ms": ls["max_ms"] if ls else c.get("latency_ms", 0.0),
                "revoked_count": c.get("revoked_count", ""),
            })

    print(json.dumps({"multigw_passed": multigw_payload["passed"], "skew_ms": ab["skew_summary_ms"], "tree_passed": part_c["passed"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async()))
