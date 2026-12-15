"""
Work Package E: Gateway Bypass & Upstream Secret Verification (Stage 7.1).

Verifies:
  1. Direct mock-mcp-server access with NO X-Gateway-Secret -> HTTP 403
  2. Direct mock-mcp-server access with WRONG X-Gateway-Secret -> HTTP 403
  3. Direct mock-mcp-server access with replayed/forged secret from peer container -> HTTP 403
  4. Cross-container legitimate request via mcp-gateway -> HTTP 200
  5. Gateway restart -> legitimate request still 200, direct bypass still 403
  6. Secret rotation check -> mismatched secret rejected (403)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from typing import Any

import httpx

from architecture_03.experiments.workloads.stage7_1.common import (
    docker_restart,
    get_stage71_results_dir,
    run_docker_cmd,
    wait_for_http_ready,
    write_csv,
    write_json,
)
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


def _probe_mock_from_container(
    container: str,
    mock_url: str,
    secret_header: str | None,
    correlation_id: str,
) -> tuple[int, str]:
    """Execute an HTTP POST to mock-mcp-server from inside a Docker container."""
    headers_code = (
        f"{{'Content-Type': 'application/json', 'X-Gateway-Secret': {secret_header!r}}}"
        if secret_header is not None
        else "{'Content-Type': 'application/json'}"
    )
    py_script = (
        "import json, urllib.request, urllib.error\n"
        f"req = urllib.request.Request('{mock_url}/mcp/tools/call', "
        f"data=json.dumps({{'tool_name':'get_status','arguments':{{}},'correlation_id':{correlation_id!r}}}).encode(), "
        f"headers={headers_code}, method='POST')\n"
        "try:\n"
        "  r = urllib.request.urlopen(req, timeout=5)\n"
        "  print(r.status)\n"
        "except urllib.error.HTTPError as e:\n"
        "  print(e.code)\n"
    )
    rc, out, err = run_docker_cmd(["exec", container, "python", "-c", py_script])
    if rc != 0:
        return -1, err or out
    try:
        return int(out.splitlines()[-1].strip()), out
    except ValueError:
        return -1, out or err


async def run_gateway_bypass_tests(
    gateway_container: str = "arch03-mcp-gateway",
    peer_container: str = "arch03-revocation-broker",
    internal_mock_url: str = "http://mock-mcp-server:8003",
    results_dir: str | None = None,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    checks: list[dict[str, Any]] = []

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()
        tree = await sim.build_delegation_tree(correlation_id="wp-e-bypass")

        # 1. Missing secret (direct HTTP if reachable, else cross-container probe)
        missing_status = -1
        try:
            r = await sim.gateway.direct_bypass_call(
                tree.agent_d.token.raw_token, "get_status", "wp-e-missing-secret"
            )
            missing_status = r.status_code
        except httpx.HTTPError:
            missing_status, _ = _probe_mock_from_container(
                peer_container, internal_mock_url, None, "wp-e-missing-secret"
            )
        checks.append({
            "check": "direct_missing_secret",
            "http_status": missing_status,
            "expected": 403,
            "passed": missing_status == 403,
        })

        # 2. Wrong secret
        wrong_status, _ = _probe_mock_from_container(
            peer_container, internal_mock_url, "wrong-gateway-secret-000", "wp-e-wrong-secret"
        )
        checks.append({
            "check": "direct_wrong_secret",
            "http_status": wrong_status,
            "expected": 403,
            "passed": wrong_status == 403,
        })

        # 3. Replayed / stale secret (old default or rotated value)
        replayed_status, _ = _probe_mock_from_container(
            peer_container, internal_mock_url, "replayed-stale-secret-v1", "wp-e-replayed-secret"
        )
        checks.append({
            "check": "cross_container_replayed_secret",
            "http_status": replayed_status,
            "expected": 403,
            "passed": replayed_status == 403,
        })

        # 3b. Legacy hardcoded default secret must be rejected (403)
        legacy_status, _ = _probe_mock_from_container(
            peer_container,
            internal_mock_url,
            "arch03-gateway-internal-secret",
            "wp-e-legacy-hardcoded-secret",
        )
        checks.append({
            "check": "legacy_hardcoded_secret_rejected",
            "http_status": legacy_status,
            "expected": 403,
            "passed": legacy_status == 403,
        })

        # 4. Cross-container / gateway-mediated legitimate call
        legit = await sim.call_tool_as(tree.agent_d, "get_status", correlation_id="wp-e-legit")
        checks.append({
            "check": "gateway_mediated_legit_call",
            "http_status": legit.http_status,
            "expected": 200,
            "passed": legit.http_status == 200,
        })

        # 5. Gateway restart -> legitimate call still 200, direct bypass still 403
        docker_restart(gateway_container)
        gw_ready = await wait_for_http_ready(f"{cfg.gateway_url}/healthz", timeout_s=30.0)
        import asyncio as _asyncio, time as _time
        _deadline = _time.monotonic() + 15.0
        while _time.monotonic() < _deadline:
            try:
                _st = await sim.gateway.get_status()
                if not _st.get("stale", True):
                    break
            except Exception:
                pass
            await _asyncio.sleep(0.25)
        post_rst_legit = await sim.call_tool_as(
            tree.agent_d, "get_status", correlation_id="wp-e-post-restart-legit"
        )
        post_rst_bypass, _ = _probe_mock_from_container(
            peer_container, internal_mock_url, None, "wp-e-post-restart-bypass"
        )
        checks.append({
            "check": "gateway_restart_recovery_and_bypass_block",
            "http_status": post_rst_legit.http_status,
            "expected": 200,
            "passed": gw_ready and post_rst_legit.http_status == 200 and post_rst_bypass == 403,
        })

        # 6. Secret rotation mismatch check (simulated rotated secret rejected by mock-resource)
        rotated_mismatch_status, _ = _probe_mock_from_container(
            peer_container, internal_mock_url, "rotated-secret-not-yet-synced", "wp-e-rotation-mismatch"
        )
        checks.append({
            "check": "secret_rotation_mismatch_rejected",
            "http_status": rotated_mismatch_status,
            "expected": 403,
            "passed": rotated_mismatch_status == 403,
        })

    result = {
        "experiment": "wp_e_gateway_bypass",
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
        "timestamp_ns": time.time_ns(),
    }
    out_dir = get_stage71_results_dir(results_dir)
    write_json(out_dir / "exp_gateway_bypass.json", result)
    write_csv(out_dir / "exp_gateway_bypass.csv", checks)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package E: Gateway Bypass Verification")
    parser.add_argument("--gateway-container", default=os.getenv("ARCH03_GATEWAY_CONTAINER", "arch03-mcp-gateway"))
    parser.add_argument("--peer-container", default=os.getenv("ARCH03_PEER_CONTAINER", "arch03-revocation-broker"))
    parser.add_argument("--internal-mock-url", default="http://mock-mcp-server:8003")
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    res = asyncio.run(
        run_gateway_bypass_tests(
            gateway_container=args.gateway_container,
            peer_container=args.peer_container,
            internal_mock_url=args.internal_mock_url,
            results_dir=args.results_dir,
        )
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
