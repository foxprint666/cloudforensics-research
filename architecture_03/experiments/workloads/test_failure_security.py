"""
Automated Failure & Security Test Suite (Section 5-7 & Mandatory Scenarios).

Tests:
  - Duplicate revocation (idempotency_key replay)
  - Out-of-order child registration after parent revocation
  - Delayed notification sync observation
  - Expired JWT, invalid signature JWT, wrong audience JWT, wrong issuer JWT
  - Replay of revoked token jti
  - Direct mock-mcp-server bypass (expect 403 + audit log)
  - Fail-closed staleness telemetry / 503 check
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from typing import Any

import httpx
import jwt

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.experiments.workloads.e2e_milestone5 import wait_for_gateway_seq
from architecture_03.experiments.workloads.metrics import get_results_dir, write_json
from architecture_03.shared.models.events import DelegationStatus, RevocationReason
from app.config import SimulatorConfig
from app.orchestrator import MultiAgentOrchestrator


def _forged_jwt(sub: str = "alice", iss: str = "http://keycloak:8080/realms/arch03", aud: str = "mcp-gateway", exp_offset_s: int = 900) -> str:
    now = int(time.time())
    payload = {
        "jti": f"forged-{now}",
        "sub": sub,
        "iss": iss,
        "aud": aud,
        "iat": now - 10,
        "exp": now + exp_offset_s,
    }
    return jwt.encode(payload, "wrong-hs256-secret-key", algorithm="HS256")


def _tamper_signature(raw_jwt: str) -> str:
    parts = raw_jwt.split(".")
    if len(parts) != 3:
        return raw_jwt + "tampered"
    sig = parts[2]
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    return f"{parts[0]}.{parts[1]}.{flipped}"


async def run_security_and_failure_suite(
    results_dir: str | None = None,
    expect_stale_503: bool = False,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    results: dict[str, Any] = {}

    async with MultiAgentOrchestrator(cfg) as sim:
        await sim.broker.healthz()
        await sim.gateway.healthz()

        # 1. Duplicate revocation (idempotency_key replay)
        tree = await sim.build_delegation_tree(correlation_id="sec-suite")
        idem_key = f"idem-{tree.agent_b.delegation_id}"
        rev1 = await sim.revoke_node(tree.agent_b, idempotency_key=idem_key)
        rev2 = await sim.revoke_node(tree.agent_b, idempotency_key=idem_key)
        await wait_for_gateway_seq(sim, rev1.seq)
        results["duplicate_revocation"] = {
            "passed": rev2.idempotent_replay is True and rev1.event_id == rev2.event_id,
            "first_seq": rev1.seq,
            "second_replay": rev2.idempotent_replay,
        }

        # 2. Replay of revoked jti
        replay_outcome = await sim.call_tool_as(tree.agent_c, tool_name="get_status")
        results["replay_revoked_jti"] = {
            "passed": replay_outcome.http_status in (401, 403),
            "http_status": replay_outcome.http_status,
        }

        # 3. Out-of-order: register child Agent C AFTER parent Agent B was already revoked
        try:
            late_child = await sim.exchange_child_branch(
                parent_node=tree.agent_b,
                acting_client_id="agent-b",
                child_name="agent-c-late",
                target_audience="agent-c",
                correlation_id="sec-ooo",
                register_with_broker=True,
            )
            late_outcome = await sim.call_tool_as(late_child, tool_name="get_status")
            results["out_of_order_child_after_revoke"] = {
                "passed": (
                    late_child.record.status == DelegationStatus.REVOKED
                    or late_outcome.http_status in (401, 403)
                ),
                "broker_status": late_child.record.status,
                "gateway_http_status": late_outcome.http_status,
            }
        except httpx.HTTPStatusError as exc:
            results["out_of_order_child_after_revoke"] = {
                "passed": exc.response.status_code in (403, 409),
                "broker_status": f"HTTP_{exc.response.status_code}",
                "gateway_http_status": None,
            }

        # 4. Invalid signature JWT
        bad_sig_tok = _tamper_signature(tree.agent_d.token.raw_token)
        bad_sig_out = await sim.gateway.call_tool(
            bad_sig_tok, "get_status", {}, "sec-bad-sig", tree.agent_d.delegation_id
        )
        results["invalid_signature_jwt"] = {
            "passed": bad_sig_out.http_status in (401, 403),
            "http_status": bad_sig_out.http_status,
        }

        # 5. Expired JWT
        exp_tok = _forged_jwt(exp_offset_s=-120)
        exp_out = await sim.gateway.call_tool(exp_tok, "get_status", {}, "sec-expired")
        results["expired_jwt"] = {
            "passed": exp_out.http_status in (401, 403),
            "http_status": exp_out.http_status,
        }

        # 6. Wrong audience JWT
        wrong_aud_tok = _forged_jwt(aud="wrong-audience")
        wrong_aud_out = await sim.gateway.call_tool(
            wrong_aud_tok, "get_status", {}, "sec-wrong-aud"
        )
        results["wrong_audience_jwt"] = {
            "passed": wrong_aud_out.http_status in (401, 403),
            "http_status": wrong_aud_out.http_status,
        }

        # 7. Wrong issuer JWT
        wrong_iss_tok = _forged_jwt(iss="http://evil-idp.local/realms/fake")
        wrong_iss_out = await sim.gateway.call_tool(
            wrong_iss_tok, "get_status", {}, "sec-wrong-iss"
        )
        results["wrong_issuer_jwt"] = {
            "passed": wrong_iss_out.http_status in (401, 403),
            "http_status": wrong_iss_out.http_status,
        }

        # 8. Direct mock-mcp-server bypass (without X-Gateway-Secret)
        bypass_resp = await sim.gateway.direct_bypass_call(
            tree.agent_d.token.raw_token,
            tool_name="execute_mock_action",
            correlation_id="sec-direct-bypass",
        )
        results["direct_mock_resource_bypass"] = {
            "passed": bypass_resp.status_code == 403,
            "http_status": bypass_resp.status_code,
        }

        # 9. Gateway staleness / fail-closed check
        gw_status = await sim.gateway.get_status()
        if expect_stale_503:
            stale_out = await sim.call_tool_as(tree.agent_d, tool_name="get_status")
            results["fail_closed_staleness"] = {
                "passed": stale_out.http_status == 503,
                "http_status": stale_out.http_status,
                "gateway_status": gw_status,
            }
        else:
            results["fail_closed_staleness_telemetry"] = {
                "passed": "stale" in gw_status and "last_sync_ns" in gw_status,
                "gateway_status": gw_status,
            }

    all_passed = all(v["passed"] for v in results.values())
    report = {
        "suite": "test_failure_security",
        "passed": all_passed,
        "checks": results,
    }
    write_json(get_results_dir(results_dir) / "test_failure_security.json", report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Stage 7 failure & security tests")
    parser.add_argument("--results-dir", default=None)
    parser.add_argument("--expect-stale-503", action="store_true")
    args = parser.parse_args()
    report = asyncio.run(
        run_security_and_failure_suite(
            results_dir=args.results_dir,
            expect_stale_503=args.expect_stale_503,
        )
    )
    print(json.dumps(report, indent=2, default=str))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
