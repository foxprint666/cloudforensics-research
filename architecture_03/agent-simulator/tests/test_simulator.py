"""Unit tests for Architecture 03 Multi-Agent Simulator & Experiment Metrics."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
import jwt

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SIM_DIR = _REPO_ROOT / "architecture_03" / "agent-simulator"
for _p in (str(_REPO_ROOT), str(_SIM_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.config import SimulatorConfig
from app.keycloak_client import IssuedToken, extract_token_claims, sha256_fingerprint
from app.orchestrator import MultiAgentOrchestrator
from architecture_03.experiments.workloads.benchmark_rfc7662_vs_sse import compare_existing_modes
from architecture_03.experiments.workloads.metrics import (
    percentile,
    summarize_latencies_ms,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import (
    EnforcementDecision,
    EnforcementMode,
    RevocationReason,
)


def _make_jwt(jti: str, sub: str = "alice", aud: str | list[str] = "mcp-gateway") -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "jti": jti,
            "sub": sub,
            "iss": "http://keycloak:8080/realms/arch03",
            "aud": aud,
            "iat": now,
            "exp": now + 900,
            "scope": "openid profile",
        },
        "test-secret-key-for-unit-tests-only",
        algorithm="HS256",
    )


def test_sha256_fingerprint_and_redacted_repr() -> None:
    raw = _make_jwt("jti-unit-12345678")
    fp = sha256_fingerprint(raw)
    assert len(fp) == 64
    claims = extract_token_claims(raw)
    tok = IssuedToken(raw_token=raw, fingerprint_sha256=fp, claims=claims, expires_in=900)
    assert raw not in repr(tok)
    assert "jti-unit-12345678" in repr(tok)


def test_extract_token_claims_list_audience() -> None:
    raw = _make_jwt("jti-aud-list-1234", aud=["agent-b", "mcp-gateway"])
    claims = extract_token_claims(raw)
    assert claims.jti == "jti-aud-list-1234"
    assert claims.aud == "agent-b,mcp-gateway"
    assert claims.sub == "alice"


def test_orchestrator_build_tree_call_and_revoke() -> None:
    broker_payloads: list[dict] = []
    call_counter = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_counter
        url = str(request.url)
        if url.endswith("/protocol/openid-connect/token"):
            body = request.content.decode("utf-8")
            if "grant_type=password" in body:
                tok = _make_jwt(f"jti-human-{uuid4().hex[:8]}")
            elif "audience=agent-b" in body:
                tok = _make_jwt(f"jti-b-{uuid4().hex[:8]}", aud=["agent-b", "mcp-gateway"])
            elif "audience=agent-c" in body:
                tok = _make_jwt(f"jti-c-{uuid4().hex[:8]}", aud=["agent-c", "mcp-gateway"])
            elif "audience=agent-d" in body:
                tok = _make_jwt(f"jti-d-{uuid4().hex[:8]}", aud=["agent-d", "mcp-gateway"])
            else:
                tok = _make_jwt(f"jti-a-{uuid4().hex[:8]}", aud=["mcp-gateway"])
            return httpx.Response(200, json={"access_token": tok, "expires_in": 900})

        if url.endswith("/api/v1/delegations") and request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            broker_payloads.append(payload)
            # Ensure raw JWT is never sent to broker
            assert "raw_token" not in payload
            assert len(payload["token_fingerprint_sha256"]) == 64
            return httpx.Response(
                201,
                json={
                    **payload,
                    "status": "ACTIVE",
                    "revoked_at": None,
                    "revocation_reason": None,
                },
            )

        if url.endswith("/mcp/tools/call") and request.method == "POST":
            call_counter += 1
            req_json = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "correlation_id": req_json["correlation_id"],
                    "tool_name": req_json["tool_name"],
                    "enforcement_mode": EnforcementMode.BROKER_SSE.value,
                    "decision": EnforcementDecision.ALLOW.value,
                    "http_status": 200,
                    "t4_enforced_ns": time.time_ns(),
                    "gateway_overhead_ns": 150_000,
                    "result": {"ok": True},
                    "error": None,
                    "resource_audit": None,
                },
            )

        if url.endswith("/api/v1/revocations/branch") and request.method == "POST":
            req_json = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "event_id": str(uuid4()),
                    "seq": 1,
                    "root_delegation_id": str(uuid4()),
                    "target_delegation_id": req_json["target_delegation_id"],
                    "revoked_delegation_ids": [req_json["target_delegation_id"]],
                    "revoked_jtis": [req_json["target_jti"]],
                    "preserved_sibling_count": 1,
                    "t0_committed_ns": time.time_ns(),
                    "t1_generated_ns": time.time_ns(),
                    "idempotent_replay": False,
                },
            )

        return httpx.Response(404, json={"detail": f"unhandled {request.method} {url}"})

    async def _run() -> None:
        cfg = SimulatorConfig()
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with MultiAgentOrchestrator(cfg, http_client=client) as sim:
                tree = await sim.build_delegation_tree(correlation_id="unit-corr")
                assert len(broker_payloads) == 5
                assert tree.agent_a.parent_delegation_id == tree.human.delegation_id
                assert tree.agent_b.parent_delegation_id == tree.agent_a.delegation_id
                assert tree.agent_d.parent_delegation_id == tree.agent_a.delegation_id
                assert tree.agent_c.parent_delegation_id == tree.agent_b.delegation_id
                assert tree.agent_c.record.act_chain == ["alice", "agent-a", "agent-b", "agent-c"]

                outcome = await sim.call_tool_as(tree.agent_c, tool_name="get_status")
                assert outcome.http_status == 200
                assert outcome.response is not None
                assert outcome.response.decision == EnforcementDecision.ALLOW

                rev = await sim.revoke_node(tree.agent_b, reason=RevocationReason.PROMPT_INJECTION)
                assert rev.seq == 1
                assert rev.preserved_sibling_count == 1

    asyncio.run(_run())


def test_metrics_and_mode_comparison(tmp_path: Path) -> None:
    vals = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert percentile(vals, 50.0) == 30.0
    stats = summarize_latencies_ms(vals)
    assert stats["count"] == 5
    assert stats["median_ms"] == 30.0
    assert stats["max_ms"] == 50.0

    sse_file = tmp_path / "benchmark_mode_sse_local.json"
    rfc_file = tmp_path / "benchmark_mode_rfc7662_introspect.json"
    write_json(
        sse_file,
        {
            "mode": "sse_local",
            "requests": 200,
            "concurrency": 10,
            "throughput_rps": 500.0,
            "gateway_overhead_stats": {"median_ms": 0.5, "p95_ms": 1.0, "p99_ms": 1.5, "max_ms": 2.0},
            "client_rtt_stats": {"median_ms": 2.0, "p99_ms": 4.0},
        },
    )
    write_json(
        rfc_file,
        {
            "mode": "rfc7662_introspect",
            "requests": 200,
            "concurrency": 10,
            "throughput_rps": 100.0,
            "gateway_overhead_stats": {"median_ms": 8.0, "p95_ms": 12.0, "p99_ms": 15.0, "max_ms": 20.0},
            "client_rtt_stats": {"median_ms": 10.0, "p99_ms": 18.0},
        },
    )
    cmp_res = compare_existing_modes(tmp_path)
    assert cmp_res is not None
    assert cmp_res["p99_speedup_x"] == 10.0
    assert (tmp_path / "benchmark_rfc7662_vs_sse.csv").exists()

    csv_out = write_csv(tmp_path / "sample.csv", [{"a": 1, "b": 2}])
    assert csv_out.exists()
