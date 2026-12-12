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


def test_broker_admin_key_header_sent_on_management_calls(monkeypatch) -> None:
    seen_headers: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(
            (request.method, request.url.path, request.headers.get("X-Broker-Admin-Key"))
        )
        if request.url.path == "/api/v1/delegations" and request.method == "POST":
            payload = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                201,
                json={
                    **payload,
                    "status": "ACTIVE",
                    "revoked_at": None,
                    "revocation_reason": None,
                },
            )
        if request.url.path.startswith("/api/v1/delegations/") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "delegation_id": str(uuid4()),
                    "parent_delegation_id": None,
                    "root_delegation_id": str(uuid4()),
                    "child_identity": "agent-a",
                    "subject": "alice",
                    "issuer": "http://keycloak:8080/realms/arch03",
                    "audience": "mcp-gateway",
                    "token_jti": "jti-admin-1234",
                    "token_fingerprint_sha256": "a" * 64,
                    "scope": "openid",
                    "act_chain": ["alice", "agent-a"],
                    "issued_at": "2026-01-01T00:00:00Z",
                    "expires_at": "2026-01-01T00:15:00Z",
                    "status": "ACTIVE",
                    "revoked_at": None,
                    "revocation_reason": None,
                    "correlation_id": "corr-admin",
                },
            )
        if request.url.path == "/api/v1/revocations/branch" and request.method == "POST":
            return httpx.Response(
                200,
                json={
                    "event_id": str(uuid4()),
                    "seq": 1,
                    "root_delegation_id": str(uuid4()),
                    "target_delegation_id": str(uuid4()),
                    "revoked_delegation_ids": [],
                    "revoked_jtis": [],
                    "preserved_sibling_count": 0,
                    "t0_committed_ns": 1,
                    "t1_generated_ns": 2,
                    "idempotent_replay": False,
                },
            )
        return httpx.Response(404)

    monkeypatch.setenv("BROKER_ADMIN_KEY", "test-secret-admin-key")
    cfg = SimulatorConfig()
    assert cfg.broker_admin_key == "test-secret-admin-key"

    async def _run() -> None:
        from app.broker_client import BrokerClient
        from architecture_03.shared.models.events import (
            DelegationCreateRequest,
            RevokeBranchRequest,
        )
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        did = uuid4()
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            bc = BrokerClient(cfg, client)
            await bc.register_delegation(
                DelegationCreateRequest(
                    delegation_id=did,
                    root_delegation_id=did,
                    child_identity="agent-a",
                    subject="alice",
                    issuer="http://keycloak:8080/realms/arch03",
                    audience="mcp-gateway",
                    token_jti="jti-admin-1234",
                    token_fingerprint_sha256="a" * 64,
                    issued_at=now,
                    expires_at=now + timedelta(minutes=15),
                    correlation_id="corr-admin",
                )
            )
            await bc.get_delegation(did)
            await bc.revoke_branch(
                RevokeBranchRequest(
                    target_delegation_id=did,
                    reason=RevocationReason.MANUAL_INCIDENT_RESPONSE,
                    initiated_by="unit-test",
                    correlation_id="corr-admin",
                )
            )

    asyncio.run(_run())
    assert len(seen_headers) == 3
    assert all(hdr == "test-secret-admin-key" for _, _, hdr in seen_headers)


def test_stage71_stats_and_rebenchmark_aggregation() -> None:
    from architecture_03.experiments.workloads.stage7_1.common import mean_ci95
    from architecture_03.experiments.workloads.stage7_1.exp_rfc7662_rebenchmark import (
        aggregate_repetitions,
        compute_mode_comparison,
    )

    ci = mean_ci95([10.0, 12.0, 14.0, 16.0, 18.0])
    assert ci["n"] == 5
    assert ci["mean"] == 14.0
    assert ci["ci95_low"] < 14.0 < ci["ci95_high"]

    sse_reps = [
        {
            "throughput_rps": 500.0,
            "error_rate": 0.0,
            "gateway_overhead_stats": {"median_ms": 0.5, "p95_ms": 0.9, "p99_ms": 1.0, "max_ms": 1.5},
            "client_rtt_stats": {"median_ms": 2.0, "p95_ms": 3.0, "p99_ms": 4.0},
        }
        for _ in range(5)
    ]
    rfc_reps = [
        {
            "throughput_rps": 100.0,
            "error_rate": 0.0,
            "gateway_overhead_stats": {"median_ms": 5.0, "p95_ms": 9.0, "p99_ms": 10.0, "max_ms": 15.0},
            "client_rtt_stats": {"median_ms": 8.0, "p95_ms": 12.0, "p99_ms": 16.0},
        }
        for _ in range(5)
    ]
    sse_agg = aggregate_repetitions(sse_reps)
    rfc_agg = aggregate_repetitions(rfc_reps)
    cmp_res = compute_mode_comparison(sse_agg, rfc_agg)
    assert cmp_res["gw_p99_speedup_x"] == 10.0
    assert cmp_res["throughput_speedup_x"] == 5.0


def test_audit_admin_key_header_and_wait_for_gateway_stale(monkeypatch) -> None:
    from app.gateway_client import GatewayClient
    from architecture_03.experiments.workloads.stage7_1.common import wait_for_gateway_stale

    seen_audit_headers: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/audit/logs":
            seen_audit_headers.append(
                (request.method, request.headers.get("X-Audit-Admin-Key"))
            )
            if request.method == "GET":
                return httpx.Response(200, json={"logs": []})
            return httpx.Response(200, json={"cleared": 0})
        if request.url.path == "/api/v1/gateway/status":
            return httpx.Response(200, json={"stale": True, "cache_age_ms": 100.0})
        return httpx.Response(404)

    monkeypatch.setenv("MOCK_AUDIT_ADMIN_KEY", "audit-secret-key")
    cfg = SimulatorConfig()
    assert cfg.mock_audit_admin_key == "audit-secret-key"

    async def _run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            gw = GatewayClient(cfg, client)
            assert await gw.get_audit_logs() == []
            await gw.clear_audit_logs()

            class _SimStub:
                gateway = gw

            status = await wait_for_gateway_stale(_SimStub(), min_staleness_ms=5000, timeout_s=1.0)  # type: ignore[arg-type]
            assert status["stale"] is True

    asyncio.run(_run())
    assert seen_audit_headers == [
        ("GET", "audit-secret-key"),
        ("DELETE", "audit-secret-key"),
    ]
