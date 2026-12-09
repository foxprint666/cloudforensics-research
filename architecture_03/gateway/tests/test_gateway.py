"""Unit tests for Inline MCP Gateway (:8002)."""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
MOCK_RESOURCE_ROOT = GATEWAY_ROOT.parent / "mock-resource"

# Load mock-resource app cleanly in its own namespace before gateway app
if str(MOCK_RESOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(MOCK_RESOURCE_ROOT))
from app.main import create_app as create_mock_resource_app  # noqa: E402

# Remove mock-resource's `app` package from sys.modules so gateway's `app` loads cleanly
for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]
if str(MOCK_RESOURCE_ROOT) in sys.path:
    sys.path.remove(str(MOCK_RESOURCE_ROOT))
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from app.config import GatewaySettings, parse_enforcement_mode  # noqa: E402
from app.main import create_app as create_gateway_app  # noqa: E402
from app.schemas import EnforcementDecision, EnforcementMode, FilterFrameType, GatewayDeltaSync  # noqa: E402


def _generate_rsa_keypair() -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "test-kid-1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, {"keys": [public_jwk]}


def _mint_jwt(
    private_key: Any,
    *,
    jti: str,
    sub: str = "alice",
    azp: str = "agent-c",
    iss: str = "http://keycloak:8080/realms/arch03",
    aud: str = "mcp-gateway",
    exp_offset_s: int = 900,
    delegation_id: str | None = None,
    delegation_chain: list[str] | None = None,
    kid: str = "test-kid-1",
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "jti": jti,
        "sub": sub,
        "azp": azp,
        "iss": iss,
        "aud": aud,
        "iat": now,
        "exp": now + exp_offset_s,
    }
    if delegation_id is not None:
        payload["delegation_id"] = delegation_id
    if delegation_chain is not None:
        payload["delegation_chain"] = delegation_chain
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


def _make_settings(mode: str = "sse_local", max_staleness_ms: int = 5000) -> GatewaySettings:
    return GatewaySettings(
        app_env="test",
        log_level="INFO",
        enforcement_mode=parse_enforcement_mode(mode),
        keycloak_jwks_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
        keycloak_introspect_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
        keycloak_client_id="mcp-gateway",
        keycloak_client_secret="mcp-gateway-local-secret",
        keycloak_issuers=("http://keycloak:8080/realms/arch03",),
        keycloak_audiences=("mcp-gateway", "agent-a", "agent-b", "agent-c", "agent-d"),
        broker_base_url="http://revocation-broker:8001",
        broker_sse_url="http://revocation-broker:8001/api/v1/filter/stream",
        broker_snapshot_url="http://revocation-broker:8001/api/v1/filter/snapshot",
        upstream_mcp_url="http://mock-mcp-server:8003",
        gateway_secret="arch03-gateway-internal-secret",
        max_staleness_ms=max_staleness_ms,
        jwks_cache_ttl_sec=300,
        broker_check_in_introspect=True,
    )


def _sync_gateway_empty(gw_app: Any) -> None:
    snap = GatewayDeltaSync(
        seq=1,
        frame_type=FilterFrameType.SNAPSHOT,
        published_at_ns=time.time_ns(),
        entries=[],
    )
    gw_app.state.cache.apply_snapshot(snap)


def test_valid_jwt_forwarded_to_mock_resource_and_no_raw_token_logged(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    priv_key, jwks = _generate_rsa_keypair()
    mock_resource = create_mock_resource_app()
    upstream_transport = httpx.ASGITransport(app=mock_resource)

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith("http://keycloak:8080/"):
            return httpx.Response(200, json=jwks)
        return await upstream_transport.handle_async_request(request)

    gw_app = create_gateway_app(
        _make_settings("sse_local"),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
    )

    del_id = str(uuid4())
    token = _mint_jwt(priv_key, jti="jti-valid-0001", azp="agent-d", delegation_id=del_id)

    with TestClient(gw_app) as client:
        _sync_gateway_empty(gw_app)
        resp = client.post(
            "/mcp/tools/call",
            json={
                "tool_name": "read_mock_record",
                "arguments": {"record_id": "rec-1"},
                "correlation_id": "corr-valid-1",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["decision"] == EnforcementDecision.ALLOW.value
        assert body["enforcement_mode"] == EnforcementMode.BROKER_SSE.value
        assert body["resource_audit"]["via_gateway"] is True
        assert body["resource_audit"]["token_jti"] == "jti-valid-0001"

        status_resp = client.get("/api/v1/gateway/status")
        assert status_resp.status_code == 200
        status_json = status_resp.json()
        assert status_json["head_seq"] == 1
        assert status_json["stale"] is False
        assert status_json["revoked_count"] == 0

    assert token not in caplog.text


def test_expired_bad_sig_bad_aud_bad_iss_rejected() -> None:
    priv_key, jwks = _generate_rsa_keypair()
    other_priv_key, _ = _generate_rsa_keypair()
    upstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        if str(request.url).startswith("http://keycloak:8080/"):
            return httpx.Response(200, json=jwks)
        upstream_calls += 1
        return httpx.Response(200, json={})

    gw_app = create_gateway_app(
        _make_settings("sse_local"),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
    )

    with TestClient(gw_app) as client:
        _sync_gateway_empty(gw_app)

        # 1. Expired
        expired_tok = _mint_jwt(priv_key, jti="jti-exp-0001", exp_offset_s=-30)
        r_exp = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c-exp"},
            headers={"Authorization": f"Bearer {expired_tok}"},
        )
        assert r_exp.status_code == 401
        assert r_exp.json()["decision"] == EnforcementDecision.DENY_EXPIRED.value

        # 2. Bad signature
        bad_sig_tok = _mint_jwt(other_priv_key, jti="jti-badsig-0001")
        r_sig = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c-sig"},
            headers={"Authorization": f"Bearer {bad_sig_tok}"},
        )
        assert r_sig.status_code == 401
        assert r_sig.json()["decision"] == EnforcementDecision.DENY_INVALID.value

        # 3. Bad audience
        bad_aud_tok = _mint_jwt(priv_key, jti="jti-badaud-0001", aud="wrong-aud")
        r_aud = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c-aud"},
            headers={"Authorization": f"Bearer {bad_aud_tok}"},
        )
        assert r_aud.status_code == 401
        assert r_aud.json()["decision"] == EnforcementDecision.DENY_INVALID.value

        # 4. Bad issuer
        bad_iss_tok = _mint_jwt(priv_key, jti="jti-badiss-0001", iss="http://evil-idp/realms/x")
        r_iss = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c-iss"},
            headers={"Authorization": f"Bearer {bad_iss_tok}"},
        )
        assert r_iss.status_code == 401
        assert r_iss.json()["decision"] == EnforcementDecision.DENY_INVALID.value

    assert upstream_calls == 0


def test_revoked_branch_blocked_and_sibling_preserved() -> None:
    priv_key, jwks = _generate_rsa_keypair()
    mock_resource = create_mock_resource_app()
    upstream_transport = httpx.ASGITransport(app=mock_resource)

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith("http://keycloak:8080/"):
            return httpx.Response(200, json=jwks)
        return await upstream_transport.handle_async_request(request)

    gw_app = create_gateway_app(
        _make_settings("sse_local"),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
    )

    del_b = str(uuid4())
    del_c = str(uuid4())
    del_d = str(uuid4())

    tok_b = _mint_jwt(priv_key, jti="jti-agent-b-1", azp="agent-b", aud="agent-b", delegation_id=del_b)
    tok_c = _mint_jwt(
        priv_key,
        jti="jti-agent-c-1",
        azp="agent-c",
        aud="agent-c",
        delegation_id=del_c,
        delegation_chain=["jti-agent-a-1", "jti-agent-b-1"],
    )
    tok_d = _mint_jwt(
        priv_key,
        jti="jti-agent-d-1",
        azp="agent-d",
        aud="agent-d",
        delegation_id=del_d,
        delegation_chain=["jti-agent-a-1"],
    )

    with TestClient(gw_app) as client:
        _sync_gateway_empty(gw_app)

        # Apply DELTA revoking Agent B + Agent C branch
        delta = GatewayDeltaSync.model_validate(
            {
                "seq": 2,
                "frame_type": "DELTA",
                "published_at_ns": time.time_ns(),
                "entries": [
                    {
                        "delegation_id": del_b,
                        "token_jti": "jti-agent-b-1",
                        "expires_at_epoch_s": int(time.time()) + 900,
                        "reason": "prompt_injection",
                    },
                    {
                        "delegation_id": del_c,
                        "token_jti": "jti-agent-c-1",
                        "expires_at_epoch_s": int(time.time()) + 900,
                        "reason": "prompt_injection",
                    },
                ],
            }
        )
        gap = gw_app.state.cache.apply_delta(delta)
        assert gap is False

        # Agent B & C must be rejected BEFORE upstream
        for idx, tok in enumerate((tok_b, tok_c)):
            r_rev = client.post(
                "/mcp/tools/call",
                json={"tool_name": "execute_mock_action", "arguments": {}, "correlation_id": f"rev-{idx}"},
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert r_rev.status_code == 401
            assert r_rev.json()["decision"] == EnforcementDecision.DENY_REVOKED.value
            assert r_rev.json()["t4_enforced_ns"] > 0

        # Sibling Agent D must still be allowed
        r_sib = client.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {}, "correlation_id": "sib-1"},
            headers={"Authorization": f"Bearer {tok_d}"},
        )
        assert r_sib.status_code == 200
        assert r_sib.json()["decision"] == EnforcementDecision.ALLOW.value

    # Verify mock-resource saw ONLY Agent D, 0 calls from B or C
    mr_client = TestClient(mock_resource)
    logs = mr_client.get("/api/v1/audit/logs").json()
    assert logs["total"] == 1
    assert logs["logs"][0]["token_jti"] == "jti-agent-d-1"


def test_fail_closed_staleness_returns_503() -> None:
    priv_key, jwks = _generate_rsa_keypair()
    upstream_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        if str(request.url).startswith("http://keycloak:8080/"):
            return httpx.Response(200, json=jwks)
        upstream_calls += 1
        return httpx.Response(200, json={})

    gw_app = create_gateway_app(
        _make_settings("sse_local", max_staleness_ms=50),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
    )
    tok = _mint_jwt(priv_key, jti="jti-stale-0001", azp="agent-d")

    with TestClient(gw_app) as client:
        # Uninitialized -> 503
        assert client.get("/health/ready").status_code == 503
        r1 = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "stale-1"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r1.status_code == 503
        assert r1.json()["decision"] == EnforcementDecision.FAIL_CLOSED_503.value
        assert r1.json()["error"] == "GATEWAY_STATE_STALE"

        # Sync then age last_sync_ns past MAX_STALENESS_MS
        _sync_gateway_empty(gw_app)
        gw_app.state.cache.last_sync_ns = time.time_ns() - (100 * 1_000_000)
        r2 = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "stale-2"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r2.status_code == 503
        assert r2.json()["error"] == "GATEWAY_STATE_STALE"

    assert upstream_calls == 0


def test_rfc7662_introspect_mode() -> None:
    priv_key, jwks = _generate_rsa_keypair()
    mock_resource = create_mock_resource_app()
    upstream_transport = httpx.ASGITransport(app=mock_resource)
    introspect_active = True

    async def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/certs"):
            return httpx.Response(200, json=jwks)
        if url.endswith("/token/introspect"):
            return httpx.Response(200, json={"active": introspect_active, "jti": "jti-intro-1"})
        if "/api/v1/delegations/check" in url:
            return httpx.Response(200, json={"revoked": False, "status": "ACTIVE"})
        return await upstream_transport.handle_async_request(request)

    gw_app = create_gateway_app(
        _make_settings("rfc7662_introspect"),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
    )
    tok = _mint_jwt(priv_key, jti="jti-intro-1", azp="agent-d")

    with TestClient(gw_app) as client:
        r_ok = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "intro-1"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["enforcement_mode"] == EnforcementMode.RFC7662_INTROSPECT.value

        introspect_active = False
        r_rev = client.post(
            "/mcp/tools/call",
            json={"tool_name": "get_status", "arguments": {}, "correlation_id": "intro-2"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_rev.status_code == 401
        assert r_rev.json()["decision"] == EnforcementDecision.DENY_REVOKED.value


@pytest.mark.asyncio
async def test_sse_sync_worker_snapshot_delta_and_gap_resync() -> None:
    from app.revocation_cache import RevocationFilterCache
    from app.sse_sync import SSESyncWorker

    del_1 = str(uuid4())
    del_2 = str(uuid4())
    del_3 = str(uuid4())
    snapshot_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal snapshot_calls
        url = str(request.url)
        if url.endswith("/filter/snapshot"):
            snapshot_calls += 1
            entries = [
                {
                    "delegation_id": del_1,
                    "token_jti": "jti-snap-0001",
                    "expires_at_epoch_s": int(time.time()) + 900,
                }
            ]
            seq = 1
            if snapshot_calls >= 2:
                entries.append(
                    {
                        "delegation_id": del_3,
                        "token_jti": "jti-gap-0003",
                        "expires_at_epoch_s": int(time.time()) + 900,
                    }
                )
                seq = 4
            return httpx.Response(
                200,
                json={
                    "seq": seq,
                    "frame_type": "SNAPSHOT",
                    "published_at_ns": time.time_ns(),
                    "entries": entries,
                },
            )
        return httpx.Response(404)

    cache = RevocationFilterCache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        worker = SSESyncWorker(
            cache=cache,
            http_client=client,
            sse_url="http://revocation-broker:8001/api/v1/filter/stream",
            snapshot_url="http://revocation-broker:8001/api/v1/filter/snapshot",
        )
        await worker.fetch_snapshot()
        assert cache.head_seq == 1
        assert cache.is_revoked(jti="jti-snap-0001")

        # Normal seq=2 DELTA
        delta_2 = json.dumps(
            {
                "seq": 2,
                "frame_type": "DELTA",
                "published_at_ns": time.time_ns(),
                "entries": [
                    {
                        "delegation_id": del_2,
                        "token_jti": "jti-delta-0002",
                        "expires_at_epoch_s": int(time.time()) + 900,
                    }
                ],
            }
        )
        await worker._handle_sse_data(delta_2)
        assert cache.head_seq == 2
        assert cache.t2_received_ns > 0
        assert cache.t3_updated_ns >= cache.t2_received_ns
        assert cache.is_revoked(jti="jti-delta-0002")

        # Gap seq=4 DELTA -> triggers snapshot resync
        delta_4 = json.dumps(
            {
                "seq": 4,
                "frame_type": "DELTA",
                "published_at_ns": time.time_ns(),
                "entries": [
                    {
                        "delegation_id": del_3,
                        "token_jti": "jti-gap-0003",
                        "expires_at_epoch_s": int(time.time()) + 900,
                    }
                ],
            }
        )
        await worker._handle_sse_data(delta_4)
        assert snapshot_calls == 2
        assert cache.head_seq == 4
        assert cache.is_revoked(jti="jti-gap-0003")


@pytest.mark.asyncio
async def test_sse_sync_worker_caep_events_and_events_snapshot() -> None:
    from app.revocation_cache import RevocationFilterCache
    from app.sse_sync import SSESyncWorker

    del_1 = str(uuid4())
    del_2 = str(uuid4())

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/events/snapshot"):
            return httpx.Response(
                200,
                json={
                    "head_seq": 1,
                    "revoked_delegation_ids": [del_1],
                    "revoked_jtis": ["jti-ev-snap-1"],
                    "server_time_ns": time.time_ns(),
                },
            )
        return httpx.Response(404)

    cache = RevocationFilterCache()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        worker = SSESyncWorker(
            cache=cache,
            http_client=client,
            sse_url="http://revocation-broker:8001/api/v1/events/stream",
            snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        )
        await worker.fetch_snapshot()
        assert cache.head_seq == 1
        assert cache.is_revoked(jti="jti-ev-snap-1", delegation_id=del_1)

        # Heartbeat
        await worker._handle_sse_data(json.dumps({"type": "HEARTBEAT", "server_time_ns": time.time_ns()}))
        assert cache.last_sync_ns > 0

        # CAEPStreamEvent seq=2
        caep_ev = {
            "event_id": str(uuid4()),
            "seq": 2,
            "event_type": "BRANCH_PRUNED",
            "root_delegation_id": str(uuid4()),
            "revoked_delegation_ids": [del_2],
            "revoked_jtis": ["jti-caep-2"],
            "t0_committed_ns": time.time_ns(),
            "t1_generated_ns": time.time_ns(),
            "reason": "prompt_injection",
        }
        await worker._handle_sse_data(json.dumps(caep_ev))
        assert cache.head_seq == 2
        assert cache.is_revoked(jti="jti-caep-2", delegation_id=del_2)

