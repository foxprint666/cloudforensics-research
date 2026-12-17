"""Unit tests for Redis-backed distributed DPoPReplayCache (B3)."""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

os.environ.setdefault("GATEWAY_SECRET", "test-gateway-secret")
os.environ.setdefault("MOCK_AUDIT_ADMIN_KEY", "test-audit-admin-key")

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
MOCK_RESOURCE_ROOT = GATEWAY_ROOT.parent / "mock-resource"

for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]

if str(MOCK_RESOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(MOCK_RESOURCE_ROOT))
from app.main import create_app as create_mock_resource_app  # noqa: E402

for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]
if str(MOCK_RESOURCE_ROOT) in sys.path:
    sys.path.remove(str(MOCK_RESOURCE_ROOT))
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from app.config import GatewaySettings, parse_enforcement_mode  # noqa: E402
from app.dpop import RedisDPoPReplayCache, compute_ath, compute_jwk_thumbprint  # noqa: E402
from app.main import create_app as create_gateway_app  # noqa: E402
from app.schemas import EnforcementDecision, FilterFrameType, GatewayDeltaSync  # noqa: E402


class FakeAsyncRedis:
    """In-memory async Redis stub supporting atomic SET EX NX and PING + outage simulation."""

    def __init__(self) -> None:
        self.store: dict[str, tuple[str, float]] = {}
        self.down: bool = False
        self.set_calls: list[tuple[str, str, int | None, bool]] = []

    async def set(
        self,
        key: str,
        value: str,
        *,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool | None:
        self.set_calls.append((key, value, ex, nx))
        if self.down:
            raise ConnectionError("Simulated Redis outage")
        now = time.time()
        expired = [k for k, (_, exp) in self.store.items() if exp <= now]
        for k in expired:
            del self.store[k]
        if nx and key in self.store:
            return None
        ttl = ex if ex is not None else 60
        self.store[key] = (value, now + ttl)
        return True

    async def ping(self) -> bool:
        if self.down:
            raise ConnectionError("Simulated Redis outage")
        return True

    async def aclose(self) -> None:
        return None


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_ec_keypair() -> tuple[ec.EllipticCurvePrivateKey, dict[str, str], str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    jwk_dict = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url_nopad(nums.x.to_bytes(32, "big")),
        "y": _b64url_nopad(nums.y.to_bytes(32, "big")),
    }
    return priv, jwk_dict, compute_jwk_thumbprint(jwk_dict)


def _generate_rsa_idp_keypair() -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = "idp-kid-1"
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, {"keys": [public_jwk]}


def _mint_access_token(idp_key: Any, *, jti: str, cnf_jkt: str) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "jti": jti,
        "sub": "alice",
        "azp": "agent-c",
        "iss": "http://keycloak:8080/realms/arch03",
        "aud": "mcp-gateway",
        "iat": now,
        "exp": now + 900,
        "cnf": {"jkt": cnf_jkt},
    }
    return jwt.encode(payload, idp_key, algorithm="RS256", headers={"kid": "idp-kid-1"})


def _build_dpop_proof(
    priv: ec.EllipticCurvePrivateKey,
    jwk_dict: dict[str, Any],
    *,
    access_token: str,
    jti: str,
    htu: str = "http://lb.local/mcp/tools/call",
) -> str:
    payload: dict[str, Any] = {
        "jti": jti,
        "htm": "POST",
        "htu": htu,
        "iat": int(time.time()),
        "ath": compute_ath(access_token),
    }
    return jwt.encode(
        payload,
        priv,
        algorithm="ES256",
        headers={"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_dict},
    )


def _make_settings() -> GatewaySettings:
    return GatewaySettings(
        app_env="test",
        log_level="INFO",
        enforcement_mode=parse_enforcement_mode("broker_sse"),
        keycloak_jwks_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
        keycloak_introspect_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
        keycloak_client_id="mcp-gateway",
        keycloak_client_secret="mcp-gateway-local-secret",
        keycloak_issuers=("http://keycloak:8080/realms/arch03",),
        keycloak_audiences=("mcp-gateway",),
        broker_base_url="http://revocation-broker:8001",
        broker_sse_url="http://revocation-broker:8001/api/v1/events/stream",
        broker_snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        upstream_mcp_url="http://mock-mcp-server:8003",
        gateway_secret="test-gateway-secret",
        max_staleness_ms=5000,
        jwks_cache_ttl_sec=300,
        broker_check_in_introspect=True,
        require_dpop=True,
        dpop_expected_htu="http://lb.local/mcp/tools/call",
        redis_url="redis://redis:6379/0",
        redis_timeout_sec=0.5,
    )


def _sync_empty(gw_app: Any) -> None:
    gw_app.state.cache.apply_snapshot(
        GatewayDeltaSync(
            frame_type=FilterFrameType.SNAPSHOT,
            seq=1,
            published_at_ns=time.time_ns(),
        )
    )


def _make_gateway_pair(
    fake_redis: FakeAsyncRedis,
    upstream_calls: list[str],
) -> tuple[Any, Any]:
    _, jwks = _generate_rsa_idp_keypair()
    idp_key, jwks = _generate_rsa_idp_keypair()
    mock_resource = create_mock_resource_app()
    upstream_transport = httpx.ASGITransport(app=mock_resource)

    async def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).startswith("http://keycloak:8080/"):
            return httpx.Response(200, json=jwks)
        upstream_calls.append(str(request.url))
        return await upstream_transport.handle_async_request(request)

    gw1 = create_gateway_app(
        _make_settings(),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
        dpop_replay_cache=RedisDPoPReplayCache("redis://redis:6379/0", client=fake_redis),
    )
    gw2 = create_gateway_app(
        _make_settings(),
        enable_background_sse=False,
        http_transport=httpx.MockTransport(handler),
        dpop_replay_cache=RedisDPoPReplayCache("redis://redis:6379/0", client=fake_redis),
    )
    return (gw1, gw2, idp_key)  # type: ignore[return-value]


def test_cross_instance_dpop_replay_rejected_via_redis() -> None:
    fake_redis = FakeAsyncRedis()
    upstream_calls: list[str] = []
    gw1, gw2, idp_key = _make_gateway_pair(fake_redis, upstream_calls)  # type: ignore[misc]
    priv, jwk_dict, jkt = _generate_ec_keypair()
    token = _mint_access_token(idp_key, jti="jti-b3-cross-1", cnf_jkt=jkt)
    replayed_proof = _build_dpop_proof(priv, jwk_dict, access_token=token, jti="dpop-jti-shared-1")
    fresh_proof = _build_dpop_proof(priv, jwk_dict, access_token=token, jti="dpop-jti-fresh-2")

    with TestClient(gw1) as c1, TestClient(gw2) as c2:
        _sync_empty(gw1)
        _sync_empty(gw2)

        r1 = c1.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {"record_id": "rec-1"}, "correlation_id": "c1"},
            headers={"Authorization": f"DPoP {token}", "DPoP": replayed_proof},
        )
        assert r1.status_code == 200
        assert len(upstream_calls) == 1
        assert len(fake_redis.set_calls) == 1
        assert fake_redis.set_calls[0][0].startswith("dpop:jti:")
        assert fake_redis.set_calls[0][3] is True

        # Exact same DPoP proof replayed against Gateway 2 must be rejected (401)
        r2 = c2.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {"record_id": "rec-1"}, "correlation_id": "c2"},
            headers={"Authorization": f"DPoP {token}", "DPoP": replayed_proof},
        )
        assert r2.status_code == 401
        assert r2.json()["decision"] == EnforcementDecision.DENY_DPOP.value
        assert r2.json()["error"] == "dpop_proof_replay"
        assert len(upstream_calls) == 1  # No upstream call on replay

        # Fresh DPoP proof against Gateway 2 succeeds
        r3 = c2.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {"record_id": "rec-1"}, "correlation_id": "c3"},
            headers={"Authorization": f"DPoP {token}", "DPoP": fresh_proof},
        )
        assert r3.status_code == 200
        assert len(upstream_calls) == 2


def test_redis_outage_fails_closed_503_with_zero_upstream_calls() -> None:
    fake_redis = FakeAsyncRedis()
    upstream_calls: list[str] = []
    gw1, _, idp_key = _make_gateway_pair(fake_redis, upstream_calls)  # type: ignore[misc]
    priv, jwk_dict, jkt = _generate_ec_keypair()
    token = _mint_access_token(idp_key, jti="jti-b3-outage-1", cnf_jkt=jkt)

    with TestClient(gw1) as c1:
        _sync_empty(gw1)

        # Simulate Redis outage
        fake_redis.down = True

        ready_down = c1.get("/health/ready")
        assert ready_down.status_code == 503
        assert ready_down.json()["reason"] == "DPOP_REPLAY_STORE_UNAVAILABLE"

        proof_during_outage = _build_dpop_proof(priv, jwk_dict, access_token=token, jti=str(uuid4()))
        resp = c1.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {"record_id": "rec-1"}, "correlation_id": "outage-1"},
            headers={"Authorization": f"DPoP {token}", "DPoP": proof_during_outage},
        )
        assert resp.status_code == 503
        body = resp.json()
        assert body["decision"] == EnforcementDecision.FAIL_CLOSED_503.value
        assert body["error"] == "DPOP_REPLAY_STORE_UNAVAILABLE"
        assert len(upstream_calls) == 0

        # Restore Redis -> gateway recovers
        fake_redis.down = False
        ready_up = c1.get("/health/ready")
        assert ready_up.status_code == 200

        proof_after = _build_dpop_proof(priv, jwk_dict, access_token=token, jti=str(uuid4()))
        resp_ok = c1.post(
            "/mcp/tools/call",
            json={"tool_name": "read_mock_record", "arguments": {"record_id": "rec-1"}, "correlation_id": "recover-1"},
            headers={"Authorization": f"DPoP {token}", "DPoP": proof_after},
        )
        assert resp_ok.status_code == 200
        assert len(upstream_calls) == 1


def test_gateway_settings_reads_redis_env(monkeypatch: Any) -> None:
    monkeypatch.setenv("GATEWAY_SECRET", "env-gw-secret")
    monkeypatch.setenv("REDIS_URL", "redis://arch03-redis:6379/0")
    monkeypatch.setenv("REDIS_TIMEOUT_SEC", "0.75")
    settings = GatewaySettings.from_env()
    assert settings.redis_url == "redis://arch03-redis:6379/0"
    assert settings.redis_timeout_sec == 0.75
