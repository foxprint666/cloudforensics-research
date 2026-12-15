"""
E1 Part C: Combined DPoP + Signed SET + Branch Revocation Integration Tests.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

os.environ.setdefault("GATEWAY_SECRET", "test-gateway-secret")
os.environ.setdefault("MOCK_AUDIT_ADMIN_KEY", "test-audit-admin-key")
os.environ.setdefault("BROKER_ADMIN_KEY", "test-broker-admin-key")

REPO_ROOT = Path(__file__).resolve().parents[3]
ARCH03_ROOT = REPO_ROOT / "architecture_03"
GATEWAY_ROOT = ARCH03_ROOT / "gateway"
BROKER_ROOT = ARCH03_ROOT / "revocation-broker"
MOCK_RESOURCE_ROOT = ARCH03_ROOT / "mock-resource"
SIM_ROOT = ARCH03_ROOT / "agent-simulator"


def _load_pkg_symbol(pkg_root: Path, module_path: str, symbol: str) -> Any:
    for mod_name in list(sys.modules):
        if mod_name == "app" or mod_name.startswith("app."):
            del sys.modules[mod_name]
    sys.path.insert(0, str(pkg_root))
    try:
        mod = __import__(module_path, fromlist=[symbol])
        return getattr(mod, symbol)
    finally:
        if str(pkg_root) in sys.path:
            sys.path.remove(str(pkg_root))


DPoPKeyPair = _load_pkg_symbol(SIM_ROOT, "app.dpop", "DPoPKeyPair")
create_mock_app = _load_pkg_symbol(MOCK_RESOURCE_ROOT, "app.main", "create_app")

CAEPStreamEvent = _load_pkg_symbol(BROKER_ROOT, "app.models", "CAEPStreamEvent")
CAEPStreamEventType = _load_pkg_symbol(BROKER_ROOT, "app.models", "CAEPStreamEventType")
EventsSnapshotResponse = _load_pkg_symbol(BROKER_ROOT, "app.models", "EventsSnapshotResponse")
RevokeBranchResponse = _load_pkg_symbol(BROKER_ROOT, "app.models", "RevokeBranchResponse")
BrokerSettings = _load_pkg_symbol(BROKER_ROOT, "app.config", "Settings")
SETKeyRing = _load_pkg_symbol(BROKER_ROOT, "app.set_signer", "SETKeyRing")
create_broker_app = _load_pkg_symbol(BROKER_ROOT, "app.main", "create_app")

GatewaySettings = _load_pkg_symbol(GATEWAY_ROOT, "app.config", "GatewaySettings")
parse_enforcement_mode = _load_pkg_symbol(GATEWAY_ROOT, "app.config", "parse_enforcement_mode")
EnforcementDecision = _load_pkg_symbol(GATEWAY_ROOT, "app.schemas", "EnforcementDecision")
create_gateway_app = _load_pkg_symbol(GATEWAY_ROOT, "app.main", "create_app")


class _InMemoryBrokerRepo:
    """Minimal BrokerRepository for in-process combined E1 tests."""

    def __init__(self) -> None:
        self.seq = 0
        self.events: list[Any] = []
        self.revoked_jtis: set[str] = set()
        self.revoked_dels: set[UUID] = set()

    async def check_ready(self) -> bool:
        return True

    async def revoke_branch(self, req: Any) -> tuple[Any, Any]:
        self.seq += 1
        t0 = time.time_ns()
        target_del = req.target_delegation_id or uuid4()
        target_jti = req.target_jti or f"jti-{uuid4().hex[:8]}"
        self.revoked_dels.add(target_del)
        self.revoked_jtis.add(target_jti)
        ev_id = uuid4()
        t1 = time.time_ns()
        ev = CAEPStreamEvent(
            event_id=ev_id,
            seq=self.seq,
            event_type=CAEPStreamEventType.BRANCH_PRUNED,
            root_delegation_id=target_del,
            revoked_delegation_ids=[target_del],
            revoked_jtis=[target_jti],
            t0_committed_ns=t0,
            t1_generated_ns=t1,
            reason=str(req.reason),
        )
        self.events.append(ev)
        resp = RevokeBranchResponse(
            event_id=ev_id,
            seq=self.seq,
            root_delegation_id=target_del,
            target_delegation_id=target_del,
            revoked_delegation_ids=[target_del],
            revoked_jtis=[target_jti],
            preserved_sibling_count=1,
            t0_committed_ns=t0,
            t1_generated_ns=t1,
        )
        return resp, ev

    async def get_events_since(self, last_seq: int) -> list[Any]:
        return [e for e in self.events if e.seq > last_seq]

    async def get_snapshot(self) -> Any:
        return EventsSnapshotResponse(
            head_seq=self.seq,
            revoked_delegation_ids=list(self.revoked_dels),
            revoked_jtis=list(self.revoked_jtis),
            server_time_ns=time.time_ns(),
        )


def _generate_idp_rsa() -> tuple[Any, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk.update({"kid": "idp-1", "use": "sig", "alg": "RS256"})
    return priv, {"keys": [pub_jwk]}


def _mint_dpop_token(idp_priv: Any, jti: str, cnf_jkt: str, azp: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "jti": jti,
            "sub": "alice",
            "azp": azp,
            "iss": "http://keycloak:8080/realms/arch03",
            "aud": "mcp-gateway",
            "iat": now,
            "exp": now + 900,
            "cnf": {"jkt": cnf_jkt},
        },
        idp_priv,
        algorithm="RS256",
        headers={"kid": "idp-1"},
    )


class _RoutedTransport(httpx.AsyncBaseTransport):
    def __init__(self, routes: dict[str, httpx.ASGITransport]) -> None:
        self._routes = routes

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        transport = self._routes.get(host)
        if transport is None:
            raise RuntimeError(f"Unrouted host in test: {host}")
        return await transport.handle_async_request(request)


@pytest.mark.asyncio
async def test_c1_and_c2_combined_dpop_signed_set_and_transplantation() -> None:
    idp_priv, idp_jwks = _generate_idp_rsa()
    repo = _InMemoryBrokerRepo()
    keyring = SETKeyRing(issuer="http://revocation-broker:8001", audience="mcp-gateway")
    broker_cfg = BrokerSettings(
        app_env="test",
        log_level="INFO",
        postgres_host="localhost",
        postgres_port=5432,
        postgres_db="test",
        postgres_user="test",
        postgres_password="test",
        database_url=None,
        sse_heartbeat_sec=2.0,
        schema_sql_path=BROKER_ROOT / "app" / "config.py",
        broker_admin_key="test-broker-admin-key",
        require_signed_set=True,
    )
    broker_app = create_broker_app(repository=repo, settings=broker_cfg, keyring=keyring)
    mock_app = create_mock_app()

    routed = _RoutedTransport(
        {
            "revocation-broker": httpx.ASGITransport(app=broker_app),
            "mock-mcp-server": httpx.ASGITransport(app=mock_app),
        }
    )

    gw_cfg = GatewaySettings(
        app_env="test",
        log_level="INFO",
        enforcement_mode=parse_enforcement_mode("sse_local"),
        keycloak_jwks_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
        keycloak_introspect_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
        keycloak_client_id="mcp-gateway",
        keycloak_client_secret="secret",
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
        require_signed_set=True,
        broker_jwks_url="http://revocation-broker:8001/.well-known/jwks.json",
        set_allowed_issuers=("http://revocation-broker:8001",),
        set_expected_audience="mcp-gateway",
    )
    gw_app = create_gateway_app(gw_cfg, enable_background_sse=False, http_transport=routed)

    async with broker_app.router.lifespan_context(broker_app), gw_app.router.lifespan_context(gw_app):
        gw_app.state.jwks_client.set_jwks_for_testing(idp_jwks)
        await gw_app.state.sse_worker.fetch_snapshot()

        key_c = DPoPKeyPair()
        key_d = DPoPKeyPair()
        attacker_key = DPoPKeyPair()

        jti_c = f"jti-c-{uuid4().hex[:8]}"
        jti_d = f"jti-d-{uuid4().hex[:8]}"
        del_c = uuid4()
        tok_c = _mint_dpop_token(idp_priv, jti_c, key_c.jkt, "agent-c")
        tok_d = _mint_dpop_token(idp_priv, jti_d, key_d.jkt, "agent-d")

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://mcp-gateway:8002"
        ) as gw_client:
            # 1. Both agent-c and agent-d succeed with DPoP
            for tok, kp in ((tok_c, key_c), (tok_d, key_d)):
                proof = kp.build_proof(
                    htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok
                )
                r = await gw_client.post(
                    "/mcp/tools/call",
                    json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c1"},
                    headers={"Authorization": f"DPoP {tok}", "DPoP": proof},
                )
                assert r.status_code == 200
                assert r.json()["decision"] == EnforcementDecision.ALLOW.value

            # 2. Stolen-token transplantation pre-revocation blocked (Bearer downgrade & wrong key)
            r_downgrade = await gw_client.post(
                "/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c2a"},
                headers={"Authorization": f"Bearer {tok_c}"},
            )
            assert r_downgrade.status_code == 401
            assert r_downgrade.json()["error"] == "dpop_downgrade_detected"

            bad_proof = attacker_key.build_proof(
                htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok_c
            )
            r_transplant = await gw_client.post(
                "/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c2b"},
                headers={"Authorization": f"DPoP {tok_c}", "DPoP": bad_proof},
            )
            assert r_transplant.status_code == 401
            assert r_transplant.json()["error"] == "dpop_jkt_mismatch"

            # 3. Revoke agent-c via broker -> sign as SET -> gateway verifies & updates cache
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=broker_app), base_url="http://revocation-broker:8001"
            ) as broker_client:
                rev_resp = await broker_client.post(
                    "/api/v1/revocations/branch",
                    json={
                        "target_delegation_id": str(del_c),
                        "target_jti": jti_c,
                        "reason": "prompt_injection",
                        "initiated_by": "soc-analyst",
                        "correlation_id": "c1-rev",
                    },
                    headers={"X-Broker-Admin-Key": "test-broker-admin-key"},
                )
                assert rev_resp.status_code == 200

            # Deliver signed SET from broker to gateway SSESyncWorker
            signed_set = keyring.sign_revocation_set(repo.events[-1])
            await gw_app.state.sse_worker._handle_sse_data(signed_set)

            # 4. agent-c now denied (DENY_REVOKED) even with valid DPoP proof; agent-d still ALLOW
            proof_c_after = key_c.build_proof(
                htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok_c
            )
            r_c_after = await gw_client.post(
                "/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c1-after"},
                headers={"Authorization": f"DPoP {tok_c}", "DPoP": proof_c_after},
            )
            assert r_c_after.status_code == 401
            assert r_c_after.json()["decision"] == EnforcementDecision.DENY_REVOKED.value

            proof_d_after = key_d.build_proof(
                htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok_d
            )
            r_d_after = await gw_client.post(
                "/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": "c1-sib"},
                headers={"Authorization": f"DPoP {tok_d}", "DPoP": proof_d_after},
            )
            assert r_d_after.status_code == 200
            assert r_d_after.json()["decision"] == EnforcementDecision.ALLOW.value
