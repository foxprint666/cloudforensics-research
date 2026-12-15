"""E1 Part A: 10 RFC 9449 DPoP Security Tests (D1-D10) for mcp-gateway."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
import pytest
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
from app.dpop import compute_ath, compute_jwk_thumbprint  # noqa: E402
from app.main import create_app as create_gateway_app  # noqa: E402
from app.schemas import EnforcementDecision, FilterFrameType, GatewayDeltaSync  # noqa: E402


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


def _mint_access_token(
    idp_key: Any,
    *,
    jti: str,
    cnf_jkt: str | None = None,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "jti": jti,
        "sub": "alice",
        "azp": "agent-c",
        "iss": "http://keycloak:8080/realms/arch03",
        "aud": "mcp-gateway",
        "iat": now,
        "exp": now + 900,
    }
    if cnf_jkt is not None:
        payload["cnf"] = {"jkt": cnf_jkt}
    return jwt.encode(payload, idp_key, algorithm="RS256", headers={"kid": "idp-kid-1"})


def _build_dpop_proof(
    priv: ec.EllipticCurvePrivateKey,
    jwk_dict: dict[str, Any],
    *,
    htm: str = "POST",
    htu: str = "http://testserver/mcp/tools/call",
    access_token: str | None = None,
    iat: int | None = None,
    jti: str | None = None,
    typ: str = "dpop+jwt",
) -> str:
    now = iat if iat is not None else int(time.time())
    payload: dict[str, Any] = {
        "jti": jti or str(uuid4()),
        "htm": htm,
        "htu": htu,
        "iat": now,
    }
    if access_token is not None:
        payload["ath"] = compute_ath(access_token)
    return jwt.encode(
        payload,
        priv,
        algorithm="ES256",
        headers={"typ": typ, "alg": "ES256", "jwk": jwk_dict},
    )


@pytest.fixture()
def dpop_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GATEWAY_SECRET", "test-gateway-secret")
    monkeypatch.setenv("MOCK_AUDIT_ADMIN_KEY", "test-audit-admin-key")
    idp_key, idp_jwks = _generate_rsa_idp_keypair()
    mock_app = create_mock_resource_app()
    mock_transport = httpx.ASGITransport(app=mock_app)

    cfg = GatewaySettings(
        app_env="test",
        log_level="INFO",
        enforcement_mode=parse_enforcement_mode("sse_local"),
        keycloak_jwks_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
        keycloak_introspect_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
        keycloak_client_id="mcp-gateway",
        keycloak_client_secret="mcp-gateway-local-secret",
        keycloak_issuers=("http://keycloak:8080/realms/arch03",),
        keycloak_audiences=("mcp-gateway", "agent-c"),
        broker_base_url="http://revocation-broker:8001",
        broker_sse_url="http://revocation-broker:8001/api/v1/events/stream",
        broker_snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        upstream_mcp_url="http://mock-mcp-server:8003",
        gateway_secret="test-gateway-secret",
        max_staleness_ms=5000,
        jwks_cache_ttl_sec=300,
        broker_check_in_introspect=True,
        require_dpop=True,
    )
    gw_app = create_gateway_app(cfg, enable_background_sse=False, http_transport=mock_transport)
    with TestClient(gw_app) as client:
        gw_app.state.jwks_client.set_jwks_for_testing(idp_jwks)
        gw_app.state.cache.apply_snapshot(
            GatewayDeltaSync(
                seq=1,
                frame_type=FilterFrameType.SNAPSHOT,
                published_at_ns=time.time_ns(),
                entries=[],
            )
        )
        yield client, idp_key


def _call(client: TestClient, headers: dict[str, str]) -> httpx.Response:
    return client.post(
        "/mcp/tools/call",
        json={
            "tool_name": "get_status",
            "arguments": {},
            "correlation_id": f"corr-{uuid4().hex[:8]}",
        },
        headers=headers,
    )


def test_d1_dpop_valid_proof_allows(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)
    proof = _build_dpop_proof(priv, jwk_dict, access_token=tok)
    resp = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": proof})
    assert resp.status_code == 200
    assert resp.json()["decision"] == EnforcementDecision.ALLOW.value


def test_d2_dpop_missing_proof_header(dpop_env) -> None:
    client, idp_key = dpop_env
    _, _, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)
    resp = _call(client, {"Authorization": f"DPoP {tok}"})
    assert resp.status_code == 401
    assert resp.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert resp.json()["error"] == "missing_dpop_proof"
    assert "DPoP" in resp.headers.get("WWW-Authenticate", "")


def test_d3_dpop_bearer_downgrade_with_cnf(dpop_env) -> None:
    client, idp_key = dpop_env
    _, _, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)
    resp = _call(client, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401
    assert resp.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert resp.json()["error"] == "dpop_downgrade_detected"


def test_d4_dpop_unconstrained_bearer_rejected(dpop_env) -> None:
    client, idp_key = dpop_env
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=None)
    resp = _call(client, {"Authorization": f"Bearer {tok}"})
    assert resp.status_code == 401
    assert resp.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert resp.json()["error"] == "unconstrained_bearer_rejected"


def test_d5_dpop_wrong_jwk_thumbprint(dpop_env) -> None:
    client, idp_key = dpop_env
    _, _, legit_jkt = _generate_ec_keypair()
    attacker_priv, attacker_jwk, _ = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=legit_jkt)
    proof = _build_dpop_proof(attacker_priv, attacker_jwk, access_token=tok)
    resp = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": proof})
    assert resp.status_code == 401
    assert resp.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert resp.json()["error"] == "dpop_jkt_mismatch"


def test_d6_dpop_alg_none_and_hs256_and_wrong_typ_rejected(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)

    # alg="none"
    hdr_none = _b64url_nopad(
        json.dumps({"typ": "dpop+jwt", "alg": "none", "jwk": jwk_dict}).encode()
    )
    pay = _b64url_nopad(
        json.dumps(
            {
                "jti": str(uuid4()),
                "htm": "POST",
                "htu": "http://testserver/mcp/tools/call",
                "iat": int(time.time()),
                "ath": compute_ath(tok),
            }
        ).encode()
    )
    resp_none = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": f"{hdr_none}.{pay}."})
    assert resp_none.status_code == 401
    assert resp_none.json()["error"] == "disallowed_dpop_alg"

    # alg="HS256"
    hs_proof = jwt.encode(
        {
            "jti": str(uuid4()),
            "htm": "POST",
            "htu": "http://testserver/mcp/tools/call",
            "iat": int(time.time()),
            "ath": compute_ath(tok),
        },
        "secret",
        algorithm="HS256",
        headers={"typ": "dpop+jwt", "alg": "HS256", "jwk": jwk_dict},
    )
    resp_hs = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": hs_proof})
    assert resp_hs.status_code == 401
    assert resp_hs.json()["error"] == "disallowed_dpop_alg"

    # wrong typ="JWT"
    bad_typ = _build_dpop_proof(priv, jwk_dict, access_token=tok, typ="JWT")
    resp_typ = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": bad_typ})
    assert resp_typ.status_code == 401
    assert resp_typ.json()["error"] == "invalid_dpop_typ"


def test_d7_dpop_private_key_in_jwk_rejected(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)
    leaked_jwk = dict(jwk_dict)
    leaked_jwk["d"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    proof = _build_dpop_proof(priv, leaked_jwk, access_token=tok)
    resp = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": proof})
    assert resp.status_code == 401
    assert resp.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert resp.json()["error"] == "invalid_dpop_jwk"


def test_d8_dpop_htm_and_htu_mismatch(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)

    bad_htm = _build_dpop_proof(priv, jwk_dict, htm="GET", access_token=tok)
    resp_htm = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": bad_htm})
    assert resp_htm.status_code == 401
    assert resp_htm.json()["error"] == "dpop_htm_mismatch"

    bad_htu = _build_dpop_proof(
        priv, jwk_dict, htu="http://testserver/other/endpoint", access_token=tok
    )
    resp_htu = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": bad_htu})
    assert resp_htu.status_code == 401
    assert resp_htu.json()["error"] == "dpop_htu_mismatch"


def test_d9_dpop_stale_iat_and_ath_mismatch(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)

    stale_proof = _build_dpop_proof(
        priv, jwk_dict, iat=int(time.time()) - 300, access_token=tok
    )
    resp_iat = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": stale_proof})
    assert resp_iat.status_code == 401
    assert resp_iat.json()["error"] == "dpop_iat_out_of_window"

    wrong_ath_proof = _build_dpop_proof(
        priv, jwk_dict, access_token="other-token-bound-to-same-key"
    )
    resp_ath = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": wrong_ath_proof})
    assert resp_ath.status_code == 401
    assert resp_ath.json()["error"] == "dpop_ath_mismatch"


def test_d10_dpop_proof_replay_rejected(dpop_env) -> None:
    client, idp_key = dpop_env
    priv, jwk_dict, jkt = _generate_ec_keypair()
    tok = _mint_access_token(idp_key, jti=f"jti-{uuid4().hex[:8]}", cnf_jkt=jkt)
    proof = _build_dpop_proof(priv, jwk_dict, access_token=tok, jti="fixed-replay-jti")

    r1 = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": proof})
    assert r1.status_code == 200
    assert r1.json()["decision"] == EnforcementDecision.ALLOW.value

    r2 = _call(client, {"Authorization": f"DPoP {tok}", "DPoP": proof})
    assert r2.status_code == 401
    assert r2.json()["decision"] == EnforcementDecision.DENY_DPOP.value
    assert r2.json()["error"] == "dpop_proof_replay"
