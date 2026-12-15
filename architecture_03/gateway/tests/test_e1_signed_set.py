"""E1 Part B: 10 JWS-Signed RFC 8417 SET Security Tests (S1-S10)."""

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
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

os.environ.setdefault("GATEWAY_SECRET", "test-gateway-secret")

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
BROKER_ROOT = GATEWAY_ROOT.parent / "revocation-broker"

# Clear any previously loaded `app` package (e.g. from test_e1_dpop) before loading revocation-broker
for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]

# Load revocation-broker SETKeyRing cleanly before gateway modules
if str(BROKER_ROOT) not in sys.path:
    sys.path.insert(0, str(BROKER_ROOT))
from app.models import CAEPStreamEvent, CAEPStreamEventType  # noqa: E402
from app.set_signer import CAEP_SESSION_REVOKED_URI, SETKeyRing  # noqa: E402

for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]
if str(BROKER_ROOT) in sys.path:
    sys.path.remove(str(BROKER_ROOT))
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))

from app.jwks_client import JWKSClient  # noqa: E402
from app.revocation_cache import RevocationFilterCache  # noqa: E402
from app.set_verifier import SETValidationError, SETVerifier  # noqa: E402
from app.sse_sync import SSESyncWorker  # noqa: E402


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sample_event(seq: int = 1, jti: str = "revoked-tok-1") -> CAEPStreamEvent:
    return CAEPStreamEvent(
        event_id=uuid4(),
        seq=seq,
        event_type=CAEPStreamEventType.BRANCH_PRUNED,
        root_delegation_id=uuid4(),
        revoked_delegation_ids=[uuid4()],
        revoked_jtis=[jti],
        t0_committed_ns=1_000_000,
        t1_generated_ns=1_100_000,
        reason="PROMPT_INJECTION",
    )


def _make_worker(keyring: SETKeyRing) -> tuple[SSESyncWorker, RevocationFilterCache, SETVerifier]:
    async def _jwks_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json=keyring.get_jwks())
        return httpx.Response(404)

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_jwks_handler))
    jwks_client = JWKSClient(
        "http://revocation-broker:8001/.well-known/jwks.json",
        http_client,
        cache_ttl_sec=300,
        min_refresh_interval_sec=0.0,
    )
    verifier = SETVerifier(
        jwks_client=jwks_client,
        allowed_issuers=("http://revocation-broker:8001",),
        expected_audience="mcp-gateway",
    )
    cache = RevocationFilterCache()
    cache.head_seq = 0
    cache.initialized = True
    worker = SSESyncWorker(
        cache=cache,
        http_client=http_client,
        sse_url="http://revocation-broker:8001/api/v1/events/stream",
        snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        set_verifier=verifier,
        require_signed_set=True,
    )
    return worker, cache, verifier


@pytest.mark.asyncio
async def test_s1_set_valid_signed_event_applied() -> None:
    kr = SETKeyRing()
    worker, cache, _ = _make_worker(kr)
    ev = _sample_event(seq=1, jti="tok-s1")
    signed_set = kr.sign_revocation_set(ev)

    await worker._handle_sse_data(signed_set)
    assert cache.head_seq == 1
    assert "tok-s1" in cache.revoked_jtis


@pytest.mark.asyncio
async def test_s2_set_unsigned_frames_and_keepalive_rejected() -> None:
    kr = SETKeyRing()
    worker, cache, _ = _make_worker(kr)
    cache.last_sync_ns = 12345

    # Unsigned CAEPStreamEvent JSON
    ev = _sample_event(seq=1, jti="tok-unsigned")
    await worker._handle_sse_data(ev.model_dump_json())
    assert cache.head_seq == 0
    assert "tok-unsigned" not in cache.revoked_jtis

    # Unsigned HEARTBEAT JSON (must not advance last_sync_ns or trigger snapshot)
    hb = json.dumps({"type": "HEARTBEAT", "head_seq": 999, "server_time_ns": time.time_ns()})
    await worker._handle_sse_data(hb)
    assert cache.last_sync_ns == 12345
    assert cache.head_seq == 0

    # Signed heartbeat IS accepted and updates last_sync_ns
    signed_hb = kr.sign_heartbeat_set(head_seq=0, server_time_ns=time.time_ns())
    await worker._handle_sse_data(signed_hb)
    assert cache.last_sync_ns > 12345


@pytest.mark.asyncio
async def test_s3_set_alg_none_and_hs256_rejected() -> None:
    kr = SETKeyRing()
    worker, cache, verifier = _make_worker(kr)
    kid = kr.active_kid
    now = int(time.time())
    payload = {
        "iss": "http://revocation-broker:8001",
        "aud": "mcp-gateway",
        "iat": now,
        "exp": now + 300,
        "jti": str(uuid4()),
        "events": {CAEP_SESSION_REVOKED_URI: {"seq": 1, "revoked_jtis": ["evil"]}},
    }

    # alg=none
    hdr_none = _b64url_nopad(json.dumps({"typ": "secevent+jwt", "alg": "none", "kid": kid}).encode())
    pay_b64 = _b64url_nopad(json.dumps(payload).encode())
    with pytest.raises(SETValidationError, match="disallowed_set_alg"):
        await verifier.verify_set(f"{hdr_none}.{pay_b64}.")

    # alg=HS256
    hs_set = jwt.encode(
        payload, "secret", algorithm="HS256", headers={"typ": "secevent+jwt", "alg": "HS256", "kid": kid}
    )
    with pytest.raises(SETValidationError, match="disallowed_set_alg"):
        await verifier.verify_set(hs_set)

    await worker._handle_sse_data(hs_set)
    assert "evil" not in cache.revoked_jtis


@pytest.mark.asyncio
async def test_s4_set_invalid_typ_rejected() -> None:
    kr = SETKeyRing()
    _, _, verifier = _make_worker(kr)
    now = int(time.time())
    bad_typ = jwt.encode(
        {
            "iss": "http://revocation-broker:8001",
            "aud": "mcp-gateway",
            "iat": now,
            "jti": str(uuid4()),
            "events": {CAEP_SESSION_REVOKED_URI: {"seq": 1, "revoked_jtis": ["evil"]}},
        },
        kr._active.private_key,
        algorithm="ES256",
        headers={"typ": "JWT", "alg": "ES256", "kid": kr.active_kid},
    )
    with pytest.raises(SETValidationError, match="invalid_set_typ"):
        await verifier.verify_set(bad_typ)


@pytest.mark.asyncio
async def test_s5_set_tampered_payload_signature_rejected() -> None:
    kr = SETKeyRing()
    worker, cache, verifier = _make_worker(kr)
    signed = kr.sign_revocation_set(_sample_event(seq=1, jti="tok-s5"))
    hdr, pay, sig = signed.split(".")
    tampered_pay = ("A" if pay[0] != "A" else "B") + pay[1:]
    tampered = f"{hdr}.{tampered_pay}.{sig}"

    with pytest.raises(SETValidationError):
        await verifier.verify_set(tampered)
    await worker._handle_sse_data(tampered)
    assert cache.head_seq == 0


@pytest.mark.asyncio
async def test_s6_set_wrong_issuer_rejected() -> None:
    kr = SETKeyRing(issuer="https://evil-broker.example")
    _, _, verifier = _make_worker(kr)
    signed = kr.sign_revocation_set(_sample_event(seq=1))
    with pytest.raises(SETValidationError, match="invalid_set_issuer"):
        await verifier.verify_set(signed)


@pytest.mark.asyncio
async def test_s7_set_wrong_audience_rejected() -> None:
    kr = SETKeyRing(audience="wrong-service")
    _, _, verifier = _make_worker(kr)
    signed = kr.sign_revocation_set(_sample_event(seq=1))
    with pytest.raises(SETValidationError, match="invalid_set_audience"):
        await verifier.verify_set(signed)


@pytest.mark.asyncio
async def test_s8_set_stale_iat_or_expired_rejected() -> None:
    kr = SETKeyRing(ttl_sec=10)
    _, _, verifier = _make_worker(kr)
    stale = kr.sign_revocation_set(_sample_event(seq=1), iat=int(time.time()) - 600)
    with pytest.raises(SETValidationError, match="set_expired|set_iat_out_of_window"):
        await verifier.verify_set(stale)


@pytest.mark.asyncio
async def test_s9_set_jti_replay_rejected() -> None:
    kr = SETKeyRing()
    worker, cache, verifier = _make_worker(kr)
    ev = _sample_event(seq=1, jti="tok-s9")
    signed = kr.sign_revocation_set(ev)

    verified = await verifier.verify_set(signed)
    assert verified.seq == 1

    with pytest.raises(SETValidationError, match="set_jti_replay"):
        await verifier.verify_set(signed)

    # Also verify worker doesn't crash on replay
    await worker._handle_sse_data(signed)
    assert cache.head_seq == 0


@pytest.mark.asyncio
async def test_s10_set_key_rotation_and_unknown_kid() -> None:
    kr = SETKeyRing(kid="kid-v1")
    worker, cache, verifier = _make_worker(kr)

    # Sign event with v1 before rotation
    set_v1 = kr.sign_revocation_set(_sample_event(seq=1, jti="tok-v1"))
    # Rotate to v2
    new_kid = kr.rotate_key(new_kid="kid-v2")
    assert new_kid == "kid-v2"
    set_v2 = kr.sign_revocation_set(_sample_event(seq=2, jti="tok-v2"))

    # Both v1 (retained) and v2 (active) must verify via JWKS refresh
    await worker._handle_sse_data(set_v1)
    await worker._handle_sse_data(set_v2)
    assert cache.head_seq == 2
    assert "tok-v1" in cache.revoked_jtis
    assert "tok-v2" in cache.revoked_jtis

    # Unknown kid signed by rogue key must be rejected
    rogue_priv = ec.generate_private_key(ec.SECP256R1())
    rogue_set = jwt.encode(
        {
            "iss": "http://revocation-broker:8001",
            "aud": "mcp-gateway",
            "iat": int(time.time()),
            "jti": str(uuid4()),
            "events": {CAEP_SESSION_REVOKED_URI: {"seq": 3, "revoked_jtis": ["rogue"]}},
        },
        rogue_priv,
        algorithm="ES256",
        headers={"typ": "secevent+jwt", "alg": "ES256", "kid": "unknown-kid-999"},
    )
    with pytest.raises(SETValidationError, match="unknown_signing_kid"):
        await verifier.verify_set(rogue_set)
