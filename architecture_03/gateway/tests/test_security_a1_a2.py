"""Unit tests for Stage 10.1 A1 (authenticated subscriber + signed snapshots) and A2 (SSE gap recovery)."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

os.environ.setdefault("GATEWAY_SECRET", "test-gateway-secret")

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
BROKER_ROOT = GATEWAY_ROOT.parent / "revocation-broker"

for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]

if str(BROKER_ROOT) not in sys.path:
    sys.path.insert(0, str(BROKER_ROOT))
from app.models import EventsSnapshotResponse  # noqa: E402
from app.set_signer import SNAPSHOT_EVENT_KEY, SETKeyRing  # noqa: E402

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


def _make_signed_worker(
    keyring: SETKeyRing,
    handler,
    *,
    subscriber_key: str = "sub-key-123",
    allowed_issuers: tuple[str, ...] = ("http://revocation-broker:8001",),
    expected_audience: str = "mcp-gateway",
) -> tuple[SSESyncWorker, RevocationFilterCache, list[httpx.Request]]:
    seen_requests: list[httpx.Request] = []

    async def _wrapped_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json=keyring.get_jwks())
        return await handler(request)

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_wrapped_handler))
    jwks_client = JWKSClient(
        "http://revocation-broker:8001/.well-known/jwks.json",
        http_client,
        cache_ttl_sec=300,
        min_refresh_interval_sec=0.0,
    )
    verifier = SETVerifier(
        jwks_client=jwks_client,
        allowed_issuers=allowed_issuers,
        expected_audience=expected_audience,
    )
    cache = RevocationFilterCache()
    worker = SSESyncWorker(
        cache=cache,
        http_client=http_client,
        sse_url="http://revocation-broker:8001/api/v1/events/stream",
        snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        set_verifier=verifier,
        require_signed_set=True,
        broker_subscriber_key=subscriber_key,
    )
    return worker, cache, seen_requests


@pytest.mark.asyncio
async def test_a1_gateway_sends_subscriber_key_and_verifies_signed_snapshot() -> None:
    kr = SETKeyRing()
    snap = EventsSnapshotResponse(
        head_seq=7,
        revoked_delegation_ids=[uuid4()],
        revoked_jtis=["jti-snap-7"],
        server_time_ns=time.time_ns(),
    )
    signed_snap = kr.sign_snapshot_set(snap)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/events/snapshot":
            assert request.headers.get("X-Broker-Subscriber-Key") == "sub-key-123"
            return httpx.Response(
                200,
                content=signed_snap,
                headers={"Content-Type": "application/secevent+jwt"},
            )
        return httpx.Response(404)

    worker, cache, seen = _make_signed_worker(kr, handler)
    await worker.fetch_snapshot()

    assert cache.head_seq == 7
    assert "jti-snap-7" in cache.revoked_jtis
    assert worker._last_event_id == "7"
    assert any(r.url.path == "/api/v1/events/snapshot" for r in seen)


@pytest.mark.asyncio
async def test_a1_gateway_rejects_unsigned_and_invalid_signed_snapshots() -> None:
    kr = SETKeyRing()
    other_priv = ec.generate_private_key(ec.SECP256R1())
    now = int(time.time())

    # 1. Unsigned JSON snapshot rejected when require_signed_set=True
    async def unsigned_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "head_seq": 1,
                "revoked_delegation_ids": [],
                "revoked_jtis": ["evil"],
                "server_time_ns": time.time_ns(),
            },
        )

    worker, cache, _ = _make_signed_worker(kr, unsigned_handler)
    with pytest.raises(SETValidationError, match="unsigned_snapshot_rejected"):
        await worker.fetch_snapshot()
    assert not cache.initialized

    # 2. Invalid signature rejected
    bad_sig = jwt.encode(
        {
            "iss": "http://revocation-broker:8001",
            "aud": "mcp-gateway",
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid4()),
            "events": {
                SNAPSHOT_EVENT_KEY: {
                    "head_seq": 2,
                    "revoked_delegation_ids": [],
                    "revoked_jtis": ["evil"],
                }
            },
        },
        other_priv,
        algorithm="ES256",
        headers={"typ": "secevent+jwt", "alg": "ES256", "kid": kr.active_kid},
    )

    async def bad_sig_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=bad_sig, headers={"Content-Type": "application/secevent+jwt"}
        )

    w_sig, _, _ = _make_signed_worker(kr, bad_sig_handler)
    with pytest.raises(SETValidationError, match="invalid_set_signature"):
        await w_sig.fetch_snapshot()

    # 3. Expired snapshot SET rejected
    expired_set = jwt.encode(
        {
            "iss": "http://revocation-broker:8001",
            "aud": "mcp-gateway",
            "iat": now - 600,
            "exp": now - 10,
            "jti": str(uuid4()),
            "events": {
                SNAPSHOT_EVENT_KEY: {
                    "head_seq": 3,
                    "revoked_delegation_ids": [],
                    "revoked_jtis": [],
                }
            },
        },
        kr._active.private_key,
        algorithm="ES256",
        headers={"typ": "secevent+jwt", "alg": "ES256", "kid": kr.active_kid},
    )

    async def expired_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=expired_set, headers={"Content-Type": "application/secevent+jwt"}
        )

    w_exp, _, _ = _make_signed_worker(kr, expired_handler)
    with pytest.raises(SETValidationError, match="set_expired"):
        await w_exp.fetch_snapshot()

    # 4. Wrong issuer rejected
    wrong_iss_set = jwt.encode(
        {
            "iss": "http://evil-broker:9999",
            "aud": "mcp-gateway",
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid4()),
            "events": {
                SNAPSHOT_EVENT_KEY: {
                    "head_seq": 4,
                    "revoked_delegation_ids": [],
                    "revoked_jtis": [],
                }
            },
        },
        kr._active.private_key,
        algorithm="ES256",
        headers={"typ": "secevent+jwt", "alg": "ES256", "kid": kr.active_kid},
    )

    async def wrong_iss_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=wrong_iss_set, headers={"Content-Type": "application/secevent+jwt"}
        )

    w_iss, _, _ = _make_signed_worker(kr, wrong_iss_handler)
    with pytest.raises(SETValidationError, match="invalid_set_issuer"):
        await w_iss.fetch_snapshot()

    # 5. Wrong audience rejected
    wrong_aud_set = jwt.encode(
        {
            "iss": "http://revocation-broker:8001",
            "aud": "other-service",
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid4()),
            "events": {
                SNAPSHOT_EVENT_KEY: {
                    "head_seq": 5,
                    "revoked_delegation_ids": [],
                    "revoked_jtis": [],
                }
            },
        },
        kr._active.private_key,
        algorithm="ES256",
        headers={"typ": "secevent+jwt", "alg": "ES256", "kid": kr.active_kid},
    )

    async def wrong_aud_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=wrong_aud_set, headers={"Content-Type": "application/secevent+jwt"}
        )

    w_aud, _, _ = _make_signed_worker(kr, wrong_aud_handler)
    with pytest.raises(SETValidationError, match="invalid_set_audience"):
        await w_aud.fetch_snapshot()


@pytest.mark.asyncio
async def test_a2_sse_gap_recovery_never_rolls_back_last_event_id_and_handles_dups_ooo() -> None:
    snapshot_calls = 0
    stream_calls = 0
    seen_last_event_ids: list[str | None] = []
    seen_sub_keys: list[str | None] = []

    def _caep_frame(seq: int, jti: str, event_id_header: int | None = None) -> str:
        eid = seq if event_id_header is None else event_id_header
        body = json.dumps(
            {
                "event_id": str(uuid4()),
                "seq": seq,
                "event_type": "delegation_revoked",
                "root_delegation_id": str(uuid4()),
                "revoked_delegation_ids": [str(uuid4())],
                "revoked_jtis": [jti],
                "t0_committed_ns": 100,
                "t1_generated_ns": 200,
                "reason": "upstream_revoke",
            }
        )
        return f"id: {eid}\nevent: caep_revocation\ndata: {body}\n\n"

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal snapshot_calls, stream_calls
        seen_sub_keys.append(request.headers.get("X-Broker-Subscriber-Key"))
        if request.url.path == "/api/v1/events/snapshot":
            snapshot_calls += 1
            if snapshot_calls == 1:
                return httpx.Response(
                    200,
                    json={
                        "head_seq": 5,
                        "revoked_delegation_ids": [],
                        "revoked_jtis": ["jti-5"],
                        "server_time_ns": time.time_ns(),
                    },
                )
            # Gap recovery snapshot advances head_seq to 10 (ahead of gap event seq=8)
            return httpx.Response(
                200,
                json={
                    "head_seq": 10,
                    "revoked_delegation_ids": [],
                    "revoked_jtis": ["jti-5", "jti-6", "jti-7", "jti-8", "jti-9", "jti-10"],
                    "server_time_ns": time.time_ns(),
                },
            )

        if request.url.path == "/api/v1/events/stream":
            stream_calls += 1
            seen_last_event_ids.append(request.headers.get("Last-Event-ID"))
            if stream_calls == 1:
                # Stream delivers:
                # - seq=8 (gap from 5 -> triggers snapshot returning head_seq=10; _last_event_id MUST stay 10, NOT roll back to 8!)
                # - seq=10 (duplicate -> idempotent)
                # - seq=7 (out-of-order -> ignored, _last_event_id stays 10)
                # - seq=11 (in-order -> applied, _last_event_id becomes 11)
                stream_body = (
                    _caep_frame(8, "jti-8")
                    + _caep_frame(10, "jti-10-dup")
                    + _caep_frame(7, "jti-7-ooo")
                    + _caep_frame(11, "jti-11")
                )
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    content=stream_body.encode("utf-8"),
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=b": keepalive\n\n",
            )
        return httpx.Response(404)

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cache = RevocationFilterCache()
    worker = SSESyncWorker(
        cache=cache,
        http_client=http_client,
        sse_url="http://revocation-broker:8001/api/v1/events/stream",
        snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        broker_subscriber_key="sub-key-a2",
    )

    await worker.fetch_snapshot()
    assert cache.head_seq == 5
    assert worker._last_event_id == "5"

    await worker._consume_sse_stream()
    assert snapshot_calls == 2
    assert cache.head_seq == 11
    assert worker._last_event_id == "11"
    assert "jti-8" in cache.revoked_jtis
    assert "jti-10" in cache.revoked_jtis
    assert "jti-11" in cache.revoked_jtis
    assert "jti-10-dup" not in cache.revoked_jtis
    assert "jti-7-ooo" not in cache.revoked_jtis

    # Reconnect sends Last-Event-ID: 11 and X-Broker-Subscriber-Key
    await worker._consume_sse_stream()
    assert seen_last_event_ids == ["5", "11"]
    assert all(k == "sub-key-a2" for k in seen_sub_keys)


@pytest.mark.asyncio
async def test_a2_recovery_failure_does_not_corrupt_last_event_id() -> None:
    snapshot_calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal snapshot_calls
        if request.url.path == "/api/v1/events/snapshot":
            snapshot_calls += 1
            if snapshot_calls == 1:
                return httpx.Response(
                    200,
                    json={
                        "head_seq": 3,
                        "revoked_delegation_ids": [],
                        "revoked_jtis": ["jti-3"],
                        "server_time_ns": time.time_ns(),
                    },
                )
            return httpx.Response(503, json={"detail": "broker unavailable"})
        if request.url.path == "/api/v1/events/stream":
            body = json.dumps(
                {
                    "event_id": str(uuid4()),
                    "seq": 9,
                    "event_type": "delegation_revoked",
                    "root_delegation_id": str(uuid4()),
                    "revoked_delegation_ids": [],
                    "revoked_jtis": ["jti-9"],
                    "t0_committed_ns": 100,
                    "t1_generated_ns": 200,
                    "reason": "upstream_revoke",
                }
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=f"id: 9\ndata: {body}\n\n".encode("utf-8"),
            )
        return httpx.Response(404)

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cache = RevocationFilterCache()
    worker = SSESyncWorker(
        cache=cache,
        http_client=http_client,
        sse_url="http://revocation-broker:8001/api/v1/events/stream",
        snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        broker_subscriber_key="sub-key",
    )
    await worker.fetch_snapshot()
    assert worker._last_event_id == "3"

    with pytest.raises(httpx.HTTPStatusError):
        await worker._consume_sse_stream()

    # Neither head_seq nor _last_event_id advanced on failed recovery
    assert cache.head_seq == 3
    assert worker._last_event_id == "3"
