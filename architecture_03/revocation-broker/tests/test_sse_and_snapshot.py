"""Unit tests for SSE event streaming, Last-Event-ID replay, heartbeats, and snapshot."""

from __future__ import annotations

import asyncio
import json
import socket

import httpx
import pytest
import uvicorn

from app.main import create_app
from app.models import CAEPStreamEvent
from tests.conftest import make_delegation_payload


@pytest.mark.asyncio
async def test_snapshot_endpoint(client: httpx.AsyncClient) -> None:
    snap0 = await client.get("/api/v1/events/snapshot")
    assert snap0.status_code == 200
    assert snap0.json()["head_seq"] == 0
    assert snap0.json()["revoked_delegation_ids"] == []
    assert snap0.json()["revoked_jtis"] == []
    assert snap0.json()["server_time_ns"] > 0

    d1 = make_delegation_payload(child_identity="worker-1")
    await client.post("/api/v1/delegations", json=d1)
    await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_delegation_id": d1["delegation_id"],
            "reason": "token_transplantation",
            "initiated_by": "analyst",
            "correlation_id": "corr-snap-1",
        },
    )

    snap1 = await client.get("/api/v1/events/snapshot")
    assert snap1.status_code == 200
    body = snap1.json()
    assert body["head_seq"] == 1
    assert body["revoked_delegation_ids"] == [d1["delegation_id"]]
    assert body["revoked_jtis"] == [d1["token_jti"]]


@pytest.mark.asyncio
async def test_sse_replay_last_event_id_and_heartbeat(
    fake_repo, broadcaster, test_settings
) -> None:
    app = create_app(repository=fake_repo, broadcaster=broadcaster, settings=test_settings)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    server_task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.01)

    base_url = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient(base_url=base_url, trust_env=False) as live_client:
            admin_headers = {"X-Broker-Admin-Key": test_settings.broker_admin_key}
            d1 = make_delegation_payload(child_identity="worker-1")
            d2 = make_delegation_payload(child_identity="worker-2")
            await live_client.post("/api/v1/delegations", json=d1, headers=admin_headers)
            await live_client.post("/api/v1/delegations", json=d2, headers=admin_headers)

            await live_client.post(
                "/api/v1/revocations/branch",
                json={
                    "target_delegation_id": d1["delegation_id"],
                    "reason": "prompt_injection",
                    "initiated_by": "analyst",
                    "correlation_id": "corr-sse-1",
                },
                headers=admin_headers,
            )
            await live_client.post(
                "/api/v1/revocations/branch",
                json={
                    "target_delegation_id": d2["delegation_id"],
                    "reason": "upstream_revoke",
                    "initiated_by": "analyst",
                    "correlation_id": "corr-sse-2",
                },
                headers=admin_headers,
            )

            # Invalid Last-Event-ID returns 400
            bad_resp = await live_client.get(
                "/api/v1/events/stream",
                headers={**admin_headers, "Last-Event-ID": "abc"},
            )
            assert bad_resp.status_code == 400

            # Replay from Last-Event-ID: 1 -> should receive seq 2 and then heartbeat
            frames: list[str] = []
            async with live_client.stream(
                "GET",
                "/api/v1/events/stream",
                headers={**admin_headers, "Last-Event-ID": "1"},
            ) as stream_resp:
                assert stream_resp.status_code == 200
                assert stream_resp.headers["content-type"].startswith("text/event-stream")
                lines_buf: list[str] = []
                async for line in stream_resp.aiter_lines():
                    if line == "":
                        if lines_buf:
                            frames.append("\n".join(lines_buf))
                            lines_buf.clear()
                            if len(frames) >= 2:
                                break
                    else:
                        lines_buf.append(line)

            assert len(frames) >= 2
            assert "id: 2" in frames[0]
            assert "event: caep_revocation" in frames[0]
            data_line = [ln for ln in frames[0].splitlines() if ln.startswith("data: ")][0]
            ev = CAEPStreamEvent.model_validate_json(data_line.removeprefix("data: "))
            assert ev.seq == 2
            assert str(ev.revoked_delegation_ids[0]) == d2["delegation_id"]

            assert "event: heartbeat" in frames[1]
            hb_data = [ln for ln in frames[1].splitlines() if ln.startswith("data: ")][0]
            hb_payload = json.loads(hb_data.removeprefix("data: "))
            assert hb_payload["type"] == "HEARTBEAT"
            assert hb_payload["head_seq"] == 2
    finally:
        server.should_exit = True
        await server_task


@pytest.mark.asyncio
async def test_sse_broadcaster_realtime_push(client: httpx.AsyncClient, broadcaster) -> None:
    d1 = make_delegation_payload(child_identity="realtime-worker")
    await client.post("/api/v1/delegations", json=d1)

    async with broadcaster.subscribe() as queue:
        resp = await client.post(
            "/api/v1/revocations/branch",
            json={
                "target_delegation_id": d1["delegation_id"],
                "reason": "manual_incident_response",
                "initiated_by": "analyst",
                "correlation_id": "corr-rt-1",
            },
        )
        assert resp.status_code == 200
        pushed = await asyncio.wait_for(queue.get(), timeout=1.0)
        assert pushed.seq == 1
        assert str(pushed.revoked_delegation_ids[0]) == d1["delegation_id"]


@pytest.mark.asyncio
async def test_event_endpoints_auth_and_signed_snapshot(
    fake_repo, broadcaster, test_settings
) -> None:
    from dataclasses import replace
    import jwt
    from app.set_signer import SETKeyRing

    # 1. Fail-closed (403) when neither BROKER_SUBSCRIBER_KEY nor BROKER_ADMIN_KEY is set
    unconfigured_settings = replace(test_settings, broker_admin_key="", broker_subscriber_key="")
    app_unconf = create_app(repository=fake_repo, broadcaster=broadcaster, settings=unconfigured_settings)
    async with app_unconf.router.lifespan_context(app_unconf):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_unconf), base_url="http://testserver"
        ) as unconf_client:
            r_snap = await unconf_client.get(
                "/api/v1/events/snapshot",
                headers={"X-Broker-Subscriber-Key": "anything"},
            )
            assert r_snap.status_code == 403
            r_stream = await unconf_client.get(
                "/api/v1/events/stream",
                headers={"X-Broker-Subscriber-Key": "anything"},
            )
            assert r_stream.status_code == 403

    # 2. Dedicated BROKER_SUBSCRIBER_KEY + REQUIRE_SIGNED_SET=true
    kr = SETKeyRing()
    sub_settings = replace(
        test_settings,
        broker_subscriber_key="sub-secret-key",
        require_signed_set=True,
    )
    app_sub = create_app(
        repository=fake_repo, broadcaster=broadcaster, settings=sub_settings, keyring=kr
    )
    async with app_sub.router.lifespan_context(app_sub):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_sub), base_url="http://testserver"
        ) as sub_client:
            # Missing credentials -> 401
            assert (await sub_client.get("/api/v1/events/snapshot")).status_code == 401
            assert (await sub_client.get("/api/v1/events/stream")).status_code == 401

            # Wrong credentials -> 403
            assert (
                await sub_client.get(
                    "/api/v1/events/snapshot",
                    headers={"X-Broker-Subscriber-Key": "wrong-key"},
                )
            ).status_code == 403
            assert (
                await sub_client.get(
                    "/api/v1/events/stream",
                    headers={"X-Broker-Admin-Key": "wrong-key"},
                )
            ).status_code == 403

            # Valid X-Broker-Subscriber-Key -> 200 signed SET snapshot
            snap_resp = await sub_client.get(
                "/api/v1/events/snapshot",
                headers={"X-Broker-Subscriber-Key": "sub-secret-key"},
            )
            assert snap_resp.status_code == 200
            assert snap_resp.headers["content-type"].startswith("application/secevent+jwt")

            token = snap_resp.text.strip()
            header = jwt.get_unverified_header(token)
            assert header["typ"] == "secevent+jwt"
            assert header["kid"] == kr.active_kid
            claims = jwt.decode(
                token,
                kr._active.private_key.public_key(),
                algorithms=["ES256"],
                audience=sub_settings.set_audience,
                issuer=sub_settings.set_issuer,
            )
            assert "jti" in claims and "iat" in claims and "exp" in claims
            assert "snapshot" in claims["events"]
            assert claims["events"]["snapshot"]["head_seq"] == 0
            assert claims["events"]["snapshot"]["revoked_delegation_ids"] == []
            assert claims["events"]["snapshot"]["revoked_jtis"] == []
