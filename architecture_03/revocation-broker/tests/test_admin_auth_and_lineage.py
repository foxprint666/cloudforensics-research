"""Unit tests for broker admin key authentication and parent-derived root_delegation_id."""

from __future__ import annotations

import logging
from dataclasses import replace
from uuid import uuid4

import httpx
import pytest

from app.config import Settings
from app.main import create_app
from app.sse import SSEBroadcaster
from tests.conftest import make_delegation_payload
from tests.fake_repository import FakeBrokerRepository


@pytest.mark.asyncio
async def test_management_endpoints_reject_missing_and_invalid_admin_key(
    fake_repo: FakeBrokerRepository,
    broadcaster: SSEBroadcaster,
    test_settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = create_app(repository=fake_repo, broadcaster=broadcaster, settings=test_settings)
    secret_invalid_key = "wrong-secret-key-should-never-be-logged"

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            payload = make_delegation_payload(child_identity="unauth-worker")
            revoke_body = {
                "target_delegation_id": payload["delegation_id"],
                "reason": "manual_incident_response",
                "initiated_by": "analyst",
                "correlation_id": "corr-auth-1",
            }

            with caplog.at_level(logging.WARNING, logger="revocation_broker"):
                # Missing header -> 401
                assert (await ac.post("/api/v1/delegations", json=payload)).status_code == 401
                assert (
                    await ac.get(f"/api/v1/delegations/{payload['delegation_id']}")
                ).status_code == 401
                assert (
                    await ac.get(f"/api/v1/delegations/{payload['delegation_id']}/descendants")
                ).status_code == 401
                assert (
                    await ac.post("/api/v1/revocations/branch", json=revoke_body)
                ).status_code == 401

                # Invalid header -> 403
                bad_headers = {"X-Broker-Admin-Key": secret_invalid_key}
                assert (
                    await ac.post("/api/v1/delegations", json=payload, headers=bad_headers)
                ).status_code == 403
                assert (
                    await ac.get(
                        f"/api/v1/delegations/{payload['delegation_id']}", headers=bad_headers
                    )
                ).status_code == 403
                assert (
                    await ac.get(
                        f"/api/v1/delegations/{payload['delegation_id']}/descendants",
                        headers=bad_headers,
                    )
                ).status_code == 403
                assert (
                    await ac.post("/api/v1/revocations/branch", json=revoke_body, headers=bad_headers)
                ).status_code == 403

            # Verify logs record IP/path/reason without leaking any key material
            log_text = caplog.text
            assert "reason=missing_admin_key" in log_text
            assert "reason=invalid_admin_key" in log_text
            assert "path=/api/v1/delegations" in log_text
            assert secret_invalid_key not in log_text
            assert test_settings.broker_admin_key not in log_text

            # Public health endpoints remain accessible; snapshot requires subscriber/admin key
            assert (await ac.get("/healthz")).status_code == 200
            assert (await ac.get("/health/ready")).status_code == 200
            assert (await ac.get("/api/v1/events/snapshot")).status_code == 401

            # Valid admin key -> succeeds
            good_headers = {"X-Broker-Admin-Key": test_settings.broker_admin_key}
            created = await ac.post("/api/v1/delegations", json=payload, headers=good_headers)
            assert created.status_code == 201
            assert (
                await ac.get(
                    f"/api/v1/delegations/{payload['delegation_id']}", headers=good_headers
                )
            ).status_code == 200
            assert (
                await ac.get(
                    f"/api/v1/delegations/{payload['delegation_id']}/descendants",
                    headers=good_headers,
                )
            ).status_code == 200
            assert (
                await ac.post("/api/v1/revocations/branch", json=revoke_body, headers=good_headers)
            ).status_code == 200


@pytest.mark.asyncio
async def test_unconfigured_admin_key_fails_closed(
    fake_repo: FakeBrokerRepository,
    broadcaster: SSEBroadcaster,
    test_settings: Settings,
) -> None:
    empty_key_settings = replace(test_settings, broker_admin_key="")
    app = create_app(repository=fake_repo, broadcaster=broadcaster, settings=empty_key_settings)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
            payload = make_delegation_payload(child_identity="fail-closed")
            resp = await ac.post(
                "/api/v1/delegations",
                json=payload,
                headers={"X-Broker-Admin-Key": "anything"},
            )
            assert resp.status_code == 403


@pytest.mark.asyncio
async def test_child_root_delegation_id_ignores_client_override(
    client: httpx.AsyncClient,
) -> None:
    root = make_delegation_payload(child_identity="root-agent")
    r_root = await client.post("/api/v1/delegations", json=root)
    assert r_root.status_code == 201
    actual_root_id = r_root.json()["root_delegation_id"]
    assert actual_root_id == root["delegation_id"]

    forged_root_1 = uuid4()
    child = make_delegation_payload(
        parent_delegation_id=root["delegation_id"],
        root_delegation_id=forged_root_1,
        child_identity="child-agent",
    )
    r_child = await client.post("/api/v1/delegations", json=child)
    assert r_child.status_code == 201
    assert r_child.json()["root_delegation_id"] == actual_root_id
    assert r_child.json()["root_delegation_id"] != str(forged_root_1)

    forged_root_2 = uuid4()
    grandchild = make_delegation_payload(
        parent_delegation_id=child["delegation_id"],
        root_delegation_id=forged_root_2,
        child_identity="grandchild-agent",
    )
    r_grandchild = await client.post("/api/v1/delegations", json=grandchild)
    assert r_grandchild.status_code == 201
    assert r_grandchild.json()["root_delegation_id"] == actual_root_id
    assert r_grandchild.json()["root_delegation_id"] != str(forged_root_2)
