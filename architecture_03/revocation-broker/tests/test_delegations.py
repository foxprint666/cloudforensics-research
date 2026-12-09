"""Unit tests for delegation registration, lookup, descendants, and health checks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest

from tests.conftest import make_delegation_payload
from tests.fake_repository import FakeBrokerRepository


@pytest.mark.asyncio
async def test_health_endpoints(client: httpx.AsyncClient, fake_repo: FakeBrokerRepository) -> None:
    r_root = await client.get("/")
    assert r_root.status_code == 200
    assert r_root.json()["status"] == "ok"

    r_hz = await client.get("/healthz")
    assert r_hz.status_code == 200
    assert r_hz.json() == {"status": "ok", "service": "revocation-broker", "postgres": None}

    r_ready = await client.get("/health/ready")
    assert r_ready.status_code == 200
    assert r_ready.json() == {"status": "ready", "service": "revocation-broker", "postgres": "ok"}

    fake_repo.ready = False
    r_not_ready = await client.get("/health/ready")
    assert r_not_ready.status_code == 503
    assert r_not_ready.json()["status"] == "not_ready"


@pytest.mark.asyncio
async def test_create_and_get_delegation(client: httpx.AsyncClient) -> None:
    payload = make_delegation_payload(child_identity="orchestrator")
    resp = await client.post("/api/v1/delegations", json=payload)
    assert resp.status_code == 201
    data = resp.json()
    assert data["delegation_id"] == payload["delegation_id"]
    assert data["root_delegation_id"] == payload["delegation_id"]
    assert data["status"] == "ACTIVE"

    get_resp = await client.get(f"/api/v1/delegations/{payload['delegation_id']}")
    assert get_resp.status_code == 200
    assert get_resp.json()["token_jti"] == payload["token_jti"]


@pytest.mark.asyncio
async def test_rejects_raw_token_and_invalid_constraints(client: httpx.AsyncClient) -> None:
    payload = make_delegation_payload()
    payload["raw_token"] = "eyJhbGciOiJSUzI1NiJ9.secret.sig"
    resp = await client.post("/api/v1/delegations", json=payload)
    assert resp.status_code == 422

    bad_fp = make_delegation_payload()
    bad_fp["token_fingerprint_sha256"] = "not-a-sha256"
    assert (await client.post("/api/v1/delegations", json=bad_fp)).status_code == 422

    bad_exp = make_delegation_payload()
    now = datetime.now(timezone.utc)
    bad_exp["issued_at"] = now.isoformat()
    bad_exp["expires_at"] = (now - timedelta(seconds=10)).isoformat()
    assert (await client.post("/api/v1/delegations", json=bad_exp)).status_code == 422


@pytest.mark.asyncio
async def test_duplicate_and_missing_parent_errors(client: httpx.AsyncClient) -> None:
    p1 = make_delegation_payload()
    assert (await client.post("/api/v1/delegations", json=p1)).status_code == 201
    assert (await client.post("/api/v1/delegations", json=p1)).status_code == 409

    missing_parent = make_delegation_payload(parent_delegation_id=uuid4())
    assert (await client.post("/api/v1/delegations", json=missing_parent)).status_code == 404

    assert (await client.get(f"/api/v1/delegations/{uuid4()}")).status_code == 404


@pytest.mark.asyncio
async def test_create_child_under_revoked_parent_returns_409(client: httpx.AsyncClient) -> None:
    root = make_delegation_payload(child_identity="root-agent")
    assert (await client.post("/api/v1/delegations", json=root)).status_code == 201

    rev = await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_delegation_id": root["delegation_id"],
            "reason": "manual_incident_response",
            "initiated_by": "analyst",
            "correlation_id": "corr-rev-parent",
        },
    )
    assert rev.status_code == 200

    child = make_delegation_payload(
        parent_delegation_id=root["delegation_id"], child_identity="late-child"
    )
    resp = await client.post("/api/v1/delegations", json=child)
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_descendants_dag_traversal(client: httpx.AsyncClient) -> None:
    root = make_delegation_payload(child_identity="root-agent")
    assert (await client.post("/api/v1/delegations", json=root)).status_code == 201
    root_id = root["delegation_id"]

    branch_a = make_delegation_payload(parent_delegation_id=root_id, child_identity="branch-a")
    branch_b = make_delegation_payload(parent_delegation_id=root_id, child_identity="branch-b")
    assert (await client.post("/api/v1/delegations", json=branch_a)).status_code == 201
    assert (await client.post("/api/v1/delegations", json=branch_b)).status_code == 201

    leaf_a1 = make_delegation_payload(
        parent_delegation_id=branch_a["delegation_id"], child_identity="leaf-a1"
    )
    assert (await client.post("/api/v1/delegations", json=leaf_a1)).status_code == 201

    desc_root = await client.get(f"/api/v1/delegations/{root_id}/descendants")
    assert desc_root.status_code == 200
    ids_root = {d["delegation_id"] for d in desc_root.json()}
    assert ids_root == {branch_a["delegation_id"], branch_b["delegation_id"], leaf_a1["delegation_id"]}

    desc_a = await client.get(f"/api/v1/delegations/{branch_a['delegation_id']}/descendants")
    assert desc_a.status_code == 200
    assert [d["delegation_id"] for d in desc_a.json()] == [leaf_a1["delegation_id"]]

    desc_a_self = await client.get(
        f"/api/v1/delegations/{branch_a['delegation_id']}/descendants?include_self=true"
    )
    assert desc_a_self.status_code == 200
    assert {d["delegation_id"] for d in desc_a_self.json()} == {
        branch_a["delegation_id"],
        leaf_a1["delegation_id"],
    }

    assert (await client.get(f"/api/v1/delegations/{uuid4()}/descendants")).status_code == 404
