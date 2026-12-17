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


@pytest.mark.asyncio
async def test_create_child_under_expired_parent_returns_409(
    client: httpx.AsyncClient, fake_repo
) -> None:
    from datetime import datetime, timedelta, timezone
    from uuid import UUID
    from app.models import DelegationStatus

    # 1. Parent with status=EXPIRED -> 409
    parent_status_exp = make_delegation_payload(child_identity="parent-status-exp")
    assert (await client.post("/api/v1/delegations", json=parent_status_exp)).status_code == 201
    p_rec = fake_repo.delegations[UUID(parent_status_exp["delegation_id"])]
    fake_repo.delegations[p_rec.delegation_id] = p_rec.model_copy(
        update={"status": DelegationStatus.EXPIRED}
    )
    child_1 = make_delegation_payload(
        parent_delegation_id=UUID(parent_status_exp["delegation_id"]),
        child_identity="child-of-status-exp",
    )
    resp_1 = await client.post("/api/v1/delegations", json=child_1)
    assert resp_1.status_code == 409

    # 2. Parent with status=ACTIVE but expires_at <= now_utc -> 409
    parent_time_exp = make_delegation_payload(child_identity="parent-time-exp")
    assert (await client.post("/api/v1/delegations", json=parent_time_exp)).status_code == 201
    p2_rec = fake_repo.delegations[UUID(parent_time_exp["delegation_id"])]
    fake_repo.delegations[p2_rec.delegation_id] = p2_rec.model_copy(
        update={"expires_at": datetime.now(timezone.utc) - timedelta(seconds=5)}
    )
    child_2 = make_delegation_payload(
        parent_delegation_id=UUID(parent_time_exp["delegation_id"]),
        child_identity="child-of-time-exp",
    )
    resp_2 = await client.post("/api/v1/delegations", json=child_2)
    assert resp_2.status_code == 409


@pytest.mark.asyncio
async def test_check_delegation_endpoint(
    client: httpx.AsyncClient, fake_repo, test_settings
) -> None:
    d1 = make_delegation_payload(child_identity="check-worker")
    create_resp = await client.post("/api/v1/delegations", json=d1)
    assert create_resp.status_code == 201

    # Missing params -> 422
    r_empty = await client.get("/api/v1/delegations/check")
    assert r_empty.status_code == 422

    # Auth required
    r_no_auth = await client.get(
        "/api/v1/delegations/check",
        params={"jti": d1["token_jti"]},
        headers={"X-Broker-Admin-Key": ""},
    )
    assert r_no_auth.status_code == 401

    # Active by jti + delegation_id
    r_active = await client.get(
        "/api/v1/delegations/check",
        params={"jti": d1["token_jti"], "delegation_id": d1["delegation_id"]},
    )
    assert r_active.status_code == 200
    assert r_active.json() == {
        "revoked": False,
        "status": "ACTIVE",
        "delegation_id": d1["delegation_id"],
    }

    # Unknown jti -> not revoked, null status/delegation_id
    r_unknown = await client.get(
        "/api/v1/delegations/check",
        params={"jti": "jti-does-not-exist"},
    )
    assert r_unknown.status_code == 200
    assert r_unknown.json() == {
        "revoked": False,
        "status": None,
        "delegation_id": None,
    }

    # Revoke and re-check
    rev_resp = await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_jti": d1["token_jti"],
            "reason": "manual_incident_response",
            "initiated_by": "analyst",
            "correlation_id": "corr-check-1",
        },
    )
    assert rev_resp.status_code == 200

    r_revoked = await client.get(
        "/api/v1/delegations/check",
        params={"jti": d1["token_jti"]},
    )
    assert r_revoked.status_code == 200
    assert r_revoked.json() == {
        "revoked": True,
        "status": "REVOKED",
        "delegation_id": d1["delegation_id"],
    }
