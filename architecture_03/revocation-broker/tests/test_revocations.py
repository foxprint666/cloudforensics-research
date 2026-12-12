"""Unit tests for idempotent cascading branch revocation."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest

from tests.conftest import make_delegation_payload
from tests.fake_repository import FakeBrokerRepository


async def _seed_tree(client: httpx.AsyncClient) -> dict[str, dict[str, object]]:
    root = make_delegation_payload(child_identity="root")
    await client.post("/api/v1/delegations", json=root)

    branch_a = make_delegation_payload(
        parent_delegation_id=root["delegation_id"], child_identity="branch-a"
    )
    branch_b = make_delegation_payload(
        parent_delegation_id=root["delegation_id"], child_identity="branch-b"
    )
    await client.post("/api/v1/delegations", json=branch_a)
    await client.post("/api/v1/delegations", json=branch_b)

    leaf_a1 = make_delegation_payload(
        parent_delegation_id=branch_a["delegation_id"], child_identity="leaf-a1"
    )
    leaf_a2 = make_delegation_payload(
        parent_delegation_id=branch_a["delegation_id"], child_identity="leaf-a2"
    )
    await client.post("/api/v1/delegations", json=leaf_a1)
    await client.post("/api/v1/delegations", json=leaf_a2)

    return {
        "root": root,
        "branch_a": branch_a,
        "branch_b": branch_b,
        "leaf_a1": leaf_a1,
        "leaf_a2": leaf_a2,
    }


@pytest.mark.asyncio
async def test_revoke_branch_preserves_siblings_and_is_idempotent(
    client: httpx.AsyncClient, fake_repo: FakeBrokerRepository
) -> None:
    tree = await _seed_tree(client)

    revoke_req = {
        "target_delegation_id": tree["branch_a"]["delegation_id"],
        "include_target": True,
        "reason": "prompt_injection",
        "initiated_by": "security-analyst",
        "correlation_id": "corr-rev-001",
        "idempotency_key": "idem-key-1",
    }
    r1 = await client.post("/api/v1/revocations/branch", json=revoke_req)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["idempotent_replay"] is False
    assert d1["seq"] == 1
    assert d1["preserved_sibling_count"] == 2  # root + branch_b remain ACTIVE
    assert set(d1["revoked_delegation_ids"]) == {
        tree["branch_a"]["delegation_id"],
        tree["leaf_a1"]["delegation_id"],
        tree["leaf_a2"]["delegation_id"],
    }
    assert d1["t1_generated_ns"] >= d1["t0_committed_ns"]

    # Verify branch_b is still ACTIVE
    b_status = (await client.get(f"/api/v1/delegations/{tree['branch_b']['delegation_id']}")).json()
    assert b_status["status"] == "ACTIVE"

    # Duplicate idempotency_key -> idempotent 200, no new event
    r2 = await client.post("/api/v1/revocations/branch", json=revoke_req)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["idempotent_replay"] is True
    assert d2["event_id"] == d1["event_id"]
    assert d2["seq"] == d1["seq"]
    assert len(fake_repo.events) == 1

    # Already-revoked branch with a DIFFERENT idempotency_key -> still idempotent 200, no corruption
    revoke_req_2 = {**revoke_req, "idempotency_key": "idem-key-2"}
    r3 = await client.post("/api/v1/revocations/branch", json=revoke_req_2)
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["idempotent_replay"] is True
    assert d3["seq"] == d1["seq"]
    assert len(fake_repo.events) == 1


@pytest.mark.asyncio
async def test_revoke_by_jti_and_event_type_mapping(
    client: httpx.AsyncClient, fake_repo: FakeBrokerRepository
) -> None:
    tree = await _seed_tree(client)

    resp = await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_jti": tree["branch_b"]["token_jti"],
            "reason": "dpop_downgrade",
            "initiated_by": "gateway-detector",
            "correlation_id": "corr-dpop-1",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["target_delegation_id"] == tree["branch_b"]["delegation_id"]
    assert fake_repo.events[-1].event_type == "DPOP_DOWNGRADE_REVOKED"


@pytest.mark.asyncio
async def test_revoke_validation_and_not_found(client: httpx.AsyncClient) -> None:
    r_bad = await client.post(
        "/api/v1/revocations/branch",
        json={
            "reason": "manual_incident_response",
            "initiated_by": "analyst",
            "correlation_id": "corr-1",
        },
    )
    assert r_bad.status_code == 422

    r_missing = await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_delegation_id": str(uuid4()),
            "reason": "manual_incident_response",
            "initiated_by": "analyst",
            "correlation_id": "corr-2",
        },
    )
    assert r_missing.status_code == 404


@pytest.mark.asyncio
async def test_revoke_noop_returns_actual_head_seq_zero(client: httpx.AsyncClient) -> None:
    d1 = make_delegation_payload(child_identity="leaf-worker")
    assert (await client.post("/api/v1/delegations", json=d1)).status_code == 201

    resp = await client.post(
        "/api/v1/revocations/branch",
        json={
            "target_delegation_id": d1["delegation_id"],
            "include_target": False,
            "reason": "manual_incident_response",
            "initiated_by": "analyst",
            "correlation_id": "corr-noop-0",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["seq"] == 0
    assert body["revoked_delegation_ids"] == []
    assert body["idempotent_replay"] is True
