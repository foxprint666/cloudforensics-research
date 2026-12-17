"""Unit tests verifying PostgresBrokerRepository SQL execution and schema loading."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.models import RevocationReason, RevokeBranchRequest
from app.repository import PostgresBrokerRepository


class _FakeCursor:
    def __init__(self, executed: list[tuple[str, Any]], responses: list[Any]) -> None:
        self._executed = executed
        self._responses = responses

    async def __aenter__(self) -> _FakeCursor:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def execute(self, sql: str, params: Any = None) -> None:
        self._executed.append((sql, params))

    async def fetchone(self) -> Any:
        if self._responses:
            return self._responses.pop(0)
        return None

    async def fetchall(self) -> list[Any]:
        if self._responses:
            return self._responses.pop(0)
        return []


class _FakeConn:
    def __init__(self, executed: list[tuple[str, Any]], responses: list[Any]) -> None:
        self._executed = executed
        self._responses = responses

    @asynccontextmanager
    async def transaction(self):
        yield

    def cursor(self, row_factory: Any = None) -> _FakeCursor:
        return _FakeCursor(self._executed, self._responses)

    async def execute(self, sql: str, params: Any = None) -> None:
        self._executed.append((sql, params))


class _FakePool:
    def __init__(self, responses: list[Any] | None = None) -> None:
        self.executed: list[tuple[str, Any]] = []
        self.responses = list(responses or [])

    @asynccontextmanager
    async def connection(self):
        yield _FakeConn(self.executed, self.responses)


@pytest.mark.asyncio
async def test_init_schema_executes_delegation_schema_sql() -> None:
    schema_path = (
        Path(__file__).resolve().parents[2] / "shared" / "contracts" / "delegation_schema.sql"
    )
    pool = _FakePool()
    repo = PostgresBrokerRepository(pool)  # type: ignore[arg-type]
    await repo.init_schema(schema_path)

    assert len(pool.executed) == 1
    sql_sent = pool.executed[0][0]
    assert "CREATE TABLE IF NOT EXISTS delegations" in sql_sent
    assert "CREATE TABLE IF NOT EXISTS revocation_events" in sql_sent


@pytest.mark.asyncio
async def test_postgres_revoke_branch_uses_root_lock_and_recursive_cte() -> None:
    target_id = uuid4()
    root_id = uuid4()
    pool = _FakePool(
        responses=[
            None,  # idempotency_key lookup -> miss
            {"root_delegation_id": root_id},  # root lookup
            {"delegation_id": target_id, "root_delegation_id": root_id, "status": "ACTIVE"},  # target FOR UPDATE
            [{"delegation_id": target_id, "token_jti": "jti-12345678", "status": "ACTIVE"}],
            {"cnt": 1},  # preserved sibling count
            {"seq": 42},  # RETURNING seq
        ]
    )
    repo = PostgresBrokerRepository(pool)  # type: ignore[arg-type]
    req = RevokeBranchRequest(
        target_delegation_id=target_id,
        reason=RevocationReason.PROMPT_INJECTION,
        initiated_by="analyst",
        correlation_id="corr-pg-1",
        idempotency_key="idem-pg-1",
    )
    resp, event = await repo.revoke_branch(req)

    assert resp.seq == 42
    assert resp.preserved_sibling_count == 1
    assert resp.idempotent_replay is False
    assert event is not None
    assert event.seq == 42

    sqls = "\n".join(sql for sql, _ in pool.executed)
    assert "FOR UPDATE" in sqls
    assert "WITH RECURSIVE subtree AS" in sqls
    assert "ON CONFLICT (idempotency_key) DO NOTHING" in sqls
    assert "RETURNING seq" in sqls


@pytest.mark.asyncio
async def test_postgres_create_delegation_derives_root_from_locked_parent() -> None:
    from datetime import datetime, timedelta, timezone
    from app.models import DelegationCreateRequest

    actual_root_id = uuid4()
    parent_id = uuid4()
    child_id = uuid4()
    forged_root_id = uuid4()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=15)

    inserted_row = {
        "delegation_id": child_id,
        "parent_delegation_id": parent_id,
        "root_delegation_id": actual_root_id,
        "child_identity": "child-worker",
        "subject": "user-alice",
        "issuer": "http://keycloak:8080/realms/arch03",
        "audience": "mcp-gateway",
        "token_jti": "jti-child-0001",
        "token_fingerprint_sha256": "a" * 64,
        "scope": "mcp:tools:read",
        "dpop_jkt": None,
        "act_chain": ["child-worker"],
        "issued_at": now,
        "expires_at": exp,
        "status": "ACTIVE",
        "revoked_at": None,
        "revocation_reason": None,
        "correlation_id": "corr-root-derive",
    }

    pool = _FakePool(
        responses=[
            {"root_delegation_id": actual_root_id},  # parent_ref lookup
            {"root_delegation_id": actual_root_id, "status": "ACTIVE", "expires_at": exp},  # parent FOR UPDATE
            inserted_row,  # INSERT ... RETURNING
        ]
    )
    repo = PostgresBrokerRepository(pool)  # type: ignore[arg-type]
    req = DelegationCreateRequest(
        delegation_id=child_id,
        parent_delegation_id=parent_id,
        root_delegation_id=forged_root_id,
        child_identity="child-worker",
        subject="user-alice",
        issuer="http://keycloak:8080/realms/arch03",
        audience="mcp-gateway",
        token_jti="jti-child-0001",
        token_fingerprint_sha256="a" * 64,
        scope="mcp:tools:read",
        act_chain=["child-worker"],
        issued_at=now,
        expires_at=exp,
        correlation_id="corr-root-derive",
    )
    record = await repo.create_delegation(req)
    assert record.root_delegation_id == actual_root_id

    insert_sql, insert_params = pool.executed[-1]
    assert "INSERT INTO delegations" in insert_sql
    assert insert_params[2] == actual_root_id
    assert insert_params[2] != forged_root_id

    lock_sqls = [sql for sql, _ in pool.executed if "FOR UPDATE" in sql]
    assert len(lock_sqls) == 2


@pytest.mark.asyncio
async def test_postgres_create_delegation_rejects_expired_parent() -> None:
    from datetime import datetime, timedelta, timezone
    from app.models import DelegationCreateRequest
    from app.repository import ParentDelegationExpiredError

    actual_root_id = uuid4()
    parent_id = uuid4()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=15)

    for parent_row in [
        {"root_delegation_id": actual_root_id, "status": "EXPIRED", "expires_at": exp},
        {
            "root_delegation_id": actual_root_id,
            "status": "ACTIVE",
            "expires_at": now - timedelta(seconds=1),
        },
    ]:
        pool = _FakePool(
            responses=[
                {"root_delegation_id": actual_root_id},
                parent_row,
            ]
        )
        repo = PostgresBrokerRepository(pool)  # type: ignore[arg-type]
        req = DelegationCreateRequest(
            delegation_id=uuid4(),
            parent_delegation_id=parent_id,
            root_delegation_id=actual_root_id,
            child_identity="child-worker",
            subject="user-alice",
            issuer="http://keycloak:8080/realms/arch03",
            audience="mcp-gateway",
            token_jti=f"jti-{uuid4().hex[:8]}",
            token_fingerprint_sha256="a" * 64,
            scope="mcp:tools:read",
            act_chain=["child-worker"],
            issued_at=now,
            expires_at=exp,
            correlation_id="corr-expired-parent",
        )
        with pytest.raises(ParentDelegationExpiredError):
            await repo.create_delegation(req)
        lock_sqls = [sql for sql, _ in pool.executed if "FOR UPDATE" in sql]
        assert len(lock_sqls) == 2
    assert pool.executed[1][1] == (actual_root_id,)
    assert pool.executed[2][1] == (parent_id,)


@pytest.mark.asyncio
async def test_postgres_get_snapshot_uses_repeatable_read() -> None:
    revoked_id = uuid4()
    pool = _FakePool(
        responses=[
            {"head_seq": 3},
            [{"delegation_id": revoked_id, "token_jti": "jti-revoked-001"}],
        ]
    )
    repo = PostgresBrokerRepository(pool)  # type: ignore[arg-type]
    snap = await repo.get_snapshot()

    assert snap.head_seq == 3
    assert snap.revoked_delegation_ids == [revoked_id]
    assert snap.revoked_jtis == ["jti-revoked-001"]
    assert "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ" in pool.executed[0][0]


@pytest.mark.asyncio
async def test_postgres_revoke_branch_handles_idempotency_conflict_and_zero_seq() -> None:
    target_id = uuid4()
    root_id = uuid4()
    event_id = uuid4()
    pool_conflict = _FakePool(
        responses=[
            None,  # fast-path idempotency_key miss
            {"root_delegation_id": root_id},  # root lookup
            {"delegation_id": target_id, "root_delegation_id": root_id, "status": "ACTIVE"},  # target FOR UPDATE
            [{"delegation_id": target_id, "token_jti": "jti-12345678", "status": "ACTIVE"}],  # subtree
            {"cnt": 0},  # preserved sibling count
            None,  # ON CONFLICT (idempotency_key) DO NOTHING -> no row returned
            {
                "seq": 9,
                "event_id": event_id,
                "root_delegation_id": root_id,
                "target_delegation_id": target_id,
                "revoked_delegation_ids": [str(target_id)],
                "revoked_jtis": ["jti-12345678"],
                "preserved_sibling_count": 0,
                "t0_committed_ns": 100,
                "t1_generated_ns": 101,
            },  # re-select after rollback
        ]
    )
    repo = PostgresBrokerRepository(pool_conflict)  # type: ignore[arg-type]
    req = RevokeBranchRequest(
        target_delegation_id=target_id,
        reason=RevocationReason.PROMPT_INJECTION,
        initiated_by="analyst",
        correlation_id="corr-conflict-1",
        idempotency_key="idem-race-1",
    )
    resp, event = await repo.revoke_branch(req)
    assert resp.seq == 9
    assert resp.event_id == event_id
    assert resp.idempotent_replay is True
    assert event is None

    # No-op branch when revocation_events is empty returns seq=0 (not 1)
    pool_noop = _FakePool(
        responses=[
            {"root_delegation_id": root_id},  # root lookup
            {"delegation_id": target_id, "root_delegation_id": root_id, "status": "ACTIVE"},  # target FOR UPDATE
            [],  # include_target=False with 0 descendants -> unrevoked_ids empty
            None,  # no prior event
            {"head_seq": 0},  # MAX(seq) == 0
            {"cnt": 1},  # preserved sibling count
        ]
    )
    repo_noop = PostgresBrokerRepository(pool_noop)  # type: ignore[arg-type]
    req_noop = RevokeBranchRequest(
        target_delegation_id=target_id,
        include_target=False,
        reason=RevocationReason.MANUAL_INCIDENT_RESPONSE,
        initiated_by="analyst",
        correlation_id="corr-noop-pg",
    )
    resp_noop, ev_noop = await repo_noop.revoke_branch(req_noop)
    assert resp_noop.seq == 0
    assert resp_noop.idempotent_replay is True
    assert ev_noop is None
