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
    assert "RETURNING seq" in sqls
