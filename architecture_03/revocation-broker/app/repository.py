"""Database repository for the Revocation Broker & Delegation Registry."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool

from .models import (
    CAEPStreamEvent,
    CAEPStreamEventType,
    DelegationCheckResponse,
    DelegationCreateRequest,
    DelegationRecord,
    DelegationStatus,
    EventsSnapshotResponse,
    RevocationReason,
    RevokeBranchRequest,
    RevokeBranchResponse,
)


class BrokerRepositoryError(Exception):
    """Base error for repository operations."""


class DelegationNotFoundError(BrokerRepositoryError):
    """Raised when a target delegation or token_jti does not exist."""


class ParentDelegationNotFoundError(BrokerRepositoryError):
    """Raised when parent_delegation_id does not exist."""


class ParentDelegationRevokedError(BrokerRepositoryError):
    """Raised when attempting to create a child under an already-revoked parent."""


class ParentDelegationExpiredError(BrokerRepositoryError):
    """Raised when attempting to create a child under an expired parent."""


class DuplicateDelegationError(BrokerRepositoryError):
    """Raised when delegation_id or token_jti already exists."""


class InvalidDelegationError(BrokerRepositoryError):
    """Raised when delegation data violates schema constraints."""


class _IdempotencyConflict(Exception):
    """Internal sentinel used to roll back before returning an existing idempotent event."""


def map_event_type(reason: RevocationReason, revoked_count: int) -> CAEPStreamEventType:
    """Map a revocation reason and subtree size to the canonical CAEP event type."""
    if reason == RevocationReason.DPOP_DOWNGRADE:
        return CAEPStreamEventType.DPOP_DOWNGRADE_REVOKED
    if reason == RevocationReason.TOKEN_TRANSPLANTATION:
        return CAEPStreamEventType.TOKEN_TRANSPLANTATION_REVOKED
    if revoked_count > 1:
        return CAEPStreamEventType.BRANCH_PRUNED
    return CAEPStreamEventType.DELEGATION_REVOKED


class BrokerRepository(Protocol):
    """Abstract repository interface for dependency injection and testing."""

    async def init_schema(self, schema_sql_path: Path) -> None: ...
    async def check_ready(self) -> bool: ...
    async def create_delegation(self, req: DelegationCreateRequest) -> DelegationRecord: ...
    async def get_delegation(self, delegation_id: UUID) -> DelegationRecord: ...
    async def check_delegation(
        self, *, jti: str | None = None, delegation_id: UUID | None = None
    ) -> DelegationCheckResponse: ...
    async def get_descendants(
        self, delegation_id: UUID, include_self: bool = False
    ) -> list[DelegationRecord]: ...
    async def revoke_branch(
        self, req: RevokeBranchRequest
    ) -> tuple[RevokeBranchResponse, CAEPStreamEvent | None]: ...
    async def get_events_since(self, last_seq: int) -> list[CAEPStreamEvent]: ...
    async def get_snapshot(self) -> EventsSnapshotResponse: ...


_DELEGATION_COLUMNS = """
    delegation_id, parent_delegation_id, root_delegation_id,
    child_identity, subject, issuer, audience,
    token_jti, token_fingerprint_sha256, scope, dpop_jkt, act_chain,
    issued_at, expires_at, status, revoked_at, revocation_reason, correlation_id
"""

_RECURSIVE_DESCENDANTS_SQL = f"""
WITH RECURSIVE subtree AS (
    SELECT {_DELEGATION_COLUMNS}
    FROM delegations
    WHERE delegation_id = %s
    UNION ALL
    SELECT
        d.delegation_id, d.parent_delegation_id, d.root_delegation_id,
        d.child_identity, d.subject, d.issuer, d.audience,
        d.token_jti, d.token_fingerprint_sha256, d.scope, d.dpop_jkt, d.act_chain,
        d.issued_at, d.expires_at, d.status, d.revoked_at, d.revocation_reason, d.correlation_id
    FROM delegations d
    INNER JOIN subtree s ON d.parent_delegation_id = s.delegation_id
)
SELECT {_DELEGATION_COLUMNS}
FROM subtree
WHERE (%s OR delegation_id <> %s)
ORDER BY issued_at ASC, delegation_id ASC;
"""

_SUBTREE_IDS_SQL = """
WITH RECURSIVE subtree AS (
    SELECT delegation_id, token_jti, status
    FROM delegations
    WHERE delegation_id = %s
    UNION ALL
    SELECT d.delegation_id, d.token_jti, d.status
    FROM delegations d
    INNER JOIN subtree s ON d.parent_delegation_id = s.delegation_id
)
SELECT delegation_id, token_jti, status
FROM subtree
WHERE (%s OR delegation_id <> %s)
ORDER BY delegation_id ASC;
"""


def _row_to_delegation(row: dict[str, Any]) -> DelegationRecord:
    act_chain = row["act_chain"]
    if isinstance(act_chain, str):
        act_chain = json.loads(act_chain)
    return DelegationRecord(
        delegation_id=row["delegation_id"],
        parent_delegation_id=row["parent_delegation_id"],
        root_delegation_id=row["root_delegation_id"],
        child_identity=row["child_identity"],
        subject=row["subject"],
        issuer=row["issuer"],
        audience=row["audience"],
        token_jti=row["token_jti"],
        token_fingerprint_sha256=row["token_fingerprint_sha256"].strip(),
        scope=row["scope"],
        dpop_jkt=row["dpop_jkt"],
        act_chain=act_chain,
        issued_at=row["issued_at"],
        expires_at=row["expires_at"],
        status=DelegationStatus(row["status"]),
        revoked_at=row["revoked_at"],
        revocation_reason=row["revocation_reason"],
        correlation_id=row["correlation_id"],
    )


def _event_row_to_response(row: dict[str, Any], *, idempotent_replay: bool) -> RevokeBranchResponse:
    revoked_ids = row["revoked_delegation_ids"]
    if isinstance(revoked_ids, str):
        revoked_ids = json.loads(revoked_ids)
    revoked_jtis = row["revoked_jtis"]
    if isinstance(revoked_jtis, str):
        revoked_jtis = json.loads(revoked_jtis)
    return RevokeBranchResponse(
        event_id=row["event_id"],
        seq=row["seq"],
        root_delegation_id=row["root_delegation_id"],
        target_delegation_id=row["target_delegation_id"],
        revoked_delegation_ids=[UUID(str(x)) for x in revoked_ids],
        revoked_jtis=list(revoked_jtis),
        preserved_sibling_count=row["preserved_sibling_count"],
        t0_committed_ns=row["t0_committed_ns"],
        t1_generated_ns=row["t1_generated_ns"] or row["t0_committed_ns"],
        idempotent_replay=idempotent_replay,
    )


def _event_row_to_caep(row: dict[str, Any]) -> CAEPStreamEvent:
    revoked_ids = row["revoked_delegation_ids"]
    if isinstance(revoked_ids, str):
        revoked_ids = json.loads(revoked_ids)
    revoked_jtis = row["revoked_jtis"]
    if isinstance(revoked_jtis, str):
        revoked_jtis = json.loads(revoked_jtis)
    return CAEPStreamEvent(
        event_id=row["event_id"],
        seq=row["seq"],
        event_type=CAEPStreamEventType(row["event_type"]),
        root_delegation_id=row["root_delegation_id"],
        revoked_delegation_ids=[UUID(str(x)) for x in revoked_ids],
        revoked_jtis=list(revoked_jtis),
        t0_committed_ns=row["t0_committed_ns"],
        t1_generated_ns=row["t1_generated_ns"] or row["t0_committed_ns"],
        reason=row["reason"],
    )


class PostgresBrokerRepository:
    """PostgreSQL 16 implementation backed by psycopg3 AsyncConnectionPool."""

    def __init__(self, pool: AsyncConnectionPool[Any]) -> None:
        self._pool = pool

    async def init_schema(self, schema_sql_path: Path) -> None:
        sql_text = schema_sql_path.read_text(encoding="utf-8")
        async with self._pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(sql_text)

    async def check_ready(self) -> bool:
        try:
            async with self._pool.connection() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT 1")
                    await cur.fetchone()
            return True
        except Exception:
            return False

    async def create_delegation(self, req: DelegationCreateRequest) -> DelegationRecord:
        if req.expires_at <= req.issued_at:
            raise InvalidDelegationError("expires_at must be strictly after issued_at")

        async with self._pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor(row_factory=dict_row) as cur:
                    if req.parent_delegation_id is None:
                        root_id = req.delegation_id
                    else:
                        await cur.execute(
                            "SELECT root_delegation_id FROM delegations WHERE delegation_id = %s",
                            (req.parent_delegation_id,),
                        )
                        parent_ref = await cur.fetchone()
                        if parent_ref is None:
                            raise ParentDelegationNotFoundError(
                                f"Parent delegation {req.parent_delegation_id} not found"
                            )
                        # Serialize tree mutations (create_delegation vs revoke_branch) on root_id
                        await cur.execute(
                            "SELECT delegation_id FROM delegations WHERE delegation_id = %s FOR UPDATE",
                            (parent_ref["root_delegation_id"],),
                        )
                        await cur.execute(
                            "SELECT root_delegation_id, status, expires_at FROM delegations WHERE delegation_id = %s FOR UPDATE",
                            (req.parent_delegation_id,),
                        )
                        parent = await cur.fetchone()
                        if parent is None:
                            raise ParentDelegationNotFoundError(
                                f"Parent delegation {req.parent_delegation_id} not found"
                            )
                        if parent["status"] == DelegationStatus.REVOKED.value:
                            raise ParentDelegationRevokedError(
                                f"Parent delegation {req.parent_delegation_id} is already REVOKED"
                            )
                        if parent["status"] == DelegationStatus.EXPIRED.value:
                            raise ParentDelegationExpiredError(
                                f"Parent delegation {req.parent_delegation_id} is already EXPIRED"
                            )
                        parent_expires_at = parent["expires_at"]
                        if parent_expires_at is not None:
                            if parent_expires_at.tzinfo is None:
                                parent_expires_at = parent_expires_at.replace(tzinfo=timezone.utc)
                            if parent_expires_at <= datetime.now(timezone.utc):
                                raise ParentDelegationExpiredError(
                                    f"Parent delegation {req.parent_delegation_id} has expired"
                                )
                        root_id = parent["root_delegation_id"]

                    try:
                        await cur.execute(
                            f"""
                            INSERT INTO delegations (
                                delegation_id, parent_delegation_id, root_delegation_id,
                                child_identity, subject, issuer, audience,
                                token_jti, token_fingerprint_sha256, scope, dpop_jkt, act_chain,
                                issued_at, expires_at, status, correlation_id
                            ) VALUES (
                                %s, %s, %s,
                                %s, %s, %s, %s,
                                %s, %s, %s, %s, %s,
                                %s, %s, %s, %s
                            )
                            RETURNING {_DELEGATION_COLUMNS}
                            """,
                            (
                                req.delegation_id,
                                req.parent_delegation_id,
                                root_id,
                                req.child_identity,
                                req.subject,
                                req.issuer,
                                req.audience,
                                req.token_jti,
                                req.token_fingerprint_sha256,
                                req.scope,
                                req.dpop_jkt,
                                Jsonb(req.act_chain),
                                req.issued_at,
                                req.expires_at,
                                DelegationStatus.ACTIVE.value,
                                req.correlation_id,
                            ),
                        )
                    except psycopg.errors.UniqueViolation as exc:
                        raise DuplicateDelegationError(
                            "Delegation with this delegation_id or token_jti already exists"
                        ) from exc
                    except psycopg.errors.CheckViolation as exc:
                        raise InvalidDelegationError(str(exc)) from exc

                    row = await cur.fetchone()
                    assert row is not None
                    return _row_to_delegation(row)

    async def get_delegation(self, delegation_id: UUID) -> DelegationRecord:
        async with self._pool.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    f"SELECT {_DELEGATION_COLUMNS} FROM delegations WHERE delegation_id = %s",
                    (delegation_id,),
                )
                row = await cur.fetchone()
                if row is None:
                    raise DelegationNotFoundError(f"Delegation {delegation_id} not found")
                return _row_to_delegation(row)

    async def check_delegation(
        self, *, jti: str | None = None, delegation_id: UUID | None = None
    ) -> DelegationCheckResponse:
        if jti is None and delegation_id is None:
            return DelegationCheckResponse(revoked=False, status=None, delegation_id=None)

        async with self._pool.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """
                    SELECT delegation_id, status
                    FROM delegations
                    WHERE (%s::text IS NOT NULL AND token_jti = %s)
                       OR (%s::uuid IS NOT NULL AND delegation_id = %s)
                    """,
                    (jti, jti, delegation_id, delegation_id),
                )
                rows = await cur.fetchall()

        if not rows:
            return DelegationCheckResponse(revoked=False, status=None, delegation_id=None)

        for row in rows:
            if row["status"] == DelegationStatus.REVOKED.value:
                return DelegationCheckResponse(
                    revoked=True,
                    status=row["status"],
                    delegation_id=str(row["delegation_id"]),
                )

        chosen = rows[0]
        return DelegationCheckResponse(
            revoked=False,
            status=chosen["status"],
            delegation_id=str(chosen["delegation_id"]),
        )

    async def get_descendants(
        self, delegation_id: UUID, include_self: bool = False
    ) -> list[DelegationRecord]:
        async with self._pool.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT 1 FROM delegations WHERE delegation_id = %s",
                    (delegation_id,),
                )
                if await cur.fetchone() is None:
                    raise DelegationNotFoundError(f"Delegation {delegation_id} not found")

                await cur.execute(
                    _RECURSIVE_DESCENDANTS_SQL,
                    (delegation_id, include_self, delegation_id),
                )
                rows = await cur.fetchall()
                return [_row_to_delegation(r) for r in rows]

    async def revoke_branch(
        self, req: RevokeBranchRequest
    ) -> tuple[RevokeBranchResponse, CAEPStreamEvent | None]:
        async with self._pool.connection() as conn:
            try:
                async with conn.transaction():
                    async with conn.cursor(row_factory=dict_row) as cur:
                        # 1. Idempotency key fast-path check
                        if req.idempotency_key is not None:
                            await cur.execute(
                                """
                                SELECT seq, event_id, root_delegation_id, target_delegation_id,
                                       revoked_delegation_ids, revoked_jtis, preserved_sibling_count,
                                       t0_committed_ns, t1_generated_ns
                                FROM revocation_events
                                WHERE idempotency_key = %s
                                """,
                                (req.idempotency_key,),
                            )
                            existing = await cur.fetchone()
                            if existing is not None:
                                return _event_row_to_response(existing, idempotent_replay=True), None

                        # 2. Resolve target delegation_id and lock root_delegation_id to linearize with create_delegation
                        target_id = req.target_delegation_id
                        if target_id is None:
                            await cur.execute(
                                "SELECT delegation_id FROM delegations WHERE token_jti = %s",
                                (req.target_jti,),
                            )
                            jti_row = await cur.fetchone()
                            if jti_row is None:
                                raise DelegationNotFoundError(
                                    f"Delegation with token_jti {req.target_jti} not found"
                                )
                            target_id = jti_row["delegation_id"]

                        await cur.execute(
                            "SELECT root_delegation_id FROM delegations WHERE delegation_id = %s",
                            (target_id,),
                        )
                        root_lookup = await cur.fetchone()
                        if root_lookup is None:
                            raise DelegationNotFoundError(f"Delegation {target_id} not found")
                        root_id: UUID = root_lookup["root_delegation_id"]

                        await cur.execute(
                            "SELECT delegation_id FROM delegations WHERE delegation_id = %s FOR UPDATE",
                            (root_id,),
                        )
                        await cur.execute(
                            "SELECT delegation_id, root_delegation_id, status FROM delegations WHERE delegation_id = %s FOR UPDATE",
                            (target_id,),
                        )
                        target_row = await cur.fetchone()
                        if target_row is None:
                            raise DelegationNotFoundError(f"Delegation {target_id} not found")

                        # 3. Resolve target + descendants via recursive CTE
                        await cur.execute(
                            _SUBTREE_IDS_SQL,
                            (target_id, req.include_target, target_id),
                        )
                        subtree_rows = await cur.fetchall()
                        all_ids: list[UUID] = [r["delegation_id"] for r in subtree_rows]
                        all_jtis: list[str] = [r["token_jti"] for r in subtree_rows]
                        unrevoked_ids: list[UUID] = [
                            r["delegation_id"]
                            for r in subtree_rows
                            if r["status"] != DelegationStatus.REVOKED.value
                        ]

                        # 4. Already-revoked branch (or include_target=False with 0 descendants)
                        if not unrevoked_ids:
                            await cur.execute(
                                """
                                SELECT seq, event_id, root_delegation_id, target_delegation_id,
                                       revoked_delegation_ids, revoked_jtis, preserved_sibling_count,
                                       t0_committed_ns, t1_generated_ns
                                FROM revocation_events
                                WHERE target_delegation_id = %s
                                ORDER BY seq DESC
                                LIMIT 1
                                """,
                                (target_id,),
                            )
                            prior = await cur.fetchone()
                            if prior is not None:
                                return _event_row_to_response(prior, idempotent_replay=True), None

                            await cur.execute(
                                "SELECT COALESCE(MAX(seq), 0) AS head_seq FROM revocation_events"
                            )
                            head_row = await cur.fetchone()
                            head_seq = int(head_row["head_seq"]) if head_row else 0
                            await cur.execute(
                                """
                                SELECT COUNT(*) AS cnt
                                FROM delegations
                                WHERE root_delegation_id = %s
                                  AND status = 'ACTIVE'
                                  AND NOT (delegation_id = ANY(%s))
                                """,
                                (root_id, all_ids),
                            )
                            sib_row = await cur.fetchone()
                            preserved_count = int(sib_row["cnt"]) if sib_row else 0
                            now_ns = time.time_ns()
                            return (
                                RevokeBranchResponse(
                                    event_id=uuid4(),
                                    seq=head_seq,
                                    root_delegation_id=root_id,
                                    target_delegation_id=target_id,
                                    revoked_delegation_ids=all_ids,
                                    revoked_jtis=all_jtis,
                                    preserved_sibling_count=preserved_count,
                                    t0_committed_ns=now_ns,
                                    t1_generated_ns=now_ns,
                                    idempotent_replay=True,
                                ),
                                None,
                            )

                        # 5. Mark target + descendants REVOKED
                        await cur.execute(
                            """
                            UPDATE delegations
                            SET status = 'REVOKED',
                                revoked_at = NOW(),
                                revocation_reason = %s,
                                updated_at = NOW()
                            WHERE delegation_id = ANY(%s)
                              AND status <> 'REVOKED'
                            """,
                            (req.reason.value, unrevoked_ids),
                        )

                        # 6. Count preserved active siblings in the same root tree
                        await cur.execute(
                            """
                            SELECT COUNT(*) AS cnt
                            FROM delegations
                            WHERE root_delegation_id = %s
                              AND status = 'ACTIVE'
                              AND NOT (delegation_id = ANY(%s))
                            """,
                            (root_id, all_ids),
                        )
                        sib_row = await cur.fetchone()
                        preserved_count = int(sib_row["cnt"]) if sib_row else 0

                        # 7. Record timestamps, persist revocation_event, return monotonic seq
                        t0_committed_ns = time.time_ns()
                        event_id = uuid4()
                        event_type = map_event_type(req.reason, len(all_ids))
                        t1_generated_ns = time.time_ns()

                        try:
                            await cur.execute(
                                """
                                INSERT INTO revocation_events (
                                    event_id, event_type, root_delegation_id, target_delegation_id,
                                    include_target, revoked_delegation_ids, revoked_jtis,
                                    preserved_sibling_count, reason, initiated_by, correlation_id,
                                    t0_committed_ns, t1_generated_ns, idempotency_key
                                ) VALUES (
                                    %s, %s, %s, %s,
                                    %s, %s, %s,
                                    %s, %s, %s, %s,
                                    %s, %s, %s
                                )
                                ON CONFLICT (idempotency_key) DO NOTHING
                                RETURNING seq
                                """,
                                (
                                    event_id,
                                    event_type.value,
                                    root_id,
                                    target_id,
                                    req.include_target,
                                    Jsonb([str(x) for x in all_ids]),
                                    Jsonb(all_jtis),
                                    preserved_count,
                                    req.reason.value,
                                    req.initiated_by,
                                    req.correlation_id,
                                    t0_committed_ns,
                                    t1_generated_ns,
                                    req.idempotency_key,
                                ),
                            )
                        except psycopg.errors.UniqueViolation as exc:
                            if req.idempotency_key is not None:
                                raise _IdempotencyConflict() from exc
                            raise

                        seq_row = await cur.fetchone()
                        if seq_row is None:
                            if req.idempotency_key is not None:
                                raise _IdempotencyConflict()
                            raise BrokerRepositoryError(
                                "Failed to insert revocation event: no sequence returned"
                            )
                        seq = int(seq_row["seq"])

                        response = RevokeBranchResponse(
                            event_id=event_id,
                            seq=seq,
                            root_delegation_id=root_id,
                            target_delegation_id=target_id,
                            revoked_delegation_ids=all_ids,
                            revoked_jtis=all_jtis,
                            preserved_sibling_count=preserved_count,
                            t0_committed_ns=t0_committed_ns,
                            t1_generated_ns=t1_generated_ns,
                            idempotent_replay=False,
                        )
                        caep_event = CAEPStreamEvent(
                            event_id=event_id,
                            seq=seq,
                            event_type=event_type,
                            root_delegation_id=root_id,
                            revoked_delegation_ids=all_ids,
                            revoked_jtis=all_jtis,
                            t0_committed_ns=t0_committed_ns,
                            t1_generated_ns=t1_generated_ns,
                            reason=req.reason.value,
                        )
                        return response, caep_event
            except _IdempotencyConflict:
                async with conn.cursor(row_factory=dict_row) as cur:
                    await cur.execute(
                        """
                        SELECT seq, event_id, root_delegation_id, target_delegation_id,
                               revoked_delegation_ids, revoked_jtis, preserved_sibling_count,
                               t0_committed_ns, t1_generated_ns
                        FROM revocation_events
                        WHERE idempotency_key = %s
                        """,
                        (req.idempotency_key,),
                    )
                    existing = await cur.fetchone()
                    if existing is None:
                        raise BrokerRepositoryError(
                            f"Idempotency conflict for key {req.idempotency_key!r}, but no row found"
                        )
                    return _event_row_to_response(existing, idempotent_replay=True), None

    async def get_events_since(self, last_seq: int) -> list[CAEPStreamEvent]:
        async with self._pool.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    """
                    SELECT seq, event_id, event_type, root_delegation_id,
                           revoked_delegation_ids, revoked_jtis,
                           t0_committed_ns, t1_generated_ns, reason
                    FROM revocation_events
                    WHERE seq > %s
                    ORDER BY seq ASC
                    """,
                    (last_seq,),
                )
                rows = await cur.fetchall()
                return [_event_row_to_caep(r) for r in rows]

    async def get_snapshot(self) -> EventsSnapshotResponse:
        async with self._pool.connection() as conn:
            async with conn.transaction():
                async with conn.cursor(row_factory=dict_row) as cur:
                    await cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    await cur.execute(
                        "SELECT COALESCE(MAX(seq), 0) AS head_seq FROM revocation_events"
                    )
                    head_row = await cur.fetchone()
                    head_seq = int(head_row["head_seq"]) if head_row else 0

                    await cur.execute(
                        """
                        SELECT delegation_id, token_jti
                        FROM delegations
                        WHERE status = 'REVOKED'
                        ORDER BY revoked_at ASC NULLS LAST, delegation_id ASC
                        """
                    )
                    rows = await cur.fetchall()
                    return EventsSnapshotResponse(
                        head_seq=head_seq,
                        revoked_delegation_ids=[r["delegation_id"] for r in rows],
                        revoked_jtis=[r["token_jti"] for r in rows],
                        server_time_ns=time.time_ns(),
                    )
