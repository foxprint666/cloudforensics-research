"""In-memory async repository double for unit testing FastAPI routes and SSE."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from app.models import (
    CAEPStreamEvent,
    DelegationCheckResponse,
    DelegationCreateRequest,
    DelegationRecord,
    DelegationStatus,
    EventsSnapshotResponse,
    RevokeBranchRequest,
    RevokeBranchResponse,
)
from app.repository import (
    DelegationNotFoundError,
    DuplicateDelegationError,
    InvalidDelegationError,
    ParentDelegationExpiredError,
    ParentDelegationNotFoundError,
    ParentDelegationRevokedError,
    map_event_type,
)


class FakeBrokerRepository:
    """In-memory implementation of BrokerRepository for deterministic unit tests."""

    def __init__(self) -> None:
        self.delegations: dict[UUID, DelegationRecord] = {}
        self.jti_index: dict[str, UUID] = {}
        self.events: list[CAEPStreamEvent] = []
        self.responses_by_idempotency: dict[str, RevokeBranchResponse] = {}
        self.responses_by_target: dict[UUID, RevokeBranchResponse] = {}
        self.ready: bool = True
        self._lock = asyncio.Lock()

    async def init_schema(self, schema_sql_path: Path) -> None:
        _ = schema_sql_path.read_text(encoding="utf-8")

    async def check_ready(self) -> bool:
        return self.ready

    async def create_delegation(self, req: DelegationCreateRequest) -> DelegationRecord:
        if req.expires_at <= req.issued_at:
            raise InvalidDelegationError("expires_at must be strictly after issued_at")

        async with self._lock:
            if req.delegation_id in self.delegations or req.token_jti in self.jti_index:
                raise DuplicateDelegationError(
                    "Delegation with this delegation_id or token_jti already exists"
                )

            if req.parent_delegation_id is None:
                root_id = req.delegation_id
            else:
                parent = self.delegations.get(req.parent_delegation_id)
                if parent is None:
                    raise ParentDelegationNotFoundError(
                        f"Parent delegation {req.parent_delegation_id} not found"
                    )
                if parent.status == DelegationStatus.REVOKED:
                    raise ParentDelegationRevokedError(
                        f"Parent delegation {req.parent_delegation_id} is already REVOKED"
                    )
                if parent.status == DelegationStatus.EXPIRED:
                    raise ParentDelegationExpiredError(
                        f"Parent delegation {req.parent_delegation_id} is already EXPIRED"
                    )
                parent_expires = parent.expires_at
                if parent_expires.tzinfo is None:
                    parent_expires = parent_expires.replace(tzinfo=timezone.utc)
                if parent_expires <= datetime.now(timezone.utc):
                    raise ParentDelegationExpiredError(
                        f"Parent delegation {req.parent_delegation_id} has expired"
                    )
                root_id = parent.root_delegation_id

            record = DelegationRecord(
                delegation_id=req.delegation_id,
                parent_delegation_id=req.parent_delegation_id,
                root_delegation_id=root_id,
                child_identity=req.child_identity,
                subject=req.subject,
                issuer=req.issuer,
                audience=req.audience,
                token_jti=req.token_jti,
                token_fingerprint_sha256=req.token_fingerprint_sha256,
                scope=req.scope,
                dpop_jkt=req.dpop_jkt,
                act_chain=list(req.act_chain),
                issued_at=req.issued_at,
                expires_at=req.expires_at,
                status=DelegationStatus.ACTIVE,
                revoked_at=None,
                revocation_reason=None,
                correlation_id=req.correlation_id,
            )
            self.delegations[record.delegation_id] = record
            self.jti_index[record.token_jti] = record.delegation_id
            return record

    async def get_delegation(self, delegation_id: UUID) -> DelegationRecord:
        rec = self.delegations.get(delegation_id)
        if rec is None:
            raise DelegationNotFoundError(f"Delegation {delegation_id} not found")
        return rec

    async def check_delegation(
        self, *, jti: str | None = None, delegation_id: UUID | None = None
    ) -> DelegationCheckResponse:
        matches: list[DelegationRecord] = []
        if jti is not None and jti in self.jti_index:
            matches.append(self.delegations[self.jti_index[jti]])
        if delegation_id is not None and delegation_id in self.delegations:
            rec = self.delegations[delegation_id]
            if rec not in matches:
                matches.append(rec)

        if not matches:
            return DelegationCheckResponse(revoked=False, status=None, delegation_id=None)

        for rec in matches:
            if rec.status == DelegationStatus.REVOKED:
                return DelegationCheckResponse(
                    revoked=True,
                    status=rec.status.value,
                    delegation_id=str(rec.delegation_id),
                )

        chosen = matches[0]
        return DelegationCheckResponse(
            revoked=False,
            status=chosen.status.value,
            delegation_id=str(chosen.delegation_id),
        )

    def _collect_subtree(self, target_id: UUID, include_self: bool) -> list[DelegationRecord]:
        children_by_parent: dict[UUID | None, list[DelegationRecord]] = {}
        for rec in self.delegations.values():
            children_by_parent.setdefault(rec.parent_delegation_id, []).append(rec)

        result: list[DelegationRecord] = []
        queue: list[UUID] = [target_id]
        while queue:
            curr = queue.pop(0)
            rec = self.delegations[curr]
            if include_self or curr != target_id:
                result.append(rec)
            for child in children_by_parent.get(curr, []):
                queue.append(child.delegation_id)
        result.sort(key=lambda r: (r.issued_at, str(r.delegation_id)))
        return result

    async def get_descendants(
        self, delegation_id: UUID, include_self: bool = False
    ) -> list[DelegationRecord]:
        if delegation_id not in self.delegations:
            raise DelegationNotFoundError(f"Delegation {delegation_id} not found")
        return self._collect_subtree(delegation_id, include_self=include_self)

    async def revoke_branch(
        self, req: RevokeBranchRequest
    ) -> tuple[RevokeBranchResponse, CAEPStreamEvent | None]:
        async with self._lock:
            if req.idempotency_key is not None and req.idempotency_key in self.responses_by_idempotency:
                prior = self.responses_by_idempotency[req.idempotency_key]
                return prior.model_copy(update={"idempotent_replay": True}), None

            target_id = req.target_delegation_id
            if target_id is None:
                assert req.target_jti is not None
                target_id = self.jti_index.get(req.target_jti)
                if target_id is None:
                    raise DelegationNotFoundError(
                        f"Delegation with token_jti {req.target_jti} not found"
                    )

            target = self.delegations.get(target_id)
            if target is None:
                raise DelegationNotFoundError(f"Delegation {target_id} not found")

            subtree = self._collect_subtree(target_id, include_self=req.include_target)
            subtree_sorted = sorted(subtree, key=lambda r: str(r.delegation_id))
            all_ids = [r.delegation_id for r in subtree_sorted]
            all_jtis = [r.token_jti for r in subtree_sorted]
            unrevoked = [r for r in subtree_sorted if r.status != DelegationStatus.REVOKED]

            if not unrevoked:
                if target_id in self.responses_by_target:
                    prior = self.responses_by_target[target_id]
                    return prior.model_copy(update={"idempotent_replay": True}), None
                now_ns = time.time_ns()
                preserved = sum(
                    1
                    for r in self.delegations.values()
                    if r.root_delegation_id == target.root_delegation_id
                    and r.status == DelegationStatus.ACTIVE
                    and r.delegation_id not in set(all_ids)
                )
                return (
                    RevokeBranchResponse(
                        event_id=uuid4(),
                        seq=len(self.events),
                        root_delegation_id=target.root_delegation_id,
                        target_delegation_id=target_id,
                        revoked_delegation_ids=all_ids,
                        revoked_jtis=all_jtis,
                        preserved_sibling_count=preserved,
                        t0_committed_ns=now_ns,
                        t1_generated_ns=now_ns,
                        idempotent_replay=True,
                    ),
                    None,
                )

            now_dt = datetime.now(timezone.utc)
            for rec in unrevoked:
                self.delegations[rec.delegation_id] = rec.model_copy(
                    update={
                        "status": DelegationStatus.REVOKED,
                        "revoked_at": now_dt,
                        "revocation_reason": req.reason.value,
                    }
                )

            preserved_count = sum(
                1
                for r in self.delegations.values()
                if r.root_delegation_id == target.root_delegation_id
                and r.status == DelegationStatus.ACTIVE
                and r.delegation_id not in set(all_ids)
            )
            t0_committed_ns = time.time_ns()
            event_id = uuid4()
            seq = len(self.events) + 1
            event_type = map_event_type(req.reason, len(all_ids))
            t1_generated_ns = time.time_ns()

            response = RevokeBranchResponse(
                event_id=event_id,
                seq=seq,
                root_delegation_id=target.root_delegation_id,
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
                root_delegation_id=target.root_delegation_id,
                revoked_delegation_ids=all_ids,
                revoked_jtis=all_jtis,
                t0_committed_ns=t0_committed_ns,
                t1_generated_ns=t1_generated_ns,
                reason=req.reason.value,
            )
            self.events.append(caep_event)
            self.responses_by_target[target_id] = response
            if req.idempotency_key is not None:
                self.responses_by_idempotency[req.idempotency_key] = response
            return response, caep_event

    async def get_events_since(self, last_seq: int) -> list[CAEPStreamEvent]:
        return [e for e in self.events if e.seq > last_seq]

    async def get_snapshot(self) -> EventsSnapshotResponse:
        revoked = [
            r for r in self.delegations.values() if r.status == DelegationStatus.REVOKED
        ]
        return EventsSnapshotResponse(
            head_seq=len(self.events),
            revoked_delegation_ids=[r.delegation_id for r in revoked],
            revoked_jtis=[r.token_jti for r in revoked],
            server_time_ns=time.time_ns(),
        )
