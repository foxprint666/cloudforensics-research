"""Shared and broker-specific Pydantic v2 models."""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

_ARCH03_ROOT = Path(__file__).resolve().parents[2]
if str(_ARCH03_ROOT) not in sys.path:
    sys.path.insert(0, str(_ARCH03_ROOT))

from shared.models.events import (  # noqa: E402
    CAEPStreamEvent,
    CAEPStreamEventType,
    DelegationCreateRequest,
    DelegationRecord,
    DelegationStatus,
    RevocationReason,
    RevokeBranchRequest,
    RevokeBranchResponse,
)


class EventsSnapshotResponse(BaseModel):
    """Point-in-time snapshot for gateway startup and recovery."""

    model_config = ConfigDict(extra="forbid")

    head_seq: int = Field(..., ge=0)
    revoked_delegation_ids: list[UUID] = Field(default_factory=list)
    revoked_jtis: list[str] = Field(default_factory=list)
    server_time_ns: int = Field(..., ge=0)


class HealthResponse(BaseModel):
    """Health and readiness probe payload."""

    model_config = ConfigDict(extra="forbid")

    status: str
    service: str = "revocation-broker"
    postgres: str | None = None


class DelegationCheckResponse(BaseModel):
    """Point-in-time revocation check response for a JTI and/or delegation_id."""

    model_config = ConfigDict(extra="forbid")

    revoked: bool
    status: str | None = None
    delegation_id: str | None = None


__all__ = [
    "CAEPStreamEvent",
    "CAEPStreamEventType",
    "DelegationCheckResponse",
    "DelegationCreateRequest",
    "DelegationRecord",
    "DelegationStatus",
    "EventsSnapshotResponse",
    "HealthResponse",
    "RevocationReason",
    "RevokeBranchRequest",
    "RevokeBranchResponse",
]
