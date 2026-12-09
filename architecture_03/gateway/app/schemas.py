"""
Pydantic v2 contracts for mcp-gateway (:8002).

Uses frozen Stage 7 contracts from `architecture_03.shared.models.events` when
running from the repository root, with an identical local fallback for
standalone container execution.
"""

from __future__ import annotations

try:
    from architecture_03.shared.models.events import (
        EnforcementDecision,
        EnforcementMode,
        FilterDeltaEntry,
        FilterFrameType,
        GatewayDeltaSync,
        IntrospectResponse,
        ResourceAccessLogEntry,
        ToolCallRequest,
        ToolCallResponse,
    )
except ImportError:  # pragma: no cover - container standalone fallback
    from enum import StrEnum
    from typing import Any
    from uuid import UUID, uuid4

    from pydantic import BaseModel, ConfigDict, Field

    class EnforcementMode(StrEnum):
        BROKER_SSE = "broker_sse"
        RFC7662_INTROSPECT = "rfc7662_introspect"
        NONE = "none"

    class EnforcementDecision(StrEnum):
        ALLOW = "ALLOW"
        DENY_REVOKED = "DENY_REVOKED"
        DENY_EXPIRED = "DENY_EXPIRED"
        DENY_DPOP = "DENY_DPOP"
        DENY_INVALID = "DENY_INVALID"
        FAIL_CLOSED_503 = "FAIL_CLOSED_503"

    class FilterFrameType(StrEnum):
        DELTA = "DELTA"
        SNAPSHOT = "SNAPSHOT"
        HEARTBEAT = "HEARTBEAT"

    class FilterDeltaEntry(BaseModel):
        model_config = ConfigDict(extra="forbid")

        delegation_id: UUID
        token_jti: str = Field(..., min_length=8)
        expires_at_epoch_s: int = Field(..., ge=0)
        reason: str | None = None

    class GatewayDeltaSync(BaseModel):
        model_config = ConfigDict(extra="forbid")

        seq: int = Field(..., ge=0)
        frame_type: FilterFrameType
        published_at_ns: int = Field(..., ge=0)
        entries: list[FilterDeltaEntry] = Field(default_factory=list)

    class IntrospectResponse(BaseModel):
        model_config = ConfigDict(extra="allow")

        active: bool
        sub: str | None = None
        iss: str | None = None
        aud: str | list[str] | None = None
        jti: str | None = None
        exp: int | None = None
        iat: int | None = None
        scope: str | None = None
        client_id: str | None = None
        cnf: dict[str, Any] | None = None
        t_introspect_ns: int | None = Field(default=None, ge=0)

    class ResourceAccessLogEntry(BaseModel):
        model_config = ConfigDict(extra="forbid")

        access_id: UUID = Field(default_factory=uuid4)
        correlation_id: str
        token_jti: str
        delegation_id: UUID | None = None
        child_identity: str | None = None
        tool_name: str
        via_gateway: bool = True
        http_status: int = Field(..., ge=100, le=599)
        t_resource_ns: int = Field(..., ge=0)

    class ToolCallRequest(BaseModel):
        model_config = ConfigDict(extra="forbid")

        tool_name: str = Field(..., min_length=1)
        arguments: dict[str, Any] = Field(default_factory=dict)
        correlation_id: str = Field(..., min_length=1)
        delegation_id: UUID | None = None

    class ToolCallResponse(BaseModel):
        model_config = ConfigDict(extra="forbid")

        correlation_id: str
        tool_name: str
        enforcement_mode: EnforcementMode
        decision: EnforcementDecision
        http_status: int = Field(..., ge=100, le=599)
        t4_enforced_ns: int = Field(..., ge=0)
        gateway_overhead_ns: int = Field(..., ge=0)
        result: dict[str, Any] | None = None
        error: str | None = None
        resource_audit: ResourceAccessLogEntry | None = None


__all__ = [
    "EnforcementDecision",
    "EnforcementMode",
    "FilterDeltaEntry",
    "FilterFrameType",
    "GatewayDeltaSync",
    "IntrospectResponse",
    "ResourceAccessLogEntry",
    "ToolCallRequest",
    "ToolCallResponse",
]
