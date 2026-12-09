"""
Architecture 03 Shared Pydantic v2 Contracts (Stage 7 Frozen Models).

Defines the canonical data models shared across:
- revocation-broker (:8001)
- mcp-gateway (:8002)
- mock-mcp-server (:8003)
- agent-simulator
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class DelegationStatus(StrEnum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class RevocationReason(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    TOKEN_TRANSPLANTATION = "token_transplantation"
    DPOP_DOWNGRADE = "dpop_downgrade"
    MANUAL_INCIDENT_RESPONSE = "manual_incident_response"
    UPSTREAM_REVOKE = "upstream_revoke"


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


class CAEPStreamEventType(StrEnum):
    DELEGATION_REVOKED = "DELEGATION_REVOKED"
    BRANCH_PRUNED = "BRANCH_PRUNED"
    DPOP_DOWNGRADE_REVOKED = "DPOP_DOWNGRADE_REVOKED"
    TOKEN_TRANSPLANTATION_REVOKED = "TOKEN_TRANSPLANTATION_REVOKED"


# -----------------------------------------------------------------------------
# 1. Delegation Lineage Models (No raw bearer tokens)
# -----------------------------------------------------------------------------


class DelegationCreateRequest(BaseModel):
    """Request to register a newly minted or exchanged delegation hop."""

    model_config = ConfigDict(extra="forbid")

    delegation_id: UUID = Field(default_factory=uuid4)
    parent_delegation_id: UUID | None = None
    root_delegation_id: UUID | None = None
    child_identity: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    issuer: str = Field(..., min_length=1)
    audience: str = Field(..., min_length=1)
    token_jti: str = Field(..., min_length=8)
    token_fingerprint_sha256: str = Field(
        ...,
        pattern=r"^[0-9a-fA-F]{64}$",
        description="SHA-256 hex digest of the token; raw bearer tokens are never stored.",
    )
    scope: str = ""
    dpop_jkt: str | None = None
    act_chain: list[str] = Field(default_factory=list)
    issued_at: datetime
    expires_at: datetime
    correlation_id: str = Field(..., min_length=1)


class DelegationRecord(BaseModel):
    """Persisted delegation DAG node matching `delegations` PostgreSQL table."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    delegation_id: UUID
    parent_delegation_id: UUID | None = None
    root_delegation_id: UUID
    child_identity: str
    subject: str
    issuer: str
    audience: str
    token_jti: str
    token_fingerprint_sha256: str = Field(..., pattern=r"^[0-9a-fA-F]{64}$")
    scope: str = ""
    dpop_jkt: str | None = None
    act_chain: list[str] = Field(default_factory=list)
    issued_at: datetime
    expires_at: datetime
    status: DelegationStatus = DelegationStatus.ACTIVE
    revoked_at: datetime | None = None
    revocation_reason: str | None = None
    correlation_id: str


# -----------------------------------------------------------------------------
# 2. Branch Revocation Models (Idempotent)
# -----------------------------------------------------------------------------


class RevokeBranchRequest(BaseModel):
    """Idempotent request to prune a compromised delegation subtree."""

    model_config = ConfigDict(extra="forbid")

    target_delegation_id: UUID | None = None
    target_jti: str | None = Field(default=None, min_length=8)
    include_target: bool = True
    reason: RevocationReason
    initiated_by: str = Field(..., min_length=1)
    correlation_id: str = Field(..., min_length=1)
    idempotency_key: str | None = Field(default=None, min_length=1)


class RevokeBranchResponse(BaseModel):
    """Idempotent response returned after committing subtree revocation."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    seq: int = Field(..., ge=1)
    root_delegation_id: UUID
    target_delegation_id: UUID
    revoked_delegation_ids: list[UUID] = Field(default_factory=list)
    revoked_jtis: list[str] = Field(default_factory=list)
    preserved_sibling_count: int = Field(..., ge=0)
    t0_committed_ns: int = Field(..., ge=0)
    t1_generated_ns: int = Field(..., ge=0)
    idempotent_replay: bool = False


# -----------------------------------------------------------------------------
# 3. CAEP / SSF Stream Event (SET-Aligned Local Experimental Adapter)
# -----------------------------------------------------------------------------


class CAEPStreamEvent(BaseModel):
    """
    SET-aligned local experimental adapter payload for CAEP/SSF delegation revocation.
    Aligns with RFC 8417 + draft-nandakumar-oauth-delegation-revocation-01.
    """

    model_config = ConfigDict(extra="forbid")

    event_id: UUID
    seq: int = Field(..., ge=1)
    event_type: CAEPStreamEventType = CAEPStreamEventType.DELEGATION_REVOKED
    root_delegation_id: UUID
    revoked_delegation_ids: list[UUID] = Field(..., min_length=1)
    revoked_jtis: list[str] = Field(..., min_length=1)
    t0_committed_ns: int = Field(..., ge=0)
    t1_generated_ns: int = Field(..., ge=0)
    reason: str = Field(..., min_length=1)


# -----------------------------------------------------------------------------
# 4. Gateway Filter Delta Sync & Fair RFC 7662 Introspection Baseline
# -----------------------------------------------------------------------------


class FilterDeltaEntry(BaseModel):
    """Compact tombstone entry pushed to inline MCP gateways."""

    model_config = ConfigDict(extra="forbid")

    delegation_id: UUID
    token_jti: str = Field(..., min_length=8)
    expires_at_epoch_s: int = Field(..., ge=0)
    reason: str | None = None


class GatewayDeltaSync(BaseModel):
    """SSE / Snapshot frame streamed from revocation-broker to mcp-gateway."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(..., ge=0)
    frame_type: FilterFrameType
    published_at_ns: int = Field(..., ge=0)
    entries: list[FilterDeltaEntry] = Field(default_factory=list)


class IntrospectRequest(BaseModel):
    """RFC 7662 Token Introspection request payload for fair Baseline B."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(..., min_length=1)
    token_type_hint: Literal["access_token", "refresh_token"] = "access_token"


class IntrospectResponse(BaseModel):
    """RFC 7662 Token Introspection response payload for fair Baseline B."""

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


# -----------------------------------------------------------------------------
# 5. Inline Gateway Tool Call & Independent Resource Audit Models
# -----------------------------------------------------------------------------


class ResourceAccessLogEntry(BaseModel):
    """Independent audit entry recorded by mock-mcp-server (:8003)."""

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
    """MCP tools/call request forwarded through mcp-gateway to mock-mcp-server."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str = Field(..., min_length=1)
    delegation_id: UUID | None = None


class ToolCallResponse(BaseModel):
    """Response returned by mcp-gateway with enforcement timing and resource audit."""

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
