"""JSON Schema exports for Architecture 03 shared Pydantic v2 models."""

from __future__ import annotations

from typing import Any

from architecture_03.shared.models.events import (
    CAEPStreamEvent,
    DelegationCreateRequest,
    DelegationRecord,
    GatewayDeltaSync,
    IntrospectRequest,
    IntrospectResponse,
    ResourceAccessLogEntry,
    RevokeBranchRequest,
    RevokeBranchResponse,
    ToolCallRequest,
    ToolCallResponse,
)

CONTRACT_MODELS = (
    DelegationCreateRequest,
    DelegationRecord,
    RevokeBranchRequest,
    RevokeBranchResponse,
    CAEPStreamEvent,
    GatewayDeltaSync,
    IntrospectRequest,
    IntrospectResponse,
    ToolCallRequest,
    ToolCallResponse,
    ResourceAccessLogEntry,
)


def get_all_json_schemas() -> dict[str, dict[str, Any]]:
    """Return JSON Schema (draft 2020-12 compatible) dicts keyed by model name."""
    return {model.__name__: model.model_json_schema() for model in CONTRACT_MODELS}


__all__ = ["CONTRACT_MODELS", "get_all_json_schemas"]
