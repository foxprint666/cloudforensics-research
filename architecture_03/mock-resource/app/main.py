"""
Mock MCP Protected Resource Server (:8003).

Requires gateway-injected `X-Gateway-Secret` header so direct bypass attempts
are rejected with HTTP 403 and independently logged.
"""

from __future__ import annotations

import hmac
import logging
import os
import time
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse

from .audit_store import AuditStore, OutcomeType
from .schemas import (
    EnforcementDecision,
    EnforcementMode,
    ResourceAccessLogEntry,
    ToolCallRequest,
    ToolCallResponse,
)

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [mock-mcp-server] %(message)s",
)
logger = logging.getLogger("mock-mcp-server")

SUPPORTED_TOOLS = frozenset({"get_status", "read_mock_record", "execute_mock_action"})


def _get_gateway_secret() -> str:
    return os.getenv("GATEWAY_SECRET", "arch03-gateway-internal-secret")


def _parse_uuid(value: str | None) -> UUID | None:
    if not value:
        return None
    try:
        return UUID(value)
    except ValueError:
        return None


def _parse_enforcement_mode(value: str | None) -> EnforcementMode:
    if not value:
        return EnforcementMode.NONE
    normalized = value.strip().lower()
    if normalized == "sse_local":
        return EnforcementMode.BROKER_SSE
    try:
        return EnforcementMode(normalized)
    except ValueError:
        return EnforcementMode.NONE


def create_app(audit_log_path: str | None = None) -> FastAPI:
    """Create the Mock MCP Protected Resource FastAPI application."""
    resolved_path = audit_log_path if audit_log_path is not None else os.getenv("AUDIT_LOG_PATH")
    store = AuditStore(jsonl_path=resolved_path)

    app = FastAPI(
        title="Arch 03 Mock MCP Protected Resource",
        version="0.1.0",
    )
    app.state.audit_store = store

    @app.get("/")
    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "mock-mcp-server",
            "audit_summary": store.summary(),
        }

    @app.post("/mcp/tools/call")
    async def call_tool(
        payload: ToolCallRequest,
        request: Request,
        x_gateway_secret: str | None = Header(default=None, alias="X-Gateway-Secret"),
        x_token_jti: str | None = Header(default=None, alias="X-Token-Jti"),
        x_delegation_id: str | None = Header(default=None, alias="X-Delegation-Id"),
        x_child_identity: str | None = Header(default=None, alias="X-Child-Identity"),
        x_correlation_id: str | None = Header(default=None, alias="X-Correlation-Id"),
        x_enforcement_mode: str | None = Header(default=None, alias="X-Enforcement-Mode"),
    ) -> JSONResponse:
        t_resource_ns = time.time_ns()
        correlation_id = x_correlation_id or payload.correlation_id
        delegation_id = _parse_uuid(x_delegation_id) or payload.delegation_id
        token_jti = x_token_jti or "unknown"
        expected_secret = _get_gateway_secret()

        # Verify gateway-injected shared secret; reject direct bypass attempts.
        secret_valid = x_gateway_secret is not None and hmac.compare_digest(
            x_gateway_secret, expected_secret
        )
        if not secret_valid:
            entry = ResourceAccessLogEntry(
                correlation_id=correlation_id,
                token_jti=token_jti,
                delegation_id=delegation_id,
                child_identity=x_child_identity,
                tool_name=payload.tool_name,
                via_gateway=False,
                http_status=403,
                t_resource_ns=t_resource_ns,
            )
            store.record(entry, outcome="REJECTED", reason="direct_bypass_or_bad_secret")
            logger.warning(
                "Rejected direct/unauthorized access to tool=%s correlation_id=%s jti=%s",
                payload.tool_name,
                correlation_id,
                token_jti,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Forbidden: missing or invalid X-Gateway-Secret",
                    "outcome": "REJECTED",
                    "resource_audit": entry.model_dump(mode="json"),
                },
            )

        if payload.tool_name not in SUPPORTED_TOOLS:
            entry = ResourceAccessLogEntry(
                correlation_id=correlation_id,
                token_jti=token_jti,
                delegation_id=delegation_id,
                child_identity=x_child_identity,
                tool_name=payload.tool_name,
                via_gateway=True,
                http_status=400,
                t_resource_ns=t_resource_ns,
            )
            store.record(entry, outcome="REJECTED", reason="unsupported_tool")
            return JSONResponse(
                status_code=400,
                content={
                    "detail": f"Unsupported tool: {payload.tool_name}",
                    "outcome": "REJECTED",
                    "resource_audit": entry.model_dump(mode="json"),
                },
            )

        result = _execute_mock_tool(payload.tool_name, payload.arguments, t_resource_ns)
        entry = ResourceAccessLogEntry(
            correlation_id=correlation_id,
            token_jti=token_jti,
            delegation_id=delegation_id,
            child_identity=x_child_identity,
            tool_name=payload.tool_name,
            via_gateway=True,
            http_status=200,
            t_resource_ns=t_resource_ns,
        )
        store.record(entry, outcome="ACCEPTED")

        response = ToolCallResponse(
            correlation_id=correlation_id,
            tool_name=payload.tool_name,
            enforcement_mode=_parse_enforcement_mode(x_enforcement_mode),
            decision=EnforcementDecision.ALLOW,
            http_status=200,
            t4_enforced_ns=t_resource_ns,
            gateway_overhead_ns=0,
            result=result,
            resource_audit=entry,
        )
        return JSONResponse(status_code=200, content=response.model_dump(mode="json"))

    @app.get("/api/v1/audit/logs")
    async def get_audit_logs(
        token_jti: str | None = Query(default=None),
        outcome: OutcomeType | None = Query(default=None),
        via_gateway: bool | None = Query(default=None),
    ) -> dict[str, Any]:
        logs = store.list_logs(token_jti=token_jti, outcome=outcome, via_gateway=via_gateway)
        summary = store.summary()
        return {
            "count": len(logs),
            "total": summary["total"],
            "accepted": summary["accepted"],
            "rejected": summary["rejected"],
            "logs": logs,
        }

    @app.delete("/api/v1/audit/logs")
    async def delete_audit_logs() -> dict[str, int]:
        cleared = store.clear()
        return {"cleared": cleared}

    return app


def _execute_mock_tool(
    tool_name: str, arguments: dict[str, Any], t_resource_ns: int
) -> dict[str, Any]:
    if tool_name == "get_status":
        return {
            "status": "ok",
            "service": "mock-mcp-server",
            "timestamp_ns": t_resource_ns,
        }
    if tool_name == "read_mock_record":
        return {
            "record_id": arguments.get("record_id", "rec-001"),
            "classification": "confidential",
            "data": "mock-forensic-record",
            "timestamp_ns": t_resource_ns,
        }
    return {
        "action": arguments.get("action", "noop"),
        "executed": True,
        "timestamp_ns": t_resource_ns,
    }


app = create_app()
