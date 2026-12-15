"""Async client for MCP Gateway (:8002) and Mock MCP Server (:8003)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx

from architecture_03.shared.models.events import ToolCallRequest, ToolCallResponse

from .config import SimulatorConfig
from .dpop import DPoPKeyPair


@dataclass(frozen=True)
class GatewayCallOutcome:
    http_status: int
    t_client_start_ns: int
    t_client_end_ns: int
    client_rtt_ns: int
    response: ToolCallResponse | None
    raw_error: str | None = None


class GatewayClient:
    """Issues MCP tool calls through mcp-gateway and inspects mock-mcp-server audit logs."""

    def __init__(self, config: SimulatorConfig, http_client: httpx.AsyncClient) -> None:
        self._gateway_url = config.gateway_url
        self._mock_url = config.mock_resource_url
        self._audit_admin_key = config.mock_audit_admin_key
        self._http = http_client

    def _audit_admin_headers(self) -> dict[str, str]:
        """Return X-Audit-Admin-Key header dict when MOCK_AUDIT_ADMIN_KEY is configured."""
        if self._audit_admin_key:
            return {"X-Audit-Admin-Key": self._audit_admin_key}
        return {}

    async def healthz(self) -> dict[str, Any]:
        resp = await self._http.get(f"{self._gateway_url}/healthz")
        resp.raise_for_status()
        return resp.json()

    async def get_status(self) -> dict[str, Any]:
        resp = await self._http.get(f"{self._gateway_url}/api/v1/gateway/status")
        resp.raise_for_status()
        return resp.json()

    async def call_tool(
        self,
        raw_token: str,
        tool_name: str,
        arguments: dict[str, Any] | None,
        correlation_id: str,
        delegation_id: UUID | None = None,
        dpop_key: DPoPKeyPair | None = None,
    ) -> GatewayCallOutcome:
        req_model = ToolCallRequest(
            tool_name=tool_name,
            arguments=arguments or {},
            correlation_id=correlation_id,
            delegation_id=delegation_id,
        )
        target_url = f"{self._gateway_url}/mcp/tools/call"
        if dpop_key is not None:
            headers = {
                "Authorization": f"DPoP {raw_token}",
                "DPoP": dpop_key.build_proof(
                    htm="POST",
                    htu=target_url,
                    access_token=raw_token,
                ),
            }
        else:
            headers = {"Authorization": f"Bearer {raw_token}"}
        if delegation_id is not None:
            headers["X-Delegation-Id"] = str(delegation_id)

        t_start_ns = time.perf_counter_ns()
        resp = await self._http.post(
            target_url,
            json=req_model.model_dump(mode="json"),
            headers=headers,
        )
        t_end_ns = time.perf_counter_ns()

        parsed: ToolCallResponse | None = None
        raw_error: str | None = None
        try:
            parsed = ToolCallResponse.model_validate(resp.json())
        except Exception:
            raw_error = resp.text[:500]

        return GatewayCallOutcome(
            http_status=resp.status_code,
            t_client_start_ns=t_start_ns,
            t_client_end_ns=t_end_ns,
            client_rtt_ns=t_end_ns - t_start_ns,
            response=parsed,
            raw_error=raw_error,
        )

    async def direct_bypass_call(
        self,
        raw_token: str,
        tool_name: str,
        correlation_id: str,
        arguments: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Attempt direct call to mock-mcp-server bypassing mcp-gateway (expected 403)."""
        req_model = ToolCallRequest(
            tool_name=tool_name,
            arguments=arguments or {},
            correlation_id=correlation_id,
        )
        return await self._http.post(
            f"{self._mock_url}/mcp/tools/call",
            json=req_model.model_dump(mode="json"),
            headers={"Authorization": f"Bearer {raw_token}"},
        )

    async def get_audit_logs(self) -> list[dict[str, Any]]:
        resp = await self._http.get(
            f"{self._mock_url}/api/v1/audit/logs",
            headers=self._audit_admin_headers(),
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else data.get("logs", [])

    async def clear_audit_logs(self) -> None:
        resp = await self._http.delete(
            f"{self._mock_url}/api/v1/audit/logs",
            headers=self._audit_admin_headers(),
        )
        resp.raise_for_status()
