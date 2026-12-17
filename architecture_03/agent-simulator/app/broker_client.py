"""Async client for the Architecture 03 Revocation Broker (:8001)."""

from __future__ import annotations

import os
from typing import Any
from uuid import UUID

import httpx

from architecture_03.shared.models.events import (
    DelegationCreateRequest,
    DelegationRecord,
    RevokeBranchRequest,
    RevokeBranchResponse,
)

from .config import SimulatorConfig


class BrokerClient:
    """Communicates with revocation-broker without ever sending raw bearer tokens."""

    def __init__(self, config: SimulatorConfig, http_client: httpx.AsyncClient) -> None:
        self._base = config.broker_url
        self._admin_key = config.broker_admin_key
        self._subscriber_key = (
            getattr(config, "broker_subscriber_key", "")
            or os.getenv("BROKER_SUBSCRIBER_KEY", "")
            or config.broker_admin_key
        ).strip()
        self._http = http_client

    def _admin_headers(self) -> dict[str, str]:
        """Return X-Broker-Admin-Key header dict when BROKER_ADMIN_KEY is configured."""
        if self._admin_key:
            return {"X-Broker-Admin-Key": self._admin_key}
        return {}

    def _subscriber_headers(self) -> dict[str, str]:
        """Return X-Broker-Subscriber-Key header dict when configured."""
        if self._subscriber_key:
            return {"X-Broker-Subscriber-Key": self._subscriber_key}
        return {}

    async def healthz(self) -> dict[str, Any]:
        resp = await self._http.get(f"{self._base}/healthz")
        resp.raise_for_status()
        return resp.json()

    async def register_delegation(self, req: DelegationCreateRequest) -> DelegationRecord:
        resp = await self._http.post(
            f"{self._base}/api/v1/delegations",
            json=req.model_dump(mode="json"),
            headers=self._admin_headers(),
        )
        resp.raise_for_status()
        return DelegationRecord.model_validate(resp.json())

    async def get_delegation(self, delegation_id: UUID) -> DelegationRecord:
        resp = await self._http.get(
            f"{self._base}/api/v1/delegations/{delegation_id}",
            headers=self._admin_headers(),
        )
        resp.raise_for_status()
        return DelegationRecord.model_validate(resp.json())

    async def get_descendants(self, delegation_id: UUID) -> list[DelegationRecord]:
        resp = await self._http.get(
            f"{self._base}/api/v1/delegations/{delegation_id}/descendants",
            headers=self._admin_headers(),
        )
        resp.raise_for_status()
        return [DelegationRecord.model_validate(item) for item in resp.json()]

    async def revoke_branch(self, req: RevokeBranchRequest) -> RevokeBranchResponse:
        resp = await self._http.post(
            f"{self._base}/api/v1/revocations/branch",
            json=req.model_dump(mode="json"),
            headers=self._admin_headers(),
        )
        resp.raise_for_status()
        return RevokeBranchResponse.model_validate(resp.json())

    async def get_snapshot(self) -> dict[str, Any]:
        """Fetch current broker snapshot (supports both /events/snapshot and /filter/snapshot)."""
        headers = self._subscriber_headers()
        resp = await self._http.get(f"{self._base}/api/v1/events/snapshot", headers=headers)
        if resp.status_code == 404:
            resp = await self._http.get(f"{self._base}/api/v1/filter/snapshot", headers=headers)
        resp.raise_for_status()
        return resp.json()
