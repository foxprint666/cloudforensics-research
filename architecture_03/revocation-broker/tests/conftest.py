"""Pytest fixtures for Revocation Broker unit tests."""

from __future__ import annotations

import hashlib
import sys
from collections.abc import AsyncIterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio

BROKER_ROOT = Path(__file__).resolve().parents[1]
if str(BROKER_ROOT) not in sys.path:
    sys.path.insert(0, str(BROKER_ROOT))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.sse import SSEBroadcaster  # noqa: E402
from tests.fake_repository import FakeBrokerRepository  # noqa: E402


def make_delegation_payload(
    *,
    delegation_id: UUID | None = None,
    parent_delegation_id: UUID | None = None,
    root_delegation_id: UUID | None = None,
    child_identity: str = "agent-worker-1",
    token_jti: str | None = None,
    correlation_id: str = "corr-test-001",
) -> dict[str, object]:
    did = delegation_id or uuid4()
    jti = token_jti or f"jti-{did.hex[:16]}"
    fp = hashlib.sha256(jti.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    payload: dict[str, object] = {
        "delegation_id": str(did),
        "parent_delegation_id": str(parent_delegation_id) if parent_delegation_id else None,
        "root_delegation_id": str(root_delegation_id) if root_delegation_id else None,
        "child_identity": child_identity,
        "subject": "user-alice",
        "issuer": "http://keycloak:8080/realms/arch03",
        "audience": "mcp-gateway",
        "token_jti": jti,
        "token_fingerprint_sha256": fp,
        "scope": "mcp:tools:read",
        "dpop_jkt": None,
        "act_chain": [child_identity],
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=15)).isoformat(),
        "correlation_id": correlation_id,
    }
    return payload


@pytest.fixture
def fake_repo() -> FakeBrokerRepository:
    return FakeBrokerRepository()


@pytest.fixture
def broadcaster() -> SSEBroadcaster:
    return SSEBroadcaster()


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        app_env="test",
        log_level="DEBUG",
        postgres_host="localhost",
        postgres_port=5432,
        postgres_db="keycloak",
        postgres_user="keycloak",
        postgres_password="test_password",
        database_url=None,
        sse_heartbeat_sec=0.05,
        schema_sql_path=BROKER_ROOT.parent / "shared" / "contracts" / "delegation_schema.sql",
        broker_admin_key="test-broker-admin-key",
    )


@pytest_asyncio.fixture
async def client(
    fake_repo: FakeBrokerRepository,
    broadcaster: SSEBroadcaster,
    test_settings: Settings,
) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(repository=fake_repo, broadcaster=broadcaster, settings=test_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers={"X-Broker-Admin-Key": test_settings.broker_admin_key},
        ) as ac:
            yield ac
