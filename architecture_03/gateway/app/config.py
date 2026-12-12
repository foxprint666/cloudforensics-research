"""Configuration settings for mcp-gateway (:8002)."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .schemas import EnforcementMode


def parse_enforcement_mode(raw: str | None) -> EnforcementMode:
    """Normalize ENFORCEMENT_MODE env var (`sse_local` maps to `broker_sse`)."""
    value = (raw or "broker_sse").strip().lower()
    if value in ("sse_local", "broker_sse"):
        return EnforcementMode.BROKER_SSE
    if value == "rfc7662_introspect":
        return EnforcementMode.RFC7662_INTROSPECT
    if value == "none":
        return EnforcementMode.NONE
    raise ValueError(f"Unsupported ENFORCEMENT_MODE: {raw!r}")


@dataclass(frozen=True, slots=True)
class GatewaySettings:
    """Immutable runtime configuration loaded from environment variables."""

    app_env: str
    log_level: str
    enforcement_mode: EnforcementMode
    keycloak_jwks_url: str
    keycloak_introspect_url: str
    keycloak_client_id: str
    keycloak_client_secret: str
    keycloak_issuers: tuple[str, ...]
    keycloak_audiences: tuple[str, ...]
    broker_base_url: str
    broker_sse_url: str
    broker_snapshot_url: str
    upstream_mcp_url: str
    gateway_secret: str
    max_staleness_ms: int
    jwks_cache_ttl_sec: int
    broker_check_in_introspect: bool
    broker_admin_key: str = ""
    sse_heartbeat_sec: float = 2.0

    @classmethod
    def from_env(cls) -> GatewaySettings:
        """Load settings from process environment."""
        raw_issuers = os.getenv(
            "KEYCLOAK_ISSUER",
            "http://keycloak:8080/realms/arch03,http://127.0.0.1:8080/realms/arch03,http://localhost:8080/realms/arch03",
        )
        issuers = tuple(item.strip() for item in raw_issuers.split(",") if item.strip())
        raw_audiences = os.getenv(
            "KEYCLOAK_AUDIENCE",
            "mcp-gateway,agent-a,agent-b,agent-c,agent-d",
        )
        audiences = tuple(item.strip() for item in raw_audiences.split(",") if item.strip())
        broker_sse = os.getenv(
            "BROKER_SSE_URL", "http://revocation-broker:8001/api/v1/filter/stream"
        )
        broker_base = os.getenv(
            "BROKER_BASE_URL",
            broker_sse.split("/api/")[0] if "/api/" in broker_sse else "http://revocation-broker:8001",
        )
        raw_secrets = os.getenv("GATEWAY_INTERNAL_SECRETS", "")
        parsed_secrets = [item.strip() for item in raw_secrets.split(",") if item.strip()]
        gateway_secret = (os.getenv("GATEWAY_SECRET") or "").strip() or (
            parsed_secrets[0] if parsed_secrets else ""
        )
        if not gateway_secret:
            raise RuntimeError(
                "GATEWAY_SECRET or GATEWAY_INTERNAL_SECRETS must be configured"
            )
        return cls(
            app_env=os.getenv("APP_ENV", "local-lab"),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            enforcement_mode=parse_enforcement_mode(os.getenv("ENFORCEMENT_MODE", "broker_sse")),
            keycloak_jwks_url=os.getenv(
                "KEYCLOAK_JWKS_URL",
                "http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
            ),
            keycloak_introspect_url=os.getenv(
                "KEYCLOAK_INTROSPECT_URL",
                "http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
            ),
            keycloak_client_id=os.getenv("KEYCLOAK_CLIENT_ID", "mcp-gateway"),
            keycloak_client_secret=os.getenv("KEYCLOAK_CLIENT_SECRET", "mcp-gateway-local-secret"),
            keycloak_issuers=issuers,
            keycloak_audiences=audiences,
            broker_base_url=broker_base,
            broker_sse_url=broker_sse,
            broker_snapshot_url=os.getenv(
                "BROKER_SNAPSHOT_URL", "http://revocation-broker:8001/api/v1/filter/snapshot"
            ),
            upstream_mcp_url=os.getenv("UPSTREAM_MCP_URL", "http://mock-mcp-server:8003"),
            gateway_secret=gateway_secret,
            max_staleness_ms=int(os.getenv("MAX_STALENESS_MS", "5000")),
            jwks_cache_ttl_sec=int(os.getenv("JWKS_CACHE_TTL_SEC", "300")),
            broker_check_in_introspect=os.getenv("BROKER_CHECK_IN_INTROSPECT", "true").lower()
            in ("1", "true", "yes"),
            broker_admin_key=os.getenv("BROKER_ADMIN_KEY", "").strip(),
            sse_heartbeat_sec=float(os.getenv("SSE_HEARTBEAT_SEC", "2.0")),
        )
