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
    if value in ("rfc7662_introspect", "rfc7662_cached"):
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
    revocation_cache_max_entries: int = 100_000
    broker_admin_key: str = ""
    broker_subscriber_key: str = ""
    sse_heartbeat_sec: float = 2.0
    require_dpop: bool = False
    dpop_max_age_sec: int = 60
    dpop_clock_skew_sec: int = 10
    dpop_replay_cache_max_entries: int = 100_000
    dpop_expected_htu: str | None = None
    redis_url: str = ""
    redis_timeout_sec: float = 1.0
    require_signed_set: bool = False
    broker_jwks_url: str = "http://revocation-broker:8001/.well-known/jwks.json"
    set_allowed_issuers: tuple[str, ...] = (
        "http://revocation-broker:8001",
        "http://127.0.0.1:8001",
        "http://localhost:8001",
    )
    set_expected_audience: str = "mcp-gateway"
    set_max_age_sec: int = 300
    set_clock_skew_sec: int = 10
    introspect_cache_ttl_ms: int = 0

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
            revocation_cache_max_entries=int(os.getenv("REVOCATION_CACHE_MAX_ENTRIES", "100000")),
            broker_admin_key=os.getenv("BROKER_ADMIN_KEY", "").strip(),
            broker_subscriber_key=(
                os.getenv("BROKER_SUBSCRIBER_KEY", "").strip()
                or os.getenv("BROKER_ADMIN_KEY", "").strip()
            ),
            sse_heartbeat_sec=float(os.getenv("SSE_HEARTBEAT_SEC", "2.0")),
            require_dpop=os.getenv("REQUIRE_DPOP", "false").lower() in ("1", "true", "yes"),
            dpop_max_age_sec=int(os.getenv("DPOP_MAX_AGE_SEC", "60")),
            dpop_clock_skew_sec=int(os.getenv("DPOP_CLOCK_SKEW_SEC", "10")),
            dpop_replay_cache_max_entries=int(os.getenv("DPOP_REPLAY_CACHE_MAX_ENTRIES", "100000")),
            dpop_expected_htu=os.getenv("DPOP_EXPECTED_HTU") or None,
            redis_url=os.getenv("REDIS_URL", "").strip(),
            redis_timeout_sec=float(os.getenv("REDIS_TIMEOUT_SEC", "1.0")),
            require_signed_set=os.getenv("REQUIRE_SIGNED_SET", "false").lower() in ("1", "true", "yes"),
            broker_jwks_url=os.getenv(
                "BROKER_JWKS_URL",
                f"{broker_base.rstrip('/')}/.well-known/jwks.json",
            ),
            set_allowed_issuers=tuple(
                item.strip()
                for item in os.getenv(
                    "SET_ALLOWED_ISSUERS",
                    "http://revocation-broker:8001,http://127.0.0.1:8001,http://localhost:8001",
                ).split(",")
                if item.strip()
            ),
            set_expected_audience=os.getenv("SET_EXPECTED_AUDIENCE", "mcp-gateway"),
            set_max_age_sec=int(os.getenv("SET_MAX_AGE_SEC", "300")),
            set_clock_skew_sec=int(os.getenv("SET_CLOCK_SKEW_SEC", "10")),
            introspect_cache_ttl_ms=int(
                os.getenv(
                    "INTROSPECT_CACHE_TTL_MS",
                    "1000"
                    if (os.getenv("ENFORCEMENT_MODE") or "").strip().lower() == "rfc7662_cached"
                    else "0",
                )
            ),
        )
