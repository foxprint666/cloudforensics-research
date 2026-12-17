"""Configuration for the Revocation Broker & Delegation Registry."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _default_schema_path() -> Path:
    # architecture_03/revocation-broker/app/config.py -> architecture_03/shared/contracts/delegation_schema.sql
    return Path(__file__).resolve().parents[2] / "shared" / "contracts" / "delegation_schema.sql"


@dataclass(frozen=True, slots=True)
class Settings:
    app_env: str
    log_level: str
    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_user: str
    postgres_password: str
    database_url: str | None
    sse_heartbeat_sec: float
    schema_sql_path: Path
    broker_admin_key: str = ""
    broker_subscriber_key: str = ""
    require_signed_set: bool = False
    set_issuer: str = "http://revocation-broker:8001"
    set_audience: str = "mcp-gateway"
    set_ttl_sec: int = 300
    set_signing_private_key_pem: str | None = None
    set_signing_kid: str | None = None
    set_previous_jwks_json: str | None = None

    @property
    def dsn(self) -> str:
        if self.database_url:
            return self.database_url
        return (
            f"postgresql://{self.postgres_user}:{self.postgres_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @classmethod
    def from_env(cls) -> Settings:
        schema_override = os.getenv("SCHEMA_SQL_PATH")
        return cls(
            app_env=os.getenv("APP_ENV", "local-lab"),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
            postgres_host=os.getenv("POSTGRES_HOST", "postgres"),
            postgres_port=int(os.getenv("POSTGRES_PORT", "5432")),
            postgres_db=os.getenv("POSTGRES_DB") or os.getenv("KC_DB_NAME", "keycloak"),
            postgres_user=os.getenv("POSTGRES_USER") or os.getenv("KC_DB_USER", "keycloak"),
            postgres_password=os.getenv("POSTGRES_PASSWORD")
            or os.getenv("KC_DB_PASSWORD", "arch03_dev_pg_pass"),
            database_url=os.getenv("DATABASE_URL"),
            sse_heartbeat_sec=float(os.getenv("SSE_HEARTBEAT_SEC", "2")),
            schema_sql_path=Path(schema_override) if schema_override else _default_schema_path(),
            broker_admin_key=os.getenv("BROKER_ADMIN_KEY", ""),
            broker_subscriber_key=os.getenv("BROKER_SUBSCRIBER_KEY", ""),
            require_signed_set=os.getenv("REQUIRE_SIGNED_SET", "false").lower() in ("1", "true", "yes"),
            set_issuer=os.getenv("SET_ISSUER", "http://revocation-broker:8001"),
            set_audience=os.getenv("SET_AUDIENCE", "mcp-gateway"),
            set_ttl_sec=int(os.getenv("SET_TTL_SEC", "300")),
            set_signing_private_key_pem=os.getenv("SET_SIGNING_PRIVATE_KEY_PEM"),
            set_signing_kid=os.getenv("SET_SIGNING_KID"),
            set_previous_jwks_json=os.getenv("SET_PREVIOUS_JWKS_JSON"),
        )
