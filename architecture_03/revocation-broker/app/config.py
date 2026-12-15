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
        )
