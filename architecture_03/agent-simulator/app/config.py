"""Configuration for Architecture 03 Multi-Agent Simulator & Experiment Harness."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ClientCredentials:
    client_id: str
    client_secret: str


@dataclass(frozen=True)
class SimulatorConfig:
    """Environment-driven configuration matching ports_and_urls.md."""

    keycloak_token_url: str = field(
        default_factory=lambda: os.getenv(
            "KEYCLOAK_TOKEN_URL",
            "http://keycloak:8080/realms/arch03/protocol/openid-connect/token",
        )
    )
    gateway_url: str = field(
        default_factory=lambda: os.getenv("GATEWAY_URL", "http://mcp-gateway:8002").rstrip("/")
    )
    broker_url: str = field(
        default_factory=lambda: os.getenv("BROKER_URL", "http://revocation-broker:8001").rstrip("/")
    )
    broker_admin_key: str = field(
        default_factory=lambda: os.getenv("BROKER_ADMIN_KEY", "")
    )
    mock_resource_url: str = field(
        default_factory=lambda: os.getenv("MOCK_RESOURCE_URL", "http://mock-mcp-server:8003").rstrip("/")
    )
    mock_audit_admin_key: str = field(
        default_factory=lambda: os.getenv("MOCK_AUDIT_ADMIN_KEY", "")
    )
    results_dir: str = field(
        default_factory=lambda: os.getenv("EXPERIMENT_RESULTS_DIR", "/results")
    )
    random_seed: int = field(
        default_factory=lambda: int(os.getenv("RANDOM_SEED", "42"))
    )

    human_username: str = field(
        default_factory=lambda: os.getenv("SIM_HUMAN_USERNAME", "alice")
    )
    human_password: str = field(
        default_factory=lambda: os.getenv("SIM_HUMAN_PASSWORD", "alice-local-dev-pass")
    )

    clients: dict[str, ClientCredentials] = field(
        default_factory=lambda: {
            "agent-a": ClientCredentials(
                "agent-a",
                os.getenv("AGENT_A_SECRET", "agent-a-local-secret"),
            ),
            "agent-b": ClientCredentials(
                "agent-b",
                os.getenv("AGENT_B_SECRET", "agent-b-local-secret"),
            ),
            "agent-c": ClientCredentials(
                "agent-c",
                os.getenv("AGENT_C_SECRET", "agent-c-local-secret"),
            ),
            "agent-d": ClientCredentials(
                "agent-d",
                os.getenv("AGENT_D_SECRET", "agent-d-local-secret"),
            ),
        }
    )
    request_timeout_s: float = field(
        default_factory=lambda: float(os.getenv("SIM_TIMEOUT_S", "10.0"))
    )
    use_dpop: bool = field(
        default_factory=lambda: os.getenv("USE_DPOP", "false").lower() in ("1", "true", "yes")
    )
