"""
Inline MCP Enforcement Gateway (:8002).

Supports:
- `broker_sse` / `sse_local`: Sub-millisecond local O(1) revocation filter synced
  via SSE delta stream + snapshot resync, failing closed (`503 GATEWAY_STATE_STALE`)
  when `now_ns - last_sync_ns > MAX_STALENESS_MS * 1_000_000`.
- `rfc7662_introspect`: Fair synchronous baseline calling Keycloak `/introspect`
  + Broker delegation status check on every request.
- `none`: Signature/expiry check only (baseline control).
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse

from .config import GatewaySettings
from .jwks_client import JWKSClient, TokenValidationError, VerifiedTokenClaims, verify_bearer_jwt
from .revocation_cache import RevocationFilterCache
from .schemas import (
    EnforcementDecision,
    EnforcementMode,
    IntrospectResponse,
    ResourceAccessLogEntry,
    ToolCallRequest,
    ToolCallResponse,
)
from .sse_sync import SSESyncWorker

logger = logging.getLogger("mcp-gateway")


def _configure_logging(level_name: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level_name, logging.INFO),
        format="%(asctime)s %(levelname)s [mcp-gateway] %(message)s",
    )


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1].strip()


def _deny_response(
    *,
    correlation_id: str,
    tool_name: str,
    mode: EnforcementMode,
    decision: EnforcementDecision,
    http_status: int,
    error: str,
    t_start_mono_ns: int,
) -> JSONResponse:
    t4_ns = time.time_ns()
    overhead_ns = max(0, time.monotonic_ns() - t_start_mono_ns)
    body = ToolCallResponse(
        correlation_id=correlation_id,
        tool_name=tool_name,
        enforcement_mode=mode,
        decision=decision,
        http_status=http_status,
        t4_enforced_ns=t4_ns,
        gateway_overhead_ns=overhead_ns,
        result=None,
        error=error,
        resource_audit=None,
    )
    return JSONResponse(status_code=http_status, content=body.model_dump(mode="json"))


def create_app(
    settings: GatewaySettings | None = None,
    *,
    enable_background_sse: bool = True,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create the Inline MCP Gateway FastAPI application."""
    cfg = settings or GatewaySettings.from_env()
    _configure_logging(cfg.log_level)

    cache = RevocationFilterCache()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        client_kwargs: dict[str, Any] = {}
        if http_transport is not None:
            client_kwargs["transport"] = http_transport
        http_client = httpx.AsyncClient(**client_kwargs)
        jwks_client = JWKSClient(
            cfg.keycloak_jwks_url,
            http_client,
            cache_ttl_sec=cfg.jwks_cache_ttl_sec,
        )
        sse_worker = SSESyncWorker(
            cache=cache,
            http_client=http_client,
            sse_url=cfg.broker_sse_url,
            snapshot_url=cfg.broker_snapshot_url,
            sse_heartbeat_sec=cfg.sse_heartbeat_sec,
        )
        app.state.http_client = http_client
        app.state.jwks_client = jwks_client
        app.state.sse_worker = sse_worker

        if cfg.enforcement_mode == EnforcementMode.BROKER_SSE and enable_background_sse:
            sse_worker.start()

        try:
            yield
        finally:
            await sse_worker.stop()
            await http_client.aclose()

    app = FastAPI(
        title="Arch 03 Inline MCP Enforcement Gateway",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.cache = cache

    @app.get("/")
    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "mcp-gateway",
            "enforcement_mode": cfg.enforcement_mode.value,
        }

    @app.get("/health/ready")
    async def health_ready() -> JSONResponse:
        if cfg.enforcement_mode == EnforcementMode.BROKER_SSE:
            stale = cache.is_stale(cfg.max_staleness_ms)
            if stale:
                return JSONResponse(
                    status_code=503,
                    content={
                        "ready": False,
                        "reason": "GATEWAY_STATE_STALE",
                        "head_seq": cache.head_seq,
                        "last_sync_ns": cache.last_sync_ns,
                    },
                )
        return JSONResponse(
            status_code=200,
            content={
                "ready": True,
                "enforcement_mode": cfg.enforcement_mode.value,
                "head_seq": cache.head_seq,
            },
        )

    @app.get("/api/v1/gateway/status")
    async def gateway_status() -> dict[str, Any]:
        stale = (
            cache.is_stale(cfg.max_staleness_ms)
            if cfg.enforcement_mode == EnforcementMode.BROKER_SSE
            else False
        )
        return {
            "enforcement_mode": cfg.enforcement_mode.value,
            "head_seq": cache.head_seq,
            "last_sync_ns": cache.last_sync_ns,
            "t2_received_ns": cache.t2_received_ns,
            "t3_updated_ns": cache.t3_updated_ns,
            "stale": stale,
            "revoked_count": cache.revoked_count,
            "sse_connected": cache.sse_connected,
        }

    @app.post("/mcp/tools/call")
    async def mcp_tools_call(
        payload: ToolCallRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
        x_delegation_id: str | None = Header(default=None, alias="X-Delegation-Id"),
    ) -> JSONResponse:
        t_start_mono_ns = time.monotonic_ns()
        token = _extract_bearer_token(authorization)
        if token is None:
            return _deny_response(
                correlation_id=payload.correlation_id,
                tool_name=payload.tool_name,
                mode=cfg.enforcement_mode,
                decision=EnforcementDecision.DENY_INVALID,
                http_status=401,
                error="missing_bearer_token",
                t_start_mono_ns=t_start_mono_ns,
            )

        jwks_client: JWKSClient = app.state.jwks_client
        http_client: httpx.AsyncClient = app.state.http_client

        # 1. Fail-closed staleness check FIRST in sse_local / broker_sse mode
        if cfg.enforcement_mode == EnforcementMode.BROKER_SSE:
            if cache.is_stale(cfg.max_staleness_ms):
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.FAIL_CLOSED_503,
                    http_status=503,
                    error="GATEWAY_STATE_STALE",
                    t_start_mono_ns=t_start_mono_ns,
                )

        # 2. Cryptographic JWT validation (signature, iss, aud, exp, jti)
        try:
            claims: VerifiedTokenClaims = await verify_bearer_jwt(
                token,
                jwks_client,
                allowed_issuers=cfg.keycloak_issuers,
                expected_audience=cfg.keycloak_audiences,
            )
        except TokenValidationError as exc:
            logger.info(
                "JWT rejected correlation_id=%s decision=%s reason=%s",
                payload.correlation_id,
                exc.decision.value,
                exc.reason,
            )
            return _deny_response(
                correlation_id=payload.correlation_id,
                tool_name=payload.tool_name,
                mode=cfg.enforcement_mode,
                decision=exc.decision,
                http_status=401,
                error=exc.reason,
                t_start_mono_ns=t_start_mono_ns,
            )

        x_del_clean = x_delegation_id.strip() if x_delegation_id else None
        x_del_clean = x_del_clean or None
        body_del_clean = str(payload.delegation_id) if payload.delegation_id else None

        if claims.delegation_id:
            if (x_del_clean and x_del_clean != claims.delegation_id) or (
                body_del_clean and body_del_clean != claims.delegation_id
            ):
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_INVALID,
                    http_status=401,
                    error="delegation_id_mismatch",
                    t_start_mono_ns=t_start_mono_ns,
                )

        effective_delegation_id = claims.delegation_id or x_del_clean or body_del_clean

        # 3. Mode-specific revocation enforcement
        if cfg.enforcement_mode == EnforcementMode.BROKER_SSE:
            if cache.is_revoked(
                jti=claims.jti,
                delegation_id=effective_delegation_id,
                ancestors=claims.ancestors,
            ):
                logger.info(
                    "Blocked revoked delegation jti=%s delegation_id=%s correlation_id=%s",
                    claims.jti,
                    effective_delegation_id,
                    payload.correlation_id,
                )
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_REVOKED,
                    http_status=401,
                    error="delegation_branch_revoked",
                    t_start_mono_ns=t_start_mono_ns,
                )

        elif cfg.enforcement_mode == EnforcementMode.RFC7662_INTROSPECT:
            denied = await _enforce_rfc7662(
                http_client=http_client,
                cfg=cfg,
                token=token,
                claims=claims,
                delegation_id=effective_delegation_id,
            )
            if denied is not None:
                decision, reason = denied
                deny_status = 503 if decision == EnforcementDecision.FAIL_CLOSED_503 else 401
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=decision,
                    http_status=deny_status,
                    error=reason,
                    t_start_mono_ns=t_start_mono_ns,
                )

        # 4. Forward allowed request to upstream protected MCP server
        overhead_ns = max(0, time.monotonic_ns() - t_start_mono_ns)
        t4_ns = time.time_ns()

        upstream_headers: dict[str, str] = {
            "X-Gateway-Secret": cfg.gateway_secret,
            "X-Token-Jti": claims.jti,
            "X-Correlation-Id": payload.correlation_id,
            "X-Enforcement-Mode": cfg.enforcement_mode.value,
        }
        if effective_delegation_id:
            upstream_headers["X-Delegation-Id"] = effective_delegation_id
        if claims.child_identity:
            upstream_headers["X-Child-Identity"] = claims.child_identity

        try:
            upstream_resp = await http_client.post(
                f"{cfg.upstream_mcp_url.rstrip('/')}/mcp/tools/call",
                json=payload.model_dump(mode="json"),
                headers=upstream_headers,
                timeout=5.0,
            )
        except httpx.HTTPError as exc:
            logger.error(
                "Upstream MCP call failed correlation_id=%s err=%s",
                payload.correlation_id,
                type(exc).__name__,
            )
            return _deny_response(
                correlation_id=payload.correlation_id,
                tool_name=payload.tool_name,
                mode=cfg.enforcement_mode,
                decision=EnforcementDecision.FAIL_CLOSED_503,
                http_status=503,
                error=f"upstream_unavailable:{type(exc).__name__}",
                t_start_mono_ns=t_start_mono_ns,
            )

        if upstream_resp.status_code != 200:
            return JSONResponse(
                status_code=upstream_resp.status_code,
                content=upstream_resp.json(),
            )

        upstream_data = upstream_resp.json()
        resource_audit = (
            ResourceAccessLogEntry.model_validate(upstream_data["resource_audit"])
            if upstream_data.get("resource_audit")
            else None
        )
        response = ToolCallResponse(
            correlation_id=payload.correlation_id,
            tool_name=payload.tool_name,
            enforcement_mode=cfg.enforcement_mode,
            decision=EnforcementDecision.ALLOW,
            http_status=200,
            t4_enforced_ns=t4_ns,
            gateway_overhead_ns=overhead_ns,
            result=upstream_data.get("result"),
            error=None,
            resource_audit=resource_audit,
        )
        return JSONResponse(status_code=200, content=response.model_dump(mode="json"))

    return app


async def _enforce_rfc7662(
    *,
    http_client: httpx.AsyncClient,
    cfg: GatewaySettings,
    token: str,
    claims: VerifiedTokenClaims,
    delegation_id: str | None,
) -> tuple[EnforcementDecision, str] | None:
    """Synchronous RFC 7662 introspection + Broker delegation check."""
    try:
        intro_resp = await http_client.post(
            cfg.keycloak_introspect_url,
            data={
                "token": token,
                "token_type_hint": "access_token",
                "client_id": cfg.keycloak_client_id,
                "client_secret": cfg.keycloak_client_secret,
            },
            timeout=5.0,
        )
        intro_resp.raise_for_status()
        intro = IntrospectResponse.model_validate(intro_resp.json())
    except Exception as exc:
        return (
            EnforcementDecision.DENY_INVALID,
            f"introspect_failed:{type(exc).__name__}",
        )

    if not intro.active:
        return (EnforcementDecision.DENY_REVOKED, "rfc7662_token_inactive")

    if cfg.broker_check_in_introspect:
        try:
            params: dict[str, str] = {"jti": claims.jti}
            if delegation_id:
                params["delegation_id"] = delegation_id
            broker_headers: dict[str, str] = {}
            if cfg.broker_admin_key:
                broker_headers["X-Broker-Admin-Key"] = cfg.broker_admin_key
            broker_resp = await http_client.get(
                f"{cfg.broker_base_url.rstrip('/')}/api/v1/delegations/check",
                params=params,
                headers=broker_headers,
                timeout=5.0,
            )
            broker_resp.raise_for_status()
            data = broker_resp.json()
            if data.get("revoked") is True or data.get("status") == "REVOKED":
                return (EnforcementDecision.DENY_REVOKED, "delegation_branch_revoked")
        except (httpx.HTTPError, ValueError) as exc:
            return (
                EnforcementDecision.FAIL_CLOSED_503,
                f"broker_check_failed:{type(exc).__name__}",
            )

    return None


app = create_app()
