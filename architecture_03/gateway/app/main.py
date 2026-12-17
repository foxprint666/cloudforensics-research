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
from collections import OrderedDict
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from .config import GatewaySettings
from .dpop import (
    DPoPReplayCache,
    DPoPReplayStoreUnavailableError,
    DPoPValidationError,
    RedisDPoPReplayCache,
    verify_dpop_proof_async,
)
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
from .set_verifier import SETVerifier
from .sse_sync import SSESyncWorker

logger = logging.getLogger("mcp-gateway")


def _configure_logging(level_name: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level_name, logging.INFO),
        format="%(asctime)s %(levelname)s [mcp-gateway] %(message)s",
    )


def _extract_auth_token(authorization: str | None) -> tuple[str, str] | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or not parts[1].strip():
        return None
    scheme = parts[0].lower()
    if scheme not in ("bearer", "dpop"):
        return None
    return scheme, parts[1].strip()


def _deny_response(
    *,
    correlation_id: str,
    tool_name: str,
    mode: EnforcementMode,
    decision: EnforcementDecision,
    http_status: int,
    error: str,
    t_start_ns: int,
) -> JSONResponse:
    t4_ns = time.time_ns()
    overhead_ns = max(0, time.perf_counter_ns() - t_start_ns)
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
    return JSONResponse(
        status_code=http_status,
        content=body.model_dump(mode="json"),
        headers=(
            {"WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'}
            if decision == EnforcementDecision.DENY_DPOP
            else None
        ),
    )


def create_app(
    settings: GatewaySettings | None = None,
    *,
    enable_background_sse: bool = True,
    http_transport: httpx.AsyncBaseTransport | None = None,
    dpop_replay_cache: DPoPReplayCache | RedisDPoPReplayCache | None = None,
) -> FastAPI:
    """Create the Inline MCP Gateway FastAPI application."""
    cfg = settings or GatewaySettings.from_env()
    _configure_logging(cfg.log_level)

    cache = RevocationFilterCache(max_entries=cfg.revocation_cache_max_entries)
    if dpop_replay_cache is None:
        if cfg.redis_url:
            dpop_replay_cache = RedisDPoPReplayCache(
                cfg.redis_url,
                socket_timeout_sec=cfg.redis_timeout_sec,
            )
        else:
            dpop_replay_cache = DPoPReplayCache(max_entries=cfg.dpop_replay_cache_max_entries)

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
        broker_jwks_client = JWKSClient(
            cfg.broker_jwks_url,
            http_client,
            cache_ttl_sec=cfg.jwks_cache_ttl_sec,
            min_refresh_interval_sec=1.0,
        )
        set_verifier = SETVerifier(
            jwks_client=broker_jwks_client,
            allowed_issuers=cfg.set_allowed_issuers,
            expected_audience=cfg.set_expected_audience,
            max_age_sec=cfg.set_max_age_sec,
            clock_skew_sec=cfg.set_clock_skew_sec,
        )
        sse_worker = SSESyncWorker(
            cache=cache,
            http_client=http_client,
            sse_url=cfg.broker_sse_url,
            snapshot_url=cfg.broker_snapshot_url,
            sse_heartbeat_sec=cfg.sse_heartbeat_sec,
            set_verifier=set_verifier,
            require_signed_set=cfg.require_signed_set,
        )
        app.state.http_client = http_client
        app.state.jwks_client = jwks_client
        app.state.broker_jwks_client = broker_jwks_client
        app.state.set_verifier = set_verifier
        app.state.sse_worker = sse_worker
        app.state.dpop_replay_cache = dpop_replay_cache

        if cfg.enforcement_mode == EnforcementMode.BROKER_SSE and enable_background_sse:
            sse_worker.start()

        try:
            yield
        finally:
            await sse_worker.stop()
            if hasattr(dpop_replay_cache, "aclose"):
                await dpop_replay_cache.aclose()
            await http_client.aclose()

    app = FastAPI(
        title="Arch 03 Inline MCP Enforcement Gateway",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.cache = cache
    app.state.introspect_cache = IntrospectTTLCache(ttl_ms=cfg.introspect_cache_ttl_ms)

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
        if cfg.require_dpop and isinstance(dpop_replay_cache, RedisDPoPReplayCache):
            try:
                await dpop_replay_cache.ping()
            except DPoPReplayStoreUnavailableError as exc:
                return JSONResponse(
                    status_code=503,
                    content={
                        "ready": False,
                        "reason": exc.reason,
                        "head_seq": cache.head_seq,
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
            "saturated": cache.saturated,
            "revoked_count": cache.revoked_count,
            "sse_connected": cache.sse_connected,
            "introspect_cache_ttl_ms": cfg.introspect_cache_ttl_ms,
            "introspect_cache_hits": app.state.introspect_cache.hits,
            "introspect_cache_misses": app.state.introspect_cache.misses,
        }

    @app.post("/mcp/tools/call")
    async def mcp_tools_call(
        request: Request,
        payload: ToolCallRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
        dpop_proof: str | None = Header(default=None, alias="DPoP"),
        x_delegation_id: str | None = Header(default=None, alias="X-Delegation-Id"),
    ) -> JSONResponse:
        t_start_ns = time.perf_counter_ns()
        extracted = _extract_auth_token(authorization)
        if extracted is None:
            return _deny_response(
                correlation_id=payload.correlation_id,
                tool_name=payload.tool_name,
                mode=cfg.enforcement_mode,
                decision=EnforcementDecision.DENY_INVALID,
                http_status=401,
                error="missing_bearer_token",
                t_start_ns=t_start_ns,
            )
        auth_scheme, token = extracted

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
                    t_start_ns=t_start_ns,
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
                t_start_ns=t_start_ns,
            )

        # 2b. RFC 9449 DPoP enforcement & downgrade guard
        if auth_scheme == "bearer":
            if claims.dpop_jkt is not None:
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_DPOP,
                    http_status=401,
                    error="dpop_downgrade_detected",
                    t_start_ns=t_start_ns,
                )
            if cfg.require_dpop:
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_DPOP,
                    http_status=401,
                    error="unconstrained_bearer_rejected",
                    t_start_ns=t_start_ns,
                )
        elif auth_scheme == "dpop":
            if claims.dpop_jkt is None:
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_DPOP,
                    http_status=401,
                    error="token_missing_cnf_jkt",
                    t_start_ns=t_start_ns,
                )
            if not dpop_proof:
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_DPOP,
                    http_status=401,
                    error="missing_dpop_proof",
                    t_start_ns=t_start_ns,
                )
            expected_htu = cfg.dpop_expected_htu or str(request.url)
            try:
                await verify_dpop_proof_async(
                    dpop_proof,
                    access_token=token,
                    expected_jkt=claims.dpop_jkt,
                    expected_htm=request.method,
                    expected_htu=expected_htu,
                    replay_cache=dpop_replay_cache,
                    max_age_sec=cfg.dpop_max_age_sec,
                    clock_skew_sec=cfg.dpop_clock_skew_sec,
                )
            except DPoPReplayStoreUnavailableError as exc:
                logger.error(
                    "DPoP replay store unavailable correlation_id=%s reason=%s",
                    payload.correlation_id,
                    exc.reason,
                )
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.FAIL_CLOSED_503,
                    http_status=503,
                    error=exc.reason,
                    t_start_ns=t_start_ns,
                )
            except DPoPValidationError as exc:
                return _deny_response(
                    correlation_id=payload.correlation_id,
                    tool_name=payload.tool_name,
                    mode=cfg.enforcement_mode,
                    decision=EnforcementDecision.DENY_DPOP,
                    http_status=401,
                    error=exc.reason,
                    t_start_ns=t_start_ns,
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
                    t_start_ns=t_start_ns,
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
                    t_start_ns=t_start_ns,
                )

        elif cfg.enforcement_mode == EnforcementMode.RFC7662_INTROSPECT:
            intro_cache: IntrospectTTLCache = app.state.introspect_cache
            cache_key = (claims.jti, effective_delegation_id or "")
            cached_hit, cached_denied = intro_cache.get(cache_key)
            if cached_hit:
                denied = cached_denied
            else:
                denied = await _enforce_rfc7662(
                    http_client=http_client,
                    cfg=cfg,
                    token=token,
                    claims=claims,
                    delegation_id=effective_delegation_id,
                )
                if denied is None or denied[0] != EnforcementDecision.FAIL_CLOSED_503:
                    intro_cache.put(cache_key, denied)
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
                    t_start_ns=t_start_ns,
                )

        # 4. Forward allowed request to upstream protected MCP server
        overhead_ns = max(0, time.perf_counter_ns() - t_start_ns)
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
                t_start_ns=t_start_ns,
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


class IntrospectTTLCache:
    """Bounded TTL cache for RFC 7662 introspection + broker check results."""

    def __init__(self, ttl_ms: int = 0, max_entries: int = 100_000) -> None:
        self.ttl_ns = max(0, ttl_ms) * 1_000_000
        self.max_entries = max(1, max_entries)
        self._entries: OrderedDict[tuple[str, str], tuple[int, tuple[EnforcementDecision, str] | None]] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key: tuple[str, str]) -> tuple[bool, tuple[EnforcementDecision, str] | None]:
        if self.ttl_ns <= 0:
            return False, None
        entry = self._entries.get(key)
        if entry is None:
            self.misses += 1
            return False, None
        expires_at_ns, value = entry
        if time.perf_counter_ns() >= expires_at_ns:
            self._entries.pop(key, None)
            self.misses += 1
            return False, None
        self._entries.move_to_end(key)
        self.hits += 1
        return True, value

    def put(self, key: tuple[str, str], value: tuple[EnforcementDecision, str] | None) -> None:
        if self.ttl_ns <= 0:
            return
        expires_at_ns = time.perf_counter_ns() + self.ttl_ns
        self._entries[key] = (expires_at_ns, value)
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)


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
