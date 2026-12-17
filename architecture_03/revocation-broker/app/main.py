"""FastAPI application for the Architecture 03 Revocation Broker & Delegation Registry."""

from __future__ import annotations

import asyncio
import hmac
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, Response, StreamingResponse
from psycopg_pool import AsyncConnectionPool

from .config import Settings
from .models import (
    DelegationCheckResponse,
    DelegationCreateRequest,
    DelegationRecord,
    EventsSnapshotResponse,
    HealthResponse,
    RevokeBranchRequest,
    RevokeBranchResponse,
)
from .repository import (
    BrokerRepository,
    DelegationNotFoundError,
    DuplicateDelegationError,
    InvalidDelegationError,
    ParentDelegationNotFoundError,
    ParentDelegationExpiredError,
    ParentDelegationRevokedError,
    PostgresBrokerRepository,
)
from .set_signer import SETKeyRing
from .sse import (
    SSEBroadcaster,
    format_sse_event,
    format_sse_heartbeat,
    format_sse_heartbeat_set,
    format_sse_set_event,
)

logger = logging.getLogger("revocation_broker")


def create_app(
    *,
    repository: BrokerRepository | None = None,
    broadcaster: SSEBroadcaster | None = None,
    settings: Settings | None = None,
    keyring: SETKeyRing | None = None,
) -> FastAPI:
    """Create and configure the Revocation Broker FastAPI application."""
    cfg = settings or Settings.from_env()
    sse_broadcaster = broadcaster or SSEBroadcaster()
    set_keyring = keyring or SETKeyRing(
        issuer=cfg.set_issuer,
        audience=cfg.set_audience,
        ttl_sec=cfg.set_ttl_sec,
        private_key_pem=cfg.set_signing_private_key_pem,
        kid=cfg.set_signing_kid,
        previous_jwks_json=cfg.set_previous_jwks_json,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        logging.basicConfig(level=getattr(logging, cfg.log_level.upper(), logging.INFO))
        app.state.settings = cfg
        app.state.broadcaster = sse_broadcaster
        app.state.keyring = set_keyring

        if repository is not None:
            app.state.repo = repository
            yield
            return

        pool = AsyncConnectionPool(conninfo=cfg.dsn, min_size=2, max_size=10, open=False)
        await pool.open(wait=True)
        pg_repo = PostgresBrokerRepository(pool)
        await pg_repo.init_schema(cfg.schema_sql_path)
        app.state.repo = pg_repo
        try:
            yield
        finally:
            await pool.close()

    app = FastAPI(
        title="Architecture 03 Revocation Broker & Delegation Registry",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.broadcaster = sse_broadcaster
    app.state.keyring = set_keyring

    def _get_repo(request: Request) -> BrokerRepository:
        return request.app.state.repo

    def _get_broadcaster(request: Request) -> SSEBroadcaster:
        return request.app.state.broadcaster

    async def require_broker_admin(
        request: Request,
        x_broker_admin_key: str | None = Header(default=None, alias="X-Broker-Admin-Key"),
    ) -> None:
        """Validate local administrative API key using constant-time comparison."""
        expected_key = request.app.state.settings.broker_admin_key
        client_ip = request.client.host if request.client else "unknown"
        if not expected_key:
            logger.warning(
                "Broker admin auth failed: client_ip=%s path=%s reason=admin_key_not_configured",
                client_ip,
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Broker admin authentication is not configured",
            )
        if not x_broker_admin_key:
            logger.warning(
                "Broker admin auth failed: client_ip=%s path=%s reason=missing_admin_key",
                client_ip,
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Broker-Admin-Key header",
            )
        if not hmac.compare_digest(
            x_broker_admin_key.encode("utf-8"), expected_key.encode("utf-8")
        ):
            logger.warning(
                "Broker admin auth failed: client_ip=%s path=%s reason=invalid_admin_key",
                client_ip,
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid X-Broker-Admin-Key",
            )

    async def require_broker_subscriber(
        request: Request,
        x_broker_subscriber_key: str | None = Header(default=None, alias="X-Broker-Subscriber-Key"),
        x_broker_admin_key: str | None = Header(default=None, alias="X-Broker-Admin-Key"),
    ) -> None:
        """Validate subscriber or admin API key for event stream/snapshot endpoints."""
        cfg_settings = request.app.state.settings
        expected_sub = cfg_settings.broker_subscriber_key or cfg_settings.broker_admin_key
        expected_admin = cfg_settings.broker_admin_key
        client_ip = request.client.host if request.client else "unknown"

        if not expected_sub and not expected_admin:
            logger.warning(
                "Broker subscriber auth failed: client_ip=%s path=%s reason=subscriber_key_not_configured",
                client_ip,
                request.url.path,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Broker subscriber authentication is not configured",
            )

        if x_broker_subscriber_key is not None:
            if not x_broker_subscriber_key:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing X-Broker-Subscriber-Key header",
                )
            if not expected_sub or not hmac.compare_digest(
                x_broker_subscriber_key.encode("utf-8"), expected_sub.encode("utf-8")
            ):
                logger.warning(
                    "Broker subscriber auth failed: client_ip=%s path=%s reason=invalid_subscriber_key",
                    client_ip,
                    request.url.path,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid X-Broker-Subscriber-Key",
                )
            return

        if x_broker_admin_key is not None:
            if not x_broker_admin_key:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing X-Broker-Admin-Key header",
                )
            if not expected_admin or not hmac.compare_digest(
                x_broker_admin_key.encode("utf-8"), expected_admin.encode("utf-8")
            ):
                logger.warning(
                    "Broker subscriber auth failed: client_ip=%s path=%s reason=invalid_admin_key",
                    client_ip,
                    request.url.path,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid X-Broker-Admin-Key",
                )
            return

        logger.warning(
            "Broker subscriber auth failed: client_ip=%s path=%s reason=missing_subscriber_key",
            client_ip,
            request.url.path,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Broker-Subscriber-Key or X-Broker-Admin-Key header",
        )

    @app.get("/.well-known/jwks.json", tags=["keys"])
    async def jwks_discovery(request: Request) -> dict[str, object]:
        kr: SETKeyRing = request.app.state.keyring
        return kr.get_jwks()

    @app.post(
        "/api/v1/keys/rotate",
        tags=["keys"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def rotate_signing_key(request: Request) -> dict[str, object]:
        kr: SETKeyRing = request.app.state.keyring
        new_kid = kr.rotate_key()
        return {"active_kid": new_kid, "retained_kids": kr.retained_kids}

    @app.get("/", response_model=HealthResponse, tags=["health"])
    @app.get("/healthz", response_model=HealthResponse, tags=["health"])
    async def healthz() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/health/ready", response_model=HealthResponse, tags=["health"])
    async def health_ready(request: Request) -> JSONResponse:
        repo = _get_repo(request)
        ready = await repo.check_ready()
        if not ready:
            payload = HealthResponse(status="not_ready", postgres="unavailable")
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=payload.model_dump(),
            )
        payload = HealthResponse(status="ready", postgres="ok")
        return JSONResponse(status_code=status.HTTP_200_OK, content=payload.model_dump())

    @app.post(
        "/api/v1/delegations",
        response_model=DelegationRecord,
        status_code=status.HTTP_201_CREATED,
        tags=["delegations"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def create_delegation(
        body: DelegationCreateRequest, request: Request
    ) -> DelegationRecord:
        repo = _get_repo(request)
        try:
            return await repo.create_delegation(body)
        except ParentDelegationNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except (
            ParentDelegationRevokedError,
            ParentDelegationExpiredError,
            DuplicateDelegationError,
        ) as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except InvalidDelegationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc

    @app.get(
        "/api/v1/delegations/check",
        response_model=DelegationCheckResponse,
        tags=["delegations"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def check_delegation(
        request: Request,
        jti: str | None = Query(default=None, min_length=1),
        delegation_id: UUID | None = Query(default=None),
    ) -> DelegationCheckResponse:
        if jti is None and delegation_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Either jti or delegation_id query parameter must be provided",
            )
        repo = _get_repo(request)
        return await repo.check_delegation(jti=jti, delegation_id=delegation_id)

    @app.get(
        "/api/v1/delegations/{delegation_id}",
        response_model=DelegationRecord,
        tags=["delegations"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def get_delegation(delegation_id: UUID, request: Request) -> DelegationRecord:
        repo = _get_repo(request)
        try:
            return await repo.get_delegation(delegation_id)
        except DelegationNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.get(
        "/api/v1/delegations/{delegation_id}/descendants",
        response_model=list[DelegationRecord],
        tags=["delegations"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def get_descendants(
        delegation_id: UUID,
        request: Request,
        include_self: bool = Query(default=False),
    ) -> list[DelegationRecord]:
        repo = _get_repo(request)
        try:
            return await repo.get_descendants(delegation_id, include_self=include_self)
        except DelegationNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.post(
        "/api/v1/revocations/branch",
        response_model=RevokeBranchResponse,
        status_code=status.HTTP_200_OK,
        tags=["revocations"],
        dependencies=[Depends(require_broker_admin)],
    )
    async def revoke_branch(
        body: RevokeBranchRequest, request: Request
    ) -> RevokeBranchResponse:
        if body.target_delegation_id is None and body.target_jti is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Either target_delegation_id or target_jti must be provided",
            )
        repo = _get_repo(request)
        broadcaster_inst = _get_broadcaster(request)
        try:
            response, caep_event = await repo.revoke_branch(body)
        except DelegationNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

        if caep_event is not None:
            await broadcaster_inst.publish(caep_event)

        return response

    @app.get(
        "/api/v1/events/stream",
        tags=["events"],
        dependencies=[Depends(require_broker_subscriber)],
    )
    async def stream_events(
        request: Request,
        last_event_id_header: str | None = Header(default=None, alias="Last-Event-ID"),
        last_event_id_query: int | None = Query(default=None, alias="last_event_id", ge=0),
    ) -> StreamingResponse:
        last_seq = 0
        if last_event_id_header is not None:
            try:
                last_seq = int(last_event_id_header)
                if last_seq < 0:
                    raise ValueError("negative")
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid Last-Event-ID header; must be a non-negative integer",
                ) from exc
        elif last_event_id_query is not None:
            last_seq = last_event_id_query

        repo = _get_repo(request)
        broadcaster_inst = _get_broadcaster(request)
        heartbeat_sec = request.app.state.settings.sse_heartbeat_sec
        use_signed_set = request.app.state.settings.require_signed_set
        kr: SETKeyRing = request.app.state.keyring

        def _fmt_event(ev):
            return format_sse_set_event(ev, kr) if use_signed_set else format_sse_event(ev)

        def _fmt_hb(head_seq: int) -> str:
            return (
                format_sse_heartbeat_set(kr, head_seq=head_seq)
                if use_signed_set
                else format_sse_heartbeat(head_seq=head_seq)
            )

        async def event_generator() -> AsyncIterator[str]:
            async with broadcaster_inst.subscribe() as queue:
                last_sent_seq = last_seq
                missed = await repo.get_events_since(last_sent_seq)
                for ev in missed:
                    if ev.seq > last_sent_seq:
                        yield _fmt_event(ev)
                        last_sent_seq = ev.seq

                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=heartbeat_sec)
                        if ev.seq > last_sent_seq:
                            yield _fmt_event(ev)
                            last_sent_seq = ev.seq
                    except TimeoutError:
                        current_head_seq = max(last_sent_seq, broadcaster_inst.head_seq)
                        yield _fmt_hb(current_head_seq)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get(
        "/api/v1/events/snapshot",
        response_model=None,
        tags=["events"],
        dependencies=[Depends(require_broker_subscriber)],
    )
    async def get_snapshot(request: Request) -> EventsSnapshotResponse | Response:
        repo = _get_repo(request)
        snap = await repo.get_snapshot()
        if request.app.state.settings.require_signed_set:
            kr: SETKeyRing = request.app.state.keyring
            signed_jwt = kr.sign_snapshot_set(snap)
            return Response(content=signed_jwt, media_type="application/secevent+jwt")
        return snap

    return app


app = create_app()
