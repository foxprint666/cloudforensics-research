"""
Background SSE synchronization task for mcp-gateway (:8002).

Connects to `BROKER_SSE_URL`, fetches `BROKER_SNAPSHOT_URL` on connect/reconnect
and on sequence gaps, and updates `RevocationFilterCache` with nanosecond
timestamps (`t2_received_ns`, `t3_updated_ns`).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time

import httpx

from .revocation_cache import RevocationFilterCache
from .schemas import GatewayDeltaSync

logger = logging.getLogger("mcp-gateway.sse")


class SSESyncWorker:
    """Manages background SSE stream consumption and snapshot resyncs."""

    def __init__(
        self,
        *,
        cache: RevocationFilterCache,
        http_client: httpx.AsyncClient,
        sse_url: str,
        snapshot_url: str,
    ) -> None:
        self._cache = cache
        self._http_client = http_client
        self._sse_url = sse_url
        self._snapshot_url = snapshot_url
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    def start(self) -> None:
        """Start background sync task."""
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run_loop(), name="gateway-sse-sync")

    async def stop(self) -> None:
        """Stop background sync task gracefully."""
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def fetch_snapshot(self) -> None:
        """Fetch full filter snapshot from revocation-broker and apply it."""
        resp = await self._http_client.get(self._snapshot_url, timeout=5.0)
        resp.raise_for_status()
        t2_ns = time.time_ns()
        payload = resp.json()

        if "head_seq" in payload and "revoked_jtis" in payload:
            # EventsSnapshotResponse from /api/v1/events/snapshot
            head_seq = int(payload["head_seq"])
            revoked_jtis = [str(x) for x in payload.get("revoked_jtis", [])]
            revoked_delegations = [str(x) for x in payload.get("revoked_delegation_ids", [])]
            self._cache.apply_raw_snapshot(
                head_seq=head_seq,
                revoked_jtis=revoked_jtis,
                revoked_delegation_ids=revoked_delegations,
                t2_ns=t2_ns,
            )
            logger.info(
                "Applied EventsSnapshotResponse seq=%d revoked_count=%d",
                head_seq,
                len(revoked_jtis),
            )
            return

        frame = GatewayDeltaSync.model_validate(payload)
        self._cache.apply_snapshot(frame, t2_ns=t2_ns)
        logger.info(
            "Applied GatewayDeltaSync snapshot seq=%d revoked_count=%d",
            frame.seq,
            len(frame.entries),
        )

    async def _run_loop(self) -> None:
        backoff_sec = 0.25
        while not self._stop_event.is_set():
            try:
                await self.fetch_snapshot()
                backoff_sec = 0.25
                await self._consume_sse_stream()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._cache.sse_connected = False
                logger.warning("SSE sync error (%s); retrying in %.2fs", exc, backoff_sec)
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff_sec)
                except asyncio.TimeoutError:
                    pass
                backoff_sec = min(backoff_sec * 2.0, 5.0)

    async def _consume_sse_stream(self) -> None:
        async with self._http_client.stream(
            "GET",
            self._sse_url,
            headers={"Accept": "text/event-stream"},
            timeout=None,
        ) as response:
            response.raise_for_status()
            self._cache.sse_connected = True
            data_lines: list[str] = []

            async for line in response.aiter_lines():
                if self._stop_event.is_set():
                    break
                if line == "":
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        data_lines.clear()
                        await self._handle_sse_data(raw_data)
                    continue
                if line.startswith(":"):
                    # SSE comment keepalive
                    self._cache.last_sync_ns = time.time_ns()
                    continue
                if line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())

            self._cache.sse_connected = False

    async def _handle_sse_data(self, raw_data: str) -> None:
        t2_ns = time.time_ns()
        try:
            payload = json.loads(raw_data)
        except Exception as exc:
            logger.debug("Ignoring non-JSON SSE payload: %s", exc)
            return

        if not isinstance(payload, dict):
            return

        # 1. Revocation-broker heartbeat: {"type": "HEARTBEAT", "server_time_ns": ...}
        if payload.get("type") == "HEARTBEAT":
            self._cache.t2_received_ns = t2_ns
            self._cache.last_sync_ns = time.time_ns()
            return

        # 2. Revocation-broker CAEPStreamEvent: {"event_id": ..., "seq": ..., "revoked_jtis": ...}
        if "revoked_jtis" in payload and "seq" in payload and "frame_type" not in payload:
            seq = int(payload["seq"])
            revoked_jtis = [str(x) for x in payload.get("revoked_jtis", [])]
            revoked_delegations = [str(x) for x in payload.get("revoked_delegation_ids", [])]
            gap_detected = self._cache.apply_caep_delta(
                seq=seq,
                revoked_jtis=revoked_jtis,
                revoked_delegation_ids=revoked_delegations,
                t2_ns=t2_ns,
            )
            if gap_detected:
                logger.warning(
                    "Sequence gap detected on CAEP stream (head_seq=%d, event_seq=%d); resyncing snapshot",
                    self._cache.head_seq,
                    seq,
                )
                await self.fetch_snapshot()
            return

        # 3. GatewayDeltaSync frame
        try:
            frame = GatewayDeltaSync.model_validate(payload)
        except Exception as exc:
            logger.debug("Ignoring unrecognized SSE payload: %s", exc)
            return

        gap_detected = self._cache.apply_delta(frame, t2_ns=t2_ns)
        if gap_detected:
            logger.warning(
                "Sequence gap detected (head_seq=%d, frame_seq=%d); resyncing snapshot",
                self._cache.head_seq,
                frame.seq,
            )
            await self.fetch_snapshot()
