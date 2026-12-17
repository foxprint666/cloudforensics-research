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
import os
import time

import httpx

from .revocation_cache import RevocationFilterCache
from .schemas import GatewayDeltaSync
from .set_verifier import SETValidationError, SETVerifier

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
        sse_heartbeat_sec: float = 2.0,
        set_verifier: SETVerifier | None = None,
        require_signed_set: bool = False,
        broker_subscriber_key: str | None = None,
    ) -> None:
        self._cache = cache
        self._http_client = http_client
        self._sse_url = sse_url
        self._snapshot_url = snapshot_url
        self._sse_heartbeat_sec = sse_heartbeat_sec
        self._set_verifier = set_verifier
        self._require_signed_set = require_signed_set
        if broker_subscriber_key is not None:
            self._broker_subscriber_key = broker_subscriber_key.strip()
        else:
            self._broker_subscriber_key = (
                os.getenv("BROKER_SUBSCRIBER_KEY")
                or os.getenv("BROKER_ADMIN_KEY")
                or ""
            ).strip()
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._last_event_id: str | None = None

    def _subscriber_headers(self) -> dict[str, str]:
        if self._broker_subscriber_key:
            return {"X-Broker-Subscriber-Key": self._broker_subscriber_key}
        return {}

    def _advance_last_event_id(self, seq: int) -> None:
        current = int(self._last_event_id or 0)
        new_val = max(current, seq)
        if new_val > 0:
            self._last_event_id = str(new_val)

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
        resp = await self._http_client.get(
            self._snapshot_url,
            headers=self._subscriber_headers(),
            timeout=5.0,
        )
        resp.raise_for_status()
        t2_ns = time.time_ns()

        if self._require_signed_set:
            if self._set_verifier is None:
                raise SETValidationError("set_verifier_not_configured")
            raw_text = resp.text.strip()
            raw_set: str | None = None
            content_type = resp.headers.get("content-type", "").lower()
            if content_type.startswith("application/secevent+jwt") or (
                raw_text and not raw_text.startswith("{")
            ):
                raw_set = raw_text
            else:
                try:
                    maybe_json = resp.json()
                except Exception as exc:
                    raise SETValidationError("invalid_snapshot_payload") from exc
                if isinstance(maybe_json, dict) and isinstance(maybe_json.get("set"), str):
                    raw_set = maybe_json["set"].strip()
            if not raw_set:
                raise SETValidationError("unsigned_snapshot_rejected")

            verified = await self._set_verifier.verify_set(raw_set)
            if verified.kind != "snapshot":
                raise SETValidationError("unexpected_snapshot_set_kind")
            self._cache.apply_raw_snapshot(
                head_seq=verified.seq,
                revoked_jtis=verified.revoked_jtis,
                revoked_delegation_ids=verified.revoked_delegation_ids,
                t2_ns=t2_ns,
            )
            self._advance_last_event_id(self._cache.head_seq)
            logger.info(
                "Applied signed snapshot SET seq=%d revoked_count=%d",
                verified.seq,
                len(verified.revoked_jtis),
            )
            return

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
            self._advance_last_event_id(self._cache.head_seq)
            logger.info(
                "Applied EventsSnapshotResponse seq=%d revoked_count=%d",
                head_seq,
                len(revoked_jtis),
            )
            return

        frame = GatewayDeltaSync.model_validate(payload)
        self._cache.apply_snapshot(frame, t2_ns=t2_ns)
        self._advance_last_event_id(self._cache.head_seq)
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
        headers: dict[str, str] = {"Accept": "text/event-stream", **self._subscriber_headers()}
        last_id = self._last_event_id
        if last_id is None and self._cache.initialized and self._cache.head_seq > 0:
            last_id = str(self._cache.head_seq)
        if last_id is not None:
            headers["Last-Event-ID"] = last_id

        read_timeout = max(5.0, self._sse_heartbeat_sec * 2.5)
        stream_timeout = httpx.Timeout(5.0, connect=5.0, read=read_timeout)
        async with self._http_client.stream(
            "GET",
            self._sse_url,
            headers=headers,
            timeout=stream_timeout,
        ) as response:
            response.raise_for_status()
            self._cache.sse_connected = True
            data_lines: list[str] = []
            current_event_id: str | None = None

            async for line in response.aiter_lines():
                if self._stop_event.is_set():
                    break
                if line == "":
                    event_id_to_record = current_event_id
                    current_event_id = None
                    if data_lines:
                        raw_data = "\n".join(data_lines)
                        data_lines.clear()
                        applied = await self._handle_sse_data(raw_data)
                        if applied and event_id_to_record is not None:
                            try:
                                parsed_id = int(event_id_to_record)
                                if parsed_id >= 0:
                                    self._advance_last_event_id(parsed_id)
                            except ValueError:
                                pass
                    continue
                if line.startswith(":"):
                    # SSE comment keepalive: ignored in REQUIRE_SIGNED_SET mode to prevent staleness bypass
                    if not self._require_signed_set:
                        self._cache.last_sync_ns = time.time_ns()
                    continue
                if line.startswith("id:"):
                    val = line[3:].strip()
                    if val:
                        current_event_id = val
                    continue
                if line.startswith("data:"):
                    data_lines.append(line[5:].lstrip())

            self._cache.sse_connected = False

    async def _handle_sse_data(self, raw_data: str) -> bool:
        t2_ns = time.time_ns()
        stripped = raw_data.strip()

        # 0. Compact JWS SET handling (when stream delivers signed RFC 8417 SETs)
        if stripped and not stripped.startswith("{"):
            if self._set_verifier is None:
                logger.warning("Received JWS SET frame but SETVerifier is not configured; ignoring")
                return False
            try:
                verified = await self._set_verifier.verify_set(stripped)
            except SETValidationError as exc:
                logger.warning("Rejected invalid SET frame reason=%s", exc.reason)
                return False

            if verified.kind == "heartbeat":
                if verified.seq > self._cache.head_seq:
                    logger.warning(
                        "Signed heartbeat advertised newer head_seq (cache=%d, heartbeat=%d); resyncing snapshot",
                        self._cache.head_seq,
                        verified.seq,
                    )
                    await self.fetch_snapshot()
                    return True
                self._cache.t2_received_ns = t2_ns
                self._cache.last_sync_ns = time.time_ns()
                return True

            if verified.kind != "revocation":
                logger.warning("Unexpected SET kind=%s on SSE stream; ignoring", verified.kind)
                return False

            gap_detected = self._cache.apply_caep_delta(
                seq=verified.seq,
                revoked_jtis=verified.revoked_jtis,
                revoked_delegation_ids=verified.revoked_delegation_ids,
                t2_ns=t2_ns,
            )
            if gap_detected:
                logger.warning(
                    "Sequence gap detected on signed SET stream (head_seq=%d, event_seq=%d); resyncing snapshot",
                    self._cache.head_seq,
                    verified.seq,
                )
                await self.fetch_snapshot()
                return True
            self._advance_last_event_id(self._cache.head_seq)
            return True

        if self._require_signed_set:
            logger.warning("Rejected unsigned JSON SSE frame while REQUIRE_SIGNED_SET=true")
            return False

        try:
            payload = json.loads(raw_data)
        except Exception as exc:
            logger.debug("Ignoring non-JSON SSE payload: %s", exc)
            return False

        if not isinstance(payload, dict):
            return False

        # 1. Revocation-broker heartbeat: {"type": "HEARTBEAT", "server_time_ns": ..., "head_seq": ...}
        if payload.get("type") == "HEARTBEAT":
            raw_head_seq = payload.get("head_seq")
            if raw_head_seq is not None and int(raw_head_seq) > self._cache.head_seq:
                logger.warning(
                    "Heartbeat advertised newer head_seq (cache=%d, heartbeat=%d); resyncing snapshot",
                    self._cache.head_seq,
                    int(raw_head_seq),
                )
                await self.fetch_snapshot()
                return True
            self._cache.t2_received_ns = t2_ns
            self._cache.last_sync_ns = time.time_ns()
            return True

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
                return True
            self._advance_last_event_id(self._cache.head_seq)
            return True

        # 3. GatewayDeltaSync frame
        try:
            frame = GatewayDeltaSync.model_validate(payload)
        except Exception as exc:
            logger.debug("Ignoring unrecognized SSE payload: %s", exc)
            return False

        gap_detected = self._cache.apply_delta(frame, t2_ns=t2_ns)
        if gap_detected:
            logger.warning(
                "Sequence gap detected (head_seq=%d, frame_seq=%d); resyncing snapshot",
                self._cache.head_seq,
                frame.seq,
            )
            await self.fetch_snapshot()
            return True
        self._advance_last_event_id(self._cache.head_seq)
        return True
