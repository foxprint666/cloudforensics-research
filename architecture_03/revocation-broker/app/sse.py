"""In-process SSE pub/sub broadcaster and wire formatter."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from .models import CAEPStreamEvent
from .set_signer import SETKeyRing


def format_sse_event(event: CAEPStreamEvent) -> str:
    """Format a CAEPStreamEvent as a Server-Sent Events frame."""
    return (
        f"id: {event.seq}\n"
        f"event: caep_revocation\n"
        f"data: {event.model_dump_json()}\n\n"
    )


def format_sse_set_event(event: CAEPStreamEvent, keyring: SETKeyRing) -> str:
    """Format a CAEPStreamEvent as a JWS-signed RFC 8417 SET SSE frame."""
    signed_set = keyring.sign_revocation_set(event)
    return (
        f"id: {event.seq}\n"
        f"event: caep_set\n"
        f"data: {signed_set}\n\n"
    )


def format_sse_heartbeat(
    server_time_ns: int | None = None,
    head_seq: int = 0,
) -> str:
    """Format an SSE heartbeat frame."""
    ts = server_time_ns if server_time_ns is not None else time.time_ns()
    payload = json.dumps({"type": "HEARTBEAT", "head_seq": head_seq, "server_time_ns": ts})
    return f"event: heartbeat\ndata: {payload}\n\n"


def format_sse_heartbeat_set(
    keyring: SETKeyRing,
    server_time_ns: int | None = None,
    head_seq: int = 0,
) -> str:
    """Format a JWS-signed SSE heartbeat SET frame."""
    ts = server_time_ns if server_time_ns is not None else time.time_ns()
    signed_hb = keyring.sign_heartbeat_set(head_seq=head_seq, server_time_ns=ts)
    return f"event: heartbeat_set\ndata: {signed_hb}\n\n"


class SSEBroadcaster:
    """Fan-out broadcaster pushing committed CAEPStreamEvents to active SSE clients."""

    def __init__(self, max_queue_size: int = 1024) -> None:
        self._subscribers: set[asyncio.Queue[CAEPStreamEvent]] = set()
        self._max_queue_size = max_queue_size
        self._head_seq: int = 0

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    @property
    def head_seq(self) -> int:
        return self._head_seq

    @asynccontextmanager
    async def subscribe(self) -> AsyncIterator[asyncio.Queue[CAEPStreamEvent]]:
        queue: asyncio.Queue[CAEPStreamEvent] = asyncio.Queue(maxsize=self._max_queue_size)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.discard(queue)

    async def publish(self, event: CAEPStreamEvent) -> int:
        """Broadcast an event to all connected subscribers. Returns delivered count."""
        if event.seq > self._head_seq:
            self._head_seq = event.seq
        delivered = 0
        for queue in list(self._subscribers):
            if queue.full():
                # Drop oldest item to keep slow consumers from blocking broker commits.
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
                delivered += 1
            except asyncio.QueueFull:
                pass
        return delivered
