"""
In-memory O(1) revocation filter cache for mcp-gateway (:8002).

Maintains revoked `token_jti` and `delegation_id` sets, tracks `head_seq`,
`last_sync_ns`, `t2_received_ns`, `t3_updated_ns`, and detects sequence gaps.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .schemas import FilterFrameType, GatewayDeltaSync


@dataclass(slots=True)
class RevocationFilterCache:
    """Thread/async-safe (single event-loop) O(1) revocation filter state."""

    revoked_jtis: set[str] = field(default_factory=set)
    revoked_delegation_ids: set[str] = field(default_factory=set)
    _jti_expirations: dict[str, int] = field(default_factory=dict)
    _delegation_expirations: dict[str, int] = field(default_factory=dict)
    max_entries: int = 100_000
    head_seq: int = 0
    last_sync_ns: int = 0
    t2_received_ns: int = 0
    t3_updated_ns: int = 0
    sse_connected: bool = False
    initialized: bool = False
    saturated: bool = False

    def __post_init__(self) -> None:
        self.max_entries = max(1, self.max_entries)

    def _saturate(self) -> None:
        """Drop the incomplete index and require a bounded full snapshot to recover."""
        self.revoked_jtis.clear()
        self.revoked_delegation_ids.clear()
        self._jti_expirations.clear()
        self._delegation_expirations.clear()
        self.saturated = True

    def prune_expired(self, *, now_epoch_s: int | None = None) -> int:
        """Remove expired JTIs and delegation IDs whose expiration is known.

        If the cache exceeds its bound, clear the incomplete index and mark the
        gateway unavailable until a complete bounded snapshot arrives. Evicting
        revocations would permit still-valid revoked credentials again.
        """
        now = now_epoch_s if now_epoch_s is not None else int(time.time())
        removed = 0

        expired_jtis = [jti for jti, exp in self._jti_expirations.items() if exp <= now]
        for jti in expired_jtis:
            self._jti_expirations.pop(jti, None)
            if jti in self.revoked_jtis:
                self.revoked_jtis.discard(jti)
                removed += 1

        expired_dels = [
            del_id for del_id, exp in self._delegation_expirations.items() if exp <= now
        ]
        for del_id in expired_dels:
            self._delegation_expirations.pop(del_id, None)
            self.revoked_delegation_ids.discard(del_id)

        if (
            len(self.revoked_jtis) > self.max_entries
            or len(self.revoked_delegation_ids) > self.max_entries
        ):
            self._saturate()

        return removed

    def apply_snapshot(self, frame: GatewayDeltaSync, *, t2_ns: int | None = None) -> None:
        """Replace/merge filter state from a full SNAPSHOT frame."""
        t2 = t2_ns if t2_ns is not None else time.time_ns()
        if self.initialized and frame.seq < self.head_seq:
            self.t2_received_ns = t2
            self.last_sync_ns = time.time_ns()
            return
        now_s = int(time.time())
        new_jtis: set[str] = set()
        new_delegations: set[str] = set()
        new_jti_expirations: dict[str, int] = {}
        new_delegation_expirations: dict[str, int] = {}
        for entry in frame.entries:
            if entry.expires_at_epoch_s <= now_s:
                continue
            delegation_id = str(entry.delegation_id)
            new_jtis.add(entry.token_jti)
            new_delegations.add(delegation_id)
            new_jti_expirations[entry.token_jti] = entry.expires_at_epoch_s
            new_delegation_expirations[delegation_id] = entry.expires_at_epoch_s
            if (
                len(new_jtis) > self.max_entries
                or len(new_delegations) > self.max_entries
            ):
                self._saturate()
                self.head_seq = frame.seq
                now_ns = time.time_ns()
                self.t2_received_ns = t2
                self.t3_updated_ns = now_ns
                self.last_sync_ns = now_ns
                self.initialized = True
                return

        self.revoked_jtis = new_jtis
        self.revoked_delegation_ids = new_delegations
        self._jti_expirations = new_jti_expirations
        self._delegation_expirations = new_delegation_expirations
        self.saturated = False
        self.prune_expired()
        self.head_seq = frame.seq
        t3 = time.time_ns()
        self.t2_received_ns = t2
        self.t3_updated_ns = t3
        self.last_sync_ns = t3
        self.initialized = True

    def apply_raw_snapshot(
        self,
        *,
        head_seq: int,
        revoked_jtis: list[str],
        revoked_delegation_ids: list[str],
        t2_ns: int | None = None,
    ) -> None:
        """Replace filter state from an EventsSnapshotResponse payload."""
        t2 = t2_ns if t2_ns is not None else time.time_ns()
        if self.initialized and head_seq < self.head_seq:
            self.t2_received_ns = t2
            self.last_sync_ns = time.time_ns()
            return
        if (
            len(revoked_jtis) > self.max_entries
            or len(revoked_delegation_ids) > self.max_entries
        ):
            self._saturate()
            self.head_seq = head_seq
            now_ns = time.time_ns()
            self.t2_received_ns = t2
            self.t3_updated_ns = now_ns
            self.last_sync_ns = now_ns
            self.initialized = True
            return
        self.revoked_jtis = set(revoked_jtis)
        self.revoked_delegation_ids = {str(d) for d in revoked_delegation_ids}
        self._jti_expirations.clear()
        self._delegation_expirations.clear()
        self.saturated = False
        self.prune_expired()
        self.head_seq = head_seq
        t3 = time.time_ns()
        self.t2_received_ns = t2
        self.t3_updated_ns = t3
        self.last_sync_ns = t3
        self.initialized = True

    def apply_caep_delta(
        self,
        *,
        seq: int,
        revoked_jtis: list[str],
        revoked_delegation_ids: list[str],
        t2_ns: int | None = None,
    ) -> bool:
        """
        Apply a CAEPStreamEvent revocation delta.

        Returns True if a sequence gap or capacity overflow requires a full snapshot.
        """
        t2 = t2_ns if t2_ns is not None else time.time_ns()
        if self.initialized and seq > self.head_seq + 1:
            return True
        if seq <= self.head_seq and self.initialized:
            self.t2_received_ns = t2
            self.last_sync_ns = time.time_ns()
            return False

        if self.saturated:
            self.head_seq = seq
            now_ns = time.time_ns()
            self.t2_received_ns = t2
            self.t3_updated_ns = now_ns
            self.last_sync_ns = now_ns
            self.initialized = True
            return False

        was_saturated = self.saturated
        for jti in revoked_jtis:
            self.revoked_jtis.add(jti)
            if len(self.revoked_jtis) > self.max_entries:
                self._saturate()
                break
        if not self.saturated:
            for delegation_id in revoked_delegation_ids:
                self.revoked_delegation_ids.add(str(delegation_id))
                if len(self.revoked_delegation_ids) > self.max_entries:
                    self._saturate()
                    break
        if not self.saturated:
            self.prune_expired()
        t3 = time.time_ns()
        self.head_seq = seq
        self.t2_received_ns = t2
        self.t3_updated_ns = t3
        self.last_sync_ns = t3
        self.initialized = True
        return self.saturated and not was_saturated

    def apply_delta(self, frame: GatewayDeltaSync, *, t2_ns: int | None = None) -> bool:
        """
        Apply a DELTA or HEARTBEAT frame.

        Returns True if a sequence gap or capacity overflow requires a full snapshot,
        or False if applied cleanly / idempotently.
        """
        t2 = t2_ns if t2_ns is not None else time.time_ns()

        if frame.frame_type == FilterFrameType.SNAPSHOT:
            self.apply_snapshot(frame, t2_ns=t2)
            return False

        if frame.frame_type == FilterFrameType.HEARTBEAT:
            if frame.seq > self.head_seq:
                # Heartbeat advertised a newer seq than we have -> gap detected
                return True
            now_ns = time.time_ns()
            self.t2_received_ns = t2
            self.last_sync_ns = now_ns
            return False

        # DELTA frame
        if self.initialized and frame.seq > self.head_seq + 1:
            # Sequence gap: do not advance head_seq; request snapshot resync
            return True

        if frame.seq <= self.head_seq and self.initialized:
            # Idempotent duplicate or already-covered seq
            self.t2_received_ns = t2
            self.last_sync_ns = time.time_ns()
            return False

        if self.saturated:
            now_ns = time.time_ns()
            self.head_seq = frame.seq
            self.t2_received_ns = t2
            self.t3_updated_ns = now_ns
            self.last_sync_ns = now_ns
            self.initialized = True
            return False

        was_saturated = self.saturated
        for entry in frame.entries:
            self.revoked_jtis.add(entry.token_jti)
            self.revoked_delegation_ids.add(str(entry.delegation_id))
            self._jti_expirations[entry.token_jti] = entry.expires_at_epoch_s
            self._delegation_expirations[str(entry.delegation_id)] = entry.expires_at_epoch_s
            if (
                len(self.revoked_jtis) > self.max_entries
                or len(self.revoked_delegation_ids) > self.max_entries
            ):
                self._saturate()
                break
        if not self.saturated:
            self.prune_expired()

        t3 = time.time_ns()
        self.head_seq = frame.seq
        self.t2_received_ns = t2
        self.t3_updated_ns = t3
        self.last_sync_ns = t3
        self.initialized = True
        return self.saturated and not was_saturated

    def is_stale(self, max_staleness_ms: int, *, now_ns: int | None = None) -> bool:
        """Return True if cache has never synced or exceeded MAX_STALENESS_MS."""
        if self.saturated or not self.initialized or self.last_sync_ns == 0:
            return True
        current = now_ns if now_ns is not None else time.time_ns()
        return (current - self.last_sync_ns) > (max_staleness_ms * 1_000_000)

    def is_revoked(
        self,
        *,
        jti: str,
        delegation_id: str | None = None,
        ancestors: tuple[str, ...] = (),
    ) -> bool:
        """O(1) check against revoked `jti`, `delegation_id`, and ancestor chain."""
        if jti in self.revoked_jtis:
            return True
        if delegation_id is not None and delegation_id in self.revoked_delegation_ids:
            return True
        for ancestor in ancestors:
            if ancestor in self.revoked_jtis or ancestor in self.revoked_delegation_ids:
                return True
        return False

    @property
    def revoked_count(self) -> int:
        return len(self.revoked_jtis)
