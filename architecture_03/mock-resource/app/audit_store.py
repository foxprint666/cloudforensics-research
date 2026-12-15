"""
Thread-safe in-memory + JSONL audit store for mock-mcp-server (:8003).

Independently records every request (ACCEPTED and REJECTED) at the protected
resource boundary to verify Milestone 5 enforcement.
"""

from __future__ import annotations

import json
import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .schemas import ResourceAccessLogEntry

OutcomeType = Literal["ACCEPTED", "REJECTED"]


@dataclass(slots=True)
class AuditRecord:
    """Internal audit record pairing the shared contract entry with outcome metadata."""

    entry: ResourceAccessLogEntry
    outcome: OutcomeType
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dictionary."""
        data = self.entry.model_dump(mode="json")
        data["outcome"] = self.outcome
        data["reason"] = self.reason
        return data


class AuditStore:
    """In-memory and optional JSONL-backed audit store."""

    DEFAULT_MAX_RECORDS = 10_000

    def __init__(
        self,
        jsonl_path: str | Path | None = None,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
    ) -> None:
        self._lock = threading.Lock()
        self._records: deque[AuditRecord] = deque(maxlen=max_records)
        self._jsonl_path = Path(jsonl_path) if jsonl_path else None
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        entry: ResourceAccessLogEntry,
        outcome: OutcomeType,
        reason: str | None = None,
    ) -> AuditRecord:
        """Append an audit record to memory and optional JSONL sink."""
        rec = AuditRecord(entry=entry, outcome=outcome, reason=reason)
        with self._lock:
            self._records.append(rec)
            if self._jsonl_path is not None:
                with self._jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec.to_dict()) + "\n")
        return rec

    def list_logs(
        self,
        *,
        token_jti: str | None = None,
        outcome: OutcomeType | None = None,
        via_gateway: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Return filtered audit records in insertion order."""
        with self._lock:
            results: list[dict[str, Any]] = []
            for rec in self._records:
                if token_jti is not None and rec.entry.token_jti != token_jti:
                    continue
                if outcome is not None and rec.outcome != outcome:
                    continue
                if via_gateway is not None and rec.entry.via_gateway != via_gateway:
                    continue
                results.append(rec.to_dict())
            return results

    def summary(self) -> dict[str, int]:
        """Return aggregate counts of recorded requests."""
        with self._lock:
            total = len(self._records)
            accepted = sum(1 for r in self._records if r.outcome == "ACCEPTED")
            rejected = total - accepted
            return {"total": total, "accepted": accepted, "rejected": rejected}

    def clear(self) -> int:
        """Clear all in-memory records and truncate JSONL file if configured."""
        with self._lock:
            cleared = len(self._records)
            self._records.clear()
            if self._jsonl_path is not None and self._jsonl_path.exists():
                self._jsonl_path.write_text("", encoding="utf-8")
            return cleared
