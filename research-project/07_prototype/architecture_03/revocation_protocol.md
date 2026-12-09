# Architecture 03: Revocation Protocol

This document separates the five distinct stages of the implemented revocation pipeline in `revocation-broker` ([`repository.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py), [`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py), [`sse.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/sse.py)) and `mcp-gateway` ([`sse_sync.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py), [`revocation_cache.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/revocation_cache.py), [`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py)).

---

## 1. Five-Stage Revocation Pipeline

### Stage 1: Revocation Decision
- Triggered via `POST /api/v1/revocations/branch` with `RevokeBranchRequest` (`target_delegation_id` and/or `target_jti`, `include_target`, `reason`, `initiated_by`, `correlation_id`, optional `idempotency_key`).
- `PostgresBrokerRepository.revoke_branch()` checks `idempotency_key` first. If found, it returns the prior `revocation_events` row with `idempotent_replay=True` and emits no new SSE event.
- Otherwise, it locks `root_delegation_id` (`FOR UPDATE`), locks `target_delegation_id`, and executes `_SUBTREE_IDS_SQL` (a PostgreSQL `WITH RECURSIVE` CTE traversing `parent_delegation_id -> delegation_id`) to identify the target and all descendants.
- Active siblings under the same `root_delegation_id` outside `all_ids` are counted (`preserved_sibling_count`) and left `ACTIVE`.
- All unrevoked nodes in the subtree are updated to `status = 'REVOKED'`, `revoked_at = NOW()`, `revocation_reason = <reason>`.

### Stage 2: Event Generation
- `t0_committed_ns` is recorded via `time.time_ns()`, `event_id = uuid4()`, and `map_event_type(reason, len(all_ids))` selects:
  - `DPOP_DOWNGRADE_REVOKED` for `dpop_downgrade`
  - `TOKEN_TRANSPLANTATION_REVOKED` for `token_transplantation`
  - `BRANCH_PRUNED` when `len(all_ids) > 1`
  - `DELEGATION_REVOKED` otherwise
- `t1_generated_ns` is recorded via `time.time_ns()`, and the event is inserted into `revocation_events`, returning the PostgreSQL `IDENTITY` monotonic `seq`.
- In [`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json), `broker_set_gen_ms` (`t1 - t0`) was sub-millisecond across all 50 trials (e.g., `0.0121 ms` to `0.1631 ms`).

### Stage 3: Event Delivery
- After `repo.revoke_branch()` commits, `main.py` calls `await broadcaster_inst.publish(caep_event)`.
- `SSEBroadcaster` fans out the `CAEPStreamEvent` to per-subscriber `asyncio.Queue` instances (`max_queue_size=1024`, dropping oldest item if full so slow consumers do not block commits).
- `GET /api/v1/events/stream` formats each event as:
  ```
  id: <seq>
  event: caep_revocation
  data: <CAEPStreamEvent JSON>
  ```
- On stream connect/reconnect (`Last-Event-ID` or `last_event_id`), the broker replays all `revocation_events` with `seq > last_seq` before streaming live queue items. Heartbeats (`event: heartbeat`) are emitted every `SSE_HEARTBEAT_SEC` (default `2s`).

### Stage 4: Gateway State Sync
- `SSESyncWorker` in `mcp-gateway` fetches `GET /api/v1/events/snapshot` on startup/reconnect and on any detected sequence gap (`seq > head_seq + 1`), calling `RevocationFilterCache.apply_raw_snapshot()`.
- On incoming `caep_revocation` SSE data, `SSESyncWorker._handle_sse_data()` records `t2_received_ns = time.time_ns()` and calls `cache.apply_caep_delta()`, which updates `revoked_jtis` and `revoked_delegation_ids` sets, advances `head_seq`, and records `t3_updated_ns = time.time_ns()` and `last_sync_ns = t3_updated_ns`.
- Heartbeat frames refresh `t2_received_ns` and `last_sync_ns` to keep the staleness window fresh.
- In [`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json), `gateway_sync_ms` (`t3 - t0`) ranged from `~1.62 ms` to `~11.89 ms` across the 50 trials.

### Stage 5: Actual Access Enforcement
- On `POST /mcp/tools/call`, `mcp-gateway` checks `cache.is_stale(max_staleness_ms)` first (returning `503 FAIL_CLOSED_503` if stale), verifies the JWT via `JWKSClient`, and then calls `cache.is_revoked(jti=claims.jti, delegation_id=effective_delegation_id, ancestors=claims.ancestors)`.
- If matched, `mcp-gateway` returns HTTP `401` (`DENY_REVOKED`, `error="delegation_branch_revoked"`) and does not forward the call to `mock-mcp-server`.
- Across 50 trials in [`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json), end-to-end propagation `l_prop_ms` (`t4 - t0`) achieved `min=3.4954 ms`, `median=15.9962 ms`, `p95=22.8652 ms`, `p99=38.3123 ms`, `max=45.0784 ms`, with `0` failures.

---

## 2. CAEP/SSF Experimental Adapter vs. Full Specification

[`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L156-L177) explicitly labels `CAEPStreamEvent` as a **"SET-aligned local experimental adapter payload for CAEP/SSF delegation revocation"**:

| Aspect | Full RFC 8417 / OpenID SSF Spec | Architecture 03 Implemented Adapter |
| :--- | :--- | :--- |
| **Token Format** | Signed JWT Security Event Token (SET) per RFC 8417 (`iss`, `iat`, `jti`, `events` claim) | Unsigned JSON object (`CAEPStreamEvent`) sent as SSE `data:` |
| **Discovery & Stream Mgmt** | `/.well-known/ssf-configuration`, receiver registration, push/poll SSF endpoints | `GET /api/v1/events/stream` (SSE) + `GET /api/v1/events/snapshot`; no `/.well-known/ssf-configuration` |
| **Event Semantics** | Standard CAEP event URIs (`session-revoked`, `credential-change`, etc.) | Custom `CAEPStreamEventType` enum (`DELEGATION_REVOKED`, `BRANCH_PRUNED`, `DPOP_DOWNGRADE_REVOKED`, `TOKEN_TRANSPLANTATION_REVOKED`) with `revoked_delegation_ids` and `revoked_jtis` |
