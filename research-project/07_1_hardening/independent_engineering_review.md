# Stage 7.1 Independent Engineering Review (Section 11)

> [!NOTE]
> **Post-Revalidation Status Update (`#207`):** Following this review, the Critical `rfc7662_introspect` `/api/v1/delegations/check` defect (`100%` error rate -> **`0.0%` error rate** across all 12 configs), `exp_fail_closed_503` Scenario D (`passed: true`), `exp_broker_auth` (`9/9` `passed: true`), and `exp_gateway_bypass` (`7/7` `passed: true`) were resolved and revalidated. `mock-mcp-server` memory dropped to `55.97 MiB / 256 MiB` (`21.86%`).


**Reviewer Role:** Independent Engineering Reviewer (`s71-eng-reviewer`)  
**Scope Inspected:**
- `infrastructure/compose/arch03.compose.yaml`
- `architecture_03/revocation-broker/`
- `architecture_03/gateway/`
- `architecture_03/mock-resource/`
- `architecture_03/agent-simulator/`
- `pyproject.toml`
- `architecture_03/experiments/results/stage7_1_hardening/*.json`
- `architecture_03/shared/contracts/delegation_schema.sql`

**Summary Counts:** **2 Critical**, **5 High**, **4 Medium**, **1 Low** (12 findings total).

---

## Executive Summary

While the core SSE local cache (`broker_sse` / `sse_local`) achieves sub-millisecond gateway enforcement overhead (~0.21–0.90 ms p99) and zero errors in `exp_rebenchmark_sse_local.json` and `exp_race_expanded.json`, this independent review identified **two Critical defects** that invalidate the `rfc7662_introspect` comparison benchmark (`100%` HTTP 503 error rate due to a missing broker endpoint) and expose a race condition between PostgreSQL `IDENTITY` sequence allocation and `READ COMMITTED` snapshot/SSE ordering that can permanently drop revocation events. Additionally, two Stage 7.1 hardening experiments (`exp_broker_auth.json` and `exp_fail_closed_503.json`) recorded `passed: false`, and `mock-mcp-server` exhibits unbounded in-memory audit log growth (`69.89%` of its 256 MiB limit while idle).

---

## Critical Findings

### [C-1] `rfc7662_introspect` mode calls non-existent `/api/v1/delegations/check`, causing 100% HTTP 503 error rate
- **Severity:** Critical
- **Evidence:**
  - `architecture_03/gateway/app/main.py` (lines 405–423, `_enforce_rfc7662`): when `broker_check_in_introspect` is `True` (default in `gateway/app/config.py:95`), the gateway calls `GET {broker_base_url}/api/v1/delegations/check`.
  - `architecture_03/revocation-broker/app/main.py` defines no `/api/v1/delegations/check` route (only `/api/v1/delegations`, `/api/v1/delegations/{delegation_id}`, `/api/v1/delegations/{delegation_id}/descendants`, `/api/v1/revocations/branch`, `/api/v1/events/stream`, and `/api/v1/events/snapshot`).
  - `architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_rfc7662_introspect.json` reports `"error_rate_mean": 1.0` (100% failure) across all 12 matrix configurations.
  - `exp_rfc7662_rebenchmark_comparison.json` compares `sse_local` (200 OK) throughput and latency against `rfc7662_introspect` (503 `FAIL_CLOSED_503` after 404 from broker), invalidating the baseline comparison.
- **Reproduction Steps:**
  1. Start the stack with `ENFORCEMENT_MODE=rfc7662_introspect` and default `BROKER_CHECK_IN_INTROSPECT=true`.
  2. Send a valid `POST /mcp/tools/call` to `http://127.0.0.1:8002/mcp/tools/call`.
  3. Observe HTTP `503` with `decision: "FAIL_CLOSED_503"` and `error: "broker_check_failed:HTTPStatusError"`.
- **Recommended Remediation:**
  - Implement `GET /api/v1/delegations/check` on `revocation-broker` (accepting `jti` and optional `delegation_id`, returning `{"revoked": bool, "status": ...}`), or query `/api/v1/delegations/{delegation_id}` with proper internal auth.
  - Re-run `wp_d_i_rfc7662_rebenchmark` and assert `error_rate_mean == 0.0` before publishing comparison figures.

---

### [C-2] Non-transactional `IDENTITY` sequence + `READ COMMITTED` snapshot/SSE ordering can permanently skip revocations
- **Severity:** Critical
- **Evidence:**
  - `architecture_03/shared/contracts/delegation_schema.sql` (line 70): `seq BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE` advances outside transaction commit order.
  - `architecture_03/revocation-broker/app/repository.py` (lines 565–586, `get_snapshot`): executes two separate `SELECT` statements (`MAX(seq)` from `revocation_events`, then `delegations WHERE status = 'REVOKED'`) without a `REPEATABLE READ` transaction.
  - `architecture_03/revocation-broker/app/main.py` (lines 214–215, 257–259): `broadcaster_inst.publish(caep_event)` runs after commit in async task completion order rather than `seq` order, and `stream_events` drops any event where `ev.seq <= last_sent_seq`.
- **Reproduction Steps:**
  1. Concurrent `revoke_branch` Tx A (gets `seq=10`) and Tx B (gets `seq=11`) execute on different root trees; Tx B commits before Tx A.
  2. Either `get_snapshot()` reads `head_seq=11` while Tx A's `UPDATE delegations` is uncommitted (gateway reconnects with `Last-Event-ID: 11`, querying `WHERE seq > 11`), **or** `SSEBroadcaster.publish` delivers `seq=11` before `seq=10` (`last_sent_seq` becomes `11`, causing `if ev.seq > last_sent_seq` to drop `seq=10`).
  3. Revocation `seq=10` is permanently missing from `mcp-gateway`'s `RevocationFilterCache`.
- **Recommended Remediation:**
  - Wrap `get_snapshot()` in `ISOLATION LEVEL REPEATABLE READ` and compute `head_seq` and the revoked set from a single consistent snapshot (or derive `head_seq` from the contiguous committed watermark rather than `MAX(seq)`).
  - Serialize `SSEBroadcaster.publish` / `stream_events` delivery in contiguous `seq` order, or use an advisory lock / `LISTEN`/`NOTIFY` ordered dispatcher so `seq=N+1` is never emitted before `seq=N` commits.

---

## High Findings

### [H-1] Stage 7.1 hardening experiments `exp_broker_auth.json` and `exp_fail_closed_503.json` failed (`passed: false`)
- **Severity:** High
- **Evidence:**
  - `exp_broker_auth.json`: `"passed": false`; `create_delegation_valid_key`, `get_delegation_valid_key`, and `revoke_branch_valid_key` all returned HTTP `403`. `docker inspect arch03-revocation-broker` shows `BROKER_ADMIN_KEY=arch03_local_broker_admin_key_2026` in the running container while `infrastructure/compose/arch03.compose.yaml` (line 118) defaults to `arch03_dev_broker_admin_key`.
  - `exp_fail_closed_503.json`: `"passed": false`; scenario `D_revoke_while_disconnected_then_restore` recorded `"agent_d_http_status_while_disconnected": 200` (expected `503` fail-closed).
- **Reproduction Steps:**
  1. Inspect `exp_broker_auth.json` (`passed: false`) and `exp_fail_closed_503.json` (`passed: false`).
  2. Run `wp_a_fail_closed_503` without waiting `> MAX_STALENESS_MS` (5000 ms) after disconnecting `revocation-broker`.
- **Recommended Remediation:**
  - Align `BROKER_ADMIN_KEY` across `.env`, `arch03.compose.yaml`, and the experiment runner, then re-run `wp_f_broker_auth`.
  - In `wp_a_fail_closed_503` Scenario D, wait until `gateway/status` reports `"stale": true` (or `> MAX_STALENESS_MS`) before asserting `503` on `agent-d`, and verify `passed: true`.

---

### [H-2] Unbounded in-memory `AuditStore` and `RevocationFilterCache` risk OOM-kill under 256–384 MiB limits
- **Severity:** High
- **Evidence:**
  - `architecture_03/mock-resource/app/audit_store.py` (line 42): `self._records: list[AuditRecord] = []` grows without bound unless `DELETE /api/v1/audit/logs` is called.
  - `docker stats --no-stream` on the 16 GB Windows / 6 GB WSL2 host:
    - `arch03-mock-mcp-server`: **178.9 MiB / 256 MiB (69.89%)** (idle!)
    - `arch03-keycloak`: 880.4 MiB / 1.25 GiB (68.78%)
    - `arch03-postgres`: 131.1 MiB / 384 MiB (34.15%)
    - `arch03-revocation-broker`: 60.61 MiB / 384 MiB (15.78%)
    - `arch03-mcp-gateway`: 53.75 MiB / 384 MiB (14.00%)
  - `architecture_03/gateway/app/revocation_cache.py` (lines 20–21): `revoked_jtis` and `revoked_delegation_ids` (`14,328` entries in `exp_fail_closed_503.json`) never evict expired tokens.
- **Reproduction Steps:**
  1. Run multiple benchmark matrices without restarting `mock-mcp-server` or calling `DELETE /api/v1/audit/logs`.
  2. Observe `arch03-mock-mcp-server` memory climbing toward its `256M` Docker limit.
- **Recommended Remediation:**
  - Replace `AuditStore._records` with a bounded `collections.deque(maxlen=...)` (e.g., `10_000` entries) while streaming full history to JSONL/PostgreSQL `resource_access_log`.
  - Track `expires_at` alongside `revoked_jtis` in `RevocationFilterCache` and periodically prune entries past `exp + clock_skew`.

---

### [H-3] SSE `HEARTBEAT` frames omit `head_seq`, masking dropped events and breaking gap detection
- **Severity:** High
- **Evidence:**
  - `architecture_03/revocation-broker/app/sse.py` (lines 23–27): `format_sse_heartbeat` emits `{"type": "HEARTBEAT", "server_time_ns": ts}` without `seq` or `head_seq`.
  - `architecture_03/gateway/app/sse_sync.py` (lines 173–176): refreshes `self._cache.last_sync_ns` on every `HEARTBEAT` without checking `head_seq`.
  - `architecture_03/gateway/app/revocation_cache.py` (lines 107–114): `FilterFrameType.HEARTBEAT` gap check (`if frame.seq > self.head_seq: return True`) is unreachable dead code for broker heartbeats.
  - `architecture_03/revocation-broker/app/sse.py` (lines 54–59): `SSEBroadcaster.publish` drops the oldest queued event when `queue.full()` (`maxsize=1024`).
- **Reproduction Steps:**
  1. Saturate a slow SSE consumer queue (`> 1024` events) so `SSEBroadcaster.publish` drops an event, or trigger a missed frame.
  2. Subsequent `HEARTBEAT` frames every `2s` keep `last_sync_ns` fresh; `mcp-gateway` never triggers `fetch_snapshot()`.
- **Recommended Remediation:**
  - Include `head_seq` in `format_sse_heartbeat` (or periodically query `MAX(seq)`), and have `SSESyncWorker._handle_sse_data` trigger `fetch_snapshot()` whenever `heartbeat.head_seq > cache.head_seq`.

---

### [H-4] `idempotency_key` check-then-insert race and synthetic `seq` fabrication in `revoke_branch()`
- **Severity:** High
- **Evidence:**
  - `architecture_03/revocation-broker/app/repository.py` (lines 337–350): `SELECT ... FROM revocation_events WHERE idempotency_key = %s` executes *before* acquiring `FOR UPDATE` on `root_id`.
  - Lines 419–451: if `unrevoked_ids` is empty and no prior `revocation_events` row matches `target_delegation_id` (e.g., `include_target=False` with 0 children), the method fabricates `event_id=uuid4()` and `seq=max(head_seq, 1)` without inserting a row.
- **Reproduction Steps:**
  1. Send two concurrent `POST /api/v1/revocations/branch` requests with the same `idempotency_key` targeting different branches or racing with child creation.
  2. Both pass the initial `SELECT`; the second attempts `INSERT INTO revocation_events` with the duplicate `idempotency_key`, raising `psycopg.errors.UniqueViolation` (unhandled in `revocation-broker/app/main.py`, returning HTTP 500).
- **Recommended Remediation:**
  - Use `INSERT INTO revocation_events ... ON CONFLICT (idempotency_key) DO NOTHING RETURNING seq` (or catch `UniqueViolation` on `idempotency_key` and return the existing row).
  - Return `seq=0` (or the actual `head_seq` without `max(..., 1)`) and a deterministic/null `event_id` when no revocation occurred.

---

### [H-5] `FOR UPDATE` locking gaps and non-deterministic multi-row lock order in `repository.py`
- **Severity:** High
- **Evidence:**
  - `architecture_03/revocation-broker/app/repository.py`:
    - `create_delegation()` (lines 224–242) and `revoke_branch()` (lines 366–382) read `root_delegation_id` unlocked, then lock `root_id FOR UPDATE`, then lock `parent_id` / `target_id FOR UPDATE`.
    - `_SUBTREE_IDS_SQL` (lines 388–391) selects the subtree *without* `FOR UPDATE`, and `UPDATE delegations ... WHERE delegation_id = ANY(%s)` (lines 454–465) does not guarantee PostgreSQL acquires row locks in `delegation_id` order.
    - Root creation (`parent_delegation_id is None`) acquires no lock prior to `INSERT`.
- **Reproduction Steps:**
  1. Run concurrent `revoke_branch` and `create_delegation` operations; while `root_id` `FOR UPDATE` serializes single-root mutations, any concurrent multi-row `UPDATE` overlapping with another transaction that locks child rows in reverse order can deadlock.
- **Recommended Remediation:**
  - Resolve `root_id` and lock `root_id` first (`FOR UPDATE`), then lock subtree rows explicitly in `ORDER BY delegation_id ASC FOR UPDATE` before issuing the `UPDATE`.

---

## Medium Findings

### [M-1] Unpinned Python dependencies and mutable Docker base images
- **Severity:** Medium
- **Evidence:**
  - `pyproject.toml` and all four `requirements.txt` files (`revocation-broker`, `gateway`, `mock-resource`, `agent-simulator`) use open-ended `>=...,<...` ranges (e.g., `fastapi>=0.115.0,<1.0.0`) with no lockfile (`uv.lock` or `pip-compile` output). `agent-simulator/requirements.txt` specifies `pyjwt[crypto]>=2.9.0,<3.0.0` while `gateway/requirements.txt` specifies `PyJWT[crypto]>=2.10.0,<3.0.0`.
  - All four service `Dockerfile`s use mutable `FROM python:3.12-slim` without patch version or SHA-256 digest.
- **Reproduction Steps:**
  1. Rebuild images (`docker compose build --no-cache`) at different dates; upstream minor/patch releases can silently alter runtime behavior.
- **Recommended Remediation:**
  - Pin exact versions (`==`) or generate a `uv.lock` / `requirements.lock` with hashes, and pin `FROM python:3.12.x-slim@sha256:...` in all `Dockerfile`s.

---

### [M-2] `SSESyncWorker` unconditionally fetches full snapshot on reconnect and can regress `_last_event_id`
- **Severity:** Medium
- **Evidence:**
  - `architecture_03/gateway/app/sse_sync.py` (lines 100–103): `_run_loop` always calls `await self.fetch_snapshot()` before `_consume_sse_stream()`, bypassing incremental `Last-Event-ID` delta recovery on transient disconnects.
  - Lines 143–145: `self._last_event_id = event_id_to_record` executes *after* `_handle_sse_data()`, which can overwrite a newer `head_seq` applied by `fetch_snapshot()` during a gap resync.
- **Reproduction Steps:**
  1. Trigger a sequence gap on SSE (`seq=7` when `head_seq=5`); `_handle_sse_data` calls `fetch_snapshot()` (advancing `head_seq=9` and `_last_event_id="9"`), then line 145 overwrites `_last_event_id = "7"`.
- **Recommended Remediation:**
  - Only call `fetch_snapshot()` on initial startup or when `Last-Event-ID` recovery fails/detects a gap, and update `_last_event_id = str(self._cache.head_seq)` monotonically (`max`).

---

### [M-3] `gateway_audit_log` schema table unused and DPoP (`dpop_jkt`) enforcement unimplemented
- **Severity:** Medium
- **Evidence:**
  - `architecture_03/shared/contracts/delegation_schema.sql` (lines 106–132) defines `gateway_audit_log` and `DENY_DPOP`, and `gateway/app/jwks_client.py` (line 216) extracts `dpop_jkt`.
  - `architecture_03/gateway/app/main.py` never writes to `gateway_audit_log` (nor is `psycopg` in `gateway/requirements.txt`) and never validates `DPoP` proofs against `claims.dpop_jkt`.
- **Reproduction Steps:**
  1. Present a token containing `cnf.jkt` without a `DPoP` header to `POST /mcp/tools/call`; the gateway accepts it with `200 OK`.
- **Recommended Remediation:**
  - Either implement async buffered persistence to `gateway_audit_log` and `DPoP` proof verification, or document both as deferred out-of-scope for Stage 7.1.

---

### [M-4] Service restart gaps: ephemeral `mock-mcp-server` audit store and SSE shutdown wait
- **Severity:** Medium
- **Evidence:**
  - `infrastructure/compose/arch03.compose.yaml` (lines 191–219): `mock-mcp-server` has no `AUDIT_LOG_PATH` or persistent volume, so `AuditStore` loses all logs on container restart.
  - `revocation-broker/Dockerfile` (line 15): `uvicorn app.main:app` runs without `--timeout-graceful-shutdown`; open SSE `StreamingResponse` generators delay `SIGTERM` restarts.
- **Reproduction Steps:**
  1. Restart `arch03-mock-mcp-server` (`docker compose restart mock-mcp-server`) and query `GET /api/v1/audit/logs` (`total: 0`).
- **Recommended Remediation:**
  - Mount a volume and set `AUDIT_LOG_PATH` (or persist to `resource_access_log` in Postgres) for `mock-mcp-server`, and pass `--timeout-graceful-shutdown 5` to `uvicorn` in `revocation-broker/Dockerfile`.

---

## Low Findings

### [L-1] Stale compose comments, unused SQLite volume/env var, and legacy default URLs
- **Severity:** Low
- **Evidence:**
  - `infrastructure/compose/arch03.compose.yaml` (lines 2, 9–11, 117, 127): still states `STAGE 6 TEMPLATE ONLY` and `placeholder python:3.12-slim containers`, sets unused `BROKER_DB_PATH: /data/broker_lineage.db`, and mounts `arch03_broker_data:/data`.
  - `architecture_03/gateway/app/config.py` (lines 59, 89): defaults `BROKER_SSE_URL` and `BROKER_SNAPSHOT_URL` to legacy `/api/v1/filter/*` instead of `/api/v1/events/*`.
  - `architecture_03/gateway/app/revocation_cache.py` (lines 94–138): `apply_delta` / `GatewayDeltaSync` is largely superseded by `apply_caep_delta`.
- **Reproduction Steps:**
  1. Run `gateway` outside Compose without `BROKER_SSE_URL` / `BROKER_SNAPSHOT_URL` env overrides; it attempts to connect to `/api/v1/filter/stream` (404).
- **Recommended Remediation:**
  - Update `arch03.compose.yaml` comments, remove unused `BROKER_DB_PATH` / `arch03_broker_data`, and align `gateway/app/config.py` default URLs to `/api/v1/events/stream` and `/api/v1/events/snapshot`.
