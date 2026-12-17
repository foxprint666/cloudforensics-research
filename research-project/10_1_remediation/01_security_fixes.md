# Stage 10.1 Category A Security Fixes (A1, A2, A3)

**Branch:** `stage-10-1-remediation`  
**Owner:** `s101-security-fixes`  
**Date:** 2026-12-16  

---

## 1. Files Inspected and Modified

### Modified Production & Config Files
- `architecture_03/revocation-broker/app/config.py`: Added `broker_subscriber_key: str = ""` loaded from `BROKER_SUBSCRIBER_KEY`.
- `architecture_03/revocation-broker/app/set_signer.py`: Added `SNAPSHOT_EVENT_KEY = "snapshot"` and `SETKeyRing.sign_snapshot_set(...)` to sign `EventsSnapshotResponse` as an RFC 8417 JWS SET (`typ="secevent+jwt"`, `alg="ES256"`, `kid`, `iss`, `aud`, `iat`, `exp`, `jti`, `events.snapshot`).
- `architecture_03/revocation-broker/app/main.py`:
  - Added `require_broker_subscriber` dependency enforcing `X-Broker-Subscriber-Key` or `X-Broker-Admin-Key` (via `BROKER_SUBSCRIBER_KEY` with fallback to `BROKER_ADMIN_KEY`, fail-closed `403` if neither is configured, `401` on missing credentials, `403` on invalid credentials) on `GET /api/v1/events/stream` and `GET /api/v1/events/snapshot`.
  - Updated `GET /api/v1/events/snapshot` to return `application/secevent+jwt` signed by `SETKeyRing.sign_snapshot_set` when `REQUIRE_SIGNED_SET=true`.
  - Mapped `ParentDelegationExpiredError` to HTTP `409 Conflict` in `POST /api/v1/delegations`.
- `architecture_03/revocation-broker/app/repository.py`:
  - Added `ParentDelegationExpiredError`.
  - Updated `PostgresBrokerRepository.create_delegation` to `SELECT root_delegation_id, status, expires_at ... FOR UPDATE` (preserving root-row `FOR UPDATE` lock ordering) and reject child registration if `parent["status"] in ('REVOKED', 'EXPIRED')` or `parent["expires_at"] <= datetime.now(timezone.utc)`.
- `architecture_03/gateway/app/config.py`: Added `broker_subscriber_key` loaded from `BROKER_SUBSCRIBER_KEY` (falling back to `BROKER_ADMIN_KEY`).
- `architecture_03/gateway/app/set_verifier.py`: Extended `SETVerifier.verify_set` and `VerifiedSETEvent` to validate and parse `events["snapshot"]` (`head_seq`, `revoked_delegation_ids`, `revoked_jtis`).
- `architecture_03/gateway/app/sse_sync.py`:
  - Added `broker_subscriber_key` parameter (defaulting to `BROKER_SUBSCRIBER_KEY` / `BROKER_ADMIN_KEY` from env) and `_subscriber_headers()` sent on both `/snapshot` and `/stream`.
  - Enforced signed snapshot verification in `fetch_snapshot()` when `require_signed_set=True`, rejecting unsigned JSON snapshots and invalid/expired/wrong-iss/wrong-aud SETs.
  - Added `_advance_last_event_id(seq)` (`max(int(_last_event_id or 0), seq)`) and updated `_consume_sse_stream` / `_handle_sse_data` so `_last_event_id` never rolls back after gap-triggered `/snapshot` recovery, out-of-order events, or rejected frames.
- `architecture_03/gateway/app/revocation_cache.py`: Added monotonic `head_seq` guards in `apply_snapshot` and `apply_raw_snapshot` so stale snapshots cannot roll back `head_seq`.
- `architecture_03/agent-simulator/app/broker_client.py`: Added `_subscriber_headers()` sending `X-Broker-Subscriber-Key` in `get_snapshot()`.
- `infrastructure/compose/arch03.compose.yaml`: Added `BROKER_SUBSCRIBER_KEY` to `revocation-broker`, `mcp-gateway`, and `agent-simulator` environments.
- `.env.example` and `.env`: Added `BROKER_SUBSCRIBER_KEY`.

### Modified & Added Test Files
- `architecture_03/revocation-broker/tests/fake_repository.py`: Enforced expired parent rejection (`status == EXPIRED` and `expires_at <= now_utc`) in `FakeBrokerRepository.create_delegation`.
- `architecture_03/revocation-broker/tests/test_admin_auth_and_lineage.py`: Updated unauthenticated `/api/v1/events/snapshot` assertion from `200` to `401`.
- `architecture_03/revocation-broker/tests/test_delegations.py`: Added `test_create_child_under_expired_parent_returns_409`.
- `architecture_03/revocation-broker/tests/test_postgres_sql.py`: Updated locked parent mock row with `expires_at` and added `test_postgres_create_delegation_rejects_expired_parent`.
- `architecture_03/revocation-broker/tests/test_sse_and_snapshot.py`: Updated SSE replay test with auth headers and added `test_event_endpoints_auth_and_signed_snapshot`.
- `architecture_03/gateway/tests/test_security_a1_a2.py`: Added unit tests for A1 (subscriber key header, signed snapshot verification, unsigned/bad-sig/expired/wrong-iss/wrong-aud rejections) and A2 (gap recovery monotonic `_last_event_id`, duplicates, out-of-order events, reconnect `Last-Event-ID`, recovery failure).

### Timer Audit (`time.monotonic_ns()`)
- Searched all `*.py` files under `architecture_03/revocation-broker/` for `monotonic_ns`: **0 occurrences found**. No replacements were needed.

---

## 2. Verification & Raw Test Evidence

### Revocation Broker Suite (25 passed)
Command:
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/revocation-broker/tests -v
```
Output summary:
```text
25 passed, 3 warnings in 0.74s
```
All 25 tests in `test_admin_auth_and_lineage.py`, `test_delegations.py`, `test_postgres_sql.py`, `test_revocations.py`, and `test_sse_and_snapshot.py` passed.

### Gateway Security & E1 Suite (24 passed)
Command:
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_security_a1_a2.py architecture_03/gateway/tests/test_e1_signed_set.py architecture_03/gateway/tests/test_e1_dpop.py -v
```
Output summary:
```text
24 passed, 3 warnings in 1.33s
```

### Gateway Core Suite (16 passed)
Command:
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py -v
```
Output summary:
```text
16 passed, 1 warning in 1.50s
```

---

## 3. Limitations & Remaining Risks

1. **Multi-service `app` package import isolation in pytest:** Both `architecture_03/revocation-broker` and `architecture_03/gateway` use top-level package name `app`, and `gateway/tests/test_e1_signed_set.py` clears `sys.modules["app"]` during collection. Running `revocation-broker/tests` and `gateway/tests` in a single `pytest` invocation fails collection (`ModuleNotFoundError: No module named 'app.models'`), and running `test_gateway.py` in the same process after `test_e1_signed_set.py` causes 5 state/import-order failures in `test_gateway.py`. Running each suite/module in separate `pytest` invocations passes 100% (25 + 24 + 16 = 65 tests).
2. **`gateway/app/main.py` not modified:** Per ownership boundaries (`s101-measurement` owns `gateway/app/main.py`), `SSESyncWorker` reads `BROKER_SUBSCRIBER_KEY` (falling back to `BROKER_ADMIN_KEY`) from `os.environ` when `broker_subscriber_key` is not explicitly passed by the caller.
3. **PostgreSQL SQL tests are mocked:** `test_postgres_sql.py` verifies SQL statements, `FOR UPDATE` lock ordering, and expiration checks against `_FakePool`; live PostgreSQL 16 integration was not executed in this unit-test run.
