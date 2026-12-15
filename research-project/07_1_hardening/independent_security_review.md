# Independent Security Review — Architecture 03 (Stage 7.1)

> [!NOTE]
> **Post-Revalidation Status Update (`#207`):** Following this review, `SEC-01` (hardcoded `GATEWAY_SECRET` fallback) was removed and verified (`exp_gateway_bypass.json`: `7/7` `passed: true`, including `legacy_hardcoded_secret_rejected`), `exp_broker_auth.json` passed `9/9`, and `exp_fail_closed_503.json` passed all 4 scenarios (`passed: true`). **`SEC-02` (RFC 9449 DPoP runtime enforcement), `SEC-03` (mTLS + JWS-signed CAEP SETs), and multi-host transport hardening remain open for future production deployment.**


**Role:** Independent Security Reviewer (Section 11)  
**Scope:** `architecture_03/` (`gateway/app/`, `revocation-broker/app/`, `mock-resource/app/`, `shared/`), `infrastructure/compose/arch03.compose.yaml`, `.gitignore`, `.env.example`, Stage 7.1 experiment results (`exp_fail_closed_503.json`, `exp_gateway_bypass.json`, `exp_broker_auth.json`), and Stage 7.1 protocol/DPoP assessments.  
**Review Date:** 2026-12-09  

---

## 1. Executive Summary

Architecture 03 implements a strong core lineage-revocation model: `PostgresBrokerRepository` linearizes tree mutations via `SELECT ... FOR UPDATE` on `root_delegation_id`, `delegation_schema.sql` enforces that raw bearer tokens are never persisted (storing only `token_jti` and `token_fingerprint_sha256`), and `mcp-gateway` performs fail-closed staleness checks (`503 FAIL_CLOSED_503`) before forwarding to `mock-mcp-server`.

However, independent inspection of the implementation and Stage 7.1 experiment outputs identified **10 security findings** (**2 Critical, 3 High, 4 Medium, 1 Low**). Most notably:
- Two of the three Stage 7.1 verification experiments in `architecture_03/experiments/results/stage7_1_hardening/` **failed** (`exp_fail_closed_503.json` `"passed": false` in Scenario D; `exp_broker_auth.json` `"passed": false` with HTTP 403 on valid admin key).
- `exp_gateway_bypass.json` passed (`"passed": true`), but only tested missing/dummy secrets while the Compose stack leaves `GATEWAY_SECRET` unset, causing both `mcp-gateway` and `mock-mcp-server` to fall back to the hardcoded literal `"arch03-gateway-internal-secret"`.
- RFC 9449 DPoP is not enforced anywhere in the runtime path, leaving the system vulnerable to stolen-token replay prior to revocation.

### Summary Table

| ID | Finding | Severity | Area |
| :--- | :--- | :--- | :--- |
| **SEC-01** | Hardcoded Default `GATEWAY_SECRET` Active in Compose & Unauthenticated Audit Endpoints | **Critical** | Gateway Bypass / Resource Plane |
| **SEC-02** | Complete Absence of RFC 9449 DPoP Enforcement (Token Replay & Downgrade) | **Critical** | DPoP / Token Binding |
| **SEC-03** | Unauthenticated Broker SSE/Snapshot Endpoints & Unsigned `CAEPStreamEvent` Payloads | **High** | Revocation Signaling / Replay |
| **SEC-04** | Fail-Closed 503 Gaps: Heartbeats Lack `seq`, Hung SSE Stream, & Scenario D Failure | **High** | Fail-Closed 503 / Network Failure |
| **SEC-05** | Broker Admin Auth Experiment Failure (`exp_broker_auth.json`) & Hardcoded/Unscoped Admin Key | **High** | Broker Admin Auth |
| **SEC-06** | Overly Broad Default JWT `aud`/`iss`, Client-Spoofable `delegation_id`, & `none` Mode | **Medium** | Token Validation |
| **SEC-07** | Hardcoded Fallback Secrets in App Configs & Plaintext Inter-Service HTTP | **Medium** | Secret Handling / Transport |
| **SEC-08** | IdP / JWKS Network Outages Return `401 DENY_INVALID` Instead of `503` | **Medium** | Network Failure Behavior |
| **SEC-09** | Unbounded `RevocationFilterCache` & Unchecked `idempotency_key` Replay Parameters | **Medium** | Revocation Correctness / Replay |
| **SEC-10** | Missing Rate Limiting, Unbounded Header/Audit Inputs, & Exception Type Exposure | **Low** | Defense in Depth |

---

## 2. Detailed Findings

### SEC-01: Hardcoded Default `GATEWAY_SECRET` Active in Compose & Unauthenticated Audit Endpoints
- **Severity:** **Critical**
- **Finding:** `mock-mcp-server` relies on a shared secret (`X-Gateway-Secret`) to block direct gateway bypass, but `infrastructure/compose/arch03.compose.yaml` does not inject `GATEWAY_SECRET` or `GATEWAY_INTERNAL_SECRETS` into either `mcp-gateway` or `mock-mcp-server`. Both services silently fall back to the hardcoded literal `"arch03-gateway-internal-secret"`. Additionally, `mock-mcp-server`'s forensic audit endpoints (`GET /api/v1/audit/logs` and `DELETE /api/v1/audit/logs`) require no authentication at all, and when `X-Gateway-Secret` is known, `mock-mcp-server` trusts caller-supplied `X-Token-Jti`, `X-Delegation-Id`, and `X-Child-Identity` headers.
- **Evidence:**
  - [`gateway/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L65-L69): falls back to `"arch03-gateway-internal-secret"` when `GATEWAY_SECRET` and `GATEWAY_INTERNAL_SECRETS` are unset.
  - [`mock-resource/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py#L46-L51): falls back to `"arch03-gateway-internal-secret"`.
  - [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L157-L201): neither `mcp-gateway` nor `mock-mcp-server` sets `GATEWAY_SECRET` or `GATEWAY_INTERNAL_SECRETS`.
  - [`exp_gateway_bypass.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_gateway_bypass.json#L1-L43) and [`exp_gateway_bypass.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_gateway_bypass.py#L100-L166): only tested `"wrong-gateway-secret-000"`, `"replayed-stale-secret-v1"`, and `"rotated-secret-not-yet-synced"`, never testing the active default `"arch03-gateway-internal-secret"`.
  - [`mock-resource/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py#L198-L217): `GET /api/v1/audit/logs` and `DELETE /api/v1/audit/logs` have no secret or auth dependency.
- **Reproduction steps:**
  1. Bring up the default stack via `infrastructure/compose/arch03.compose.yaml` without overriding `GATEWAY_SECRET`.
  2. From any container on `arch03_isolated_net` (e.g., `arch03-revocation-broker`), send a direct `POST http://mock-mcp-server:8003/mcp/tools/call` with `X-Gateway-Secret: arch03-gateway-internal-secret` and arbitrary `X-Token-Jti` / `X-Delegation-Id` headers; `mock-mcp-server` accepts the request (`200 OK`), bypassing `mcp-gateway` JWT and revocation checks.
  3. Send `DELETE http://mock-mcp-server:8003/api/v1/audit/logs` with no headers; `AuditStore.clear()` wipes all recorded audit logs.
- **Recommended remediation:**
  1. Remove the hardcoded `"arch03-gateway-internal-secret"` fallback in both `gateway/app/config.py` and `mock-resource/app/main.py`; fail startup (`RuntimeError`) if `GATEWAY_SECRET` / `GATEWAY_INTERNAL_SECRETS` is empty.
  2. Inject a generated secret via `.env` / Docker secrets in `arch03.compose.yaml` (and update `exp_gateway_bypass.py` to verify that the old default literal is rejected with `403`).
  3. Protect `GET/DELETE /api/v1/audit/logs` with a dedicated admin key or disable `DELETE` in non-test environments, and migrate gateway-to-resource authentication to mTLS or short-lived asymmetric gateway assertions.

---

### SEC-02: Complete Absence of RFC 9449 DPoP Enforcement (Token Replay & Downgrade)
- **Severity:** **Critical**
- **Finding:** Although `events.py` and `jwks_client.py` include data-model placeholders (`dpop_jkt`, `cnf.jkt`, `EnforcementDecision.DENY_DPOP`), Architecture 03 operates strictly in unconstrained Bearer mode. No DPoP proof verification (`typ="dpop+jwt"`, `htm`, `htu`, `iat`, `jti`, `ath`, `cnf.jkt` thumbprint binding) is performed by `mcp-gateway` or Keycloak.
- **Evidence:**
  - [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json#L113): `"dpop.bound.access.tokens": "false"` on `agent-a`, `agent-b`, `agent-c`, and `agent-d` (`L113`, `L144`, `L175`, `L206`).
  - [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L47-L53): `_extract_bearer_token()` only accepts `Authorization: Bearer <token>` and rejects `Authorization: DPoP <token>` with `401 DENY_INVALID` (`missing_bearer_token`).
  - [`gateway/app/jwks_client.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L204-L216): `claims.dpop_jkt` is extracted from `cnf.jkt` but never checked in `mcp_tools_call()` (`gateway/app/main.py` `L219-L291`).
  - [`dpop_security_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md#L16-L41): documents all 11 RFC 9449 gaps and confirms `DENY_DPOP` is unreachable.
- **Reproduction steps:**
  1. Obtain an active access token for `agent-c` via Keycloak.
  2. Replay that exact JWT from a different host/process against `POST /mcp/tools/call` with `Authorization: Bearer <token>` (and no `DPoP` header); `mcp-gateway` returns `200 ALLOW` until the token expires or is explicitly revoked.
  3. Send a compliant `Authorization: DPoP <token>` request with a `DPoP` header; `mcp-gateway` rejects it with `401 missing_bearer_token`.
- **Recommended remediation:**
  1. Implement `gateway/app/dpop.py` per [`dpop_security_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md#L74-L91): accept `Authorization: DPoP <token>`, reject `Bearer` when `claims.dpop_jkt` is set or `REQUIRE_DPOP=true` with `401 DENY_DPOP`, validate JWS (`typ="dpop+jwt"`, asymmetric `alg`, `cnf.jkt == RFC7638(jwk)`), `htm`, `htu`, `iat` window, `ath`, and single-use `(jti, jkt)` replay cache.
  2. Enable `"dpop.bound.access.tokens": "true"` in `realm-arch03.json` for `agent-a..d` under a hardened profile.

---

### SEC-03: Unauthenticated Broker SSE/Snapshot Endpoints & Unsigned `CAEPStreamEvent` Payloads
- **Severity:** **High**
- **Finding:** `revocation-broker` exposes `GET /api/v1/events/stream` and `GET /api/v1/events/snapshot` without any authentication, and emits unsigned JSON (`CAEPStreamEvent`) rather than JWS-signed RFC 8417 SETs. `mcp-gateway` trusts any valid JSON matching `CAEPStreamEvent` or `GatewayDeltaSync` without cryptographic signature, `iss`, `aud`, or `iat` verification.
- **Evidence:**
  - [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L219-L281): `stream_events` and `get_snapshot` have no `Depends(require_broker_admin)` or subscriber authentication.
  - [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L122): binds `127.0.0.1:8001:8001`, exposing unauthenticated snapshot/stream endpoints to any local host process as well as all containers on `arch03_isolated_net`.
  - [`gateway/app/sse_sync.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L60-L95) and [`L161-L212`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L161-L212): `fetch_snapshot()` and `_handle_sse_data()` parse raw JSON with no signature verification.
  - [`caep_ssf_protocol_compliance_matrix.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/caep_ssf_protocol_compliance_matrix.md#L44): confirms lack of JWS signing and SET validation.
- **Reproduction steps:**
  1. Query `GET http://127.0.0.1:8001/api/v1/events/snapshot` without credentials; the broker returns all `revoked_delegation_ids` and `revoked_jtis`.
  2. In a MitM or spoofed-broker scenario on the plaintext HTTP link, inject a `{"type": "HEARTBEAT", "server_time_ns": ...}` frame or forged `CAEPStreamEvent` frame; `SSESyncWorker` accepts it without signature verification.
- **Recommended remediation:**
  1. Require authentication (e.g., `X-Broker-Subscriber-Key` or mTLS) on `/api/v1/events/stream` and `/api/v1/events/snapshot`.
  2. Sign revocation events as JWS SETs (`typ="secevent+jwt"`, `iss`, `aud`, `iat`, `jti`) using a broker keypair published at a broker JWKS endpoint, and verify signatures in `SSESyncWorker` before mutating `RevocationFilterCache`.

---

### SEC-04: Fail-Closed 503 Gaps: Heartbeats Lack `seq`, Hung SSE Stream, & Scenario D Failure
- **Severity:** **High**
- **Finding:** Three compounding flaws affect fail-closed 503 enforcement and explain both the architectural risk and the Scenario D failure in `exp_fail_closed_503.json`:
  1. **Heartbeats and SSE comments refresh `last_sync_ns` without carrying `head_seq`:** `format_sse_heartbeat()` emits `{"type": "HEARTBEAT", "server_time_ns": ts}` with no `seq`. `SSESyncWorker._handle_sse_data()` unconditionally updates `last_sync_ns = time.time_ns()` on any `HEARTBEAT` or `:` comment. If `SSEBroadcaster.publish()` drops an event because a subscriber queue reached `max_queue_size=1024`, and no subsequent revocation occurs, heartbeats keep `is_stale() == False` indefinitely while the gateway misses the revocation.
  2. **`is_stale()` ignores `sse_connected` and SSE stream has `timeout=None`:** `RevocationFilterCache.is_stale()` only checks `now_ns - last_sync_ns > max_staleness_ms * 1_000_000`. Moreover, `_consume_sse_stream()` uses `timeout=None`, so when the broker is paused (`docker pause`) or blackholed, `aiter_lines()` hangs indefinitely and `sse_connected` stays `True` (observed in `exp_fail_closed_503.json` Scenario B: `"stale": true, "sse_connected": true`).
  3. **Scenario D Race / Failure in `exp_fail_closed_503.json`:** In Scenario D (`D_revoke_while_disconnected_then_restore`), the test unpaused `arch03-revocation-broker`, waited for `/health/ready`, revoked Agent B, and expected `mcp-gateway` to still be stale (`503`). Instead, `mcp-gateway` returned `401` for Agent B and `200` for Agent D because `SSESyncWorker` reconnected and synced `seq: 7061` before the test's "while disconnected" probe executed.
- **Evidence:**
  - [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json#L48-L56): `"passed": false`, `"agent_b_http_status_while_disconnected": 401`, `"agent_d_http_status_while_disconnected": 200`.
  - [`exp_fail_closed_503.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_fail_closed_503.py#L97-L108): unpauses broker and awaits `/health/ready` *before* issuing the disconnected-state probes.
  - [`revocation-broker/app/sse.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/sse.py#L23-L27) and [`L50-L60`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/sse.py#L50-L60): heartbeat omits `seq`; `publish()` drops oldest queued event on full queue.
  - [`gateway/app/sse_sync.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L123-L128), [`L147-L150`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L147-L150), [`L172-L176`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L172-L176).
  - [`gateway/app/revocation_cache.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/revocation_cache.py#L139-L145).
- **Reproduction steps:**
  1. Inspect `exp_fail_closed_503.json` lines 16–25 and 48–56: `sse_connected` remains `true` during Scenario B pause, and Scenario D fails because the gateway recovers immediately upon unpause.
  2. Fill a subscriber's `asyncio.Queue(maxsize=1024)` in `SSEBroadcaster` so an event is dropped; subsequent `HEARTBEAT` frames lack `seq`, so `SSESyncWorker` never triggers `fetch_snapshot()` until another revocation occurs.
- **Recommended remediation:**
  1. Include `head_seq` in `format_sse_heartbeat()` (queried or tracked atomically in the broker) and check `heartbeat.seq > cache.head_seq` in `SSESyncWorker._handle_sse_data()` to trigger `fetch_snapshot()` on any missed event.
  2. Set a finite read timeout on `_consume_sse_stream()` (e.g., `httpx.Timeout(connect=5.0, read=max(5.0, SSE_HEARTBEAT_SEC * 2.5))`) so stalled/paused connections tear down promptly and set `sse_connected = False`.
  3. Fix Scenario D in `exp_fail_closed_503.py` to issue the revocation and disconnected probes while the gateway is still isolated (or while `gateway` cannot reach `broker`), then restore connectivity and verify `401`/`200`.

---

### SEC-05: Broker Admin Auth Experiment Failure (`exp_broker_auth.json`) & Hardcoded/Unscoped Admin Key
- **Severity:** **High**
- **Finding:** `exp_broker_auth.json` failed (`"passed": false`): all three valid-key checks (`create_delegation_valid_key`, `get_delegation_valid_key`, `revoke_branch_valid_key`) returned `403 Invalid X-Broker-Admin-Key` even though `"admin_key_configured": true`. Architecturally, `revocation-broker` also relies on a single static, unscoped shared secret (`BROKER_ADMIN_KEY`) with a hardcoded fallback in `arch03.compose.yaml` (`arch03_dev_broker_admin_key`) and no rotation or caller-identity binding.
- **Evidence:**
  - [`exp_broker_auth.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json#L1-L62): `"passed": false`, `"admin_key_configured": true`, `http_status: 403` on all `*_valid_key` checks.
  - [`exp_broker_auth.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_broker_auth.py#L62): reads `SimulatorConfig().broker_admin_key` from `os.getenv("BROKER_ADMIN_KEY", "")`.
  - [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L118): `BROKER_ADMIN_KEY: ${BROKER_ADMIN_KEY:-arch03_dev_broker_admin_key}` (also `L232`).
  - [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L82-L120): `require_broker_admin()` checks a single `expected_key` string with no scopes or key IDs; `initiated_by` in `RevokeBranchRequest` is self-asserted.
- **Reproduction steps:**
  1. Run `exp_broker_auth.py` when the host/runner `BROKER_ADMIN_KEY` environment variable differs from the `BROKER_ADMIN_KEY` inside the running `arch03-revocation-broker` container; valid-key requests fail with `403`.
  2. Deploy using `arch03.compose.yaml` without setting `BROKER_ADMIN_KEY`; the broker accepts the publicly committed fallback `arch03_dev_broker_admin_key`.
- **Recommended remediation:**
  1. Remove the hardcoded `arch03_dev_broker_admin_key` fallback from `arch03.compose.yaml` and require `BROKER_ADMIN_KEY` to be explicitly set via `.env` or secret manager; re-run `exp_broker_auth.py` with synchronized environment configuration to verify `200`/`201`.
  2. Replace the single static key with scoped service credentials (e.g., JWT/mTLS client authentication distinguishing `delegation:write` for agents/IdP SPI from `revocation:write` for incident responders) and derive `initiated_by` from the authenticated principal.

---

### SEC-06: Overly Broad Default JWT `aud`/`iss`, Client-Spoofable `delegation_id`, & `none` Mode
- **Severity:** **Medium**
- **Finding:**
  1. `GatewaySettings.from_env()` defaults `KEYCLOAK_AUDIENCE` to `"mcp-gateway,agent-a,agent-b,agent-c,agent-d"`, allowing tokens issued for agent clients (not `mcp-gateway`) to pass audience validation.
  2. If a verified JWT omits `delegation_id`, `mcp_tools_call()` falls back to caller-supplied `X-Delegation-Id` or `payload.delegation_id` (`effective_delegation_id = claims.delegation_id or x_del_clean or body_del_clean`), letting a caller spoof an arbitrary `delegation_id` in gateway/resource audit logs.
  3. `ENFORCEMENT_MODE=none` disables all revocation checks while reporting `stale: False`.
- **Evidence:**
  - [`gateway/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L48-L57) and [`L18-L19`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L18-L19).
  - [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L247-L261) and [`L317-L318`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L317-L318).
- **Reproduction steps:**
  1. Present a valid JWT whose `aud` is `"agent-a"` (without `"mcp-gateway"`) and no `delegation_id` claim, along with `X-Delegation-Id: <arbitrary-uuid>`; `mcp-gateway` accepts the token and forwards the spoofed `X-Delegation-Id` to `mock-mcp-server`.
- **Recommended remediation:**
  1. Restrict default `KEYCLOAK_AUDIENCE` to `"mcp-gateway"` and `KEYCLOAK_ISSUER` to the single canonical issuer for the environment.
  2. Do not trust `X-Delegation-Id` or `payload.delegation_id` as an authoritative fallback when `claims.delegation_id` is absent (require `delegation_id` in the signed JWT or mark un-bound tokens as `None`).
  3. Disallow `ENFORCEMENT_MODE=none` when `APP_ENV != "local-lab"`.

---

### SEC-07: Hardcoded Fallback Secrets in App Configs & Plaintext Inter-Service HTTP
- **Severity:** **Medium**
- **Finding:** Although [`.gitignore`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/.gitignore#L1-L7) properly ignores `.env` and [`.env.example`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/.env.example#L1-L24) uses synthetic placeholders, application configs and Compose files embed hardcoded fallback credentials (`mcp-gateway-local-secret`, `arch03_dev_pg_pass`, `arch03_dev_admin_pass`, `agent-*-local-secret`), and all inter-service communication (`keycloak`, `revocation-broker`, `mcp-gateway`, `mock-mcp-server`) runs over plaintext HTTP.
- **Evidence:**
  - [`gateway/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L68-L83)
  - [`revocation-broker/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/config.py#L48-L49)
  - [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L35-L72) (`KC_HTTP_ENABLED: "true"`, `start-dev`, `arch03_dev_pg_pass`, `arch03_dev_admin_pass`)
  - [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json#L99-L223)
- **Reproduction steps:**
  1. Inspect `arch03.compose.yaml` and `config.py`; any service started without explicit env overrides uses committed dev passwords/secrets over unencrypted HTTP.
- **Recommended remediation:**
  1. Remove hardcoded secret defaults in `config.py` when `APP_ENV != "local-lab"`.
  2. Enable TLS/mTLS between `keycloak`, `revocation-broker`, `mcp-gateway`, and `mock-mcp-server` for any non-local deployment.

---

### SEC-08: IdP / JWKS Network Outages Return `401 DENY_INVALID` Instead of `503`
- **Severity:** **Medium**
- **Finding:** When `mcp-gateway` cannot reach Keycloak's JWKS endpoint (`jwks_fetch_failed` / `jwks_unavailable`) or `/introspect` endpoint (`introspect_failed`), it returns HTTP `401 DENY_INVALID` instead of `503 FAIL_CLOSED_503` (whereas a broker check failure in `_enforce_rfc7662` returns `503`).
- **Evidence:**
  - [`gateway/app/jwks_client.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L95-L98) and [`L161-L164`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L161-L164): raises `TokenValidationError(EnforcementDecision.DENY_INVALID, ...)`.
  - [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L226-L241) and [`L396-L400`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L396-L400): maps both `jwks_*` errors and `introspect_failed` to HTTP `401`.
- **Reproduction steps:**
  1. Disconnect or stop `arch03-keycloak` before `mcp-gateway` caches JWKS (or while running in `rfc7662_introspect` mode) and send a valid request to `POST /mcp/tools/call`; the gateway returns `401` rather than `503`.
- **Recommended remediation:**
  1. Map upstream IdP connectivity/timeout errors (`jwks_unavailable`, `jwks_fetch_failed`, `introspect_failed`) to `EnforcementDecision.FAIL_CLOSED_503` with HTTP `503` so clients and monitoring can distinguish IdP outages from invalid credentials.

---

### SEC-09: Unbounded `RevocationFilterCache` & Unchecked `idempotency_key` Replay Parameters
- **Severity:** **Medium**
- **Finding:**
  1. `RevocationFilterCache.revoked_jtis` and `revoked_delegation_ids` grow monotonically without TTL eviction of expired tokens.
  2. `PostgresBrokerRepository.revoke_branch()` returns `idempotent_replay=True` when `req.idempotency_key` matches an existing row in `revocation_events`, without verifying that `target_delegation_id`, `target_jti`, and `include_target` match the original request.
- **Evidence:**
  - [`gateway/app/revocation_cache.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/revocation_cache.py#L20-L21): unbounded Python `set[str]`s (14,327 entries observed in [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json#L23)).
  - [`revocation-broker/app/repository.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py#L337-L350): returns cached row on `idempotency_key` match without parameter equivalence check.
- **Reproduction steps:**
  1. Call `POST /api/v1/revocations/branch` with `idempotency_key="k1"` for delegation A, then reuse `idempotency_key="k1"` for delegation B; the broker returns `200 OK` with `idempotent_replay=True` for delegation A without revoking delegation B.
- **Recommended remediation:**
  1. Store a request hash `(target_delegation_id, target_jti, include_target)` alongside `idempotency_key` and return `409 Conflict` / `422` if a reused key has mismatched parameters.
  2. Propagate token `expires_at` in revocation snapshots/deltas so `RevocationFilterCache` can prune entries once past `exp + clock_skew`.

---

### SEC-10: Missing Rate Limiting, Unbounded Header/Audit Inputs, & Exception Type Exposure
- **Severity:** **Low**
- **Finding:** Neither `mcp-gateway` nor `revocation-broker` enforces request rate limiting on `/mcp/tools/call` or `/api/v1/revocations/branch`, `X-Delegation-Id` / `correlation_id` header lengths are unbounded when logged/stored in `AuditStore`, and error responses expose internal exception class names (`upstream_unavailable:{type(exc).__name__}`) or raw repository exception strings (`detail=str(exc)`).
- **Evidence:**
  - [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L341)
  - [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L154-L212)
  - [`mock-resource/app/audit_store.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/audit_store.py#L47-L60)
- **Reproduction steps:**
  1. Trigger an upstream failure or 404/409 on `revocation-broker`; inspect the JSON `error` / `detail` field containing internal exception details.
- **Recommended remediation:**
  1. Return generic client-safe error codes/messages while logging full exception details server-side, enforce header length limits, and add rate limiting on admin and gateway endpoints.
