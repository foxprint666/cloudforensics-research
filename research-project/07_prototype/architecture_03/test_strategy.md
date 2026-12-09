# Architecture 03 Test Strategy & Verification Results (Stage 7)

**Scope:** Unit test suites, end-to-end Milestone 5 integration verification, failure/security suite, and restart recovery executed against the Stage 7 Architecture 03 prototype.

---

## 1. Unit Test Suites (28 Total Unit Tests)

| Service / Component | Test File(s) | Count | Coverage Summary |
| :--- | :--- | :---: | :--- |
| **`revocation-broker`** | [`test_delegations.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/tests/test_delegations.py) (6)<br>[`test_revocations.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/tests/test_revocations.py) (3)<br>[`test_sse_and_snapshot.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/tests/test_sse_and_snapshot.py) (3)<br>[`test_postgres_sql.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/tests/test_postgres_sql.py) (2) | **14** | Health/readiness (`503` when not ready), delegation CRUD, `422` raw-token rejection, `404`/`409` duplicate & missing/revoked parent, DAG descendant traversal, idempotent branch revocation & sibling preservation, `jti` lookup & event-type mapping, `/events/snapshot`, SSE `Last-Event-ID` replay + heartbeat, realtime push, and PostgreSQL `FOR UPDATE` + `WITH RECURSIVE` SQL verification. |
| **`mcp-gateway`** | [`test_gateway.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/tests/test_gateway.py) | **7** | Valid JWT forwarding & redacted logging, expired/bad-sig/bad-aud/bad-iss `401` rejections (0 upstream calls), revoked branch block (`401`) with sibling preservation (`200`), fail-closed `503` on staleness, `rfc7662_introspect` mode, SSE snapshot/delta/gap resync, and `CAEPStreamEvent` / `/events/snapshot` parsing. |
| **`mock-resource`** | [`test_mock_resource.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/tests/test_mock_resource.py) | **3** | `/healthz`, direct bypass without/with wrong `X-Gateway-Secret` (`403 REJECTED` + JSONL audit persistence), and valid gateway tool calls (`200 ALLOW`) + audit log filtering/reset. |
| **`agent-simulator`** | [`test_simulator.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/agent-simulator/tests/test_simulator.py) | **4** | SHA-256 token fingerprint & redacted `repr`, list-audience claim extraction, mocked multi-agent tree build/call/revoke (asserting no `raw_token` sent to broker), and percentile/mode-comparison metrics helpers. |

All unit suites passed in-session prior to live Docker Compose runs (`14/14` broker, `7/7` gateway, `3/3` mock-resource, `4/4` simulator).

---

## 2. End-to-End Milestone 5 Verification

**Script:** [`e2e_milestone5.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/e2e_milestone5.py)  
**Artifact:** [`e2e_milestone5.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/e2e_milestone5.json)

### 12-Step Execution Flow
1. Healthcheck `revocation-broker` (`ok`) and `mcp-gateway` (`ok`, `enforcement_mode: "broker_sse"`).
2. Clear `mock-mcp-server` audit logs.
3. Authenticate human (`alice`) via Keycloak OIDC.
4. Exchange `alice` $\rightarrow$ `agent-a` (RFC 8693) and register with broker.
5. Exchange `agent-a` $\rightarrow$ `agent-b` and `agent-d` (sibling branches) and register.
6. Exchange `agent-b` $\rightarrow$ `agent-c` (descendant of `agent-b`) and register.
7. Execute pre-revocation tool calls for all 5 actors (`alice`, `agent-a`, `agent-b`, `agent-c`, `agent-d`).
8. Revoke `agent-b` branch (`include_target=True`, `reason=prompt_injection`).
9. Wait for `mcp-gateway` SSE sync (`head_seq >= 3`, `stale: false`, `sse_connected: true`).
10. Execute post-revocation tool calls for `agent-b` and `agent-c`.
11. Execute post-revocation tool calls for `agent-d` and `alice`.
12. Inspect `mock-mcp-server` independent audit logs (`audit_log_count: 7`).

### Observed Results (`passed: true`, 8/8 Assertions)
- `pre_all_200`: `true` (all 5 actors returned `200 ALLOW`)
- `agent_b_post_rejected`: `true` (`401 DENY_REVOKED`)
- `agent_c_post_rejected`: `true` (`401 DENY_REVOKED`)
- `agent_d_post_200`: `true` (`200 ALLOW`)
- `human_post_200`: `true` (`200 ALLOW`)
- `audit_zero_post_b_c`: `true` (0 post-revocation calls from `agent-b` or `agent-c` reached `mock-mcp-server`)
- `audit_d_recorded`: `true`
- `audit_human_recorded`: `true`

---

## 3. Automated Failure & Security Suite

**Script:** [`test_failure_security.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/test_failure_security.py)  
**Artifact:** [`test_failure_security.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/test_failure_security.json)

All **9/9** live security and failure checks passed (`passed: true`):

| Check | Expected | Observed Result | Status |
| :--- | :--- | :--- | :---: |
| `duplicate_revocation` | Idempotent replay on same `idempotency_key` | `first_seq: 255`, `second_replay: true` | **PASS** |
| `replay_revoked_jti` | `401`/`403` rejection | `http_status: 401` | **PASS** |
| `out_of_order_child_after_revoke` | Broker `409`/`403` or `REVOKED` | `broker_status: "HTTP_409"` | **PASS** |
| `invalid_signature_jwt` | `401`/`403` rejection | `http_status: 401` | **PASS** |
| `expired_jwt` | `401`/`403` rejection | `http_status: 401` | **PASS** |
| `wrong_audience_jwt` | `401`/`403` rejection | `http_status: 401` | **PASS** |
| `wrong_issuer_jwt` | `401`/`403` rejection | `http_status: 401` | **PASS** |
| `direct_mock_resource_bypass` | `403` without `X-Gateway-Secret` | `http_status: 403` | **PASS** |
| `fail_closed_staleness_telemetry` | `stale` & `last_sync_ns` exposed | `stale: false`, `head_seq: 255`, `revoked_count: 405`, `sse_connected: true` | **PASS** |

---

## 4. Restart Recovery Verification

Following the live security suite, both `revocation-broker` and `mcp-gateway` were restarted via Docker Compose. `mcp-gateway` reconnected to the SSE stream and resynchronized cleanly from PostgreSQL-backed broker state (`head_seq: 255`, `revoked_count: 405`, `stale: false`, `sse_connected: true`).
