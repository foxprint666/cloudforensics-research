# Architecture 03 Security Analysis (Stage 7)

**Scope:** Threat-model and enforcement-plane security analysis of the implemented Stage 7 Architecture 03 PoC (`revocation-broker`, `mcp-gateway`, `mock-mcp-server`, `keycloak`, `agent-simulator`).

---

## 1. Fail-Open vs. Fail-Closed Behavior

In `mcp-gateway` ([`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L205-L270)), enforcement behavior depends on `ENFORCEMENT_MODE` and cache health:

| Mode | Condition | Behavior | HTTP Status / Decision | Security Posture |
| :--- | :--- | :--- | :--- | :--- |
| **`broker_sse` / `sse_local`** | `cache.is_stale(max_staleness_ms)` is `True` (`now_ns - last_sync_ns > MAX_STALENESS_MS * 1_000_000`, default `5000 ms`, or never synced) | Rejects tool call **before** JWT validation or upstream forwarding | `503` / `FAIL_CLOSED_503` (`GATEWAY_STATE_STALE`) | **Fail-closed** on broker/SSE sync loss |
| **`broker_sse` / `sse_local`** | Token `jti`, `delegation_id`, or any element of `delegation_chain` (`ancestors`) is in `RevocationCache` | Rejects tool call immediately in memory | `401` / `DENY_REVOKED` (`delegation_branch_revoked`) | **Fail-closed** for known-revoked branches |
| **`broker_sse` / `sse_local`** | Upstream `mock-mcp-server` unreachable or errors | Returns error without executing tool | `503` / `FAIL_CLOSED_503` | **Fail-closed** on upstream failure |
| **`rfc7662_introspect`** | Keycloak `/introspect` or broker check fails / raises | Rejects request | `401` or `503` | **Fail-closed** on IdP/broker error |
| **`none`** (Baseline A) | No revocation check at gateway | Forwards valid-signature JWTs regardless of revocation | `200` / `ALLOW` | **Fail-open** for revoked stateless JWTs |

**Key Trade-off:** Fail-closed staleness (`MAX_STALENESS_MS=5000`) prevents stale gateways from accepting revoked tokens during a broker or SSE outage, at the cost of availability (`503`) if the broker is unreachable for longer than 5 seconds.

---

## 2. Four Distinct Planes of Revocation

To avoid conflating notification with enforcement, Architecture 03 separates four distinct states:

1. **Logical Revocation (Control Plane — `revocation-broker`):**
   - `POST /api/v1/revocations/branch` acquires a PostgreSQL `FOR UPDATE` lock on `root_delegation_id` and `target_delegation_id`, traverses the subtree via `WITH RECURSIVE subtree`, marks the target (if `include_target=True`) and all descendants `REVOKED` in `delegations`, and inserts an immutable row into `revocation_events` with monotonic `seq` and `t0_committed_ns` (`T0`).
   - At `T1` (`t1_generated_ns`), the broker constructs a `CAEPStreamEvent`.
   - *Limitation:* Logical revocation alone does **not** stop an already-minted stateless JWT (`exp = 900 s`) from being accepted by a resource server.

2. **Gateway-Local Revocation (Enforcement Cache — `mcp-gateway`):**
   - The SSE sync worker receives the delta frame at `T2` (`t2_received_ns`) and updates its in-memory `RevocationCache` (`revoked_jtis`, `revoked_delegation_ids`, `head_seq`, `last_sync_ns`) at `T3` (`t3_updated_ns`).
   - If a `seq` gap is detected, the gateway fetches `/api/v1/filter/snapshot` to resynchronize.

3. **Resource-Level Enforcement (Boundary — `mcp-gateway` $\rightarrow$ `mock-mcp-server`):**
   - On `POST /mcp/tools/call`, `mcp-gateway` checks staleness, verifies the `RS256` JWT against Keycloak JWKS (`iss`, `aud`, `exp`, `jti`), and checks `cache.is_revoked(jti, delegation_id, ancestors)` in $O(1)$ time.
   - Revoked tokens are rejected with `HTTP 401` (`DENY_REVOKED`) at `T4` (`t4_enforced_ns`) and never reach `mock-mcp-server`.
   - `mock-mcp-server` independently enforces `X-Gateway-Secret` and records `resource_access_log` (`via_gateway`, `outcome`), returning `403` on direct bypass attempts.

4. **Complete Revocation Across All Consumers (System-Wide):**
   - Complete revocation holds **only** when 100% of resource servers either sit behind synchronized `mcp-gateway` instances or natively consume the broker's revocation stream/introspection.
   - Any unmediated consumer or direct network path that trusts the IdP's JWKS without checking the gateway/broker remains vulnerable until token `exp`.

---

## 3. Concurrency Race: Mint-vs-Revoke Caught & Fixed

### Negative Result Observed During Live Testing
During the initial live run of [`benchmark_race_100.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/benchmark_race_100.py) (100 trials with `offset_ms` uniformly sampled in `[-50.0, +50.0]` ms between `Agent B -> Agent C` delegation registration and `POST /api/v1/revocations/branch(Agent B)`), **9 out of 100 trials** failed with `unauthorized_accepted: true` and `inconsistent_records: true` (`post_c_status: 200` even after the gateway reached `rev_seq`).

### Root Cause
`create_delegation` and `revoke_branch` in `revocation-broker` executed without a shared serialization lock on the delegation tree:
- `revoke_branch` could snapshot the subtree before `create_delegation` committed the new child `Agent C`, while `create_delegation` did not re-check whether `parent_delegation_id` had been revoked under a row lock.
- Consequently, `Agent C` was persisted as `ACTIVE` under a `REVOKED` parent and omitted from the `CAEPStreamEvent` pushed to `mcp-gateway`.

### Fix Implemented & Verified
In [`repository.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py#L224-L252), both `create_delegation` (for child delegations) and `revoke_branch` now:
1. Acquire `SELECT delegation_id FROM delegations WHERE delegation_id = %s FOR UPDATE` on `root_delegation_id`, followed by `FOR UPDATE` on `parent_delegation_id` / `target_delegation_id`.
2. Linearize all tree mutations within the same root delegation inside the PostgreSQL transaction.
3. Reject `create_delegation` with `409 Conflict` (`ParentDelegationRevokedError`) if the locked parent row is already `REVOKED`.

**Post-Fix Verification ([`benchmark_race_100.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_race_100.json)):**
- `trials`: `100`
- `unauthorized_accepted`: `0`
- `legitimate_rejected`: `0`
- `inconsistent_records`: `0`
- `failed_revocations`: `0`
- `passed`: `true`

---

## 4. Token Handling & Cryptographic Controls

- **Zero Raw Token Persistence:** `revocation-broker` rejects any payload containing `raw_token` (`422 Unprocessable Entity`) and stores only `token_jti` and `token_fingerprint_sha256` (64-char SHA-256 hex digest). `IssuedToken.__repr__` in `agent-simulator` redacts raw JWTs, and `test_gateway.py` asserts raw tokens never appear in gateway logs.
- **JWT Validation:** `mcp-gateway` validates `RS256` signatures via Keycloak JWKS, plus `iss`, `aud` (comma-separated allowed audiences including `mcp-gateway,agent-a,agent-b,agent-c,agent-d`), `exp`, and `jti`.
- **Live Security Suite ([`test_failure_security.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/test_failure_security.json)):** `9/9` checks passed (`duplicate_revocation`, `replay_revoked_jti` `401`, `out_of_order_child_after_revoke` `HTTP_409`, `invalid_signature_jwt` `401`, `expired_jwt` `401`, `wrong_audience_jwt` `401`, `wrong_issuer_jwt` `401`, `direct_mock_resource_bypass` `403`, `fail_closed_staleness_telemetry` `stale: false`).
