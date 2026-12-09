# Architecture 03: Gateway Enforcement

`mcp-gateway` (`:8002`, [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py)) is the inline enforcement proxy sitting in front of `mock-mcp-server` (`:8003`).

---

## 1. Enforcement Modes (`ENFORCEMENT_MODE`)

[`parse_enforcement_mode()`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L11-L20) maps the `ENFORCEMENT_MODE` environment variable:

| `ENFORCEMENT_MODE` | Normalized `EnforcementMode` | Request-Time Verification Path |
| :--- | :--- | :--- |
| `broker_sse` or `sse_local` | `broker_sse` | 1. Fail-closed staleness check (`cache.is_stale(max_staleness_ms)` -> `503`)<br>2. Local JWT signature/claims verification (`JWKSClient`, RS256/ES256)<br>3. O(1) in-memory `cache.is_revoked(jti, delegation_id, ancestors)` (`401 DENY_REVOKED`) |
| `rfc7662_introspect` | `rfc7662_introspect` | 1. Local JWT signature/claims verification (`JWKSClient`)<br>2. Synchronous `POST` to Keycloak `/token/introspect` (`active` check; `401 DENY_REVOKED` if `false`)<br>3. Optional `GET {broker_base_url}/api/v1/delegations/check` if `BROKER_CHECK_IN_INTROSPECT=true` (Note: this route is not implemented on `revocation-broker`, so `httpx.HTTPError` or `404` falls back to the RFC 7662 `active` flag) |
| `none` | `none` | Local JWT signature/claims verification (`JWKSClient`) only; no revocation check |

### Observed Performance Comparison (`sse_local` vs `rfc7662_introspect`)

From [`benchmark_rfc7662_vs_sse.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_rfc7662_vs_sse.json) (200 requests, concurrency 10):

| Metric | `sse_local` (`broker_sse`) | `rfc7662_introspect` | Comparison |
| :--- | :---: | :---: | :---: |
| **Throughput (rps)** | `235.5` | `81.73` | `2.88x` higher throughput |
| **Gateway Overhead Median (ms)** | `0.1788` | `82.9255` | — |
| **Gateway Overhead p99 (ms)** | `0.4335` | `152.6427` | `352.12x` p99 overhead speedup |
| **Client RTT Median (ms)** | `27.1023` | `108.3794` | — |
| **Client RTT p99 (ms)** | `159.5584` | `227.1874` | — |
| **Errors** | `0` | `0` | — |

---

## 2. Fail-Closed Staleness Mechanism

In `broker_sse` mode, `RevocationFilterCache.is_stale(max_staleness_ms)` returns `True` when:
- `not self.initialized` or `self.last_sync_ns == 0` (gateway has not yet completed initial snapshot sync), OR
- `(now_ns - self.last_sync_ns) > (max_staleness_ms * 1_000_000)` (default `MAX_STALENESS_MS=5000`, i.e., 5 seconds).

When stale:
- `GET /health/ready` returns HTTP `503` (`{"ready": false, "reason": "GATEWAY_STATE_STALE", ...}`).
- `POST /mcp/tools/call` short-circuits **before** JWT validation and returns HTTP `503` with `decision="FAIL_CLOSED_503"`, `error="GATEWAY_STATE_STALE"`.
- `SSESyncWorker` keeps `last_sync_ns` fresh via both `caep_revocation` deltas and broker `heartbeat` frames (every `2s` by default).

---

## 3. Partial Gateway Coverage & Enforcement Limits

1. **Inline Gateway Dependency (`X-Gateway-Secret`)**:
   - `mock-mcp-server` (`:8003`) is isolated from host ports (`expose: ["8003"]` only) and enforces a shared secret (`X-Gateway-Secret`, checked via `hmac.compare_digest`). Direct calls without this secret return `403` (verified in [`test_failure_security.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/test_failure_security.json)).
   - However, any upstream resource server that does not sit behind `mcp-gateway` or does not enforce network isolation + `X-Gateway-Secret` (or equivalent mTLS/gateway-signed assertion) can still be reached directly by a caller holding an unexpired stateless JWT.
2. **Unregistered Delegation Hops**:
   - Because `revocation-broker` relies on explicit `POST /api/v1/delegations` registration (no Keycloak Event Listener SPI is deployed), an agent that exchanges a token at Keycloak without registering the hop with `revocation-broker` will not appear in the broker's `delegations` DAG.
   - `mcp-gateway` mitigates this partially if the JWT carries `delegation_chain` or `act_chain` claims matching a revoked ancestor (`cache.is_revoked(..., ancestors=claims.ancestors)`), or if `X-Delegation-Id` / `payload.delegation_id` is supplied; otherwise, an unregistered child token without ancestor claims cannot be matched by `jti` alone.
3. **DPoP Claim Extraction Only**:
   - `JWKSClient` extracts `cnf.jkt` (`dpop_jkt`) into `VerifiedTokenClaims`, and `EnforcementDecision.DENY_DPOP` is defined in the enum, but `mcp-gateway` does not validate a `DPoP` HTTP proof header on `/mcp/tools/call` (`dpop.bound.access.tokens` is `false` in `realm-arch03.json`).
