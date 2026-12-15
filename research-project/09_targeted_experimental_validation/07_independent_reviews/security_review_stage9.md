# Independent Security Review — Stage 9 (Cross-Experiment E1–E4)

**Reviewer:** `s9-sec-reviewer` (Independent Security Reviewer)  
**Scope:** Stage 9 Targeted Experimental Validation — E1 (RFC 9449 DPoP & JWS-Signed RFC 8417 SETs), E2 (`tc netem` Kernel Fault Injection), E3 (Multi-Gateway Consistency & `FOR UPDATE` Contention), and E4 (`MAX_STALENESS_MS` Sweep & `rfc7662_cached` Introspection)  
**Specifications Evaluated:** RFC 9449 (DPoP), RFC 7638 (JWK Thumbprint), RFC 8417 (SET), RFC 7662 (OAuth 2.0 Token Introspection), OpenID CAEP 1.0 / SSF 1.0  
**Overall Verdict:** **APPROVED** (0 Critical/High Open Findings; E1–E4 security & fail-closed invariants verified; 4 Residual Boundaries documented)

---

## 1. E1 Design Review Gate Summary (DPoP & Signed SETs)

Before implementation began, `e1_design_spec.md` was critically reviewed against RFC 9449, RFC 8417, and Stage 7.1 gap assessments. Three issues were raised and resolved in the design prior to approval:
1. **[HIGH — Resolved] Signed Heartbeats & Keepalive Guard:** Added `SETKeyRing.sign_heartbeat_set()` (`event: heartbeat_set`, `typ="secevent+jwt"`, `https://schemas.openid.net/secevent/ssf/event-type/verification`) and required `SSESyncWorker` to reject unsigned `HEARTBEAT` frames and ignore `:` SSE comment keepalives for `last_sync_ns` updates when `REQUIRE_SIGNED_SET=true`.
2. **[MEDIUM — Resolved] RFC 7638 Required-Member Extraction & Claim Type Checks:** Specified `compute_jwk_thumbprint()` to extract only RFC 7638 required members per `kty` (`EC`, `RSA`, `OKP`) and enforced strict `jti` (`isinstance(jti, str) and len(jti) > 0`) and `iat` (`not isinstance(iat, bool)`) validation.
3. **[MEDIUM — Resolved] Multi-Hop Token Exchange DPoP Key Mapping:** Specified exact per-hop `DPoPKeyPair` mapping in `agent-simulator` (`orchestrator.py` passes `subject_node.dpop_key` on `exchange_token()` and populates `DelegationCreateRequest.dpop_jkt`).

---

## 2. E1 Implementation Audit & Test Verification

### 2.1 Part A: RFC 9449 DPoP (`gateway/app/dpop.py`, `gateway/app/main.py`, `agent-simulator/app/dpop.py`)
| Control | Verification Result | Observed Implementation |
| :--- | :--- | :--- |
| **`cnf.jkt` Binding & RFC 7638** | **PASS** | `compute_jwk_thumbprint()` extracts only required members (`EC`: `crv, kty, x, y`; `RSA`: `e, kty, n`; `OKP`: `crv, kty, x`), sorts keys with `separators=(",", ":")`, hashes with SHA-256, and compares with `hmac.compare_digest(computed_jkt, expected_jkt)`. |
| **JWS `typ`, `alg` Confusion & Private Key Guard** | **PASS** | `verify_dpop_proof()` enforces `typ == "dpop+jwt"`, `alg in {"ES256", "ES384", "ES512", "RS256", "EdDSA"}` (blocking `none` and `HS*`), rejects missing `jwk` or private parameters (`d, p, q, dp, dq, qi, oth`), and verifies signature with `algorithms=[alg]`. |
| **`htm` / `htu` Canonicalization** | **PASS** | `htm` compared case-insensitively against `request.method`; `canonicalize_htu()` normalizes scheme/host to lowercase, strips default ports `:80`/`:443`, and strips `?query` and `#fragment`. |
| **`iat` Clock Skew Window** | **PASS** | Rejects non-numeric and `bool` `iat`; enforces `now - max_age_sec <= iat <= now + clock_skew_sec` (`60s` / `10s`). |
| **`ath` Access Token Binding** | **PASS** | `compute_ath()` computes `base64url_nopad(sha256(access_token.encode("ascii")))` and verifies via `hmac.compare_digest`. |
| **`(jti, jkt)` Replay Cache** | **PASS** | `DPoPReplayCache` keys on `sha256(f"{jti}:{computed_jkt}")` with `expires_at = float(iat) + max_age_sec + clock_skew_sec`, bounded at `100_000` entries. |
| **Bearer Downgrade Rejection** | **PASS** | In `gateway/app/main.py`, `auth_scheme == "bearer"` with `claims.dpop_jkt is not None` returns `401 DENY_DPOP` (`dpop_downgrade_detected`) even when `REQUIRE_DPOP=false`; when `REQUIRE_DPOP=true`, unconstrained Bearer returns `401 DENY_DPOP` (`unconstrained_bearer_rejected`), with `WWW-Authenticate: DPoP` header. |

### 2.2 Part B: JWS-Signed RFC 8417 SETs (`revocation-broker/app/set_signer.py`, `gateway/app/set_verifier.py`, `gateway/app/sse_sync.py`)
| Control | Verification Result | Observed Implementation |
| :--- | :--- | :--- |
| **SET Signing & Header** | **PASS** | `SETKeyRing.sign_revocation_set()` and `sign_heartbeat_set()` sign ES256 JWS tokens with `typ="secevent+jwt"`, `alg="ES256"`, `kid=<active_kid>`, `iss`, `aud`, `iat`, `exp`, `jti`, and CAEP/SSF event URIs. |
| **`alg` Confusion & `typ` Check** | **PASS** | `SETVerifier.verify_set()` enforces `typ == "secevent+jwt"`, `alg in {"ES256", "ES384", "ES512", "RS256"}` (blocking `none` and `HS*`), and non-empty `kid`. |
| **`iss`, `aud`, `iat`, `exp` Validation** | **PASS** | `jwt.decode()` enforces `iss in allowed_issuers`, `aud == expected_audience`, `exp`, and required claims `["iss", "aud", "iat", "jti", "events"]`; `iat` checked for non-bool numeric type within `[now - 300, now + 10]`. |
| **SET `jti` Replay Cache** | **PASS** | `SETReplayCache` checks and records `jti` (TTL `iat + max_age_sec + clock_skew_sec`) **before** returning `VerifiedSETEvent` to mutate `RevocationFilterCache`. |
| **Key Rotation & JWKS Discovery** | **PASS** | `revocation-broker` exposes `GET /.well-known/jwks.json` (active + up to 5 retained public keys) and `POST /api/v1/keys/rotate`; `SETVerifier` uses `JWKSClient(..., min_refresh_interval_sec=1.0)` to refresh on unknown `kid`. |
| **Signed Heartbeats & Unsigned Frame Rejection** | **PASS** | In `SSESyncWorker`, when `REQUIRE_SIGNED_SET=true`, unsigned JSON frames (including unsigned `HEARTBEAT`) are rejected without mutating `RevocationFilterCache`, `head_seq`, or `last_sync_ns`, and `:` SSE comment keepalives do not update `last_sync_ns`. |

### 2.3 E1 Independent Test & Benchmark Verification
Directly executed `pytest` on the Stage 9 E1 security suite:
```text
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/test_e1_combined.py -v
-> 21 passed, 3 warnings in 1.31s
```
- **DPoP (`D1`–`D10`):** 10/10 passed.
- **Signed SET (`S1`–`S10`):** 10/10 passed.
- **Combined (`C1`+`C2`):** 1/1 passed (5-node DPoP + Signed SET branch revocation and pre-revocation stolen-token transplantation blocked).
- **Part D 4-Mode Benchmark (`e1_benchmark_report.md`, N=30):** Client RTT p50 increases by `+0.5783 ms` for DPoP (`M2_dpop_only`: `2.3561 ms` vs `M1_baseline`: `1.7778 ms`) and `+0.5235 ms` for DPoP + Signed SET (`M4_dpop_plus_set`: `2.3013 ms`); revocation Sign+Verify p50 increases by `+0.2315 ms` (`M3`: `0.2381 ms` vs `M1`: `0.0066 ms`).

---

## 3. Cross-Experiment Security Assessment (E2, E3, E4)

### 3.1 E2: Kernel-Level Network Fault Injection (`02_e2_tc_netem/e2_network_fault_report.md`)
- **Security & Availability Invariants Under Kernel Packet Loss / Delay:** Across 10 `tc netem` scenarios (`2,600` tool calls, `50` revocation propagation trials, `10` broker pause/unpause recovery checks), kernel `sch_netem` triggered genuine Linux TCP retransmissions (`Tcp:RetransSegs` deltas up to `133` on `arch03-mcp-gateway` at `5%` loss), yet produced **`0` unauthorized accepts**, **`0` legitimate sibling denials**, **`0` errors**, and **`0` false-positive `503`s** (`MAX_STALENESS_MS=5000 ms`, `SSE_HEARTBEAT_SEC=2 s`).
- **Security Takeaway:** Network packet loss (`1%–5%`) and WAN delay (`50–500 ms`) degrade tail latency (`p99` RTT up to `2045.97 ms` at `500 ms` delay and `1729.04 ms` at `250 ms + 5%` loss) and linearly stretch propagation (`23.92 ms` to `7034.17 ms`), but **do not cause silent fail-open** or state divergence across SSE reconnects.

### 3.2 E3: Multi-Gateway Consistency & `FOR UPDATE` Contention (`03_e3_multi_gateway/e3_multi_gateway_report.md`)
- **Cross-Replica Enforcement Skew:** Across `25` trials on 2 independent `mcp-gateway` replicas (`:8002` and `:8004`), cross-gateway enforcement skew was `0.5498 ms` median (`max 2.5957 ms`) with **`0/25` `200`/`401` inversion trials** (`total_accepted_during_skew: 0`) and `0` sibling denials.
- **Partition Fail-Closed:** Isolating GW2 (`tc` `u32` filter for `6.2 s > MAX_STALENESS_MS=5000 ms`) caused GW2 to fail closed with **`503`** for both `agent-b` and `agent-d` while GW1 enforced **`401`** for `agent-b`; upon partition heal, GW2 reconciled via snapshot/SSE to **`401`** (`agent-b`) / **`200`** (`agent-d`).
- **Concurrency & Lock-Contention Integrity:** Root-row `SELECT ... FOR UPDATE` prevented `ACTIVE` child leaks under `concurrent_20_reg_plus_revoke` (`0` leaks) and completed `10`-way same-root concurrent revocations with `0` deadlocks/errors (`p50 = 81.41 ms`, `max = 125.28 ms` vs `p50 = 47.00 ms` cross-root).
- **Cross-E1+E3 Security Note:** Because `DPoPReplayCache` is process-local in memory, in a multi-replica E3 deployment without sticky routing or a shared Redis replay store, an intercepted `(jti, jkt)` DPoP proof could be replayed once per gateway replica (`N` times) within the `60 s` `iat` window.

### 3.3 E4: `MAX_STALENESS_MS` Sweep & `IntrospectTTLCache` Stale-Window Semantics (`04_e4_staleness_cached_introspection/e4_staleness_and_cached_report.md` & `gateway/app/main.py`)
- **Staleness Guard Operational Invariant:** Part A confirms that `MAX_STALENESS_MS` must exceed `SSE_HEARTBEAT_SEC` plus network jitter: `500–5000 ms` at `SSE_HEARTBEAT_SEC=0.2 s` yielded **`0.0%` false `503`s** while connected and bounded fail-closed trigger times (`374.3–4929.9 ms`) on broker pause, whereas `500 ms` at `2.0 s` heartbeat caused **`86.0%` (`43/50`) false `503`s**.
- **`IntrospectTTLCache` Security Semantics (`architecture_03/gateway/app/main.py#L489-L523`):**
  1. **Bounded Positive-Cache Stale-Acceptance Window:** `IntrospectTTLCache` caches `_enforce_rfc7662` decisions keyed by `(claims.jti, effective_delegation_id or "")` for `ttl_ms` using monotonic time (`time.monotonic_ns()`). Caching `None` (allow) creates a direct stale-acceptance window of up to `ttl_ms` after revocation: E4 Parts B & C measured **`16` stale accepts** (`1096.99 ms` visibility delay) at `ttl_ms=1000` and **`141` stale accepts** (`5106.45 ms` visibility delay) at `ttl_ms=5000`, compared to **`0` stale accepts** (`37.68 ms` visibility delay) for `sse_local`.
  2. **Pre-Cache Cryptographic Checks Preserved:** Because `verify_bearer_jwt()` (signature, `iss`, `aud`, `exp`) and `verify_dpop_proof()` run *before* `IntrospectTTLCache.get()`, expired JWTs and invalid/replayed DPoP proofs are still rejected immediately on cache hits; only revocation state is stale within `ttl_ms`.
  3. **No `503` Cache Poisoning:** `main.py#L407` (`if denied is None or denied[0] != EnforcementDecision.FAIL_CLOSED_503`) explicitly skips caching `FAIL_CLOSED_503` responses, preventing transient IdP/broker outages from locking out valid tokens for `ttl_ms`.
  4. **Security-Performance Conclusion:** `sse_local` (`51.10 RPS`, `0.3761 ms` GW p50, `0` stale accepts) strictly dominates `rfc7662_cached` (`46.56–47.11 RPS`, `16–141` stale accepts), eliminating the classic throughput–freshness trade-off.

---

## 4. Residual Boundaries (Documented Limitations)

1. **Snapshot Endpoint (`GET /api/v1/events/snapshot`) Remains Unsigned:** Cold-start and gap-recovery snapshots return unsigned JSON rather than signed SETs; this assumes trusted internal transport (or mTLS) for snapshot fetches.
2. **Process-Local Replay Caches Across Replicas:** `DPoPReplayCache` and `SETReplayCache` are in-memory per gateway process. In multi-replica deployments (E3), a DPoP proof `jti` can be replayed once per replica within the `iat` window unless backed by a shared store (e.g., Redis) or sticky routing.
3. **Optional `DPoP-Nonce` (RFC 9449 §8) Not Enabled:** Replay protection relies on `iat` freshness (`60 s` + `10 s` skew) and single-use `(jti, jkt)` caching rather than server-issued rotating `DPoP-Nonce` headers.
4. **E1 In-Process ASGI Harness vs. Live Keycloak 26.2:** E1's 21 automated tests and Part D benchmark exercised `mcp-gateway` and `revocation-broker` in-process via ASGI `httpx` with synthetic RS256 IdP tokens (`cnf.jkt`); `realm-arch03.json` retains `"dpop.bound.access.tokens": "false"` by default for baseline reproducibility.
