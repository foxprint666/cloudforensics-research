# Stage 10.2 Limitations & Threats to Validity Register (`13_limitations_register.md`)

**Stage:** 10.2 (Manuscript Preparation — Phase 1 Security & Threat Model Audit)  
**Owner:** `s102-security-review`  
**Target Manuscript Sections:** Section 5 (Threat Model & Security Boundaries), Section 12 (Security Analysis), Section 14 (Limitations & Threats to Validity)  
**Verification Basis:** Direct inspection of `architecture_03/gateway/app/`, `architecture_03/revocation-broker/app/`, `architecture_03/mock-resource/app/`, and Stage 10.1 verified reports (`01_security_fixes.md`, `03_e1_live_crypto_benchmark.md`, `05_e3_distributed_gateway_validation.md`, `09_independent_review.md`, `10_updated_claim_evidence_matrix.md`, `11_remaining_limitations.md`).

---

## 1. Summary Register

| ID | Category | Limitation / Threat to Validity | Severity | Primary Impact |
| :-: | :--- | :--- | :---: | :--- |
| **L1** | Identity Provider / Crypto | **DPoP Issuance Boundary:** B1 & B3 used synthetic JWKS `cnf.jkt` tokens; live Keycloak 26.2 (`realm-arch03`) returned `Bearer` without `cnf.jkt`. | **High** | Real Keycloak end-to-end DPoP interoperability is **not** demonstrated. |
| **L2** | Infrastructure / Scale | **Single-Host Docker Compose Topology:** All experiments (B1–B4, including B3 multi-gateway + Nginx + Redis) ran on one Windows 11 / WSL2 host. | **High** | Multi-host, multi-AZ, WAN clock skew, physical NIC contention, and cross-DC DB replication are **not** empirically tested. |
| **L3** | Security Boundary | **Unmediated External MCP Server Boundary:** Stateless JWTs remain valid until `exp` on any unmediated external resource server. | **High** | Revocation guarantees hold **only** for traffic mediated by `mcp-gateway` + `X-Gateway-Secret`. |
| **L4** | Execution Semantics | **Admission-Time Revocation Only:** `mcp-gateway` checks revocation at `POST /mcp/tools/call` admission; in-flight upstream operations are **not** cancelled. | **High** | Broker HTTP 200 ACK $\neq$ global convergence or in-flight execution termination. |
| **L5** | Internal Transport | **Plaintext Internal HTTP & Static Shared Secrets:** `X-Broker-Admin-Key`, `X-Broker-Subscriber-Key`, and `X-Gateway-Secret` run over plaintext HTTP on `arch03_isolated_net`. | **High** | Production/multi-host deployment requires TLS/mTLS (e.g., SPIFFE/SPIRE). |
| **L6** | Standards Compliance | **Experimental CAEP/SSF Adapter:** Broker emits RFC 8417 JWS-signed SETs over authenticated SSE, not full RFC 8935/8936 push/poll SSF federation. | **Medium** | Claims must not assert full external SSF transmitter/receiver federation compliance. |
| **L7** | Distributed State | **Process-Local `SETReplayCache` & Bounded `RevocationFilterCache`:** `DPoPReplayCache` is in Redis, but `SETReplayCache` (`100,000`) and `RevocationFilterCache` (`100,000`) remain process-local. | **Medium** | Per-replica memory footprint (`~59.4–60.1 MiB` in B4) and local eviction bounds apply (see `L14`). |
| **L8** | Consistency Window | **Bounded-Staleness Grace Window (`0–5000 ms`) & Wall-Clock `time.time_ns()`:** Under broker disconnect/partition, gateways accept non-revoked tokens until `MAX_STALENESS_MS=5000` triggers `503`; `is_stale()` uses wall-clock `time.time_ns()`. | **Medium** | Bounded-staleness fail-closed semantics, not zero-window linearizability; sensitive to NTP/clock jumps. |
| **L9** | Fault-Injection Fidelity | **B2 `docker pause`/`unpause` Preserved `ESTAB` Socket:** Unpausing resumed the existing TCP socket without a reset; reconnect + `Last-Event-ID` was instead shown in B3 S3 & unit tests. | **Medium** | B2 `pause/unpause` tests staleness recovery (`503` $\rightarrow$ `200`), not TCP reconnect replay. |
| **L10** | Workload & Cardinality | **B4 `K <= 500` Uniform Round-Robin, Cross-Rep Cache Coupling, & `concurrency=1` B1:** Skewed Zipfian loads, `10,000+` tokens, and multi-worker B1 load are unmeasured; E4 `K=500` `36.67%` hit ratio indicates cross-rep cache coupling. | **Medium** | Throughput and cache-eviction claims are bounded to tested `K <= 500` uniform round-robin and sequential B1 load. |
| **L11** | Statistical & Polling Precision | **Single-Host Post-Sync `0.0468%` Bound & `5 ms` Skew Polling:** Stage 8 `0.0468%` bound is post-sync (`7,703/8,212` in-window allowed pre-sync); B3 S8 `< 5 ms` reflects `5 ms` poll granularity. | **Low–Medium** | Prevents overclaiming `0%` in-window leakage or sub-millisecond cross-replica clock sync. |
| **L12** | Measurement & Test Hygiene | **Superseded Stage 9 E1/E2 Metrics & Test Isolation:** Stage 9 E1 (`monotonic_ns`) & E2 (`n=5` `p95`/`p99`) are superseded by B1/B2; `pytest` requires per-service runs; SQL unit tests mock `_FakePool`. | **Low** | Manuscript must cite only Stage 10.1 B1–B4 for crypto/netem/multi-gateway/multi-token claims. |
| **L13** | Auth / Lineage Coupling | **Unmediated IdP Minting & Untrusted `X-Delegation-Id` Fallback:** Keycloak `RFC 8693` is not coupled to `revocation-broker`; `gateway/app/main.py:411` falls back to client-supplied `X-Delegation-Id`/body when `claims.delegation_id` is `None`. | **High** | Descendant pruning requires cryptographically bound `delegation_id`/`ancestors` in signed JWTs and rejecting tokens without them. |
| **L14** | Cache Safety | **`RevocationFilterCache` `set.pop()` Overflow & $O(N)$ `prune_expired()`:** `apply_raw_snapshot` clears and `apply_caep_delta` omits `_jti_expirations`; `>100,000` entries trigger arbitrary `set.pop()` eviction. | **High** | Silent un-revocation possible above `100,000` entries; `0` stale accepts is bounded to `<100,000` entries. |
| **L15** | Concurrency / Ordering | **`SERIAL` Multi-Tree `seq` Visibility & Commit-vs-Publish Split:** Uncommitted `seq=10` vs. committed `seq=11` across independent trees + `REPEATABLE READ` snapshot can skip `seq=10`; `revoke_branch` commits before `publish()` and `asyncio.Queue(maxsize=1024)` drops oldest frames when full. | **High** | Production multi-tree concurrency requires commit-order `seq` assignment / transactional outbox. |
| **L16** | HA & LB Routing | **Volatile Single-Node Redis (`70 s` / `128M` OOM) & `nginx` `503` Passive-Check Tension:** Single Redis restart reopens `70 s` replay window and authenticated `jti` flood can trigger `128M` OOM global `503`; `nginx` passive checks keep routing 50% to partitioned `GW2` (`S7`). | **Medium** | Production HA requires Redis Sentinel/Cluster, per-`jkt` rate limits, and active `/health/ready` LB draining. |

---

## 2. Detailed Analysis & Required Manuscript Framing

### L1 — DPoP Issuance Boundary: Synthetic JWKS `cnf.jkt` vs. Live Keycloak 26.2 *(Mandatory Issue 1)*
- **Severity:** High (External Validity / IdP Interoperability)
- **Observed Fact:** Live testing against `quay.io/keycloak/keycloak:26.2` (`realm-arch03`) confirmed that even after setting `dpop.bound.access.tokens = "true"` on `agent-a`..`agent-d` via the Keycloak Admin REST API and sending a valid `DPoP` proof header, Keycloak's `password`, `client_credentials`, and `token-exchange` grants returned `typ: "Bearer"` access tokens **without** a `cnf.jkt` claim—which `mcp-gateway` rightly rejects with `401 token_missing_cnf_jkt` (`architecture_03/gateway/app/main.py`). Consequently, Stage 10.1 **B1** (`dpop_only`, `dpop_and_signed_set`) and **B3** used an in-network RS256 JWKS issuer (`http://b1-sim:18080/jwks.json` in B1; `host.docker.internal:18080/jwks.json` in B3) to mint `cnf.jkt`-bound JWTs.
- **Impact:** Gateway-side RFC 9449 enforcement (RS256 JWT signature, `cnf.jkt` check, ES256 DPoP proof signature, `htm`/`htu`/`iat`/`ath` validation, downgrade guard, and Redis `SET EX NX` replay protection) is fully exercised live in Docker, **but real Keycloak 26.2 end-to-end DPoP token issuance interoperability is NOT demonstrated**.
- **Required Manuscript Framing:** Explicitly state that B1 DPoP modes and B3 exercised *gateway-integrated DPoP* with synthetic JWKS `cnf.jkt` tokens, while `baseline` and `signed_set_only` in B1 used live Keycloak 26.2 tokens. Never claim end-to-end Keycloak DPoP issuance.

### L2 — Single-Host Docker Compose Topology (B1–B4) *(Mandatory Issue 2)*
- **Severity:** High (External Validity / Systems Deployment)
- **Observed Fact:** All Stage 10.1 experiments—including **B2** (`tc netem` on `arch03_isolated_net`) and **B3** (`nginx-lb:8088` + `mcp-gateway:8002` + `mcp-gateway-2:8004` + `redis:7.0-alpine` + `revocation-broker` + `postgres` on `arch03_isolated_net` and `arch03_b3_edge`)—ran on a single Windows 11 / WSL2 Docker Desktop host.
- **Impact:** B3 demonstrates multi-replica, L7 load-balanced operation on a single host, **not** multi-host, multi-AZ, or WAN deployment. Real-world WAN/multi-AZ clock skew (affecting `iat` windows and `MAX_STALENESS_MS` comparisons), physical NIC contention, and cross-datacenter PostgreSQL replication lag are not empirically measured.
- **Required Manuscript Framing:** Describe B3 accurately as a *multi-replica, load-balanced, single-host Docker deployment*. Explicitly note multi-AZ/WAN evaluation as future work.

### L3 — Unmediated External MCP Server Boundary (Mediation Invariant)
- **Severity:** High (Security Boundary)
- **Observed Fact:** `mock-resource` (`architecture_03/mock-resource/app/main.py`) enforces `X-Gateway-Secret` (`403 Forbidden` on missing/invalid secret), preventing direct bypass against cooperating internal MCP servers. However, any external MCP or resource server outside the `mcp-gateway` mediation boundary that accepts stateless Keycloak JWTs directly will continue honoring those tokens until `exp`.
- **Required Manuscript Framing:** State the mediation invariant explicitly in Section 5 (Threat Model): revocation guarantees apply strictly to mediated tool calls routed through `mcp-gateway`.

### L4 — Admission-Time Revocation Only (In-Flight Operations Not Cancelled)
- **Severity:** High (Security & Consistency Semantics)
- **Observed Fact:** `mcp-gateway` evaluates `cache.is_revoked(...)` at request admission (`POST /mcp/tools/call`, `architecture_03/gateway/app/main.py`) before forwarding to `upstream_mcp_url`. Once forwarded, an in-flight upstream tool execution is not cancelled or aborted by a subsequent revocation event. Likewise, `revocation-broker` returning `HTTP 200 OK` on `POST /api/v1/revocations/branch` guarantees durable PostgreSQL commit + SSE broadcast enqueuing (`broadcaster_inst.publish(caep_event)`), not global gateway convergence.
- **Required Manuscript Framing:** Distinguish clearly between *broker commit ACK*, *gateway SSE convergence*, and *in-flight operation completion* across Sections 5, 6, and 12.

### L5 — Plaintext Internal HTTP & Static Shared Secrets
- **Severity:** Medium (Security Hardening)
- **Observed Fact:** `X-Broker-Admin-Key`, `X-Broker-Subscriber-Key`, and `X-Gateway-Secret` are transmitted over plaintext HTTP inside `arch03_isolated_net` (`infrastructure/compose/arch03.compose.yaml`). While `require_broker_admin` and `require_broker_subscriber` use constant-time `hmac.compare_digest` and fail closed (`401`/`403`) when unconfigured or invalid, internal network sniffing or container compromise on the shared Docker bridge is not mitigated by mTLS.
- **Required Manuscript Framing:** Classify internal transport encryption (mTLS / SPIFFE/SPIRE) as an operational hardening requirement for multi-host/production deployment.

### L6 — Experimental CAEP/SSF Adapter vs. Full RFC 8935/8936 Federation
- **Severity:** Medium (Standards Compliance)
- **Observed Fact:** `revocation-broker` (`set_signer.py`) signs `caep` revocation events, `ssf` verification heartbeats, and `snapshot` payloads as RFC 8417 JWS SETs (`typ="secevent+jwt"`, `alg="ES256"`) and delivers them over an authenticated SSE stream (`/api/v1/events/stream`, `/api/v1/events/snapshot`) with `/.well-known/jwks.json`. Full RFC 8935/8936 SSF stream-management APIs and cross-domain push/poll federation are not implemented.
- **Required Manuscript Framing:** Refer to the control plane as an *RFC 8417 JWS-signed SET over authenticated SSE (experimental CAEP/SSF adapter)*, not a full RFC 8935/8936 SSF server.

### L7 — Process-Local `SETReplayCache` & Bounded `RevocationFilterCache`
- **Severity:** Medium (Distributed State & Memory)
- **Observed Fact:** `DPoPReplayCache` was moved to shared Redis (`RedisDPoPReplayCache` using `SET dpop:jti:<hash> 1 EX <ttl> NX`) in B3, but `SETReplayCache` (`max_entries=100_000` in `set_verifier.py`) and `RevocationFilterCache` (`max_entries=100_000` in `revocation_cache.py`) remain process-local per gateway replica. In B4, `sse_local` used `~59.4–60.1 MiB` gateway RSS vs. `~46.1–46.3 MiB` for `rfc7662_introspect`.
- **Required Manuscript Framing:** Note the memory-vs-freshness trade-off honestly (from B4) and clarify that `SETReplayCache` is local because SETs are broker-signed and delivered over each replica's SSE/snapshot channel.

### L8 — Bounded-Staleness Grace Window (`0–5000 ms`) Prior to Fail-Closed `503`
- **Severity:** Medium (Availability vs. Freshness Trade-Off)
- **Observed Fact:** In `BROKER_SSE` mode, `cache.is_stale(cfg.max_staleness_ms)` transitions `mcp-gateway` to `HTTP 503` (`GATEWAY_STATE_STALE`) only after `MAX_STALENESS_MS` (`5000 ms`, paired with `SSE_HEARTBEAT_SEC=2 s`) elapses without a valid signed heartbeat or event. During `0–5000 ms` of a silent broker disconnect or partition, previously valid tokens remain accepted.
- **Required Manuscript Framing:** Frame the consistency model accurately as *bounded-staleness fail-closed* (`<= MAX_STALENESS_MS`), not zero-window linearizability.

### L9 — B2 `docker pause`/`unpause` Socket Behavior vs. Full TCP Reset
- **Severity:** Medium (Fault-Injection Validity)
- **Observed Fact:** In B2, unpausing `arch03-revocation-broker` resumed the existing `ESTAB` SSE TCP socket without a TCP reset; actual SSE reconnect + `Last-Event-ID` frame replay (`2` frames replayed) is demonstrated in **B3 Scenario 3** and unit tests (`test_security_a1_a2.py`).
- **Required Manuscript Framing:** Cite B2 for link-isolated `tc netem` delay/loss + `ss -ti` retransmits and `pause/unpause` staleness `503` recovery, and cite B3 Scenario 3 + `test_security_a1_a2.py` for `Last-Event-ID` reconnect replay.

### L10 — Multi-Token Cardinality Ceiling (`K <= 500`) & Sequential B1 Load
- **Severity:** Medium (Scale & Throughput Validity)
- **Observed Fact:** B4 evaluated `K in {1, 50, 500}` active tokens; behavior at `10,000+` concurrent tokens or `max_entries=100_000` eviction is not live-benchmarked. B1 issued requests sequentially (`concurrency=1`), so multi-worker concurrency throughput is outside B1 scope.
- **Required Manuscript Framing:** Scope B4 cache-churn claims to `K <= 500` and B1 latency/RPS claims to sequential single-client load (`concurrency=1`).

### L11 — Single-Host Post-Sync `0.0468%` Bound & `5 ms` Skew Polling Granularity
- **Severity:** Low–Medium (Statistical & Measurement Precision)
- **Observed Fact:** Stage 8's `0.0468%` 95% Clopper-Pearson upper bound (`0/6,400`, `N_eff <= 6,400`) is strictly a **single-host, post-sync** bound (`7,703/8,212` in-window calls were allowed prior to SSE convergence). In B3 Scenario 8, cross-gateway skew was measured via concurrent `5 ms` status polling, so sub-`5 ms` skew rounds to `0.0 ms`.
- **Required Manuscript Framing:** Never present `0.0468%` as an in-window or multi-host guarantee; report B3 Scenario 8 skew as `0.0 ms (within 5 ms polling resolution)`.

### L12 — Superseded Stage 9 Metrics & Test-Suite Isolation
- **Severity:** Low (Reproducibility & Hygiene)
- **Observed Fact:** Historical Stage 9 E1 `gateway_overhead_ms` (quantized by `time.monotonic_ns()` ~15.6 ms Windows ticks) and E2 `n=5` `p95`/`p99` are **superseded** by Stage 10.1 B1 (`time.perf_counter_ns()`) and B2 (`N=100` per condition). Offline `pytest` (`82/82` passing) requires per-service invocations due to top-level `app` namespace collisions, and `test_postgres_sql.py` uses mocked `_FakePool` (live Postgres 16 is exercised in Compose).
- **Required Manuscript Framing:** Cite Stage 10.1 B1–B4 as the authoritative dataset for crypto overhead, `tc netem` tails, multi-gateway DPoP, and multi-token caching.
