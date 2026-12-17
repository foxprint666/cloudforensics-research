# Peer Review Report — Reviewer A (Adversarial Security Reviewer)

**Target Manuscript:** *Lineage-Indexed Subtree Revocation for Delegated AI Agents: Breaking the Consistency-vs-Performance Trade-Off at Mediated MCP Gateways* (`research-project/10_2_manuscript/01_manuscript_draft.md`)  
**Supporting Artifacts Reviewed:** `02_abstract.md`, `03_claim_ledger.md`, `07_table_inventory.md`, `13_limitations_register.md`, and `architecture_03/{gateway,revocation-broker,mock-resource}/app/`  
**Baseline Commit:** `46496ed`  
**Recommendation:** **Major Revision**

---

## Summary Assessment

The paper addresses a timely and concrete problem in delegated AI agent authorization: standard `RFC 7009` revocation leaves stateless `RFC 8693` JWTs valid until `exp`, while `RFC 7662` introspection caching suffers a structural trade-off between hit-ratio collapse under token churn ($K=500$) and multi-second stale-acceptance windows. The authors deserve credit for transparent disclosure of `L1`–`L12` in `13_limitations_register.md` and `03_claim_ledger.md`.

However, from an adversarial systems-security perspective, cross-checking the manuscript against `architecture_03/` reveals **two critical architectural/implementation security bugs** (unmediated IdP minting + client-supplied `delegation_id` fallback; arbitrary `set.pop()` eviction in `RevocationFilterCache` that can silently unrevoke active tokens) alongside **four major threat-model and cryptographic-interoperability gaps** (unverified Keycloak DPoP `RFC 8693` chaining, volatile single-node Redis DPoP replay store, wall-clock `time.time_ns()` staleness checks, and plaintext internal shared secrets). These must be resolved or rigorously bounded before publication.

---

## 1. Major Concerns (6)

### MC-1: Unmediated IdP Token Minting & Client-Supplied `delegation_id` Fallback (Unauthorized Delegation / Revocation Bypass)
- **Manuscript Reference:** Section V, Section VI, Table 3 (`T3` notes *"unmediated IdP minting is outside broker lock"* in one phrase, without analysis).
- **Code Evidence:** `architecture_03/gateway/app/main.py` lines 397–411:
  ```python
  effective_delegation_id = claims.delegation_id or x_del_clean or body_del_clean
  ```
- **Security Impact:**
  1. **IdP–Broker Split-Brain:** Keycloak (`RFC 8693` `/token`) is not coupled to `revocation-broker` (`POST /api/v1/delegations`). A compromised `Agent B` holding a valid Keycloak token can exchange it directly at Keycloak for a new child JWT **without** calling `revocation-broker`. That child JWT has a fresh `jti` absent from `revoked_jtis`, and unless Keycloak itself embeds `delegation_id` and `ancestors` (`delegation_chain` / `act_chain`) via custom protocol mappers, `mcp-gateway` has no lineage link back to `Agent B`.
  2. **Untrusted Header/Body Fallback:** When `claims.delegation_id` is `None`, `mcp-gateway` falls back to client-controlled `X-Delegation-Id` or `payload.delegation_id`. An attacker with a token lacking an embedded `delegation_id` claim can omit or spoof `X-Delegation-Id` to evade `revoked_delegation_ids` matching.
- **Required Fix:** Either require cryptographically bound `delegation_id` and `ancestors` claims in the IdP-signed JWT (rejecting tokens without them when `BROKER_SSE` is active) or explicitly elevate IdP–broker coupling into a primary Threat Model assumption and architectural limitation.

### MC-2: Arbitrary `set.pop()` Eviction in `RevocationFilterCache` Can Silently Unrevoke Active Compromised Tokens
- **Manuscript Reference:** Section VII, Section XIV (`L7`), Table 11 (`L7`).
- **Code Evidence:** `architecture_03/gateway/app/revocation_cache.py`:
  - `apply_raw_snapshot()` (lines 117–118) explicitly clears `self._jti_expirations.clear()` and `self._delegation_expirations.clear()`.
  - `apply_caep_delta()` (lines 127–157) **never populates** `_jti_expirations` or `_delegation_expirations`.
  - When `len(self.revoked_jtis) > self.max_entries` (`100,000`), `prune_expired()` (lines 61–63, 70–71) falls back to:
    ```python
    while len(self.revoked_jtis) > self.max_entries:
        self.revoked_jtis.pop()
    ```
- **Security Impact:** Python's `set.pop()` removes an **arbitrary** (hash-order) element—not the oldest or earliest-expiring entry. Once `100,000` revocations accumulate (which `L10` acknowledges is untested), **newly revoked, still-valid `jti`s and `delegation_id`s can be randomly evicted**, silently **unrevoking** compromised agents (`T1` bypass). Furthermore, an attacker who can trigger or wait for `> 100,000` revocations can induce false-negative authorization decisions.
- **Required Fix:** Include `expires_at` in `CAEPStreamEvent` and `EventsSnapshotResponse` SETs so `_jti_expirations` is always populated, use an ordered/min-heap structure for expiration-first eviction, and **fail closed** (or trigger `503`) rather than silently evicting unexpired revocations.

### MC-3: Unverified End-to-End Keycloak DPoP Interoperability (`L1`) & Mixed-Issuer `B1` Comparison
- **Manuscript Reference:** Section V (`Issue 1`), Section XI.A, Table 7, `13_limitations_register.md` (`L1`).
- **Code/Data Evidence:** Live Keycloak 26.2 (`realm-arch03`) returned `typ: "Bearer"` without `cnf.jkt` even with `dpop.bound.access.tokens="true"`. Consequently, `B1` (`dpop_only`, `dpop_and_signed_set`) and `B3` substituted synthetic RS256 JWKS `cnf.jkt` tokens (`:18080/jwks.json`), while `B1` (`baseline`, `signed_set_only`) used live Keycloak 26.2 tokens.
- **Security Impact:**
  1. **Cross-Issuer Confound in `B1`:** Comparing `baseline` (Keycloak JWKS) against `dpop_only` (synthetic simulator JWKS) mixes two different token issuers, JWT payloads, and JWKS endpoints.
  2. **Multi-Hop `RFC 8693` DPoP Binding Untested:** Even if gateway-side `RFC 9449` verification works, it is unknown whether a real IdP preserves or re-binds `cnf.jkt` across multi-hop `RFC 8693` token exchanges (`Agent A -> Agent B -> Agent C`).
- **Required Fix:** Clearly flag the mixed-issuer confound in Section XI.A / Table 7, and either validate `B1` `baseline`/`signed_set_only` against the same synthetic JWKS issuer for an apples-to-apples cryptographic overhead baseline, or integrate a DPoP-compliant IdP.

### MC-4: Single-Point-of-Failure Volatile Redis DPoP Replay Store & Authenticated Redis OOM DoS
- **Manuscript Reference:** Section VIII, Section XIII.3, Table 3 (`T2`, `T5`), Table 9 (`S2`, `S6`).
- **Code Evidence:** `architecture_03/gateway/app/dpop.py` lines 125–173 (`RedisDPoPReplayCache`); Table 2 (`arch03-redis`: `redis:7.0-alpine`, `128M` RAM limit).
- **Security Impact:**
  1. **Replay Window on Redis Restart:** Because `redis:7.0-alpine` runs as a single non-replicated container without AOF/RDB persistence or Sentinel/Cluster, any Redis restart wipes all `dpop:jti:*` keys, reopening a replay window of up to `dpop_max_age_sec + dpop_clock_skew_sec = 70 s` for recently captured DPoP proofs.
  2. **Authenticated Redis OOM DoS:** While `dpop.py` verifies the DPoP signature and `cnf.jkt` *before* writing to Redis (preventing unauthenticated Redis flooding), a single compromised agent with a valid `cnf.jkt` keypair can flood `mcp-gateway` with unique `jti`s (`EX 70`) until Redis hits its `128M` memory limit, causing `SET` errors that trigger `503 DPOP_REPLAY_STORE_UNAVAILABLE` **across all gateway replicas** (global availability DoS).
- **Required Fix:** Add Redis persistence/HA and per-`jkt` rate/cardinality bounds to Section XII/XIII threat analysis, and clarify the `70 s` post-restart replay window.

### MC-5: Admission-Time-Only Fencing (`L4`), `[0, 5000 ms]` Staleness Window (`L8`), and Wall-Clock `time.time_ns()` Vulnerability
- **Manuscript Reference:** Section V, Section VII, Section XII (`#4`, `#5`), Section XIV (`L4`, `L8`).
- **Code Evidence:** `architecture_03/gateway/app/revocation_cache.py` line 211:
  ```python
  current = now_ns if now_ns is not None else time.time_ns()
  return (current - self.last_sync_ns) > (max_staleness_ms * 1_000_000)
  ```
- **Security Impact:**
  1. **Wall-Clock Dependency:** `is_stale()` uses `time.time_ns()` (wall clock) rather than `time.monotonic_ns()`. An NTP step backward or VM clock drift extends the `[0, 5000 ms]` grace window indefinitely; a forward step causes spurious `503` outages.
  2. **In-Flight & Grace-Window Exposure:** As acknowledged in `L4` and `L8`, an attacker can initiate long-running/streaming upstream tool calls during the `[0, 5000 ms]` partition window or just before `revoke_branch`, and `mcp-gateway` will neither abort in-flight requests nor notify upstream MCP servers.
- **Required Fix:** Switch `last_sync_ns` / `is_stale()` in `revocation_cache.py` to `time.monotonic_ns()`, and explicitly bound the threat model in Section V to *non-streaming, short-lived tool calls* (given `timeout=5.0` in `gateway/app/main.py:485`).

### MC-6: Plaintext Internal Control/Data Plane (`L5`) & Static Shared-Secret Gateway Bypass Risk (`T7`)
- **Manuscript Reference:** Section V (`T4`, `T7`), Section XIII.3, Section XIV (`L3`, `L5`).
- **Code Evidence:** `architecture_03/mock-resource/app/main.py` lines 39–66, 151–177; `architecture_03/revocation-broker/app/main.py` lines 104–214.
- **Security Impact:** All internal control-plane keys (`X-Broker-Admin-Key`, `X-Broker-Subscriber-Key`) and data-plane bypass secrets (`X-Gateway-Secret`) traverse plaintext HTTP on `arch03_isolated_net`. Compromise of any container on the shared bridge—or network sniffing in a multi-host deployment—exposes `X-Broker-Admin-Key` (allowing arbitrary `POST /api/v1/revocations/branch` DoS or `POST /api/v1/delegations` minting) and `X-Gateway-Secret` (allowing direct `mock-resource` bypass). Even with `REQUIRE_SIGNED_SET=true`, `X-Broker-Admin-Key` compromise enables full control-plane sabotage.
- **Required Fix:** Elevate plaintext internal transport (`L5`) to a High-severity deployment prerequisite in Section V/XII, and note that `X-Gateway-Secret` is a shared bearer secret across all gateway replicas (whereas per-replica mTLS/SPIFFE client certificates provide non-repudiation and blast-radius isolation).

---

## 2. Minor Concerns (6)

1. **`SSESyncWorker` Missing Explicit `broker_subscriber_key` Wiring (`gateway/app/main.py:148-156`):** `create_app()` loads `cfg.broker_subscriber_key` into `GatewaySettings` but does **not** pass `broker_subscriber_key=cfg.broker_subscriber_key` to `SSESyncWorker(...)`, relying instead on `os.getenv(...)` inside `sse_sync.py:51-55`. Programmatic `GatewaySettings` overrides silently drop subscriber authentication.
2. **Unauthenticated `/api/v1/gateway/status` Endpoint (`gateway/app/main.py:228-247`):** Exposes `head_seq`, `last_sync_ns`, `stale`, `revoked_count`, and `introspect_cache_hits/misses` without authentication, leaking revocation rate and cache-timing side-channel state.
3. **Missing `DPoP-Nonce` (`RFC 9449 §8`) & Minimum JWK Strength Validation (`gateway/app/dpop.py:45-66, 214-259`):** `verify_dpop_proof_async` validates `kty` and `ALLOWED_DPOP_ALGORITHMS` but does not enforce minimum RSA modulus length (e.g., $\ge 2048$ bits) or `DPoP-Nonce` challenge-response to bound pre-computed proof windows.
4. **Snapshot Scaling & `5.0 s` Timeout Coupling (`sse_sync.py:90-95`, `set_signer.py:200-228`):** `GET /api/v1/events/snapshot` serializes all revoked JTIs and delegation IDs into a single ES256-signed SET with a `5.0 s` HTTP client timeout. Under high revocation counts (`K >= 10,000`), snapshot generation/verification latency may exceed `MAX_STALENESS_MS` (`5000 ms`) and cause a `503` recovery loop.
5. **Ephemeral Broker Signing Key Default (`set_signer.py:78-94`):** When `SET_SIGNING_PRIVATE_KEY_PEM` is unset, `SETKeyRing` generates an ephemeral P-256 key on every restart, invalidating in-flight SETs across broker restarts unless `SET_PREVIOUS_JWKS_JSON` is externally persisted.
6. **Stateless REST Tool-Call Abstraction vs. Stateful MCP Transports:** Architecture 03 models MCP as stateless `POST /mcp/tools/call` requests, whereas production MCP deployments increasingly use long-lived `stdio` or `Streamable HTTP / SSE` sessions where per-message admission fencing is required.

---

## 3. Unsupported Claims

1. **Implied End-to-End `RFC 9449` DPoP + `RFC 8693` Delegation Protection:** While `L1` honestly discloses that `B1`/`B3` used synthetic JWKS `cnf.jkt` tokens, the Abstract and Section VIII/XII frame `mcp-gateway` as enforcing `RFC 9449` DPoP for delegated AI agents without demonstrating that any real OAuth 2.0 AS (`Keycloak 26.2`) preserves `cnf.jkt` across `RFC 8693` token exchanges.
2. **"Zero Stale Accepts" Without Explicit Eviction-Bound Qualification:** Claims of `0/9` (E4), `0/810` (B2), and `0/6,400` post-sync (Exp A) stale accepts hold only below `RevocationFilterCache.max_entries = 100,000` (due to **MC-2**'s arbitrary `set.pop()` bug) and only for broker-registered delegations (due to **MC-1**).
3. **`B1` Cryptographic Overhead Delta (`+0.336 ms`) Across Heterogeneous Issuers:** Attributing the full `+0.336 ms` difference between `baseline` (Keycloak 26.2) and `dpop_only` (synthetic JWKS) solely to DPoP verification is confounded by issuer/token differences (**MC-3**).

---

## 4. Missing Citations

The bibliography (`[1]`–`[34]`) is thorough on IETF OAuth/SSF drafts and recent agent-revocation preprints, but omits key systems-security references relevant to the threat model and defenses:
1. **SPIFFE/SPIRE Specification / mTLS Workload Identity** (cited as `[30]` website `https://spiffe.io/`, but lacks a formal technical/academic citation or NIST SP 800-204B/C microservices mTLS reference for `L5`).
2. **RFC 9449 Section 8 (`DPoP-Nonce`) & OAuth 2.0 Security BCP (`RFC 9700` [12])** — `RFC 9700` is in the references, but its specific guidance on token-exchange sender-constraining and replay-cache persistence is not cited in Section VIII/XII.
3. **DNS/BGP/Clock-Skew & NTP Security (`RFC 8915` NTS or time-based lease pitfalls)** — needed to contextualize `L2`/`L8` and the `MAX_STALENESS_MS` wall-clock dependency (**MC-5**).
4. **Redis Persistence / Distributed Lock Safety (e.g., Kleppmann's *Designing Data-Intensive Applications* or Redis Sentinel/Cluster failover analysis)** — relevant to `MC-4` (`RedisDPoPReplayCache` single-node volatility).

---

## 5. Required Revisions

1. **Fix `RevocationFilterCache.prune_expired()` (`MC-2`):** Propagate `expires_at` in `CAEPStreamEvent` and `EventsSnapshotResponse`, replace arbitrary `set.pop()` with expiration-ordered eviction, and fail closed (`503`) if unexpired revocations would exceed `max_entries`.
2. **Switch `is_stale()` to `time.monotonic_ns()` (`MC-5`):** Eliminate NTP/wall-clock drift sensitivity in `RevocationFilterCache.is_stale()`.
3. **Harden `delegation_id` Extraction & Document IdP–Broker Coupling (`MC-1`):** Reject requests lacking signed `delegation_id` claims in `BROKER_SSE` mode (remove untrusted `X-Delegation-Id` / body fallback), and explicitly analyze unmediated IdP `RFC 8693` minting in Section V/XII.
4. **Wire `broker_subscriber_key` Explicitly (`mC-1`) & Authenticate `/api/v1/gateway/status` (`mC-2`).**
5. **Address `B1` Mixed-Issuer Confound (`MC-3`) & Redis Volatility/DoS (`MC-4`):** Either re-run `B1` `baseline`/`signed_set_only` with the synthetic JWKS issuer for a controlled microbenchmark or explicitly qualify Table 7; document the `70 s` Redis-restart replay window and `128M` OOM DoS vector in Section XII.
6. **Elevate Plaintext Internal HTTP (`L5`) & Shared `X-Gateway-Secret` (`MC-6`)** in Section V/XII as High-severity production hardening requirements.

---

## 6. Recommendation

**Recommendation: Major Revision**

The paper's core empirical contribution (E4 consistency-vs-performance trade-off) and fail-closed SSE architecture are strong and unusually well-audited (`03_claim_ledger.md`, `13_limitations_register.md`). However, **MC-1** (unmediated IdP minting + untrusted `delegation_id` fallback), **MC-2** (arbitrary `set.pop()` unrevocation bug), **MC-3** (Keycloak DPoP gap + mixed-issuer `B1`), **MC-4** (volatile Redis replay cache), and **MC-5** (wall-clock `is_stale()`) represent substantive security and validity issues that must be corrected and re-verified before acceptance.
