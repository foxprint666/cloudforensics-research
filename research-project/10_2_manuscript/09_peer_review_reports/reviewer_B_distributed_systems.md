# Peer Review Report — Reviewer B (Adversarial Distributed Systems Reviewer)

**Stage:** 10.2 Phase 4 — Adversarial Peer Review  
**Target Manuscript:** *Lineage-Indexed Subtree Revocation for Delegated AI Agents: Breaking the Consistency-vs-Performance Trade-Off at Mediated MCP Gateways* (Baseline Commit `46496ed`)  
**Inspected Artifacts:**  
- `research-project/10_2_manuscript/01_manuscript_draft.md`  
- `research-project/10_2_manuscript/02_abstract.md`  
- `research-project/10_2_manuscript/03_claim_ledger.md`  
- `research-project/10_2_manuscript/07_table_inventory.md`  
- `research-project/10_2_manuscript/13_limitations_register.md`  
- Source verification against `architecture_03/revocation-broker/app/{repository.py,main.py,sse.py}`, `architecture_03/gateway/app/{main.py,sse_sync.py,revocation_cache.py,dpop.py}`, and `infrastructure/compose/nginx.b3.conf`

**Recommendation:** **`Major Revision`**

---

## Summary Assessment

The manuscript addresses a timely, practical systems problem: `RFC 7662` introspection caching collapses under multi-token churn ($K \ge 50$) when the per-token revisit interval $\tau = K / \text{RPS}$ exceeds the cache $\text{TTL}$, while lengthening the $\text{TTL}$ linearly widens the stale-acceptance window. The E4 ($K \in \{1, 50, 500\}$) empirical evaluation, independent statistical recalculation, and explicit disclosure of `Issue 1` (synthetic JWKS `cnf.jkt` vs. live Keycloak 26.2) and `Issue 2` (single-host Docker topology) are commendable.

However, from a distributed systems standpoint, **code inspection of the `46496ed` prototype reveals concrete correctness and liveness bugs** in event ordering, cache eviction, wall-clock staleness, and commit-vs-broadcast atomicity that directly undermine the paper's core safety and bounded-staleness claims. In addition, several consistency and failure-recovery claims are overstated relative to the single-host testbed and admission-time architecture.

---

## 1. Major Concerns

### M1. Event Ordering & Permanent Missed Revocation Under Concurrent Multi-Tree Commits (`SERIAL` `seq` vs. `REPEATABLE READ` Snapshot)
- **Manuscript Claim:** Section VI, Section VII (`A2`), and `C10` claim that monotonic `seq` + gap detection (`seq > head_seq + 1` $\rightarrow$ `/snapshot` under `REPEATABLE READ`) guarantees ordered, lossless revocation delivery.
- **Code-Verified Defect:** In `architecture_03/revocation-broker/app/repository.py` (`revoke_branch`, lines 565, 596), `seq` is assigned by PostgreSQL `SERIAL`/`BIGSERIAL` *inside* an uncommitted transaction, while `root_delegation_id` `SELECT ... FOR UPDATE` only serializes transactions within the **same** delegation tree. Across **different** root trees (`root_A` vs. `root_B`), Transaction $T_1$ can acquire `seq = 10` and commit *after* Transaction $T_2$ acquires `seq = 11` and commits:
  1. $T_2$ (`seq = 11`) commits and publishes to `SSEBroadcaster` first.
  2. `mcp-gateway` (`RevocationFilterCache.apply_caep_delta`, `revocation_cache.py` line 141) sees `11 > 9 + 1`, detects a gap, and calls `fetch_snapshot()` (`sse_sync.py` line 281).
  3. `get_snapshot()` (`repository.py` lines 662–676) runs under `REPEATABLE READ`, sees `MAX(seq) = 11` (while $T_1$ is still uncommitted, so `seq = 10` is **not** in `delegations WHERE status = 'REVOKED'`), and sets `cache.head_seq = 11` and `_last_event_id = "11"`.
  4. When $T_1$ (`seq = 10`) subsequently commits and arrives on the SSE stream, `apply_caep_delta` (line 143) sees `10 <= 11` and **silently drops `seq = 10` as an idempotent duplicate**.
- **Impact:** Permanent, silent missed revocation of `seq = 10` until a future full resync or token `exp`. This is a classic `SERIAL` commit-order visibility bug; monotonic `seq` gap detection is only safe if `seq` is assigned at commit order (e.g., advisory lock / single-writer sequencer / logical replication LSN) or if snapshot resyncs track active-transaction horizons (`pg_snapshot_xmin`).

### M2. Silent Revocation Bypass on `RevocationFilterCache` Overflow (`set.pop()` Eviction) & $O(N)$ Event-Loop Stall
- **Manuscript Framing:** Section XIV (`L7`, `L10`) and `13_limitations_register.md` (`L7`) treat the `100,000`-entry cap on `RevocationFilterCache` as a benign memory/eviction bound.
- **Code-Verified Defect:** In `architecture_03/gateway/app/revocation_cache.py`:
  1. `apply_raw_snapshot()` (lines 117–118)—which is invoked by `SSESyncWorker.fetch_snapshot()` in `REQUIRE_SIGNED_SET=true` mode (`sse_sync.py` lines 121–126) and `EventsSnapshotResponse` mode (lines 142–147)—calls `self._jti_expirations.clear()` and `self._delegation_expirations.clear()`. Likewise, `apply_caep_delta()` (lines 127–157) never populates `_jti_expirations` or `_delegation_expirations`.
  2. Consequently, when `len(self.revoked_jtis) > 100_000`, `prune_expired()` (lines 55–72) finds `_jti_expirations` empty and executes `while len(self.revoked_jtis) > self.max_entries: self.revoked_jtis.pop()`. Python's `set.pop()` evicts an **arbitrary hash-ordered entry**, silently un-revoking active, non-expired revoked tokens (including newly revoked ones) with **zero `503` fail-closed fallback**.
  3. Additionally, `prune_expired()` performs a linear scan over `_jti_expirations` and `_delegation_expirations` on *every* `apply_caep_delta` and `apply_snapshot` call—an $O(N)$ operation on the gateway's single `asyncio` event loop that contradicts the sub-millisecond hot-path claim as $N \to 100,000$.

### M3. Broker `HTTP 200 ACK` vs. Commit-to-Publish Atomicity Gap & `asyncio.Queue` Frame Drops
- **Manuscript Claim:** Section VI (`C12`) states that broker `HTTP 200` guarantees *durable PostgreSQL commit + SSE broadcast enqueuing*.
- **Code-Verified Gap:**
  1. In `revocation-broker/app/main.py` (lines 342–347), `await repo.revoke_branch(body)` commits to PostgreSQL *before* `await broadcaster_inst.publish(caep_event)` runs. A broker crash/restart between commit and `publish()` leaves the revocation committed in Postgres without any SSE broadcast (the broker has no transactional outbox poller).
  2. In `sse.py` (lines 85–91), `SSEBroadcaster.publish()` drops the oldest queued frame if a slow consumer's `asyncio.Queue(maxsize=1024)` is full. Thus, `HTTP 200` can return to the caller even after a gateway's SSE queue silently dropped the event, deferring detection until the next `2.0 s` heartbeat (`head_seq > cache.head_seq`).
  3. In `revocation-broker/app/main.py` (lines 392–398), `stream_events` subscribes to `broadcaster_inst` and then runs `await repo.get_events_since(last_sent_seq)`. On broker restart, `broadcaster_inst.head_seq` resets to `0` (`sse.py` line 61), so heartbeats advertise `max(last_sent_seq, 0)` rather than the true PostgreSQL `MAX(seq)` until a new revocation occurs.

### M4. Wall-Clock (`time.time_ns()`) Dependency in `MAX_STALENESS_MS` & Overstated Consistency Framing
- **Code-Verified Defect:** `RevocationFilterCache.is_stale()` (`revocation_cache.py` line 211) and `SSESyncWorker` (`sse_sync.py` lines 96, 225, 238, 262, 311) use `time.time_ns()` (wall-clock time) rather than `time.monotonic_ns()`. An NTP step or VM clock jump backward silently extends the stale-acceptance window past `5000 ms`, while a forward jump induces spurious `HTTP 503` outages across healthy gateways.
- **Framing Overstatement:** The Abstract and Section X highlight *"zero stale accepts in the tested SSE workloads"* (`0/9` in E4, `0/6,400` post-sync in Exp A). However:
  1. During `[0, 5000 ms]` of a silent broker disconnect or partition (`L8`), `sse_local` continues accepting revoked tokens—making its **worst-case failure-mode staleness window (`5,000 ms`) identical to `rfc7662_cached_5000ms`**.
  2. In Stage 8 Exp A (`01_manuscript_draft.md` line 183), **`7,703/8,212` concurrent in-window calls were allowed prior to SSE convergence**. Placing "zero stale accepts" in the Abstract/Conclusion without immediately pairing it with the `7,703` pre-convergence accepts and the `5,000 ms` partition grace window overstates the consistency guarantee.

### M5. Transactional Semantics (`SELECT ... FOR UPDATE`) vs. Unmediated IdP Minting & Missing JWT `delegation_id` Fallback
- **IdP-to-Broker Decoupling:** `SELECT ... FOR UPDATE` in `repository.py` serializes `create_delegation` against `revoke_branch` inside the broker's PostgreSQL database, **not** against Keycloak `RFC 8693` token issuance. If a compromised parent obtains a child JWT from Keycloak concurrently with `revoke_branch`, `create_delegation` returns `409 Conflict`, but the child JWT remains valid at Keycloak until `exp`.
- **Untrusted Header/Body Fallback:** In `gateway/app/main.py` (line 411), `effective_delegation_id = claims.delegation_id or x_del_clean or body_del_clean`. If a JWT omits `delegation_id` and `ancestors` claims (as standard Keycloak `RFC 8693` tokens do without custom protocol mappers), `cache.is_revoked()` cannot match `ancestors` or `delegation_id` reliably—meaning **subtree pruning of descendants (`Agent C`) fails unless `delegation_id` and `ancestors` are cryptographically bound inside the signed JWT**. Relying on client-supplied `X-Delegation-Id` or request-body `delegation_id` when `claims.delegation_id` is absent allows a malicious client to omit or spoof `delegation_id` to evade ancestor-based revocation.

### M6. Single-Host Deployment (`Issue 2`) & Multi-Gateway Failure-Recovery Limitations
- **Single-Host Blind Spots (`L2`):** While the manuscript discloses that B3 is a *"multi-replica, load-balanced, single-host Docker deployment"*, the distributed systems consequences are under-analyzed:
  1. Synchronous Redis `SET EX NX` sits on the hot path of every DPoP tool call (`gateway/app/main.py` line 357). On localhost, Redis RTT is sub-millisecond; across multi-AZ/WAN links (`1–5 ms+` RTT) or Redis Cluster/Sentinel failover, tail latency (`p99`) and `503 DPOP_REPLAY_STORE_UNAVAILABLE` blast radius will increase substantially (`C16`).
  2. Single-host execution eliminates clock skew between `agent-simulator`, `mcp-gateway-1`, `mcp-gateway-2`, and `redis` (which `dpop.py` relies on for `iat` and `EX <ttl>`).
- **Nginx `503` vs. Passive Health-Check Tension:** In `infrastructure/compose/nginx.b3.conf` (lines 2–3, 24), excluding `http_503` from `proxy_next_upstream` propagates `503` to clients as intended in S5/S6. However, `nginx` passive health checks (`max_fails=2 fail_timeout=5s`) do not mark a `503`-returning replica unhealthy. In S7 (partitioned `GW2`), `nginx` continues routing `50%` of all client requests to `GW2` indefinitely instead of draining it via `/health/ready`—a critical operational trade-off in multi-gateway fail-closed routing that is not discussed.
- **Single-Broker / Single-Redis SPOF:** `SSEBroadcaster` is an in-memory `asyncio.Queue` registry (`sse.py`), and `redis:7.0-alpine` is a single instance. Scaling the broker itself to multiple HA replicas is not addressed.

---

## 2. Minor Concerns

1. **Root-Row Lock Contention Under High Fan-Out:** `SELECT ... FOR UPDATE` on `root_delegation_id` serializes all `create_delegation` and `revoke_branch` calls for an entire human session into a single lock queue. No broker-side write-contention benchmark (e.g., 100 concurrent child mints under one root) is reported.
2. **Timer Alignment Edge Case (`5.0 s` Timeout vs. `5000 ms` Staleness):** In `sse_sync.py` (lines 93, 191), `fetch_snapshot` uses `timeout=5.0` and SSE `read_timeout = max(5.0, 2.0 * 2.5) = 5.0 s`, matching `MAX_STALENESS_MS = 5000 ms` with zero margin; any single missed heartbeat + `0.25 s` backoff guarantees a transient `503`.
3. **Cross-Clock Telemetry (`t3 - t0`):** Propagation latency mixes `time.time_ns()` across broker and gateway (`repository.py` line 545, `sse_sync.py` line 238), whereas gateway overhead uses `time.perf_counter_ns()`. Multi-host evaluation will require PTP/NTP error bounds for `t3 - t0`.
4. **Small-Sample ($n=3, df=2$) CI Artifacts:** In Table 10, `sse_local` at $K=50$ reports visibility delay 95% CI `[-6.43, 73.20] ms` (negative lower bound for a positive latency) and `rfc7662_cached_5000ms` at $K=500$ spans `[31.04, 232.96] RPS`. Reporting median + IQR or increasing $n \ge 5$ would strengthen statistical precision.
5. **B2 `docker pause/unpause` vs. TCP Reset (`L9`):** As noted in `L9`, `pause/unpause` preserves `ESTAB` sockets; real broker crashes or stateful firewall timeouts force TCP resets.

---

## 3. Unsupported Claims

1. **"Zero stale accepts across all tested SSE workloads"** (Abstract, Section X.B, Section XV): Misleading without immediate co-location of Stage 8 Exp A's **`7,703/8,212` pre-convergence in-window accepts** and the **`5,000 ms` silent-partition grace window** (`L8`).
2. **Lossless Gap Recovery via `seq` + `/snapshot`:** Contradicted by the `SERIAL` out-of-order commit visibility bug (`seq=11` before `seq=10` causing permanent skip of `seq=10` in `revocation_cache.py` + `repository.py`).
3. **Bounded `100,000`-Entry Cache Safety & $O(1)$ Hot/Control-Plane Cost:** Contradicted by `set.pop()` arbitrary eviction of active revocations when `_jti_expirations` is empty and $O(N)$ `prune_expired()` scans on every delta.
4. **Complete Subtree Pruning Without Mandatory JWT Lineage Claims:** Unsupported when `claims.delegation_id` is `None` (`gateway/app/main.py` line 411) and the gateway falls back to untrusted `X-Delegation-Id`/body fields.

---

## 4. Missing Citations

1. **Gray & Cheriton (1989)** — *"Leases: An Efficient Fault-Tolerant Mechanism for Distributed File Cache Consistency"* (Proc. SOSP): Foundational formalization of time-bounded leases and fail-closed expiration; Section III and VII explicitly use the term *"fail-closed `503` leases"* without citing this work.
2. **Yu & Vahdat (2002)** — *"Design and Evaluation of a Conit-Based Continuous Consistency Model for Replicated Services"* (ACM TOCS): Foundational bounded-staleness model ($\text{time}$/$\text{order}$ error bounds) directly relevant to `MAX_STALENESS_MS = 5000 ms`.
3. **Berenson et al. (1995)** — *"A Critique of ANSI SQL Isolation Levels"* (Proc. SIGMOD): Directly relevant to `REPEATABLE READ` snapshot isolation vs. `READ COMMITTED` `SELECT ... FOR UPDATE` anomalies.
4. **Transactional Outbox / CDC Commit-Order Streaming** (e.g., Richardson, *Microservices Patterns*, or PostgreSQL logical decoding / commit-LSN ordering): Directly relevant to the `SERIAL` commit-vs-publish split in `revocation-broker`.

---

## 5. Required Revisions

1. **Fix or Document the `SERIAL` Out-of-Order Commit Visibility Bug (M1):** Either serialize `revocation_events` sequence assignment at commit order (e.g., table/advisory lock on sequence allocation or PostgreSQL logical replication/outbox polling) or track active uncommitted `xmin` in `get_snapshot()` so `head_seq` never advances past an uncommitted `seq`. At minimum, if code is frozen at `46496ed` for this manuscript, **explicitly disclose this concurrency bug as a High-severity limitation** in Section XIV and `13_limitations_register.md`.
2. **Fix or Disclose the `RevocationFilterCache` `set.pop()` Eviction & $O(N)$ `prune_expired()` Bug (M2):** Populate `_jti_expirations` / `_delegation_expirations` on `apply_caep_delta` and `apply_raw_snapshot` (including `exp` in signed SETs/snapshots) and fail closed (`503`) if non-expired entries would be evicted—or explicitly disclose that `46496ed` uses arbitrary `set.pop()` eviction above `100,000` entries.
3. **Switch `is_stale()` to Monotonic Time or Disclose Wall-Clock Sensitivity (M4):** Use `time.monotonic_ns()` for `last_sync_ns` staleness intervals, or explicitly document NTP/clock-jump sensitivity in Section VII and `L8`.
4. **Reframe "Zero Stale Accepts" & Bounded-Staleness Claims (M4):** In the Abstract, Section X.B, and Section XV, immediately pair *"zero post-convergence stale accepts in E4/B2/Exp A"* with (a) the `7,703/8,212` pre-convergence in-window accepts in Exp A and (b) the `0–5000 ms` silent-partition grace window (`L8`).
5. **Clarify JWT Lineage-Claim Requirement & `nginx` `503` Routing Trade-Off (M5, M6):** Explicitly state that subtree pruning requires `delegation_id` and `ancestors` to be cryptographically bound in the signed JWT (and reject/do not rely on untrusted `X-Delegation-Id` headers), and discuss the `nginx` passive health-check vs. `/health/ready` draining trade-off for partitioned replicas (`S7`) as well as single-broker/single-Redis SPOF limits.
6. **Add Missing Distributed Systems Citations:** Cite Gray & Cheriton (1989) for leases, Yu & Vahdat (2002) for bounded staleness, and Berenson et al. (1995) for SQL isolation semantics.

---

## 6. Recommendation

**`Major Revision`**

The paper's core empirical contribution—demonstrating `RFC 7662` cache hit-ratio collapse under $K \in \{1, 50, 500\}$ token churn vs. event-driven `sse_local`—is compelling and well-quantified. Addressing the concrete distributed-systems correctness bugs (or honestly scoping/disclosing them if `46496ed` remains frozen), tightening the consistency/staleness framing, and adding the foundational distributed-systems citations will make the manuscript rigorous for an IEEE/ACM systems security venue.
