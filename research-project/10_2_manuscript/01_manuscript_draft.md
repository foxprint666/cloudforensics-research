# Lineage-Indexed Subtree Revocation for Delegated AI Agents: Eliminating the Introspection-TTL-vs-Staleness Coupling at Mediated MCP Gateways

**Baseline Commit:** `46496ed`  
**Target Format:** IEEE Two-Column Research Paper (15 Sections)

---

## Abstract

Autonomous AI agents invoke external tools via the Model Context Protocol (MCP) using multi-hop OAuth 2.0 token exchanges (`RFC 8693`), forming delegation trees. Standard revocation (`RFC 7009`) leaves stateless JWTs valid until expiration (`exp`), while per-request introspection (`RFC 7662`) adds a network round-trip per call, and TTL caching couples hit efficiency to revocation freshness. We present **Architecture 03**, a mediated MCP gateway and PostgreSQL-backed lineage-indexed revocation broker that serializes concurrent delegation minting against subtree revocation (`SELECT ... FOR UPDATE`), pushes ES256-signed `RFC 8417` Security Event Tokens over authenticated SSE, enforces `RFC 9449` DPoP via shared Redis replay protection, and fails closed (`HTTP 503`) if staleness exceeds `5000 ms` or Redis is unreachable. In our multi-token evaluation (**E4**, $N=18,000$, $K \in \{1, 50, 500\}$), `rfc7662_cached_1000ms` throughput drops `48.3%` (`197.59` to `102.08 RPS`) as hit ratios collapse from `97.00%` to `3.33%`, while a `5000 ms` TTL yields `547` stale accepts (`4.8 s` visibility delay). Conversely, `sse_local` sustains `191.01 RPS` at $K=500$ (`16.54–37.95 ms` visibility delay) with zero post-convergence stale accepts in the tested SSE workloads (`0/9` in E4; `0/800` `tc netem` in B2; `0/6,400` post-sync in Exp A, alongside `7,703/8,212` pre-convergence accepts and a `5000 ms` partition grace window) for `~13–14 MiB` extra gateway RAM. Key boundaries apply: `B1`/`B3` DPoP used synthetic JWKS `cnf.jkt` tokens (real Keycloak 26.2 DPoP issuance is not demonstrated); `B3` used a single-host Docker deployment; and revocation is admission-time only without cancelling in-flight calls or protecting unmediated servers.

---

## I. Introduction

Autonomous AI agents increasingly orchestrate multi-step workflows by invoking external tools, APIs, and data sources through the Model Context Protocol (MCP) [15]. In multi-agent pipelines, a human principal delegates authority to an orchestrator agent (`Agent A`), which exchanges its OAuth 2.0 credential via `RFC 8693` [8] to spawn specialized sub-agents (`Agent B`, `Agent C`) and parallel sibling workers (`Agent D`). When a downstream agent is compromised, exhibits prompt-injection drift, or exceeds its operational scope, administrators or parent agents must revoke the compromised sub-branch (`{Agent B, Agent C}`) without disrupting healthy siblings (`Agent D`) or the root principal.

Standard OAuth 2.0 deployments face a structural gap when enforcing selective subtree revocation at low latency. `RFC 7009` [2] revokes refresh tokens at the Authorization Server (AS), but already-minted stateless JSON Web Tokens (JWTs) [4] remain valid at downstream resource servers until expiration (`exp`). Conversely, synchronous per-request introspection (`RFC 7662` [6]) forces a network round-trip to the AS on every tool call. To recover throughput, gateways cache `RFC 7662` responses for a configured time-to-live (`TTL`). However, as we demonstrate in our centerpiece multi-token evaluation (**E4**, $K \in \{1, 50, 500\}$ active tokens), TTL-based introspection caching couples **cache efficiency** to **revocation freshness**: under uniform multi-token churn, cache hit ratios collapse when the per-token revisit interval $\tau = K / \text{RPS}$ exceeds the cache $\text{TTL}$, while lengthening the $\text{TTL}$ to preserve hit ratios linearly widens the stale-acceptance window after revocation.

To eliminate this introspection-TTL-vs-staleness coupling for mediated MCP tool traffic, we design, implement, and empirically evaluate **Architecture 03**, a lineage-indexed revocation broker and fail-closed MCP gateway:
1. **Transactional Subtree Revocation:** A PostgreSQL-backed `revocation-broker` indexes delegation trees and serializes concurrent child minting against branch revocation via canonical root-row and parent-row `SELECT ... FOR UPDATE` locks, rejecting child delegations from revoked or expired parents (`409 Conflict`).
2. **Event-Driven Gateway Enforcement:** The broker emits ES256 JWS-signed Security Event Tokens (`application/secevent+jwt`, `RFC 8417` [7] with CAEP-inspired semantics [14]) over an authenticated Server-Sent Events (SSE) stream [40] with monotonic `Last-Event-ID` anti-rollback, allowing `mcp-gateway` replicas to evaluate revocations locally in sub-millisecond time while failing closed (`HTTP 503`) via time-bounded leases [36] if state staleness exceeds `5000 ms` or shared Redis DPoP replay storage becomes unreachable.
3. **Rigorous Empirical & Statistical Evaluation:** Evaluated at frozen baseline commit `46496ed` across E4 (`18,000` requests, `36` revocation trials), B1 (`4,000` live crypto requests), B2 (`810` kernel `tc netem` and recovery trials), B3 (`8` live multi-gateway Docker scenarios), and Exp A/C (`6,400` post-sync race trials and `64,000` rebenchmark requests), with independent raw-JSON recalculation, Student-$t$ confidence intervals, and Clopper-Pearson upper bounds [35].

---

## II. Background & Problem Motivation

### A. Multi-Hop Agent Delegation and the Stateless JWT Dilemma
Under `RFC 6749` [1] and `RFC 8693` [8], multi-hop agent workflows represent delegation chains using nested `act` (actor) claims inside JWTs [4]. Because MCP servers act as OAuth 2.1 Resource Servers [15], stateless JWT validation verifies only the AS signature, audience, and `exp` timestamp. Consequently, revoking `Agent B` at the AS via `RFC 7009` [2] does not invalidate active JWTs held by `Agent B` or its descendant `Agent C`, nor does `RFC 8693` provide a mechanism to index parent-child lineages or serialize concurrent token exchange against revocation.

### B. Why RFC 7662 Introspection Caching Fails Under Token Churn
`RFC 7662` [6] enables resource servers to query the AS for token `active` status, but incurs an AS round-trip on every request (`72.85–74.54 ms` median gateway overhead in our testbed). Caching introspection results for a $\text{TTL}$ improves throughput for single-token benchmarks ($K=1$), yet real agent deployments multiplex dozens or hundreds of concurrent delegated tokens ($K \ge 50$). Under uniform round-robin access across $K$ active tokens at aggregate rate $\text{RPS}$, each token's revisit interval is $\tau = K / \text{RPS}$. A cache hit occurs only when $\tau < \text{TTL}$ (equivalently $K < \text{RPS} \times \text{TTL}$). Thus, short TTLs suffer hit-ratio collapse at moderate $K$, whereas long TTLs accept revoked tokens throughout the $\text{TTL}$ window.

### C. Push-Based Security Events and Admission Fencing
OpenID Shared Signals Framework (SSF) 1.0 [13] and Continuous Access Evaluation Profile (CAEP) 1.0 [14] standardize `RFC 8417` [7] Security Event Tokens (SETs) for asynchronous revocation signaling, while `RFC 9449` [11] (DPoP) binds tokens to client-held keys via `RFC 7638` [5] `cnf.jkt` thumbprints. Recent IETF drafts—`draft-nandakumar-oauth-delegation-revocation-01` [16] and `draft-watts-oauth-agent-revocation-closure-04` [17]—highlight that revocation propagation is asynchronous (`revocation request != revocation closure`) and requires admission fencing at gateways. Architecture 03 adopts the high-level recursive-SET motivation of [16] and the gateway admission-fencing principle of [17] using a lightweight `RFC 8417` SSE adapter, while leaving full `RFC 8935`/`8936` [9], [10] SSF stream management and Watts's end-to-end closure state tracking (`UNKNOWN`/`PARTIAL`/`CLOSED`) to future work.

---

## III. Related Work

Table 1 (in the companion table inventory) compares Architecture 03 against published IETF standards, OpenID/MCP specifications, active Internet-Drafts, commercial/open-source systems, and academic literature.

- **OAuth Standards & Specifications:** `RFC 7009` [2], `RFC 7662` [6], `RFC 8693` [8], `RFC 9449` [11], and `RFC 9700` [12] provide foundational token exchange, introspection, and sender-constraining primitives, while SSF 1.0 [13], CAEP 1.0 [14], and MCP Authorization [15] define event formats and MCP server auth. None specify PostgreSQL `FOR UPDATE` mint-vs-revoke serialization or gateway fail-closed `503` leases.[^1]
- **Active IETF Agent Delegation Drafts:** Nandakumar & Jennings [16] propose recursive SETs for agent delegations without a reference implementation or empirical benchmarks; Watts [17] formalizes end-to-end closure states and authority epochs that go beyond Architecture 03's gateway admission fencing; Reece [18] scopes cross-organizational WIMSE delegation requirements, whereas Architecture 03's single-PostgreSQL `FOR UPDATE` lock assumes a single-organization/federated-IdP trust domain.
- **Commercial, Cloud, & Policy Gateways:** Keycloak 26.2 [33] issues `RFC 8693` tokens but leaves downstream JWTs valid until `exp` and omitted `cnf.jkt` in our `realm-arch03` DPoP tests. Entra Workload CAE [31] is single-ecosystem and excludes unmanaged MCP servers; AWS IAM/STS and GCP Workload Identity Federation [23] do not support per-sub-branch pruning prior to `exp`; OPA + Envoy `ext_authz` [34] provides general L7 policy evaluation without built-in `FOR UPDATE` lineage locking, signed SETs, or Redis DPoP replay caching. Capability tokens such as Macaroons [19] and Eclipse Biscuit [32] support caveat attenuation but are incompatible with standard OAuth 2.1/MCP stacks, while SPIFFE/SPIRE [30] establishes node/pod workload identity rather than human-to-agent delegation DAG pruning.
- **Distributed Revocation & Academic Agent Literature:** Classic distributed revocation and authorization systems such as CRLite [42] and Google Zanzibar [43] establish compact push-based revocation filters and bounded-staleness edge evaluation, while Gray & Cheriton [36] and Yu & Vahdat [37] formalize time-bounded fail-closed leases and continuous consistency bounds. In academic security literature, Fett et al. [20] formalize OAuth 2.0 web flows without multi-hop agent caches; Tabiban et al. [21], Yang et al. [22], and Lipcsey-Magyar et al. [24] address post-hoc provenance or flow fingerprinting; South et al. [25] and Goswami [26] (*Agentic JWT*) focus on conceptual delegation and mint-time integrity; and Srinivasan & Paramadilok [27] (*CUSTOS*) sequence volatile capture before container containment. Most closely, two concurrent 2026 preprints—**Zhu & Wang** [28] and **Liu, Yu, & Zhang** (`DAI '26`) [29]—address agent revocation directly. Liu et al. [29] empirically separate revocation receipt (`C2/C3`) from gateway enforcement (`C4/C5`) on Keycloak + MCP, directly paralleling our distinction between broker `200 ACK` and gateway convergence. Architecture 03 complements [28], [29] by contributing canonical `FOR UPDATE` mint-vs-revoke serialization, shared Redis cross-replica DPoP replay protection, kernel `tc netem` fault revalidation, and the `E4` multi-token ($K \in \{1, 50, 500\}$) consistency-vs-performance study.

[^1]: Historical note: `draft-liu-oauth-chain-delegation-00` expired on December 8, 2026 and is not cited as an active standard.

---

## IV. System Model & Architecture

Architecture 03 separates the **synchronous data plane** (MCP tool-call mediation) from the **asynchronous revocation control plane** (PostgreSQL lineage indexing and signed SSE event distribution), as illustrated in **Figure 1**.

![System Architecture](figures/fig01_system_architecture.png)
*Figure 1. System architecture separating the synchronous data plane from the asynchronous revocation control plane (`fig01_system_architecture.png`).*

### A. Delegation Tree Model
As shown in **Figure 2**, a Human Principal (`sub: alice`) issues a root token to `Agent A`, which delegates via `RFC 8693` token exchange to `Agent B` (and subsequently `Agent C`) and independently to sibling `Agent D`. Each delegation node is indexed in PostgreSQL 16 with `(delegation_id, root_delegation_id, parent_delegation_id, jti, status, expires_at)`. Revoking `Agent B` prunes the `{Agent B, Agent C}` subtree while preserving `Agent A` and sibling `Agent D`.

![Delegation Tree](figures/fig02_delegation_tree.png)
*Figure 2. Four-agent delegation tree and selective subtree revocation semantics (`fig02_delegation_tree.png`).*

### B. System Components
The testbed comprises nine containerized services (`arch03-keycloak`, `arch03-revocation-broker`, `arch03-postgres`, `arch03-mcp-gateway`, `arch03-mcp-gateway-2`, `arch03-redis`, `arch03-lb`, `arch03-mock-mcp-server`, and `arch03-agent-simulator`) with explicit CPU/RAM limits summarized in Table 2.

---

## V. Threat Model & Security Boundaries

We consider an adversary capable of compromising a delegated sub-agent (`Agent B` or `Agent C`), replaying stolen bearer or DPoP-bound tokens across load-balanced gateway replicas, racing child delegation (`create_delegation`) against branch revocation (`revoke_branch`), injecting forged revocation/snapshot frames into the control plane, or inducing network partitions and Redis/broker outages (Table 3).

**Explicit Trust & Scope Boundaries:**
1. **Mediation Invariant (`T7`):** Revocation guarantees apply strictly to tool calls mediated by `mcp-gateway` (enforced against cooperating upstream servers via `X-Gateway-Secret`, returning `403 Forbidden` on direct bypass). Unmediated external MCP/SaaS servers accepting stateless JWTs directly remain outside the trust boundary until `exp`.
2. **Admission-Time Enforcement Only:** `mcp-gateway` checks revocation at `POST /mcp/tools/call` admission (with `5.0 s` upstream request timeout). In-flight upstream tool executions already past admission are **not** cancelled.
3. **DPoP Issuance Boundary:** While `mcp-gateway` enforces full `RFC 9449` validation (`cnf.jkt`, `htm`, `htu`, `iat`, `ath`, downgrade guard, and Redis `SET EX NX`), `B1` DPoP modes and `B3` used synthetic RS256 JWKS `cnf.jkt` tokens because live Keycloak 26.2 (`realm-arch03`) omitted `cnf.jkt` even with `dpop.bound.access.tokens="true"`. Real Keycloak end-to-end DPoP interoperability and multi-hop `RFC 8693` `cnf.jkt` preservation are **not demonstrated**.
4. **IdP–Broker Coupling & JWT Lineage Claims:** In `46496ed`, Keycloak `RFC 8693` `/token` is not transactionally coupled to `revocation-broker`, and `mcp-gateway` falls back to client-supplied `X-Delegation-Id` or body `delegation_id` when `claims.delegation_id` is absent (`gateway/app/main.py`). Production deployments must require cryptographically bound `delegation_id` and `ancestors` claims in IdP-signed JWTs and reject tokens lacking them.
5. **Plaintext Internal Transport:** Internal keys (`X-Broker-Admin-Key`, `X-Broker-Subscriber-Key`, `X-Gateway-Secret`) traverse plaintext HTTP on `arch03_isolated_net`; multi-host/production deployment requires mTLS (e.g., SPIFFE/SPIRE [30]).

---

## VI. Transactional Lineage & Subtree Revocation Protocol

To prevent phantom-child races where a compromised parent registers a new child delegation concurrently with its own revocation, `revocation-broker` (`repository.py`) implements canonical **root-row `SELECT ... FOR UPDATE` serialization**:

1. **Canonical Lock Ordering (`create_delegation` & `revoke_branch`):** Both operations begin a PostgreSQL transaction by locking `root_delegation_id` (`FOR UPDATE`), followed by locking the parent or target row (`FOR UPDATE`). This linearizes concurrent mints and revocations within the same delegation tree without deadlocks (though high-fanout concurrent mints under a single root serialize on that root row).
2. **Expired/Revoked-Parent Guard (`A3`):** Inside the `FOR UPDATE` lock, `create_delegation` rejects child registration with `409 Conflict` if `parent["status"] in ('REVOKED', 'EXPIRED')` or `parent["expires_at"] <= datetime.now(timezone.utc)`.
3. **Idempotent Recursive CTE Revocation:** `revoke_branch` checks `revocation_events WHERE idempotency_key = %s`, discovers unrevoked descendants via recursive CTE, atomically updates their status to `'REVOKED'`, counts preserved `'ACTIVE'` siblings, and inserts into `revocation_events` (`ON CONFLICT (idempotency_key) DO NOTHING RETURNING seq`).
4. **Snapshot Isolation, HTTP 200 ACK Semantics, & Multi-Tree Visibility Caveat:** `get_snapshot` executes under `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ` [38]. As shown in **Figure 3**, `POST /api/v1/revocations/branch` commits to PostgreSQL, enqueues an ES256-signed SET into `SSEBroadcaster` (`asyncio.Queue(maxsize=1024)`), and returns `HTTP 200 ACK`—meaning *durable PostgreSQL commit + SSE broadcast enqueued*, **not** global replica convergence. Three prototype limitations apply in `46496ed`: (a) `SERIAL` `seq` is assigned before commit across *independent* root trees, so if Tree B (`seq=11`) commits before Tree A (`seq=10`) while a gateway triggers `get_snapshot()` (`head_seq=11`), `seq=10` can be silently skipped on arrival (`10 <= 11`); (b) `revoke_branch` commits before `publish()` without a transactional outbox; and (c) full subscriber queues drop oldest frames (detected at the next `2.0 s` heartbeat).

![Revocation Sequence](figures/fig03_revocation_sequence.png)
*Figure 3. Revocation sequence contrasting synchronous broker acknowledgment with asynchronous gateway convergence (`fig03_revocation_sequence.png`).*

---

## VII. Event-Driven Gateway Enforcement & Fail-Closed State Machine

Each `mcp-gateway` replica synchronizes revocation state via `SSESyncWorker` and enforces a **bounded-staleness fail-closed lease** [36], [37] (**Figure 4**):

- **Authenticated Signed SETs (`A1`):** `revocation-broker` requires `X-Broker-Subscriber-Key` (`hmac.compare_digest`). When `REQUIRE_SIGNED_SET=true`, both `/api/v1/events/snapshot` (`application/secevent+jwt`) and `/api/v1/events/stream` frames are verified by `SETVerifier` (ES256 JWS signature, `kid`, `iss`, `aud`, `iat`/`exp`, and process-local `SETReplayCache` of `100,000` `jti` entries).
- **Monotonic Anti-Rollback & Gap Recovery (`A2`):** `_advance_last_event_id(seq)` enforces `max(int(_last_event_id or 0), seq)`, preventing `Last-Event-ID` rollback on out-of-order frames or rejected SETs. If a heartbeat (`SSE_HEARTBEAT_SEC=2.0 s`) reports `head_seq > cache.head_seq` or a delta exhibits `seq > head_seq + 1`, the worker invokes `fetch_snapshot()`.
- **Fail-Closed `503` Leases & Prototype Cache/Clock Caveats:** `RevocationFilterCache.is_stale(MAX_STALENESS_MS)` (`5000 ms` default) is checked **first** on `POST /mcp/tools/call` and `/health/ready`, returning `503 GATEWAY_STATE_STALE` with zero upstream calls if exceeded. Two code-level prototype caveats exist in `46496ed`: (1) `is_stale()` uses wall-clock `time.time_ns()` rather than `time.monotonic_ns()`, making the `5000 ms` lease sensitive to NTP/clock jumps; and (2) `RevocationFilterCache` clears/omits `_jti_expirations` on `apply_raw_snapshot`/`apply_caep_delta` and falls back to arbitrary `set.pop()` eviction above `100,000` entries (with $O(N)$ `prune_expired()`), which would silently un-revoke active entries above `100,000` revocations.

![SSE Fail-Closed State Machine](figures/fig04_sse_failclosed_state_machine.png)
*Figure 4. Gateway SSE synchronization and fail-closed state machine (`fig04_sse_failclosed_state_machine.png`).*

---

## VIII. Multi-Gateway Consistency & Distributed DPoP Replay Protection

In multi-replica deployments, stateless round-robin load balancing breaks process-local DPoP replay caches because an attacker can replay a DPoP proof (`jti`) against a second replica. Architecture 03 moves `DPoPReplayCache` to a shared `redis:7.0-alpine` instance using atomic `SET dpop:jti:<sha256(jti:jkt)> 1 EX <ttl> NX`.

- **Fail-Closed Redis Dependency & Routing Caveats:** When `REQUIRE_DPOP=true` and `REDIS_URL` is configured, any Redis error or timeout raises `503 DPOP_REPLAY_STORE_UNAVAILABLE` with zero local-memory fallback, and `nginx-lb` excludes `http_503` from `proxy_next_upstream` so `503` propagates directly to clients. However, in `46496ed`: (1) `redis:7.0-alpine` is a single volatile container (`128M` RAM), so a Redis restart reopens a `70 s` (`dpop_max_age_sec + dpop_clock_skew_sec`) replay window and an authenticated `jti` flood can trigger `128M` OOM global `503`s; and (2) `nginx` passive health checks do not drain a `503`-returning partitioned replica, continuing to route `50%` of traffic to it.
- **Single-Host Deployment Scope:** Experiment B3 evaluates this architecture as a **multi-replica, load-balanced, single-host Docker deployment** (`arch03_b3_edge` and `arch03_isolated_net` on Windows 11 / WSL2), **not** a multi-host, multi-AZ, or WAN deployment.

---

## IX. Implementation & Reproducibility Details

Architecture 03 is implemented in Python 3.12 (`FastAPI`, `Uvicorn`, `httpx`, `PyJWT`, `cryptography`, `psycopg 3.3.9`, `redis 5.3.1`) and frozen at **baseline commit `46496ed`**. All experiments executed on a Windows 11 host (13th Gen Intel Core i7-13700HX, 16 cores / 24 logical processors, 15.71 GiB RAM) running Docker `29.7.2` and Docker Compose `v5.4.0`.

- **Timing & Integrity:** All primary benchmarks (`B1`–`B4`) use `time.perf_counter_ns()` (sub-microsecond resolution), superseding earlier `time.monotonic_ns()` and `n=5` netem runs. All `46/46` raw evidence files across four `SHA256SUMS.txt` manifests pass SHA-256 verification (`0` mismatches), and `82/82` offline unit/security tests pass when executed per-service (`43` gateway, `25` broker, `7` mock-resource, `7` agent-simulator; SQL tests mock `_FakePool`).
- **Experimental Configurations & Sample Sizes:** Tables 4 and 5 (including `Exp A` and `Exp C`) detail all topologies, issuers, cache configurations, sample sizes ($N$), independent repetitions ($n$), and statistical estimators.

---

## X. Experimental Evaluation: Centerpiece E4 Multi-Token Consistency-vs-Performance Trade-Off

Our centerpiece evaluation (**E4 / B4**) quantifies how active token cardinality $K \in \{1, 50, 500\}$ governs throughput, cache hit ratio, and post-revocation stale acceptances across four gateway modes: `sse_local`, uncached `rfc7662_introspect`, `rfc7662_cached_1000ms`, and `rfc7662_cached_5000ms` (process-local TTL cache). Across `12` cells ($4 \times 3$), we measured `18,000` requests ($n = 3$ repetitions of `500` requests/cell, $df = 2$, $t_{0.975,2} = 4.3027$, `0` errors) and `36` live revocation-under-load trials (`3` per cell, `0` sibling disruptions).

### A. Throughput, Hit-Ratio Collapse, and Workload/Baseline Scope
As shown in **Figure 5** and Table 6, `sse_local` scales from `218.74 RPS` ($K=1$, 95% CI `[215.12, 222.35]`) to `216.51 RPS` ($K=50$, `[158.29, 274.72]`) and `191.01 RPS` ($K=500$, `[175.31, 206.70]`, `-12.7%`). Notably, `sse_local` gateway-local lookup overhead increases by only `+0.02 ms` (`0.18` $\rightarrow$ `0.20 ms` p50, `0.53–0.63 ms` p99), indicating that the `+11.82 ms` end-to-end RTT p50 shift (`26.03` $\rightarrow$ `37.85 ms`) stems from client/Keycloak/simulator loop overhead at $K=500$ rather than gateway revocation lookup. In contrast, `rfc7662_cached_1000ms` degrades monotonically by **`-48.3%`** (`197.59` $\rightarrow$ `151.16` $\rightarrow$ `102.08 RPS`), converging to uncached `rfc7662_introspect` (`101.22 RPS`).

**Figure 6** illustrates the revisit-interval mechanism ($\tau = K / \text{RPS} < \text{TTL}$): at $K=500$ with $\text{TTL}=1000\text{ ms}$ ($\tau \approx 4.9\text{ s} > 1.0\text{ s}$), hit ratio collapses from `97.00%` (`1,455/1,500`) to **`3.33%`** (`50/1,500`). Extending TTL to `5000 ms` raises $K=500$ hit ratio to `36.67%` (`550/1,500`), but repetition RPS swings (`105.46, 178.79, 111.75 RPS`; `SD = 40.64 RPS`; 95% CI `[31.04, 232.96] RPS`) shift $\tau$ across `2.8–4.7 s`, straddling the `5.0 s` expiry boundary and indicating probable cross-repetition cache-state coupling between sequential repetitions at $K=500$. We note two scope boundaries: (1) uniform round-robin access is the worst-case regime for fixed-TTL caching compared to Zipfian skewed workloads [39]; and (2) alternative baselines such as short-lived JWTs (`5–60 s` `exp` [12]), synchronous Redis `jti` blocklists, or `RFC 8935`/`8936` HTTP push/poll [9], [10] were not included in E4 (discussed in Section XIII).

![E4 Throughput vs K](figures/fig05_e4_throughput_vs_k.png)
*Figure 5. E4 throughput as a function of active token cardinality $K \in \{1, 50, 500\}$ with 95% Student-$t$ CIs ($n=3, df=2$) (`fig05_e4_throughput_vs_k.png`).*

![E4 Cache Hit Ratio vs K](figures/fig06_e4_cache_hit_ratio_vs_k.png)
*Figure 6. E4 introspection cache hit ratio across token cardinalities $K \in \{1, 50, 500\}$ (`fig06_e4_cache_hit_ratio_vs_k.png`).*

### B. Stale Acceptances, Visibility Delay, and Memory Cost
Crucially, **Figure 7**, **Figure 8**, and Table 10 show that rescuing cached introspection with longer TTLs linearly widens the post-revocation stale-acceptance window:
- `rfc7662_cached_1000ms` exhibited `100%` trial-level staleness (`3/3` per cell), yielding `79` total stale accepts (`7.67–10.67` mean/trial) and `784.41–873.05 ms` mean visibility delay.
- `rfc7662_cached_5000ms` exhibited `100%` trial-level staleness (`3/3` per cell), yielding **`547` total stale accepts** (`57.67–62.67` mean/trial) and `4,806.18–4,837.67 ms` mean visibility delay.
- `sse_local` recorded **`0/9` stale-accept trials** across $K \in \{1, 50, 500\}$ (clustered Clopper-Pearson 95% one-sided upper bound `28.31%`, two-sided `33.63%`, $N_{\text{eff}} \le 9$; held below the `100,000`-entry cache cap), with mean visibility delay `16.54 ms` ($K=1$, `[14.21, 20.71]`), `33.38 ms` ($K=50$, `[18.45, 50.30]`; Gaussian $df=2$ CI `[-6.43, 73.20] ms` is a small-sample artifact), and `37.95 ms` ($K=500$, `[33.17, 44.28]`). This breaks the TTL-staleness coupling in steady state at the cost of `~13–14 MiB` extra gateway RAM (`59.35–60.13 MiB` vs. `44.64–46.34 MiB`), while retaining a `[0, 5000 ms]` grace window on silent broker disconnect.

![E4 Stale Accepts](figures/fig07_e4_stale_accepts.png)
*Figure 7. E4 total stale token acceptances following revocation across modes and $K$ ($n=3$ trials/cell) (`fig07_e4_stale_accepts.png`).*

![E4 Revocation Visibility](figures/fig08_revocation_visibility.png)
*Figure 8. E4 revocation visibility delay across modes and $K$ (log scale, mean and `[min, max]` range) (`fig08_revocation_visibility.png`).*

---

## XI. Supporting Evaluations (B1, B2, B3, and Exp A/C)

### A. B1: Live-Stack Cryptographic Overhead
Across `4,000` sequential requests (`concurrency=1`, `4` modes $\times$ `5` reps $\times$ `200` requests, $df=4$) and `200` live revocations (**Figure 9**, Table 7): enabling `REQUIRE_SIGNED_SET=true` adds negligible hot-path gateway overhead (`0.223 ± 0.027 ms` vs. `0.234 ± 0.013 ms` rep p50 mean). Enabling `REQUIRE_DPOP=true` adds **`+0.336 ms`** median gateway-local overhead (`0.223` $\rightarrow$ `0.559 ms`, non-overlapping CIs). Because `B1` used `concurrency=1` ($1/\text{mean RTT}$) and mixed issuers (Keycloak 26.2 for `baseline`/`signed_set_only` vs. synthetic JWKS for `dpop_*`), end-to-end RPS (`216.39` vs. `179.28` / `159.78 RPS`, where `baseline` `219.40 ± 35.78` and `dpop_and_signed_set` `164.81 ± 39.70` CIs also overlap) is confounded by issuer differences; `dpop_only` also showed an isolated `72.54 ms` propagation `p99` tail spike.

![B1 Crypto Overhead](figures/fig09_b1_crypto_overhead.png)
*Figure 9. B1 live-stack cryptographic overhead across enforcement modes (`fig09_b1_crypto_overhead.png`).*

### B. B2: Kernel `tc netem` Network Fault Revalidation
Across `800` link-isolated `tc netem` [41] trials (`8` conditions $\times$ `100` trials, `0–500 ms` delay, `100±25 ms` jitter, `1–5%` loss) plus `10` broker `pause/unpause` trials (Table 8): `810/810` `Agent C` calls were denied (`401`), `810/810` `Agent D` siblings succeeded (`200`), and `0` unauthorized acceptances occurred. Per-condition Clopper-Pearson 95% one-sided upper bounds are `2.95%` ($N=100$ each) and `25.89%` for recovery ($N=10$; pooled `0.3692%` across $N=810$, all subject to single-host clustering $N_{\text{eff}} \le N$). Propagation p50 tracked injected delay (`20.12 ms` $\rightarrow$ `522.36 ms`), with SSE-port TCP retransmits observed via `ss -ti` under `250 ms` (`1`), `500 ms` (`1`), and `5%` loss (`2`).

### C. B3: Multi-Gateway & Distributed Redis DPoP
Evaluated on a **multi-replica, load-balanced, single-host Docker deployment** (**Figure 10**, Table 9), all `8` scenarios passed: round-robin LB routing (`20/20` `200 OK`), cross-replica DPoP replay rejection (`GW1 200`, `GW2 401`), `Last-Event-ID` reconnect replay (`2` frames, `head_seq=21108`), replica restart under load (`44/44` `200 OK`, `2,737.36 ms` recovery), broker outage fail-closed (`4/4` `503`), Redis outage fail-closed (`10/10` `503`), network partition isolation (`GW2 5/5 503`, `GW1 5/5 200`), and continuous LB revocation ($n=5$ trials, `18.75 ms` mean convergence, `SD=1.49 ms`, 95% CI `[16.90, 20.60] ms`, `18.674 ms` median, max skew `< 5 ms` bounded by `5 ms` poll resolution, `0/5` post-convergence stale accepts, clustered Clopper-Pearson `45.07%` 1-sided).

![B3 Multi-Gateway Deployment](figures/fig10_b3_multi_gateway_deployment.png)
*Figure 10. B3 multi-gateway deployment topology on a single-host Docker bridge (`fig10_b3_multi_gateway_deployment.png`).*

### D. Exp A & Exp C Cross-Check
In **Exp A** (`exp_race_expanded.json`), `7,703/8,212` concurrent in-window calls were allowed prior to SSE convergence (`509` in-window denials = `6.20%`), and **`0/6,400`** post-sync unauthorized acceptances occurred (clustered Clopper-Pearson 95% one-sided upper bound **`0.0468%`**, two-sided `0.0576%`, $N_{\text{eff}} \le 6,400$—strictly a single-host, post-sync estimate). In **Exp C** (`32,000` requests/mode), `sse_local` achieved `2.10x` geometric mean throughput and `2.65x` RTT p50 speedup over uncached `rfc7662_introspect`, while RTT p99 (`1.43x` geo-mean) showed overlapping 95% CIs in `8/12` configurations.

---

## XII. Security Analysis

Architecture 03's security posture rests on five code-verified invariants (`A1`–`A5`) and explicit prototype boundaries:
- **`A1` (Signed Control-Plane Events):** `X-Broker-Subscriber-Key` and ES256 JWS SETs (`typ="secevent+jwt"`) with `SETReplayCache` prevent unauthorized subscription and frame forgery.
- **`A2` (Monotonic Anti-Rollback & Gap Recovery):** `_advance_last_event_id` prevents `Last-Event-ID` rollback, and `seq > head_seq + 1` triggers `/snapshot` resync (subject to the `SERIAL` multi-tree visibility caveat `L15`).
- **`A3` (Atomic Mint-vs-Revoke Serialization):** Root-row + parent-row `SELECT ... FOR UPDATE` rejects `REVOKED`/`EXPIRED` parents (`409 Conflict`), bounded to broker-registered delegations (`L13`).
- **`A4` (Cross-Replica DPoP & Downgrade Defense):** `verify_dpop_proof_async` rejects `Bearer` tokens carrying `cnf.jkt` (`401 dpop_downgrade_detected`), and `RedisDPoPReplayCache` (`SET EX NX`) blocks cross-replica `jti` replay (subject to volatile single-node Redis `70 s` restart window & `128M` OOM DoS `L16`).
- **`A5` (Fail-Closed Leases):** Stale SSE state (`> 5000 ms`, `time.time_ns()` wall-clock) and Redis unavailability trigger `HTTP 503` with zero upstream calls, propagated end-to-end by `nginx`.

---

## XIII. Discussion & Deployment Implications

1. **Trade-Offs vs. Alternative Baselines:** Architecture 03 eliminates the `RFC 7662` TTL-vs-staleness coupling in steady state for `~13–14 MiB` extra gateway RAM, accepting a `[0, 5000 ms]` silent-partition grace window and `503` availability loss thereafter. Compared to **short-lived JWTs** (`5–60 s` `exp` [12]), pushed revocations achieve `16.5–38.0 ms` convergence without forcing frequent IdP token-exchange round-trips across multi-hop chains. Compared to a **shared Redis `jti` blocklist**, local `RevocationFilterCache` avoids adding a synchronous network hop for non-DPoP traffic and isolates `sse_local` from Redis outages—though when `REQUIRE_DPOP=true` already places Redis on the hot path (`B3`), consolidating replay and revocation state in HA Redis is a viable alternative. Finally, `RFC 8935`/`8936` [9], [10] push/poll can replace custom SSE in multi-domain deployments.
2. **Comparison with `Liu et al.` [29] and `Zhu & Wang` [28]:** Like Liu et al.'s `C0–C5` outcome contract, our results separate broker commit (`200 ACK`) from gateway enforcement convergence. Where strict async quiescence of long-running tools is required, Architecture 03's admission fencing should be paired with provider-frontier quiescence protocols [28].
3. **Production Hardening:** Multi-AZ deployment requires mTLS (SPIFFE/SPIRE [30]) for internal channels, Redis Sentinel/Cluster with per-`jkt` rate limits, active `/health/ready` LB draining, commit-order `seq` / transactional outbox, `time.monotonic_ns()` staleness checks, expiration-ordered `RevocationFilterCache` fail-closed eviction, and mandatory signed JWT `delegation_id`/`ancestors` claims.

---

## XIV. Limitations & Threats to Validity

Table 11 catalogs all **16 limitations (`L1`–`L16`)**:
- **High-Severity Architectural & Empirical Boundaries:** `L1` (synthetic JWKS `cnf.jkt` in B1/B3; real Keycloak DPoP interoperability not demonstrated; B1 mixed-issuer confound), `L2` (single-host Docker topology), `L3` (unmediated external MCP servers), `L4` (admission-time only; in-flight calls not cancelled), `L5` (plaintext internal HTTP), `L13` (unmediated IdP minting & `X-Delegation-Id` fallback), `L14` (`RevocationFilterCache` `set.pop()` overflow above `100k` entries & $O(N)$ `prune_expired()`), and `L15` (`SERIAL` multi-tree `seq` visibility & commit-vs-publish split).
- **Medium/Low-Severity Boundaries:** `L6` (experimental `RFC 8417` SET/SSE adapter vs. full `RFC 8935/8936` federation), `L7` (process-local `100k` caches), `L8` (`0–5000 ms` grace window & `time.time_ns()` wall-clock sensitivity), `L9` (B2 `pause/unpause` preserved `ESTAB` sockets), `L10` (`K <= 500` uniform round-robin, cross-rep cache coupling, `concurrency=1` B1), `L11` (post-sync `0.0468%` bound & `< 5 ms` poll resolution), `L12` (superseded earlier runs & mocked `_FakePool` SQL tests), and `L16` (volatile single-node Redis `70 s`/`128M` OOM & `nginx` `503` passive-check routing).

---

## XV. Conclusion & Future Work

We presented Architecture 03, a lineage-indexed revocation broker and fail-closed MCP gateway for delegated AI agents. By combining PostgreSQL `FOR UPDATE` subtree serialization with ES256-signed `RFC 8417` SETs over authenticated SSE and shared Redis DPoP replay protection, Architecture 03 achieves sub-millisecond gateway-local overhead (`0.18–0.20 ms` p50 in E4; `+0.336 ms` for DPoP in B1), `18.674 ms` median cross-replica convergence in single-host B3, and zero post-convergence stale accepts in the tested SSE workloads (`0/9` in E4, `0/800` `tc netem` in B2, `0/6,400` post-sync in Exp A—paired with `7,703/8,212` pre-convergence in-window accepts and a `5000 ms` silent-partition grace window)—eliminating the `48.3%` throughput collapse (`1000 ms` TTL) and `547` stale accepts (`5000 ms` TTL) observed under `RFC 7662` caching at $K=500$. Future work will remediate `L13`–`L16`, integrate a live DPoP-issuing IdP, evaluate multi-AZ Kubernetes deployments with mTLS and `K >= 10,000` Zipfian workloads, and add asynchronous in-flight tool cancellation.

---

## References

[1] D. Hardt, Ed., "The OAuth 2.0 Authorization Framework," IETF RFC 6749, Oct. 2012. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6749  
[2] T. Lodderstedt, S. Dronia, and M. Scurtescu, "OAuth 2.0 Token Revocation," IETF RFC 7009, Aug. 2013. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7009  
[3] M. Jones, J. Bradley, and N. Sakimura, "JSON Web Signature (JWS)," IETF RFC 7515, May 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7515  
[4] M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," IETF RFC 7519, May 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7519  
[5] M. Jones and N. Sakimura, "JSON Web Key (JWK) Thumbprint," IETF RFC 7638, Sep. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7638  
[6] J. Richer, Ed., "OAuth 2.0 Token Introspection," IETF RFC 7662, Oct. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7662  
[7] P. Hunt, Ed., M. Jones, W. Denniss, and M. Ansari, "Security Event Token (SET)," IETF RFC 8417, Jul. 2018. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8417  
[8] M. Jones, A. Nadalin, B. Campbell, J. Bradley, and C. Mortimore, "OAuth 2.0 Token Exchange," IETF RFC 8693, Jan. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8693  
[9] A. Backman, Ed., M. Jones, Ed., M. Scurtescu, M. Ansari, and A. Nadalin, "Push-Based Security Event Token (SET) Delivery Using HTTP," IETF RFC 8935, Nov. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8935  
[10] A. Backman, Ed., M. Jones, Ed., M. Scurtescu, M. Ansari, and A. Nadalin, "Poll-Based Security Event Token (SET) Delivery Using HTTP," IETF RFC 8936, Nov. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8936  
[11] D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)," IETF RFC 9449, Sep. 2023. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9449  
[12] T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, "Best Current Practice for OAuth 2.0 Security," IETF RFC 9700 (BCP 240), Jan. 2025. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9700  
[13] A. Tulshibagwale, D. Cappalli, M. Scurtescu, A. Backman, J. Bradley, and S. Miel, "OpenID Shared Signals Framework Specification 1.0," OpenID Foundation Final Specification, Aug. 29, 2025. [Online]. Available: https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html  
[14] D. Cappalli and A. Tulshibagwale, "OpenID Continuous Access Evaluation Profile (CAEP) 1.0," OpenID Foundation Final Specification, Aug. 29, 2025. [Online]. Available: https://openid.net/specs/openid-caep-1_0-final.html  
[15] Model Context Protocol Contributors, "Model Context Protocol (MCP) Specification: Authorization," Protocol Specification (rev. 2025-11-25), Nov. 2025. [Online]. Available: https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization  
[16] S. Nandakumar and C. Jennings, "Security Events for Revocation of Agent Delegations," IETF Internet-Draft `draft-nandakumar-oauth-delegation-revocation-01`, Nov. 28, 2026 (Work in progress; expires May 23, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-nandakumar-oauth-delegation-revocation/  
[17] D. O. Watts, "Revocation Closure and Authority Epochs for Agent Delegation," IETF Internet-Draft `draft-watts-oauth-agent-revocation-closure-04`, Nov. 16, 2026 (Work in progress; expires May 20, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/  
[18] M. Reece, "Cross-Organizational Delegation for Workload and Agent Identity: Problem Statement and Requirements," IETF WIMSE WG Internet-Draft `draft-reece-wimse-cross-org-delegation-02`, Aug. 31, 2026 (Work in progress; expires Mar. 4, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-reece-wimse-cross-org-delegation/  
[19] A. Birgisson, J. G. Politz, Ú. Erlingsson, A. Taly, M. Vrable, and M. Lentczner, "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud," in *Proc. NDSS*, San Diego, CA, USA, Feb. 2014. [Online]. Available: https://www.ndss-symposium.org/ndss2014/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/  
[20] D. Fett, R. Küsters, and G. Schmitz, "A Comprehensive Formal Security Analysis of OAuth 2.0," in *Proc. ACM CCS*, Vienna, Austria, Oct. 2016, pp. 1204–1215. [Online]. Available: https://arxiv.org/abs/1601.01229  
[21] A. Tabiban, H. Zhao, Y. Jarraya, M. Pourzandi, M. Zhang, and L. Wang, "ProvTalk: Towards Interpretable Multi-level Provenance Analysis in Networking Functions Virtualization (NFV)," in *Proc. NDSS*, San Diego, CA, USA, Apr. 2022. [Online]. Available: https://www.ndss-symposium.org/wp-content/uploads/2022-103-paper.pdf  
[22] F. Yang, J. Xu, C. Xiong, Z. Li, and K. Zhang, "PROGRAPHER: An Anomaly Detection System based on Provenance Graph Embedding," in *Proc. USENIX Security*, Anaheim, CA, USA, Aug. 2023. [Online]. Available: https://www.usenix.org/conference/usenixsecurity23/presentation/yang-fan  
[23] S. Deochake, R. Murphy, and J. Gearheart, "A Multi-Cloud Framework for Zero-Trust Workload Authentication," in *Proc. CSET at ACSAC*, Oct. 2025 (arXiv:2510.16067). [Online]. Available: https://arxiv.org/abs/2510.16067  
[24] M. P. Lipcsey-Magyar, A. Á. Madarász, and A. Pekar, "Beyond JA4+: Flow Statistics vs. TLS Fingerprinting for Encrypted Malware Detection," *Infocommunications Journal*, vol. 18, no. 1, pp. 27–42, 2026, doi: 10.36244/ICJ.2026.1.4.  
[25] T. South, S. Marro, T. Hardjono, R. Mahari, C. D. Whitney, D. Greenwood, A. Chan, and A. Pentland, "Authenticated Delegation and Authorized AI Agents," *arXiv preprint arXiv:2501.09674*, Jan. 2025. [Online]. Available: https://arxiv.org/abs/2501.09674  
[26] A. Goswami, "Agentic JWT: A Secure Delegation Protocol for Autonomous AI Agents," *arXiv preprint arXiv:2509.13597*, Sep. 2025. [Online]. Available: https://arxiv.org/abs/2509.13597  
[27] A. Srinivasan and J. Paramadilok, "CUSTOS: Toward Forensic-Ready Zero Trust at the Capture–Containment Boundary," *arXiv preprint arXiv:2608.17068*, Aug. 2026. [Online]. Available: https://arxiv.org/abs/2608.17068  
[28] G. Zhu and C. Wang, "Authorization Revocation for Long-Running AI Agents: Root-Scoped Quiescence under Delegation and Asynchronous Execution," *arXiv preprint arXiv:2609.21284*, Sep. 2026. [Online]. Available: https://arxiv.org/abs/2609.21284  
[29] L. Liu, H. Yu, and D. Zhang, "Revocation Is Not Complete at Receipt: An Executable Outcome Contract for Distributed Agent-Tool Gateways," *arXiv preprint arXiv:2610.15991* (DAI '26), Oct. 2026. [Online]. Available: https://arxiv.org/abs/2610.15991  
[30] CNCF, "SPIFFE and SPIRE: Secure Production Identity Framework for Everyone," Aug. 2022. [Online]. Available: https://spiffe.io/  
[31] Microsoft, "Continuous Access Evaluation for Workload Identities in Microsoft Entra ID," Microsoft Learn, 2025. [Online]. Available: https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation-workload-identities  
[32] Eclipse Foundation / Clever Cloud, "Eclipse Biscuit: Decentralized Authorization Tokens with Attenuation and Revocation," 2024. [Online]. Available: https://www.biscuitsec.org/  
[33] Keycloak Contributors, "Keycloak Open Source Identity and Access Management (v26.2)," CNCF, 2025. [Online]. Available: https://www.keycloak.org/  
[34] CNCF / Styra, "Envoy External Authorization (`ext_authz`) and Open Policy Agent (OPA)," 2025. [Online]. Available: https://www.openpolicyagent.org/docs/latest/envoy-introduction/  
[35] C. J. Clopper and E. S. Pearson, "The use of confidence or fiducial limits illustrated in the case of the binomial," *Biometrika*, vol. 26, no. 4, pp. 404–413, 1934.  
[36] C. G. Gray and D. R. Cheriton, "Leases: An efficient fault-tolerant mechanism for distributed file cache consistency," in *Proc. ACM SOSP*, Dec. 1989, pp. 202–210.  
[37] H. Yu and A. Vahdat, "Design and evaluation of a conit-based continuous consistency model for replicated services," *ACM Trans. Comput. Syst.*, vol. 20, no. 3, pp. 239–282, Aug. 2002.  
[38] H. Berenson, P. Bernstein, J. Gray, J. Melton, E. O'Neil, and P. O'Neil, "A critique of ANSI SQL isolation levels," in *Proc. ACM SIGMOD*, May 1995, pp. 1–10.  
[39] L. Breslau, P. Cao, L. Fan, G. Phillips, and S. Shenker, "Web caching and Zipf-like distributions: evidence and implications," in *Proc. IEEE INFOCOM*, Mar. 1999, pp. 126–134.  
[40] WHATWG, "HTML Living Standard — Section 9.2 Server-sent events," 2025. [Online]. Available: https://html.spec.whatwg.org/multipage/server-sent-events.html  
[41] S. Hemminger, "Network emulation with NetEm," in *Proc. Linux Conf. Au.*, Apr. 2005.  
[42] J. Larisch, D. Choffnes, D. Levin, B. M. Maggs, A. Mislove, and C. Wilson, "CRLite: A scalable system for pushing all TLS revocations to all browsers," in *Proc. IEEE S&P*, May 2017, pp. 539–556.  
[43] R. Pang et al., "Zanzibar: Google's consistent, global authorization system," in *Proc. USENIX ATC*, Jul. 2019, pp. 33–46.
