# Stage 8 Research Paper Outline (Section 8)

**Initiative:** Next-Generation Cloud Forensics Architectures — Architecture 03 (`OQ-03.3`)  
**Evidence Basis:** Stage 8 validation deliverables ([`01`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/01_evidence_inventory.md)–[`07`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/07_novelty_and_contribution_assessment.md), [`09`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/09_reproducibility_checklist.md)).

---

## 1. Evaluation of 5 Candidate Paper Directions

| Option | Paper Direction | Fit with Actual Evidence | Verdict |
| :---: | :--- | :--- | :---: |
| **1** | **Systems & Security Architecture + Empirical Evaluation:** *Bounded-Staleness Selective Subtree Revocation for Multi-Hop Agentic MCP Gateways* | **Strongest fit.** Directly leverages all 4 validated contributions: `FOR UPDATE` race elimination (`6,400` trials), fail-closed `503` bounded staleness (`4/4` scenarios), `64,000`-req RFC 7662 vs. SSE characterization, and honest threat-model/standards scoping. | **SELECTED** |
| **2** | **Pure Measurement / Benchmark Paper:** *RFC 7662 Introspection vs. SSE Caching* | **Too narrow.** A 12-cell single-host Docker benchmark comparing local memory lookup vs. HTTP+DB introspection confirms an expected caching speedup; without the subtree revocation and fail-closed security semantics, it reads as a routine microbenchmark. | Rejected |
| **3** | **Database / Formal Concurrency Paper:** *Linearizable Delegation Trees* | **Unsupported.** `FOR UPDATE` root-row locking is standard RDBMS concurrency control, and we have no formal TLA+/Coq proof or distributed multi-shard transaction protocol. | Rejected |
| **4** | **Standards / Protocol Specification Paper:** *CAEP/SSF + DPoP for AI Agents* | **Contradicted by evidence.** Architecture 03 is *not* wire-compliant with RFC 8417, RFC 8935/8936, OpenID SSF 1.0, or RFC 9449 DPoP (`05_standards_compliance.md`). | Rejected |
| **5** | **Production Cloud Security / Zero-Trust Deployment Paper:** *Hardening Multi-Cloud MCP Fleets* | **Premature.** Single-host WSL2 Docker bridge, static shared secrets (`X-Gateway-Secret`), plaintext internal HTTP, and no multi-gateway or `tc netem` WAN evaluation. | Rejected |

**Selected Direction:** **Option 1 — Systems & Security Architecture + Empirical Evaluation** (target venues: *ACM CODASPY*, *ACSAC*, *IEEE EuroS&P Workshops*, or *USENIX CSET / HotCloud* after closing Stage 8.1/B gaps).

---

## 2. Three Candidate Titles

1. **Bounded-Staleness Selective Subtree Revocation for Multi-Hop Agentic MCP Gateways** *(Primary — precise, scoped, highlights both consistency model and domain)*
2. **Pruning Compromised Agent Chains: Serializing Mint-vs-Revoke Races and Mitigating Introspection Bottlenecks in MCP Authorization** *(Problem-focused — emphasizes the two core empirical findings)*
3. **Fail-Closed Push Revocation vs. RFC 7662 Introspection for Delegated AI Agents: Architecture and Empirical Trade-Offs** *(Trade-off-focused — foregrounds the consistency-vs-latency evaluation)*

---

## 3. Concise Abstract Draft

> Autonomous AI agents increasingly delegate authority across multi-hop chains using OAuth 2.0 Token Exchange (RFC 8693) to invoke Model Context Protocol (MCP) tools. When an intermediate agent is compromised, flat token revocation (RFC 7009) cannot selectively prune the compromised subtree without disrupting unaffected sibling branches, while synchronous per-request introspection (RFC 7662) imposes severe database and tail-latency bottlenecks. Conversely, asynchronous event push (e.g., OpenID CAEP/SSF) introduces mint-vs-revoke race conditions and unbounded staleness during network partitions.
>
> We present **Architecture 03**, a mediated MCP gateway and lineage-indexed revocation broker that resolves these tensions. First, the broker serializes concurrent delegation minting and branch revocation via PostgreSQL `FOR UPDATE` root-row locking, preventing the observed `9/100` pre-fix race condition across `6,400` single-host concurrency trials (`0` post-sync leaks; 95% Clopper-Pearson upper bound `0.0468%`) while preserving `100%` of sibling branches in the tested 4-agent topology. Second, an inline gateway (`mcp-gateway`) maintains an `O(1)` in-memory revocation cache synchronized via monotonic sequence-ordered Server-Sent Events (SSE) and `O(R)` snapshot resync, failing closed with `HTTP 503` (`0` upstream resource hits) once broker staleness exceeds the `0–5000 ms` grace window. Third, across `64,000` measured requests (`12` configurations × `5` repetitions), push-based enforcement achieves `1.48x–2.93x` higher throughput (`2.10x` geometric mean), `1.41x–5.51x` lower median end-to-end RTT, and `0.85x–2.86x` end-to-end p99 RTT (`9.09x–821.30x` lower gateway-local p99 overhead; end-to-end p99 CIs overlap at `n=5`) than RFC 7662 introspection. We explicitly bound these single-host lab findings and detail remaining gaps—runtime RFC 9449 DPoP, JWS-signed SETs, and mTLS mediation—required for multi-host production deployment.

---

## 4. Problem Statement, Research Questions, & Hypotheses

### Problem Statement
Multi-hop AI agent workflows rely on chained OAuth 2.0 delegations (`agent-a -> agent-b -> agent-c`, `agent-a -> agent-d`) to access MCP tool servers. Existing authorization mechanisms force an undesirable trilemma: (1) **coarse-grained or uncoordinated revocation** (RFC 7009, Macaroons) cannot prune a single compromised branch without invalidating siblings or risking concurrent mint-vs-revoke races; (2) **synchronous per-request introspection** (RFC 7662, Zanzibar `Check`) achieves strong consistency at the cost of network/DB round-trips on every tool call; and (3) **asynchronous event streams** (CAEP/SSF) lack receiver-side fail-closed staleness bounds when the revocation broker disconnects.

### Research Questions (RQs)
- **RQ1 (Concurrency & Correctness):** Can root-row `FOR UPDATE` serialization in a lineage-indexed broker eliminate mint-vs-revoke race conditions across concurrent multi-hop delegations while preserving unaffected sibling branches?
- **RQ2 (Fail-Closed Bounded Staleness):** Does a lease-inspired staleness bound (`MAX_STALENESS_MS = 5000 ms`) with monotonic `seq` gap detection enforce fail-closed `HTTP 503` (`0` unauthorized resource invocations) once staleness exceeds the `0–5000 ms` grace window during broker disconnects and cold restarts?
- **RQ3 (Performance & Consistency Trade-Off):** How does push-based local revocation caching (`sse_local`) compare against synchronous RFC 7662 introspection (`rfc7662_introspect`) across both gateway-local overhead and end-to-end client RTT under varying concurrency?
- **RQ4 (Standards & Threat-Model Boundaries):** What residual attack surfaces and protocol-compliance gaps remain when deploying an SSE-based revocation adapter without runtime DPoP, JWS-signed SETs, or mTLS?

### Hypotheses
- **H1:** Serializing `create_delegation` and `revoke_branch` on `root_delegation_id` (`FOR UPDATE`) reduces post-sync unauthorized token acceptance to `0` across high-concurrency trials (`c <= 25`) with `0` sibling rejections.
- **H2:** Enforcing `cache.is_stale(5000 ms)` before request forwarding ensures `HTTP 503` with `0` upstream `mock-mcp-server` hits during broker partitions, and converges to `401`/`200` upon reconnect.
- **H3:** Eliminating per-request `/introspect` + PostgreSQL queries yields >`2x` median throughput improvement and orders-of-magnitude lower gateway-local p99 overhead, though end-to-end client RTT gains will be bounded by downstream ASGI/CPU saturation.

---

## 5. Main Contributions

1. **Transactional Subtree Revocation Model:** Lineage-indexed delegation graph with root-row `FOR UPDATE` serialization, resolving mint-vs-revoke races (`9/100 -> 0/6,400`) while selectively pruning compromised subtrees and sparing siblings.
2. **Fail-Closed Bounded-Staleness Gateway:** Lease-inspired `5000 ms` staleness enforcement (`HTTP 503`) with `head_seq`-aware heartbeats and `O(R)` snapshot recovery (`5.152 ms` reconnect).
3. **Multi-Layer Empirical Evaluation vs. RFC 7662:** `64,000`-request, warmup-excluded benchmark decomposing gateway-local overhead (`9.09x–821.30x` p99) from end-to-end client RTT (`0.85x–2.86x` p99) and throughput (`1.48x–2.93x`), explaining tail-latency anomalies via downstream saturation.
4. **Honest Security & Standards Gap Analysis:** Explicit classification of 12 security areas, 10 threat scenarios, and 6 remaining gaps (runtime DPoP, JWS-signed SETs, mTLS/SPIFFE, unmediated external MCP servers).

---

## 6. Methodology & Experimental Setup

- **Testbed:** Single Windows 11 host (`Windows-11-10.0.26300-SP0`), Docker Compose (`arch03_isolated_net`), `~1.15 GiB` active RAM (`keycloak` 26.2, `postgres` 16, `revocation-broker`, `mcp-gateway`, `mock-mcp-server`, `agent-simulator`).
- **Exp A (Race Matrix):** `N ∈ {100, 500, 1000}` × `c ∈ {1, 5, 10, 25}` = `6,400` trials across 7 scenarios (`seed=42`, jitter `U(-50, 50) ms`).
- **Exp B (Fail-Closed & Auth):** `4` deterministic `503` disconnect/recovery scenarios (`docker pause > 5000 ms`), `9` broker admin auth checks, `7` gateway bypass checks.
- **Exp C (RFC 7662 vs. SSE):** `12` configs (`N ∈ {100, 500, 1000}`, `c ∈ {1, 5, 10, 25}`) × `5` reps, `20` warmup requests excluded/rep, randomized config order (`seed=42`), `32,000` measured requests/mode, `perf_counter_ns()`, two-sided 95% Student-$t$ CIs ($df=4$).
- **Exp D (Resilience):** `AsyncFaultProxy` (`N=30`/condition) across `50/100/250/500 ms` latency and `1%/5%` drop, plus SSE drop, duplicate/OOO, and service restart checks.

---

## 7. Results Summary, Limitations, & Future Work

- **Results Summary:** `0/6,400` post-sync leaks (`0.0468%` 95% Clopper-Pearson upper bound; `509/8,212` in-window denials); `4/4` fail-closed `503` (`0` upstream hits); `1.48x–2.93x` throughput speedup, `1.41x–5.51x` p50 RTT speedup, `0.85x–2.86x` p99 RTT speedup, `9.09x–821.30x` gateway-local p99 speedup (`0.0` errors); `0.0%` fault-proxy errors (RTT slope `2.0386x + 23.0 ms`; `5.152 ms` SSE recovery).
- **Limitations & Future Work:** Single-host Docker bridge, `AsyncFaultProxy` vs. kernel `tc netem`, unimplemented runtime RFC 9449 DPoP, unsigned JSON-over-SSE (non-compliant with RFC 8417/SSF), static `X-Gateway-Secret`, and single-gateway topology (detailed in [`10_limitations_and_future_work.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/10_limitations_and_future_work.md)).

---

## 8. Figure & Table Plan

### Generated Quantitative Figures (`research-project/08_research_validation/figures/`)
1. **Figure 1 (`fig1_rtt_comparison.png`):** End-to-End Client RTT (p50 & p99) across all 12 `(N, c)` configurations for `sse_local` vs. `rfc7662_introspect` (supports RQ3).
2. **Figure 2 (`fig2_throughput_comparison.png`):** Sustained Throughput (req/s with 95% Student-$t$ CIs) across all 12 configurations (supports RQ3, shows peak at `c=5` and downstream saturation at `c=25`).
3. **Figure 3 (`fig3_config_variation_ci.png`):** Speedup Divergence (Gateway-Local p99 vs. Client RTT p99 vs. Throughput) and Coefficient of Variation across configurations (explains why `352x` is misleading and documents the `0.85x` `N=100, c=10` anomaly).
4. **Figure 4 (`fig4_network_resilience.png`):** `AsyncFaultProxy` Latency Scaling (`2.0386x + 23.0 ms` OLS fit) and Packet-Loss RTT distributions (supports RQ2/Resilience).
5. **Figure 5 (`fig5_race_trial_matrix.png`):** Experiment A 12-Cell Race Matrix showing `0` post-sync leaks, `509` active in-window denials, and trial latency scaling across `c=1..25` (supports RQ1).

### Planned Architectural Mermaid Diagrams
- **Diagram 1 (System & Trust-Boundary Architecture):** 5-plane topology (`Agent Plane -> Keycloak -> revocation-broker + Postgres -> mcp-gateway (503) -> mock-mcp-server`, plus unmediated external MCP boundary), adapted from [`04_security_and_threat_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/04_security_and_threat_model.md).
- **Diagram 2 (Mint-vs-Revoke Serialization & Fail-Closed State Machine):** Sequence/state diagram illustrating `FOR UPDATE` root locking, `seq` propagation (`t0..t4`), and `MAX_STALENESS_MS=5000` transition to `HTTP 503` and snapshot resync:

```mermaid
stateDiagram-v2
    [*] --> ColdStart: Gateway Boot (initialized=false)
    ColdStart --> FailClosed503: Requests arrive before snapshot
    ColdStart --> LiveCached: GET /events/snapshot (head_seq=S)
    LiveCached --> LiveCached: SSE delta seq=S+1 or HEARTBEAT (age <= 5000ms)
    LiveCached --> SnapshotResync: Gap detected (seq > S+1)
    SnapshotResync --> LiveCached: Snapshot applied
    LiveCached --> FailClosed503: Broker lost / age > 5000ms (0 upstream hits)
    FailClosed503 --> SnapshotResync: SSE reconnects -> resync snapshot
```

### Planned Tables
- **Table 1:** Comparative Prior-Art Matrix (RFC 7009/7662/8417/8693/9449, SSF/CAEP, `draft-nandakumar`, `draft-liu`, Macaroons, Biscuit, Zanzibar, SPIFFE, Leases vs. Architecture 03 — from `06`).
- **Table 2:** Experiment A 12-Cell Race Matrix & Clopper-Pearson 95% Upper Bounds (from `02`).
- **Table 3:** Experiment C 12-Config Performance Comparison (`sse_local` vs. `rfc7662_introspect` — from `03`).
- **Table 4:** Security Posture & Standards Compliance Summary (from `04` and `05`).
