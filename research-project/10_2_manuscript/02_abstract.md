# Title Evaluation & Scientific Abstract (`02_abstract.md`)

**Baseline Commit:** `46496ed`  
**Target Venues:** ACM SACMAT 2027 (Cycle 2, 10-page Research Track) / EuroSec 2027 (6-page Systems Security Workshop)

---

## 1. Title Evaluation

We compare two candidate titles against venue expectations (ACM SACMAT / EuroSec), empirical scope (`E4` centerpiece + `B1`–`B3` + `Exp A`/`C`), and strict non-overclaiming rules:

| Criterion | Candidate A: *"Lineage-Indexed Subtree Revocation for Delegated AI Agents: Eliminating the Introspection-TTL-vs-Staleness Coupling at Mediated MCP Gateways"* | Candidate B: *"Sub-Second Subtree Revocation for Delegated AI Agents via Lineage-Indexed Event Streams and Fail-Closed MCP Gateways"* |
| :--- | :--- | :--- |
| **Core Thesis Clarity** | **High.** Foregrounding *"Eliminating the Introspection-TTL-vs-Staleness Coupling"* directly signals the E4 ($K \in \{1, 50, 500\}$) centerpiece finding without overclaiming elimination of CAP/bounded-staleness trade-offs. | **Moderate–High.** Highlights *"Sub-Second Subtree Revocation"* and *"Fail-Closed MCP Gateways"*, emphasizing latency and safety invariants over the E4 caching-vs-staleness trade-off. |
| **Scope Honesty & Precision** | **High.** Avoids implying full RFC 8935/8936 SSF federation, explicitly scopes to *"Mediated MCP Gateways"*, and avoids blanket security guarantees. | **High.** *"Lineage-Indexed Event Streams"* accurately describes the PostgreSQL `FOR UPDATE` + SSE architecture (`16.54–37.95 ms` in B4; `522.36 ms` p50 under `500 ms` `tc netem` delay in B2). |
| **Venue Fit (SACMAT / EuroSec)** | **Strong.** Access control reviewers immediately recognize the classic `RFC 7662` introspection-TTL-vs-staleness dilemma. | **Strong.** Systems security reviewers value *"Sub-Second"* + *"Fail-Closed"* operational properties. |

### Recommended Title

> **Lineage-Indexed Subtree Revocation for Delegated AI Agents: Eliminating the Introspection-TTL-vs-Staleness Coupling at Mediated MCP Gateways**

---

## 2. Scientific Abstract

Autonomous AI agents invoke external tools via the Model Context Protocol (MCP) using multi-hop OAuth 2.0 token exchanges (`RFC 8693`), forming delegation trees. Standard revocation (`RFC 7009`) leaves stateless JWTs valid until expiration (`exp`), while per-request introspection (`RFC 7662`) adds a network round-trip per call, and TTL caching couples hit efficiency to revocation freshness. We present **Architecture 03**, a mediated MCP gateway and PostgreSQL-backed lineage-indexed revocation broker that serializes concurrent delegation minting against subtree revocation (`SELECT ... FOR UPDATE`), pushes ES256-signed `RFC 8417` Security Event Tokens over authenticated SSE, enforces `RFC 9449` DPoP via shared Redis replay protection, and fails closed (`HTTP 503`) if staleness exceeds `5000 ms` or Redis is unreachable. In our multi-token evaluation (**E4**, $N=18,000$, $K \in \{1, 50, 500\}$), `rfc7662_cached_1000ms` throughput drops `48.3%` (`197.59` to `102.08 RPS`) as hit ratios collapse from `97.00%` to `3.33%`, while a `5000 ms` TTL yields `547` stale accepts (`4.8 s` visibility delay). Conversely, `sse_local` sustains `191.01 RPS` at $K=500$ (`16.54–37.95 ms` visibility delay) with zero post-convergence stale accepts in the tested SSE workloads (`0/9` in E4; `0/800` `tc netem` in B2; `0/6,400` post-sync in Exp A, alongside `7,703/8,212` pre-convergence accepts and a `5000 ms` partition grace window) for `~13–14 MiB` extra gateway RAM. Key boundaries apply: `B1`/`B3` DPoP used synthetic JWKS `cnf.jkt` tokens (real Keycloak 26.2 DPoP issuance is not demonstrated); `B3` used a single-host Docker deployment; and revocation is admission-time only without cancelling in-flight calls or protecting unmediated servers.
