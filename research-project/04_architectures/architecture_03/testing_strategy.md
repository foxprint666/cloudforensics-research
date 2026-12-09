# Testing Strategy, Proving Experiment & Traceability

## O. Proving Experiment Design (`OQ-03.3`)

To empirically validate (or falsify) Architecture 03's Category D contribution, the local Docker Compose testbed executes a controlled multi-branch delegation benchmark:

### 1. Topology & Workload
- **Chain:** `Keycloak 26.2+` $\rightarrow$ `Agent A` $\rightarrow$ `Agent B` $\rightarrow$ `Agent C` $\rightarrow$ `Mock MCP Server 1`
- **Parallel Sibling Branch:** `Agent A` $\rightarrow$ `Agent D` $\rightarrow$ `Mock MCP Server 2`
- **Token Configuration:** Stateless RS256/ES256 JWTs issued via RFC 8693 Standard Token Exchange with `exp = 900s` (15 min), unique `jti`, `parent_jti`, `root_jti`, and `delegation_chain`.
- **Request Rate:** `Agent C` and `Agent D` each issue continuous MCP `tools/call` requests at 20 RPS through the Inline MCP Gateway.

### 2. Baselines Compared
1. **Baseline A (No Inline Filter / Unrevoked Stateless JWT):** Upstream Keycloak `/revoke` only $\rightarrow$ `Agent C` continues succeeding for up to 15 minutes (`exp`).
2. **Baseline B (Per-Request RFC 7662 Introspection):** Gateway calls Keycloak `/introspect` synchronously on every MCP request $\rightarrow$ measures p99 latency penalty and IdP saturation.
3. **Baseline C (Ultra-Short TTL = 60s / 120s):** No revocation broker; relies purely on short `exp` $\rightarrow$ compares containment window against `< 1 s` broker pruning (`RSK-03`).
4. **Proposed (Arch 03 Lineage-Indexed Broker + SSE Local Filter):** Subtree prune of `Agent B` via `POST /api/v1/revocations/branch`.

### 3. Fault & Attack Injection Scenarios
- **Test 1 (Branch Pruning & Sibling Isolation):** Inject simulated prompt-injection compromise at `Agent B` at $t = T_{\text{rev}}$; measure time until `Agent C` receives `HTTP 401` and verify `Agent D` experiences `0%` errors.
- **Test 2 (Mint-vs-Revoke Race):** Trigger `Agent B -> Agent C` token exchange concurrently ($\pm 50\text{ ms}$) with `revoke(jti_B)` across 100 trials.
- **Test 3 (DPoP Downgrade Probe — `OQ-03.1`):** Replay `T_B` with stripped `DPoP` header and mismatched `cnf.jkt` to verify `100%` rejection and Correlator alert generation.
- **Test 4 (SSE Disconnect & Resync):** Kill SSE socket mid-stream, revoke `jti_B`, and verify snapshot resync + fail-closed `HTTP 503` behavior on high-privilege routes.

---

## P. Quantitative Metrics & Pass/Fail Thresholds

| Metric | Target / Pass Threshold | Measurement Method | Falsification Condition |
| :--- | :--- | :--- | :--- |
| **Revocation Propagation Latency** (`T_401 - T_rev`) | **$< 1,000\text{ ms}$** (p99; target $< 200\text{ ms}$ local) | Timestamp diff between `POST /revocations/branch` and first `HTTP 401` at `Agent C` | Exceeds `1,000 ms` p99 or approaches 60 s short-TTL baseline (`RSK-03`) |
| **Sibling-Branch Collateral Disruption** | **$0.0\%$** (`0` failed requests on `Agent D`) | `Agent D` HTTP error rate during/after `jti_B` revocation across 1,000+ requests | Any `401`/`403` on `Agent D` or `Human` root session |
| **Gateway Verification Latency (p99)** | **$< 2.0\text{ ms}$** overhead (and **$\ge 5\times$ faster** than Baseline B RFC 7662) | Gateway middleware timer (JWT + DPoP + local `jti` lookup) vs. RFC 7662 | Gateway p99 exceeds RFC 7662 introspection |
| **Mint-vs-Revoke Race Leakage** | **$0$** post-sync leaked tool calls | 100 concurrent exchange/revoke trials checking `delegation_chain` ancestor filter | Any `T_C` accepted after `jti_B` filter sync completes |
| **DPoP Downgrade Rejection (`OQ-03.1`)** | **$100\%$** (`HTTP 401` + Correlator `dpop_downgrade` event) | Automated conformance suite stripping `DPoP` headers / mutating `ath` | Any silent bearer-token fallback accepted |
| **Filter Memory Footprint** | **$< 50\text{ MB}$** at $10^5$ active `jti`s | Process RSS / heap profiling during synthetic load | Unbounded memory growth (TTL eviction failure) |

---

## Q. Traceability Matrix (Stage 1–3 to Stage 4)

| Stage 1–3 ID | Description | Stage 4 Architectural Mapping | Verification Test |
| :--- | :--- | :--- | :--- |
| **Problem 3.1 / 3.2** | NHI proliferation & OAuth refresh/bearer token replay | `Keycloak 26.2+` DPoP (RFC 9449) + Gateway `cnf.jkt` guard | Test 3 (DPoP Downgrade) |
| **Problem 3.3 / 3.6** | STS `AssumeRoleWithWebIdentity` & multi-hop `act` lineage gaps | Cross-Plane Correlator (DuckDB OCSF) + `LineageNodeEvent` (`act_chain`, `root_jti`) | Correlator unit/fixture suite |
| **Problem 3.4 / `OQ-03.2`** | Probabilistic UEBA failure on deterministic NHIs + ECH/CDN `JA4` limit | **Category E exclusion** of origin-only `JA4`; edge-forwarded `CF-JA4` + `JA4T` + ASN + n-gram | Correlator synthetic n-gram test |
| **`OQ-03.1`** | DPoP enforcement vs. silent bearer fallback | Inline Gateway ordered verification pipeline (`component_design.md` §D.3) | Test 3 (`100%` rejection) |
| **`OQ-03.3` (`TD-005`)** | Sub-second branch-level pruning of stateless JWTs without RFC 7662 polling | Revocation Broker (DAG + BFS Pruner + SSE Delta + SSF SET) + Gateway $O(1)$ filter | Tests 1, 2, 4 (`<1 s`, `0%` sibling) |
| **`TD-004` / `RSK-03`** | Narrow scope, separate notification vs. enforcement, compare vs. 60–120s TTL | `component_design.md` §E, `limitations.md` §L–M, Baseline C comparison | Section O Baseline C |
| **`TD-001` / `RSK-07`** | Open-source-first, single-developer reproducibility | Docker Compose local testbed (`data_flow.md` §G), 2.5 GB RAM (`limitations.md` §N) | Local `docker compose up` run |
