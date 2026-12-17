# Stage 10.2 Phase 2: Publication Figure Inventory

**Author:** `s102-figures`  
**Generation Script:** [`generate_figures.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/scripts/generate_figures.py)  
**Verified Statistics Source:** [`verified_statistics.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/scripts/verified_statistics.json) (audited against `research-project/10_1_remediation/07_raw_results/` in [`08_statistical_review.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/08_statistical_review.md))  
**Output Format:** 300 DPI PNG, Okabe-Ito colorblind-safe palette, zero overlapping labels (visually inspected).

---

## Inventory Summary

| Fig # | File Path | Dimensions (px) | Size (bytes) | Source Dataset / Script | Sample Sizes & Units |
| :---: | :--- | :---: | :---: | :--- | :--- |
| **1** | [`fig01_system_architecture.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig01_system_architecture.png) | 2629 × 1550 | 331,015 | System design (`generate_figures.py`) | Architectural schematic (N/A) |
| **2** | [`fig02_delegation_tree.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig02_delegation_tree.png) | 2280 × 1319 | 246,034 | Delegation model (`generate_figures.py`) | 4-agent delegation tree (N/A) |
| **3** | [`fig03_revocation_sequence.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig03_revocation_sequence.png) | 2675 × 1458 | 222,772 | Protocol design (`generate_figures.py`); B1/B3/B4 timing (`ms`) | Sequence schematic; ~9–38 ms convergence |
| **4** | [`fig04_sse_failclosed_state_machine.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig04_sse_failclosed_state_machine.png) | 2443 × 1365 | 283,037 | Gateway state machine (`generate_figures.py`); `MAX_STALENESS_MS = 5000 ms` | 4-state FSM; `ms`, HTTP status codes |
| **5** | [`fig05_e4_throughput_vs_k.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig05_e4_throughput_vs_k.png) | 2252 × 1364 | 236,036 | `b4_multi_token_raw.json` via `verified_statistics.json` | $n = 3$ reps/cell ($df = 2$), $N = 1,500$ req/cell ($18,000$ total); **RPS** |
| **6** | [`fig06_e4_cache_hit_ratio_vs_k.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig06_e4_cache_hit_ratio_vs_k.png) | 2097 × 1318 | 152,484 | `b4_multi_token_raw.json` via `verified_statistics.json` | $N = 1,500$ req/cell; **%** (`cache_hits / 1,500`) |
| **7** | [`fig07_e4_stale_accepts.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig07_e4_stale_accepts.png) | 2220 × 1341 | 128,197 | `b4_multi_token_raw.json` via `verified_statistics.json` | $n = 3$ revocation trials/cell ($36$ total); **count** (stale accepts) |
| **8** | [`fig08_revocation_visibility.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig08_revocation_visibility.png) | 2542 × 1387 | 172,589 | `b4_multi_token_raw.json` via `verified_statistics.json` | $n = 3$ revocation trials/cell ($36$ total); **ms** (log scale) |
| **9** | [`fig09_b1_crypto_overhead.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig09_b1_crypto_overhead.png) | 2924 × 1602 | 239,440 | `b1_live_crypto_raw.json` via `verified_statistics.json` | $N = 1,000$ req/mode ($4,000$ total), $n = 5$ reps ($df = 4$); **ms** & **RPS** |
| **10** | [`fig10_b3_multi_gateway_deployment.png`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/figures/fig10_b3_multi_gateway_deployment.png) | 2583 × 1504 | 310,600 | B3 Docker Compose topology (`arch03.b3.compose.yaml`, `generate_figures.py`) | Single-host Docker bridge schematic (N/A) |

---

## Detailed Figure Specifications & Publication Captions

### Figure 1: System Architecture (`fig01_system_architecture.png`)
- **File:** `research-project/10_2_manuscript/figures/fig01_system_architecture.png`
- **Source:** System architecture (`architecture_03`), rendered by `generate_figures.py`
- **Publication Caption:**
  > **Figure 1. System architecture separating the synchronous data plane from the asynchronous revocation control plane.** Agents obtain RS256 delegated tokens from Keycloak 26.2 (RFC 8693 token exchange) and invoke the Mock MCP Resource through the MCP Gateway with optional ES256 DPoP proofs (`ath`, `jti`) checked atomically against a shared Redis 7 `DPoPReplayCache` (`SET dpop:jti:<hash> 1 EX <ttl> NX`). Administrative or agent-initiated revocations (`POST /revoke`) are persisted by the Revocation Broker in PostgreSQL 16 with a monotonic sequence number (`seq`) and pushed asynchronously via Server-Sent Events (SSE) as ES256-signed Security Event Tokens (SETs) to all connected gateways.

### Figure 2: Delegation Tree & Selective Subtree Revocation (`fig02_delegation_tree.png`)
- **File:** `research-project/10_2_manuscript/figures/fig02_delegation_tree.png`
- **Source:** Delegation semantics (`architecture_03`), rendered by `generate_figures.py`
- **Publication Caption:**
  > **Figure 2. Four-agent delegation tree and selective subtree revocation semantics.** A Human Principal (`sub: alice`) issues a root token to `Agent A`, which delegates via RFC 8693 token exchange to `Agent B` (and subsequently `Agent C`) and independently to sibling `Agent D`. Revoking `Agent B` (`POST /revoke`) invalidates the `{Agent B, Agent C}` subtree (`401 token_revoked`) via `delegation_chain` matching while preserving `Agent A` and sibling `Agent D` (`200 OK`, zero sibling disruptions observed across Experiments B2, B3, and B4).

### Figure 3: Revocation Sequence Diagram (`fig03_revocation_sequence.png`)
- **File:** `research-project/10_2_manuscript/figures/fig03_revocation_sequence.png`
- **Source:** Protocol sequence (`architecture_03`), rendered by `generate_figures.py`
- **Publication Caption:**
  > **Figure 3. Revocation sequence contrasting synchronous broker acknowledgment with asynchronous gateway convergence.** Upon receiving `POST /revoke`, the Revocation Broker commits the revocation and monotonic `seq` to PostgreSQL 16, signs an ES256 SET, enqueues the SSE broadcast, and immediately returns `HTTP 200 ACK` to the caller. Gateway enforcement converges asynchronously once the SSE frame is delivered and verified (~9–38 ms under local/multi-gateway conditions), after which subsequent calls from `Agent C` are rejected with `401 token_revoked`.

### Figure 4: Event Synchronization & Fail-Closed State Machine (`fig04_sse_failclosed_state_machine.png`)
- **File:** `research-project/10_2_manuscript/figures/fig04_sse_failclosed_state_machine.png`
- **Source:** Gateway fail-closed state machine (`architecture_03/gateway`), rendered by `generate_figures.py`
- **Publication Caption:**
  > **Figure 4. Gateway SSE synchronization and fail-closed state machine.** In `SYNCED`, the gateway serves requests locally while `head_seq == broker_seq`, state age $\le \text{MAX\_STALENESS\_MS}$ (`5000 ms`), and Redis is reachable. Sequence gaps (`seq > head_seq + 1`) or SSE disconnects trigger `GAP_RESYNC` using `Last-Event-ID` replay. Exceeding the staleness threshold (`STALE_FAIL_CLOSED_503`) or encountering a Redis error when `REQUIRE_DPOP=true` (`REDIS_OUTAGE_503`) forces `HTTP 503` fail-closed responses with zero upstream resource invocations until health is restored.

### Figure 5: E4 Throughput vs. Token Cardinality (`fig05_e4_throughput_vs_k.png`)
- **File:** `research-project/10_2_manuscript/figures/fig05_e4_throughput_vs_k.png`
- **Source:** `b4_multi_token_raw.json` via `verified_statistics.json` (`generate_figures.py`)
- **Sample Sizes & Units:** $n = 3$ independent repetitions per cell ($df = 2$, $t_{0.975,2} = 4.3027$), $N = 1,500$ requests per cell ($18,000$ total); throughput in **requests per second (RPS)**.
- **Publication Caption:**
  > **Figure 5. E4 throughput as a function of active token cardinality ($K \in \{1, 50, 500\}$).** Points and error bars show repetition-level means and exact two-sided 95% Student-$t$ confidence intervals ($n = 3$, $df = 2$). `sse_local` scales from $218.7\text{ RPS}$ ($K=1$) to $191.0\text{ RPS}$ ($K=500$, $-12.7\%$), whereas `rfc7662_cached_1000ms` degrades monotonically ($197.6 \rightarrow 102.1\text{ RPS}$, $-48.3\%$) to uncached `rfc7662_introspect` ($101.2\text{ RPS}$). At $K = 500$, `rfc7662_cached_5000ms` exhibits high repetition-to-repetition variance ($105.5, 178.8, 111.8\text{ RPS}$; $\text{SD} = 40.6\text{ RPS}$, $95\%$ CI $[31.0, 233.0]\text{ RPS}$) near the cache-revisit boundary.

### Figure 6: E4 Cache Hit Ratio vs. Token Cardinality (`fig06_e4_cache_hit_ratio_vs_k.png`)
- **File:** `research-project/10_2_manuscript/figures/fig06_e4_cache_hit_ratio_vs_k.png`
- **Source:** `b4_multi_token_raw.json` via `verified_statistics.json` (`generate_figures.py`)
- **Sample Sizes & Units:** $N = 1,500$ measured requests per cell; cache hit ratio in **percent (%)**.
- **Publication Caption:**
  > **Figure 6. E4 introspection cache hit ratio across token cardinalities ($K \in \{1, 50, 500\}$).** Under round-robin access across $K$ active tokens at aggregate rate $\text{RPS}$, a cache hit requires the per-token revisit interval $\tau = K / \text{RPS}$ to remain below the cache $\text{TTL}$. At $K = 500$, `rfc7662_cached_1000ms` ($\tau \approx 4.9\text{ s} > 1.0\text{ s}$) collapses to a $3.3\%$ hit ratio ($50 / 1,450$), while `rfc7662_cached_5000ms` ($\tau \approx 3.8\text{ s}$) drops to $36.7\%$ ($550 / 950$). Uncached `rfc7662_introspect` has a $0.0\%$ hit ratio by design.

### Figure 7: E4 Stale Token Acceptances After Revocation (`fig07_e4_stale_accepts.png`)
- **File:** `research-project/10_2_manuscript/figures/fig07_e4_stale_accepts.png`
- **Source:** `b4_multi_token_raw.json` via `verified_statistics.json` (`generate_figures.py`)
- **Sample Sizes & Units:** $n = 3$ revocation-under-load trials per cell ($36$ trials total); total stale acceptances (**count**).
- **Publication Caption:**
  > **Figure 7. E4 total stale token acceptances following revocation across modes and token cardinalities ($n = 3$ trials per cell).** Both `sse_local` and uncached `rfc7662_introspect` recorded $0$ stale acceptances across all $9$ trials each ($0/3$ stale trials per cell). In contrast, `rfc7662_cached_1000ms` and `rfc7662_cached_5000ms` exhibited $100\%$ trial-level staleness ($3/3$ trials in every cell), yielding $24, 23, 32$ stale accepts ($79$ total) at $\text{TTL} = 1000\text{ ms}$ and $173, 188, 186$ stale accepts ($547$ total) at $\text{TTL} = 5000\text{ ms}$.

### Figure 8: E4 Revocation Visibility Delay (`fig08_revocation_visibility.png`)
- **File:** `research-project/10_2_manuscript/figures/fig08_revocation_visibility.png`
- **Source:** `b4_multi_token_raw.json` via `verified_statistics.json` (`generate_figures.py`)
- **Sample Sizes & Units:** $n = 3$ revocation-under-load trials per cell ($36$ trials total); visibility delay in **milliseconds (ms, log scale)**.
- **Publication Caption:**
  > **Figure 8. E4 revocation visibility delay across modes and token cardinalities ($n = 3$ trials per cell, log scale).** Markers indicate mean visibility delay and error bars span the observed `[min, max]` range across trials. `sse_local` achieves $16.5\text{ ms}$ ($K=1$), $33.4\text{ ms}$ ($K=50$), and $37.9\text{ ms}$ ($K=500$), outperforming uncached `rfc7662_introspect` ($54.9\text{–}58.7\text{ ms}$) and avoiding the $\text{TTL}$-bound stale windows of `rfc7662_cached_1000ms` ($784.4\text{–}873.1\text{ ms}$) and `rfc7662_cached_5000ms` ($4,806.2\text{–}4,837.7\text{ ms}$).

### Figure 9: B1 Live-Stack Cryptographic Overhead (`fig09_b1_crypto_overhead.png`)
- **File:** `research-project/10_2_manuscript/figures/fig09_b1_crypto_overhead.png`
- **Source:** `b1_live_crypto_raw.json` via `verified_statistics.json` (`generate_figures.py`)
- **Sample Sizes & Units:** Panel A: $N = 1,000$ pooled requests per mode ($4,000$ total), gateway-local overhead in **ms**; Panel B: $n = 5$ repetitions per mode ($df = 4$, $t_{0.975,4} = 2.7764$), throughput in **RPS**.
- **Publication Caption:**
  > **Figure 9. B1 live-stack cryptographic overhead across enforcement modes.** **Panel A** reports pooled gateway-local processing latency (`p50`, `p95`, `p99` in ms; $N = 1,000$ requests/mode): enabling `REQUIRE_SIGNED_SET=true` adds negligible hot-path overhead ($0.22 \rightarrow 0.23\text{ ms}$ p50) because SET verification is asynchronous, whereas `REQUIRE_DPOP=true` adds $+0.34\text{ ms}$ at p50 ($0.22 \rightarrow 0.56\text{ ms}$) for ES256 proof, `cnf.jkt`, and `ath` checks. **Panel B** shows repetition-level throughput (mean $\pm 95\%$ Student-$t$ CI, $n = 5$, $df = 4$). DPoP modes used an in-network synthetic JWKS `cnf.jkt` issuer because live Keycloak 26.2 omitted `cnf.jkt`; all gateway and broker cryptographic checks executed live inside Docker.

### Figure 10: B3 Multi-Gateway Deployment Topology (`fig10_b3_multi_gateway_deployment.png`)
- **File:** `research-project/10_2_manuscript/figures/fig10_b3_multi_gateway_deployment.png`
- **Source:** B3 Docker Compose topology (`infrastructure/compose/arch03.b3.compose.yaml`, `nginx.b3.conf`), rendered by `generate_figures.py`
- **Publication Caption:**
  > **Figure 10. B3 multi-gateway deployment topology on a single-host Docker bridge (`arch03_b3_edge` and `arch03_isolated_net`).** `nginx-lb` (`:8088`) distributes incoming DPoP-bound requests round-robin across two gateway replicas (`mcp-gateway :8002` and `mcp-gateway-2 :8004`) with `proxy_next_upstream` configured to exclude `http_503` so fail-closed responses propagate directly to clients. Both replicas share `redis:7.0-alpine` (`:6379`) for atomic `DPoPReplayCache` enforcement, receive ES256-signed SSE revocations from `revocation-broker`, and forward authorized calls to `mock-mcp-server`.
