# Stage 10.1 Experiment B4: Multi-Token E4 Comparison (`K in {1, 50, 500}`)

**Status:** `PASS`  
**Runner Script:** [`architecture_03/experiments/workloads/b4_multi_token_benchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/b4_multi_token_benchmark.py)  
**Raw Results:** [`research-project/10_1_remediation/07_raw_results/b4_multi_token_raw.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b4_multi_token_raw.json)  
**Summary Artifacts:** [`b4_multi_token_summary.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b4_multi_token_summary.json), [`b4_multi_token_summary.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b4_multi_token_summary.csv)

---

## 1. Motivation & Scope (Addressing Stage 9 E4 Gap A6.3)

Stage 9 Experiment E4 evaluated `rfc7662_cached` (`IntrospectTTLCache`) using a **single active token (`K = 1`, `tree.agent_d`)**, yielding an upper-bound cache hit ratio (`97.23%–99.45%`) that did not characterize multi-token cache churn or per-token TTL expiry under realistic agent populations.

Experiment B4 re-evaluates the live `arch03-lab` Docker Compose stack across **token cardinalities `K in {1, 50, 500}`** distinct active tokens/delegations for four enforcement configurations:
1. `sse_local` (`ENFORCEMENT_MODE=sse_local`, `MAX_STALENESS_MS=5000`, `SSE_HEARTBEAT_SEC=2`)
2. `rfc7662_introspect` (`ENFORCEMENT_MODE=rfc7662_introspect`, `INTROSPECT_CACHE_TTL_MS=0`)
3. `rfc7662_cached_1000ms` (`ENFORCEMENT_MODE=rfc7662_cached`, `INTROSPECT_CACHE_TTL_MS=1000`)
4. `rfc7662_cached_5000ms` (`ENFORCEMENT_MODE=rfc7662_cached`, `INTROSPECT_CACHE_TTL_MS=5000`)

---

## 2. Methodology

- **Environment & Execution:** Executed on the live `arch03-lab` Linux/Docker stack (`infrastructure/compose/arch03.compose.yaml`) with `mcp-gateway` recreated per mode (`docker compose up -d --wait mcp-gateway`) to ensure a clean `IntrospectTTLCache` and fresh process state. The workload client ran inside `arch03-agent-simulator` (`http://keycloak:8080`, `http://mcp-gateway:8002`, `http://revocation-broker:8001`) so JWT `iss` matched Keycloak's `/token/introspect` `Host` check.
- **Multi-Token Pool (`K in {1, 50, 500}`):** For each `(mode, K)` cell, `K` distinct active leaf tokens (`agent-d-*`) with unique `jti` and `delegation_id` values were minted via Keycloak RFC 8693 token exchange and registered in `revocation-broker`.
- **Steady-State Workload:** After a small fixed warmup (`min(50, max(10, K))` calls), `3` repetitions of `N = 500` requests (`1,500` requests per `(mode, K)` cell, `18,000` requests total) were issued round-robin across the `K` tokens at `concurrency = 10`. Client RTT and repetition duration were timed with `time.perf_counter_ns()`; gateway-local overhead (`gateway_overhead_ns`) was recorded by `mcp-gateway` using `time.perf_counter_ns()`.
- **Revocation-Under-Load Trials:** For each `(mode, K)` cell, `3` trials (`36` trials total) built a fresh delegation branch (`rev_tree.agent_b -> rev_tree.agent_c`), primed `agent_c`, ran `8` concurrent background workers hitting the `K` sibling tokens, and revoked `rev_tree.agent_b` while polling `rev_tree.agent_c` every `20 ms` (up to `10 s`) to measure **revocation visibility delay** (`t_first_deny - t_revoke_start`) and **stale-accept counts** (`200` responses for `agent_c` after revoke).
- **Resource Telemetry:** `docker stats --no-stream --format "{{json .}}" arch03-mcp-gateway` was sampled every `2.0 s` during each `(mode, K)` run.

---

## 3. Results

### 3.1 Throughput, Error Rate, & Latency Across `(mode, K)` (`1,500` reqs/cell)

| Mode | `K` | Err Rate | RPS Mean (SD) | RTT Mean / SD (ms) | RTT p50 / p95 / p99 (ms) | GW Mean / SD (ms) | GW p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`sse_local`** | 1 | 0.0 | **218.73** (1.46) | 45.25 / 37.18 | 26.03 / 101.97 / 169.60 | 0.50 / 3.95 | **0.18** / **0.30** / **0.53** |
| **`sse_local`** | 50 | 0.0 | **216.50** (23.44) | 46.28 / 38.67 | 27.02 / 103.97 / 183.42 | 0.49 / 4.00 | **0.18** / **0.33** / **0.59** |
| **`sse_local`** | 500 | 0.0 | **191.01** (6.32) | 52.04 / 41.26 | 37.85 / 110.39 / 190.33 | 0.39 / 2.84 | **0.20** / **0.39** / **0.63** |
| **`rfc7662_introspect`** | 1 | 0.0 | 94.11 (7.68) | 106.16 / 37.58 | 97.98 / 186.35 / 206.23 | 64.69 / 34.23 | 74.54 / 108.76 / 169.88 |
| **`rfc7662_introspect`** | 50 | 0.0 | 99.98 (4.96) | 99.85 / 34.55 | 96.56 / 170.10 / 208.17 | 61.50 / 33.40 | 72.85 / 100.72 / 175.35 |
| **`rfc7662_introspect`** | 500 | 0.0 | 101.22 (2.18) | 98.55 / 32.05 | 96.60 / 167.59 / 197.11 | 60.11 / 31.70 | 72.95 / 99.01 / 153.37 |
| **`rfc7662_cached_1000ms`** | 1 | 0.0 | 197.59 (3.10) | 50.43 / 41.59 | 30.88 / 113.23 / 194.39 | 2.56 / 14.54 | 0.18 / 0.32 / 82.86 |
| **`rfc7662_cached_1000ms`** | 50 | 0.0 | 151.16 (8.14) | 65.97 / 45.28 | 70.49 / 157.69 / 201.04 | 15.97 / 31.42 | 0.22 / 86.65 / 109.99 |
| **`rfc7662_cached_1000ms`** | 500 | 0.0 | 102.08 (3.84) | 97.82 / 33.93 | 96.52 / 167.79 / 203.54 | 58.18 / 33.42 | 72.14 / 99.46 / 167.20 |
| **`rfc7662_cached_5000ms`** | 1 | 0.0 | 193.96 (11.33) | 51.31 / 39.48 | 36.54 / 111.25 / 178.93 | 0.87 / 6.36 | 0.18 / 0.31 / 42.10 |
| **`rfc7662_cached_5000ms`** | 50 | 0.0 | 200.23 (15.75) | 49.59 / 38.51 | 30.97 / 107.40 / 171.11 | 2.07 / 10.54 | 0.18 / 0.37 / 74.04 |
| **`rfc7662_cached_5000ms`** | 500 | 0.0 | 132.00 (40.64) | 79.77 / 41.65 | 90.73 / 157.93 / 196.26 | 37.16 / 37.88 | 24.12 / 94.72 / 114.28 |

### 3.2 Cache Hit Ratio, Revocation-Under-Load Visibility, & Gateway Resources

| Mode | `K` | Cache Hits / Misses | Hit Ratio | Vis Delay Mean / Max (ms) | Stale Accepts Mean / Max | GW CPU Mean / Max (%) | GW Mem Mean / Max (MiB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`sse_local`** | 1 | — | — | **16.54** / 20.71 | **0.0** / 0 | 35.31 / 50.05 | 60.13 / 63.70 |
| **`sse_local`** | 50 | — | — | **33.38** / 50.30 | **0.0** / 0 | 30.57 / 50.21 | 59.37 / 59.78 |
| **`sse_local`** | 500 | — | — | **37.95** / 44.28 | **0.0** / 0 | 30.23 / 50.56 | 59.35 / 59.62 |
| **`rfc7662_introspect`** | 1 | 0 / 0 | 0.0% | 57.05 / 62.15 | 0.0 / 0 | 40.34 / 50.17 | 46.34 / 50.34 |
| **`rfc7662_introspect`** | 50 | 0 / 0 | 0.0% | 58.70 / 73.89 | 0.0 / 0 | 40.71 / 50.27 | 46.08 / 46.32 |
| **`rfc7662_introspect`** | 500 | 0 / 0 | 0.0% | 54.93 / 63.49 | 0.0 / 0 | 36.85 / 50.04 | 46.25 / 46.64 |
| **`rfc7662_cached_1000ms`** | 1 | 1,455 / 45 | 97.00% | 799.40 / 836.31 | 8.0 / 9 | 37.45 / 50.28 | 44.64 / 45.35 |
| **`rfc7662_cached_1000ms`** | 50 | 1,113 / 387 | 74.20% | 784.41 / 814.39 | 7.67 / 10 | 39.94 / 50.45 | 45.69 / 46.20 |
| **`rfc7662_cached_1000ms`** | 500 | 50 / 1,450 | **3.33%** | 873.05 / 889.90 | 10.67 / 11 | 36.54 / 49.96 | 46.19 / 46.95 |
| **`rfc7662_cached_5000ms`** | 1 | 1,490 / 10 | 99.33% | 4,837.67 / 4,897.66 | 57.67 / 60 | 43.98 / 51.76 | 45.32 / 46.95 |
| **`rfc7662_cached_5000ms`** | 50 | 1,450 / 50 | 96.67% | 4,817.62 / 4,837.55 | 62.67 / 65 | 44.64 / 50.16 | 45.66 / 46.03 |
| **`rfc7662_cached_5000ms`** | 500 | 550 / 950 | **36.67%** | 4,806.18 / 4,861.11 | 62.0 / 64 | 35.90 / 49.83 | 46.23 / 46.84 |

*(All `36` revocation-under-load trials reported `0` errors on unaffected background sibling tokens.)*

---

## 4. Honest Trade-Off Analysis

1. **Cached Introspection Is Competitive at Low Cardinality (`K <= 50` within TTL):**
   - At `K = 1` (`TTL = 1.0 s` or `5.0 s`) and `K = 50` (`TTL = 5.0 s`), `rfc7662_cached` achieves `96.67%–99.33%` hit ratios, `193.96–200.23 RPS`, and `0.18 ms` median gateway overhead—essentially matching `sse_local` (`216.50–218.73 RPS`, `0.18 ms` p50).
   - Moreover, `rfc7662_cached` uses **~13–15 MiB less gateway RAM** (`44.64–46.23 MiB` mean vs. `59.35–60.13 MiB` for `sse_local`) and requires **no persistent SSE connection or broker snapshot state**. For deployments with small active agent pools (`K` well below `RPS × TTL`) that can tolerate a bounded `TTL`-second revocation lag, `rfc7662_cached` is a viable, simpler operational choice.
2. **Multi-Token Churn Collapses Short-TTL Caching (`K = 50..500`):**
   - When `K` approaches or exceeds `RPS × TTL`, per-token revisit intervals exceed `TTL`. At `K = 50` (`TTL = 1.0 s`), the hit ratio drops to `74.20%` (`151.16 RPS`, `gw_p95 = 86.65 ms`). At `K = 500` (`TTL = 1.0 s`), the hit ratio collapses to **`3.33%`** (`102.08 RPS`, `gw_p50 = 72.14 ms`), becoming statistically indistinguishable from uncached `rfc7662_introspect` (`101.22 RPS`, `gw_p50 = 72.95 ms`). Even at `TTL = 5.0 s`, `K = 500` drops to `36.67%` hits (`132.00 RPS`, high variance `SD = 40.64 RPS`).
3. **The Freshness–Throughput Coupling:**
   - Rescuing `rfc7662_cached` hit rates at higher `K` requires increasing `TTL`, which **linearly widens the stale-acceptance window** (`~0.80–0.87 s` visibility delay / `7.7–10.7` stale accepts at `TTL = 1.0 s` vs. `~4.81–4.84 s` / `57.7–62.7` stale accepts at `TTL = 5.0 s`).
4. **Where `sse_local` Excels (and Its Costs):**
   - `sse_local` decouples both enforcement latency (`0.18–0.20 ms` p50, `0.53–0.63 ms` p99) and revocation visibility (`16.54–37.95 ms` mean, `0` stale accepts) from token cardinality `K`, because the local revocation filter only stores *revoked* entries pushed over SSE rather than caching *active* introspection responses.
   - Its trade-offs are higher baseline gateway memory (`~59.4–60.1 MiB`), operational dependency on the broker SSE stream + signed-SET verification, and fail-closed `503` behavior if the broker is unreachable beyond `MAX_STALENESS_MS`.
