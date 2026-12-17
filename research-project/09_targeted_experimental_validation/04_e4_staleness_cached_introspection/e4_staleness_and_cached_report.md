# Stage 9 — E4: `MAX_STALENESS_MS` Sweep & Cached RFC 7662 Baseline Report

**Verdict:** **`PASS`**  
**Branch:** `stage-9-targeted-validation`  
**Implementation:** `rfc7662_cached` (`IntrospectTTLCache` + `INTROSPECT_CACHE_TTL_MS`) in [`architecture_03/gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py) & [`config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py) (`test_gateway.py`: `16/16` passed)  
**Runner Script:** [`run_e4_experiments.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/04_e4_staleness_cached_introspection/run_e4_experiments.py)  
**Raw Artifacts:** [`e4_staleness_sweep.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_staleness_sweep.json), [`e4_staleness_sweep.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_staleness_sweep.csv), [`e4_cached_introspection_comparison.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_cached_introspection_comparison.json), [`e4_cached_introspection_comparison.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_cached_introspection_comparison.csv)

---

## 1. Part A: `MAX_STALENESS_MS` Sensitivity Sweep

| Config Label | `MAX_STALENESS_MS` | `SSE_HEARTBEAT_SEC` | Connected 200 / 50 | False `503` Rate | GW p50 / p99 (ms) | Prop Delay (ms) | Observed Stale Window on Pause (ms) | Recovery Time (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `500ms_hb0.2s` | 500 | 0.2 | 50 / 50 | **0.0%** | 0.4228 / 9.1333 | 39.0697 | 374.3448 | 15.2931 |
| `1000ms_hb0.2s` | 1000 | 0.2 | 50 / 50 | **0.0%** | 0.4334 / 7.9364 | 38.5644 | 891.2245 | 32.3967 |
| `2000ms_hb0.2s` | 2000 | 0.2 | 50 / 50 | **0.0%** | 0.4907 / 8.6777 | 104.4545 | 1772.3771 | 14.0633 |
| `3000ms_hb0.2s` | 3000 | 0.2 | 50 / 50 | **0.0%** | 0.2897 / 6.5881 | 28.0104 | 2929.3702 | 12.3470 |
| `5000ms_hb0.2s` | 5000 | 0.2 | 50 / 50 | **0.0%** | 0.3682 / 7.5167 | 30.9094 | 4929.9209 | 628.0293 |
| `500ms_hb2.0s_mismatch` | 500 | 2.0 | 7 / 50 | **86.0%** (`43/50`) | 0.0129 / 9.1410 | — | 4.9129 | 105.9418 |

- **Operational Invariant Confirmed:** When `SSE_HEARTBEAT_SEC = 0.2 s`, all thresholds `500–5000 ms` achieved `0.0%` false-positive `503`s while connected, and fail-closed `503` triggered strictly within `<= MAX_STALENESS_MS` upon broker pause (`374.3 ms` at `500 ms` up to `4929.9 ms` at `5000 ms`). Conversely, setting `MAX_STALENESS_MS (500 ms) < SSE_HEARTBEAT_SEC (2.0 s)` caused **`86.0%` (`43/50`) false-positive `503`s** while connected.

---

## 2. Parts B & C: 4-Mode Comparison (`10 reps x 200 reqs = 2,000 reqs/mode`, `conc = 10`, Full Raw Vectors Persisted)

| Mode | Total Reqs | Err Rate | Throughput RPS Mean [95% CI] | RTT p50 / p95 / p99 (ms) | GW Overhead p50 / p95 / p99 (ms) | Cache Hit Ratio | Revocation Visibility Delay (ms) | Stale Accepts After Revoke |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`sse_local`** | 2000 | 0.0 | **51.0994** [41.659, 60.5398] | **150.25** / **509.39** / 877.05 | **0.3761** / **0.5808** / **0.7771** | — | **37.6802** | **0** |
| **`rfc7662_introspect`** | 2000 | 0.0 | 31.7393 [25.7174, 37.7612] | 243.40 / 783.54 / 1255.66 | 12.3428 / 78.2975 / 113.3931 | 0.0% | 47.1253 | 0 |
| **`rfc7662_cached_1000ms`** | 2000 | 0.0 | 46.5578 [40.2464, 52.8692] | 160.65 / 517.20 / 948.34 | 0.3786 / 0.6965 / 14.4615 | 97.23% | 1096.9896 | **16** |
| **`rfc7662_cached_5000ms`** | 2000 | 0.0 | 47.1086 [36.8511, 57.366] | 159.41 / 581.55 / 857.97 | 0.3698 / 0.6288 / 1.0387 | 99.45% | 5106.4496 | **141** |

### Key Takeaways
1. **Fair Cached Baseline Trade-off:** Adding a local TTL cache (`rfc7662_cached`) recovers throughput from `31.74 RPS` to `46.56–47.11 RPS` (`97.23%–99.45%` hit ratio), **but directly introduces a stale-acceptance window proportional to `TTL`** (`1096.99 ms` / `16` stale accepts at `1000 ms`; `5106.45 ms` / `141` stale accepts at `5000 ms`).
2. **`sse_local` Eliminates the Throughput–Freshness Trade-off:** `sse_local` achieves the highest mean throughput (`51.10 RPS`, `1.61x` uncached `rfc7662_introspect`), `145.92x` lower p99 gateway overhead (`0.7771 ms` vs. `113.3931 ms`), and **`37.68 ms` revocation visibility with `0` stale accepts**.
3. **Single-Token Cache Configuration & Metric/Boundary Scope (Stage 10.1 A6):**
   - **Single-Token Cache Disclosure:** Parts B and C evaluated `rfc7662_cached` using a **single-token (`tree.agent_d`)** cache configuration, which yields an upper-bound cache hit ratio (`97.23%–99.45%`) and does not characterize multi-token cache churn or capacity eviction (pending Stage 10.1 **B4** multi-token cache evaluation).
   - **Metric & Convergence Distinction:** `GW Overhead` (gateway-local lookup time) is strictly distinct from `RTT` (end-to-end client latency). Furthermore, **broker revocation ACK does not equal global gateway convergence or in-flight request closure**; `Revocation Visibility Delay` measures the async window until gateway enforcement observes the revocation.
   - Running Part B/C inside `agent-simulator` (`http://keycloak:8080`) ensured token `iss` matched Keycloak's `/token/introspect` `Host` check (`error_rate == 0.0` across all `8,000` requests).
