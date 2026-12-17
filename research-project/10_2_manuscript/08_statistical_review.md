# Stage 10.2 Phase 1: Independent Statistical Review & Raw-Data Recalculation

**Reviewer:** `s102-statistics`  
**Verification Script:** [`verify_all_statistics.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/scripts/verify_all_statistics.py)  
**Verified Output JSON:** [`verified_statistics.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/scripts/verified_statistics.json)  
**Raw Data Policy:** All metrics below were independently recalculated directly from immutable Stage 10.1 (`research-project/10_1_remediation/07_raw_results/`) and Stage 7.1/8 (`architecture_03/experiments/results/stage7_1_hardening/`) raw JSON files without modifying any raw artifacts.

---

## 1. Executive Summary & Audit Verdict

- **Numerical Integrity:** **0 calculation discrepancies** were found between the raw JSON arrays/trials and the stored summary fields in `b4_multi_token_raw.json`, `b1_live_crypto_raw.json`, `b2_netem_raw.json`, `b3_distributed_raw.json`, `exp_race_expanded.json`, `exp_rebenchmark_sse_local.json`, and `exp_rebenchmark_rfc7662_introspect.json` (all differences $\le 0.01$ rounding).
- **Reporting Gaps Identified for Manuscript Remediation:** While the stored numbers are arithmetically accurate, the Stage 10.1 markdown reports (`03_e1_live_crypto_benchmark.md`, `04_e2_network_revalidation.md`, `05_e3_distributed_gateway_validation.md`, `06_e4_multi_token_comparison.md`) omitted:
  1. **Repetition-level 95% Student-$t$ confidence intervals** for B1 ($n = 5, df = 4$) and B4 ($n = 3, df = 2$).
  2. **Explicit $df = 2$ variance warning** in B4 `rfc7662_cached_5000ms` at $K = 500$, where one outlier repetition (`178.79 RPS` vs. `105.46` and `111.75 RPS`) yields `SD = 40.64 RPS` and a 95% CI of `[31.04, 232.96] RPS`.
  3. **Clopper-Pearson 95% upper bounds** on zero-failure observations in B2 ($0/800$, $0/810$), B3 ($0/5$), and B4 `sse_local` ($0/9$ revocation trials).
  4. **Trial-level stale-accept rates** alongside raw stale-accept counts in B4.

---

## 2. Section 9 Statistical Rigor Framework

### 2.1 Request-Level $N$ vs. Independent Repetition-Level $n$ (Clustering)
Across all experiments, individual requests or trials executed within a single run share a single host, PostgreSQL instance, Keycloak/JWKS issuer, broker process, and gateway asyncio event loop. Consequently, request-level observations ($N = 200$ per rep in B1, $N = 500$ per rep in B4, $N \in \{100, 500, 1000\}$ per rep in Stage 8 Exp C) are **temporally and resource-clustered**, not independent i.i.d. samples:
- **Latency percentiles (`p50`, `p95`, `p99`)** computed over pooled request vectors (`N = 1,000` in B1, `N = 1,500` in B4) characterize the empirical request distribution observed during the benchmark, but their standard errors cannot be estimated as $s / \sqrt{N}$.
- **Cross-mode and cross-$K$ inference** on throughput and median latency must treat **independent repetitions ($n$)** as the unit of analysis using the exact two-sided 95% Student-$t$ critical value ($t_{0.975, 2} = 4.3027$ for B4 $n=3$; $t_{0.975, 4} = 2.7764$ for B1 and Exp C $n=5$).

### 2.2 Zero Observed Failures vs. Bounded Failure Rate vs. Impossibility
Observing $k = 0$ failures in $N$ trials **never proves $p = 0$** (impossibility). Under an i.i.d. Bernoulli($p$) model, the exact Clopper-Pearson 95% one-sided upper bound is $p_{\text{upper, 1-sided}} = 1 - 0.05^{1/N}$ (two-sided: $1 - 0.025^{1/N}$; Rule-of-Three approximation: $3/N$). Because trials within a single-host run are clustered ($N_{\text{eff}} \le N$), these bounds are **optimistic lower bounds on the true upper failure-rate limit** and apply strictly to the tested single-host environment:

| Experiment / Scope | Trials ($N$) | Observed Failures ($k$) | 1-Sided 95% Upper Bound | 2-Sided 95% Upper Bound | Rule-of-Three ($3/N$) | Scope & Clustering Caveat |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Stage 8 Exp A** (Post-Sync) | 6,400 | 0 | **0.0468%** | **0.0576%** | 0.0469% | Single-host, post-sync only (`7,703/8,212` in-window calls allowed pre-sync) |
| **Stage 10.1 B2** (`tc netem` + recovery) | 810 | 0 | **0.3692%** | **0.4544%** | 0.3704% | Single-host Docker bridge, sequential trials |
| **Stage 10.1 B2** (`tc netem` only) | 800 | 0 | **0.3738%** | **0.4600%** | 0.3750% | Single-host Docker bridge, 8 conditions |
| **Stage 10.1 B2** (Per-Condition) | 100 | 0 | **2.9513%** | **3.6217%** | 3.0000% | Single condition ($N=100$) |
| **Stage 10.1 B4** (`sse_local` rev trials) | 9 | 0 | **28.31%** | **33.63%** | 33.33% | 3 trials $\times$ 3 $K$ values |
| **Stage 10.1 B3** (Scenario 8 rev trials) | 5 | 0 | **45.07%** | **52.18%** | 60.00% | Post-convergence continuous traffic |

---

## 3. Experiment B4 (E4 Centerpiece): Multi-Token Comparison (`b4_multi_token_raw.json`)

**Scope Verified:** `4` modes $\times$ `3` cardinalities ($K \in \{1, 50, 500\}$) $\times$ `3` repetitions $\times$ `500` requests = **`18,000` measured requests** (`0` errors across all 18,000 requests) + **`36` revocation-under-load trials** (`3` per cell, `0` background sibling errors).

### 3.1 Throughput & Repetition-Level 95% Student-$t$ Confidence Intervals ($n = 3, df = 2$)

| Mode | $K$ | Per-Rep RPS (Rep 0 / 1 / 2) | RPS Mean | RPS Median | RPS SD | 95% Student-$t$ CI (RPS) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | 218.36 / 220.34 / 217.50 | **218.74** | 218.36 | 1.46 | [215.12, 222.35] |
| `sse_local` | 50 | 240.43 / 215.49 / 193.59 | **216.51** | 215.49 | 23.43 | [158.29, 274.72] |
| `sse_local` | 500 | 187.30 / 198.30 / 187.42 | **191.01** | 187.41 | 6.32 | [175.31, 206.70] |
| `rfc7662_introspect` | 1 | 86.27 / 94.43 / 101.62 | **94.11** | 94.43 | 7.68 | [75.03, 113.19] |
| `rfc7662_introspect` | 50 | 105.63 / 96.30 / 98.02 | **99.98** | 98.02 | 4.96 | [87.65, 112.31] |
| `rfc7662_introspect` | 500 | 99.53 / 100.44 / 103.68 | **101.22** | 100.44 | 2.18 | [95.80, 106.63] |
| `rfc7662_cached_1000ms` | 1 | 198.90 / 199.82 / 194.05 | **197.59** | 198.90 | 3.10 | [189.88, 205.30] |
| `rfc7662_cached_1000ms` | 50 | 146.67 / 160.56 / 146.26 | **151.16** | 146.67 | 8.14 | [130.94, 171.38] |
| `rfc7662_cached_1000ms` | 500 | 102.03 / 105.94 / 98.26 | **102.08** | 102.03 | 3.84 | [92.54, 111.61] |
| `rfc7662_cached_5000ms` | 1 | 201.96 / 198.91 / 181.00 | **193.95** | 198.90 | 11.33 | [165.82, 222.09] |
| `rfc7662_cached_5000ms` | 50 | 193.35 / 189.09 / 218.25 | **200.23** | 193.35 | 15.75 | [161.11, 239.35] |
| `rfc7662_cached_5000ms` | 500 | 105.46 / 178.79 / 111.75 | **132.00** | 111.75 | 40.64 | [31.04, 232.96] |

### 3.2 Pooled Latency & Gateway Overhead ($N = 1,500$ Requests per Cell)

| Mode | $K$ | RTT Mean / SD (ms) | RTT p50 / p95 / p99 (ms) | GW Mean / SD (ms) | GW p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | 45.25 / 37.18 | 26.03 / 101.97 / 169.60 | 0.50 / 3.95 | **0.18 / 0.30 / 0.53** |
| `sse_local` | 50 | 46.28 / 38.67 | 27.02 / 103.97 / 183.42 | 0.49 / 4.00 | **0.18 / 0.33 / 0.59** |
| `sse_local` | 500 | 52.04 / 41.26 | 37.85 / 110.39 / 190.33 | 0.39 / 2.84 | **0.20 / 0.39 / 0.63** |
| `rfc7662_introspect` | 1 | 106.16 / 37.58 | 97.98 / 186.35 / 206.23 | 64.69 / 34.23 | 74.54 / 108.76 / 169.88 |
| `rfc7662_introspect` | 50 | 99.85 / 34.55 | 96.56 / 170.10 / 208.17 | 61.50 / 33.40 | 72.85 / 100.72 / 175.35 |
| `rfc7662_introspect` | 500 | 98.55 / 32.05 | 96.60 / 167.59 / 197.11 | 60.11 / 31.70 | 72.95 / 99.01 / 153.37 |
| `rfc7662_cached_1000ms` | 1 | 50.43 / 41.59 | 30.88 / 113.23 / 194.39 | 2.56 / 14.54 | 0.18 / 0.32 / 82.86 |
| `rfc7662_cached_1000ms` | 50 | 65.97 / 45.28 | 70.49 / 157.69 / 201.04 | 15.97 / 31.42 | 0.22 / 86.65 / 109.99 |
| `rfc7662_cached_1000ms` | 500 | 97.82 / 33.93 | 96.52 / 167.79 / 203.54 | 58.18 / 33.42 | 72.14 / 99.46 / 167.20 |
| `rfc7662_cached_5000ms` | 1 | 51.31 / 39.48 | 36.54 / 111.25 / 178.93 | 0.87 / 6.36 | 0.18 / 0.31 / 42.10 |
| `rfc7662_cached_5000ms` | 50 | 49.59 / 38.51 | 30.97 / 107.40 / 171.11 | 2.07 / 10.54 | 0.18 / 0.37 / 74.04 |
| `rfc7662_cached_5000ms` | 500 | 79.77 / 41.65 | 90.73 / 157.93 / 196.26 | 37.16 / 37.88 | 24.12 / 94.72 / 114.28 |

### 3.3 Cache Hit Ratio, Revocation Visibility ($n=3$ Trials/Cell), Stale Accepts, & Gateway Resources

| Mode | $K$ | Cache Hits / Misses | Hit Ratio | Vis Delay Mean / Med / Max (ms) | Vis Delay 95% CI (ms) | Stale Accepts Total (Mean / Max) | Trial Stale Rate | GW CPU Mean / Max (%) | GW Mem Mean / Max (MiB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | 0 / 0 | — | **16.54 / 14.93 / 20.71** | [7.50, 25.58] | **0 (0.00 / 0)** | 0/3 (0%) | 35.31 / 50.05 | 60.13 / 63.70 |
| `sse_local` | 50 | 0 / 0 | — | **33.38 / 31.41 / 50.30** | [-6.43, 73.20] | **0 (0.00 / 0)** | 0/3 (0%) | 30.57 / 50.21 | 59.37 / 59.78 |
| `sse_local` | 500 | 0 / 0 | — | **37.95 / 36.40 / 44.28** | [23.75, 52.15] | **0 (0.00 / 0)** | 0/3 (0%) | 30.23 / 50.56 | 59.35 / 59.62 |
| `rfc7662_introspect` | 1 | 0 / 0 | 0.00% | 57.05 / 59.30 / 62.15 | [40.83, 73.27] | 0 (0.00 / 0) | 0/3 (0%) | 40.34 / 50.17 | 46.34 / 50.34 |
| `rfc7662_introspect` | 50 | 0 / 0 | 0.00% | 58.70 / 60.56 / 73.89 | [18.47, 98.93] | 0 (0.00 / 0) | 0/3 (0%) | 40.71 / 50.27 | 46.08 / 46.32 |
| `rfc7662_introspect` | 500 | 0 / 0 | 0.00% | 54.93 / 57.23 / 63.49 | [30.30, 79.56] | 0 (0.00 / 0) | 0/3 (0%) | 36.85 / 50.04 | 46.25 / 46.64 |
| `rfc7662_cached_1000ms` | 1 | 1,455 / 45 | 97.00% | 799.40 / 783.80 / 836.31 | [719.67, 879.13] | 24 (8.00 / 9) | 3/3 (100%) | 37.45 / 50.28 | 44.64 / 45.35 |
| `rfc7662_cached_1000ms` | 50 | 1,113 / 387 | 74.20% | 784.41 / 771.22 / 814.39 | [719.76, 849.06] | 23 (7.67 / 10) | 3/3 (100%) | 39.94 / 50.45 | 45.69 / 46.20 |
| `rfc7662_cached_1000ms` | 500 | 50 / 1,450 | **3.33%** | 873.05 / 874.74 / 889.90 | [828.95, 917.15] | 32 (10.67 / 11) | 3/3 (100%) | 36.54 / 49.96 | 46.19 / 46.95 |
| `rfc7662_cached_5000ms` | 1 | 1,490 / 10 | 99.33% | 4,837.67 / 4,829.62 / 4,897.66 | [4,697.58, 4,977.76] | 173 (57.67 / 60) | 3/3 (100%) | 43.98 / 51.76 | 45.32 / 46.95 |
| `rfc7662_cached_5000ms` | 50 | 1,450 / 50 | 96.67% | 4,817.62 / 4,836.74 / 4,837.55 | [4,733.61, 4,901.64] | 188 (62.67 / 65) | 3/3 (100%) | 44.64 / 50.16 | 45.66 / 46.03 |
| `rfc7662_cached_5000ms` | 500 | 550 / 950 | **36.67%** | 4,806.18 / 4,789.56 / 4,861.11 | [4,684.98, 4,927.38] | 186 (62.00 / 64) | 3/3 (100%) | 35.90 / 49.83 | 46.23 / 46.84 |

### 3.4 Rigorous Consistency-vs-Performance Trade-Off Analysis
1. **Throughput vs. Cardinality ($K$):**
   - `sse_local` scales nearly flatly from $K=1$ (`218.74 RPS`) to $K=50$ (`216.51 RPS`, `-1.0%`) and experiences a modest `-12.7%` drop at $K=500$ (`191.01 RPS`), with gateway-local lookup overhead remaining sub-millisecond (`0.18–0.20 ms` p50, `0.53–0.63 ms` p99) across all $K$.
   - `rfc7662_cached_1000ms` degrades monotonically by **`-48.3%`** (`197.59` $\rightarrow$ `151.16` $\rightarrow$ `102.08 RPS`), converging to uncached `rfc7662_introspect` (`101.22 RPS`).
   - `rfc7662_cached_5000ms` sustains `193.95–200.23 RPS` through $K=50$ before dropping to `132.00 RPS` at $K=500$ with severe repetition-to-repetition instability (`105.46, 178.79, 111.75 RPS`; `SD = 40.64 RPS`).
2. **Hit-Ratio Collapse Mechanism ($K$ vs. $\text{RPS} \times \text{TTL}$):**
   - Under round-robin access across $K$ tokens at aggregate rate $\text{RPS}$, each token's revisit interval is $\tau = K / \text{RPS}$. A cache hit occurs only when $\tau < \text{TTL}$ (equivalently $K < \text{RPS} \times \text{TTL}$).
   - At $K = 500$ with $\text{TTL} = 1.0\text{ s}$ and $\text{RPS} \approx 102$, $\tau \approx 4.9\text{ s} \gg 1.0\text{ s}$, causing the hit ratio to collapse to **`3.33%`** (`50 / 1,450`). At $\text{TTL} = 5.0\text{ s}$ ($\text{RPS} \approx 132$), $\tau \approx 3.8\text{ s}$ sits near the TTL boundary, yielding **`36.67%`** (`550 / 950`) and bimodal/high-variance throughput depending on whether warmups/bursts align within the 5 s window.
3. **TTL Stale-Window Coupling:**
   - Rescuing cached introspection at higher $K$ requires increasing $\text{TTL}$, which **linearly widens the stale-acceptance window**: `784.41–873.05 ms` mean visibility delay (`7.67–10.67` stale accepts per trial, `79` total) at $\text{TTL} = 1.0\text{ s}$, versus `4,806.18–4,837.67 ms` (`57.67–62.67` stale accepts per trial, `547` total) at $\text{TTL} = 5.0\text{ s}$.
   - `sse_local` breaks this coupling by pushing *revocations* rather than caching *active* tokens: it achieves `16.54–37.95 ms` visibility delay and `0 / 9` stale-accept trials independent of $K$, at the cost of `~13–15 MiB` higher gateway RAM (`59.35–60.13 MiB` vs. `44.64–46.34 MiB`) and persistent SSE/broker state.

---

## 4. Experiment B1: Live-Stack Cryptographic Benchmark (`b1_live_crypto_raw.json`)

**Scope Verified:** `4` modes $\times$ `5` repetitions $\times$ `200` requests = **`4,000` measured requests** (`0` errors) + **`200` live revocations** (`50` per mode).

| Mode | Pooled RPS ($N=1000$) | Rep RPS Mean $\pm$ 95% CI ($n=5, df=4$) | Rep RTT p50 Mean $\pm$ 95% CI (ms) | Pooled RTT p50 / p95 / p99 (ms) | Rep GW p50 Mean $\pm$ 95% CI (ms) | Pooled GW p50 / p95 / p99 (ms) | Pooled Prop p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline` | 216.386 | 219.395 $\pm$ 35.781 | 3.991 $\pm$ 0.780 | 4.012 / 6.946 / 13.617 | 0.223 $\pm$ 0.027 | 0.222 / 0.390 / 0.473 | 9.386 / 12.588 / 13.477 |
| `dpop_only` | 179.283 | 179.768 $\pm$ 12.997 | 4.648 $\pm$ 0.358 | 4.675 / 11.437 / 15.920 | 0.559 $\pm$ 0.027 | 0.559 / 0.935 / 1.264 | 8.210 / 26.961 / 72.542 |
| `signed_set_only` | 194.770 | 195.861 $\pm$ 20.065 | 4.462 $\pm$ 0.510 | 4.458 / 8.943 / 14.587 | 0.234 $\pm$ 0.013 | 0.234 / 0.393 / 0.512 | 8.856 / 12.116 / 14.938 |
| `dpop_and_signed_set` | 159.778 | 164.812 $\pm$ 39.701 | 5.227 $\pm$ 1.231 | 5.002 / 12.771 / 18.892 | 0.596 $\pm$ 0.072 | 0.587 / 1.132 / 1.589 | 8.327 / 10.642 / 12.588 |

**Key Statistical Note:** `03_e1_live_crypto_benchmark.md` reported pooled throughput (`159.778–216.386 RPS`) without repetition-level 95% CIs. With $n=5$ ($df=4$), `baseline` (`219.40 ± 35.78 RPS`) and `signed_set_only` (`195.86 ± 20.07 RPS`) have overlapping 95% CIs, whereas DPoP's gateway-local overhead (`+0.336 ms` median, `0.223 ± 0.027 ms` vs. `0.559 ± 0.027 ms`) is cleanly separated ($p < 0.001$ equivalent non-overlapping CIs).

---

## 5. Experiment B2: Kernel `tc netem` Network Revalidation (`b2_netem_raw.json`)

**Scope Verified:** `8` conditions $\times$ `100` trials = **`800` propagation trials** + **`10` pause/unpause recovery trials** (`810` total). Across all `810` trials: `810/810` `Agent C` denied (`401`), `810/810` `Agent D` allowed (`200`), `0` unauthorized acceptances, `0` false `503`s, `0` stale observations.

| Condition | $N$ | Total Prop Mean $\pm$ SD (ms) | Total Prop p50 / p95 / p99 / Max (ms) | SSE Converge p50 (ms) | SSE Retrans Delta (Broker / GW) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `baseline_0ms_0pct` | 100 | 21.92 $\pm$ 10.39 | 20.12 / 32.99 / 75.31 / 83.95 | 4.22 | 0 / 0 |
| `delay_50ms` | 100 | 73.64 $\pm$ 5.44 | 74.37 / 81.03 / 86.80 / 89.63 | 59.95 | 0 / 0 |
| `delay_100ms` | 100 | 126.16 $\pm$ 8.65 | 125.61 / 138.20 / 149.67 / 179.01 | 109.68 | 0 / 0 |
| `delay_250ms` | 100 | 273.35 $\pm$ 9.71 | 272.41 / 282.69 / 324.08 / 337.73 | 258.05 | 1 / 0 |
| `delay_500ms` | 100 | 522.30 $\pm$ 5.42 | 522.36 / 530.56 / 534.84 / 543.63 | 507.42 | 1 / 0 |
| `jitter_100ms_25ms_normal` | 100 | 124.03 $\pm$ 25.20 | 123.18 / 166.32 / 177.44 / 194.14 | 108.51 | 0 / 0 |
| `loss_1pct` | 100 | 20.39 $\pm$ 9.44 | 18.50 / 27.83 / 73.93 / 84.60 | 4.17 | 0 / 0 |
| `loss_5pct` | 100 | 22.05 $\pm$ 31.34 | 17.36 / 23.19 / 237.22 / 242.14 | 3.98 | 2 / 0 |
| **Pause/Unpause Recovery** | 10 | 21.31 $\pm$ 4.89 (95% CI: [17.81, 24.82]) | min `16.13` / med `20.18` / max `31.45` | — | 0 / 0 |

---

## 6. Experiment B3: Distributed Multi-Gateway & Redis DPoP (`b3_distributed_raw.json`)

All `8` live Docker scenarios verified directly from `b3_distributed_raw.json`:
1. **Valid DPoP via L7 LB:** `20 / 20` `200 OK` (`172.19.0.3:8002`: `10`, `172.19.0.2:8004`: `10`).
2. **Cross-Replica DPoP Replay:** GW1 `200`, GW2 `401` (`dpop_proof_replay`), LB `401` (`dpop_proof_replay`), mock-resource audit delta = `1`.
3. **Duplicate & OOO SET Events:** Both revokes returned `seq=21108`, both gateways `head_seq=21108`, Agent C `401`, Agent D `200`, `Last-Event-ID` replayed `2` frames.
4. **Gateway Replica Restart Under Traffic:** `44 / 44` `200 OK` (`0` non-`200`s), restart & ready time = `2,737.36 ms`.
5. **Broker Restart (Staleness & Recovery):** `4 / 4` `503` (`stale_audit_delta = 0`), recovery time = `5,475.73 ms` (`4 / 4` `200 OK`).
6. **Redis Outage Fail-Closed:** `10 / 10` `503` (`DPOP_REPLAY_STORE_UNAVAILABLE`, `mock_resource_audit_delta = 0`), recovery `4 / 4` `200 OK`.
7. **Network Partition (`mcp-gateway-2`):** Partitioned GW2 `5 / 5` `503` (`audit_delta = 0`), Healthy GW1 `5 / 5` `200`, post-heal GW2 `4 / 4` `200`.
8. **Revocation Under Continuous L7 LB Traffic ($n = 5$ trials):** Convergence window `mean = 18.75 ms` (`SD = 1.49 ms`, 95% Student-$t$ CI `[16.90, 20.60] ms`, `median = 18.674 ms`, `min = 16.716 ms`, `max = 20.913 ms`); max cross-GW skew `0.0 ms` (within `5 ms` poll); `0` post-convergence unauthorized accepts; `0` sibling disruptions.

---

## 7. Stage 8 Exp A & Exp C Cross-Check

- **Experiment A (`exp_race_expanded.json`):** Verified `6,400` trials across `12` cells; `8,212` concurrent in-window calls (`509` denied = `6.1982%`, `7,703` allowed pre-sync); `0 / 6,400` `post_sync_unauthorized_accepted`; `0 / 6,400` `legitimate_rejected`. Exact Clopper-Pearson 95% upper bound: **`0.0468%`** (1-sided) / **`0.0576%`** (2-sided), Rule-of-Three `0.0469%` — strictly a **single-host, post-sync** estimate.
- **Experiment C (`exp_rebenchmark_sse_local.json` & `exp_rebenchmark_rfc7662_introspect.json`):** Verified `32,000` measured requests per mode (`60` reps/mode, `0` errors). Recalculated cross-configuration speedup ratios:
  - **Throughput (`SSE / RFC 7662`):** `1.48x–2.93x` (geometric mean **`2.10x`**).
  - **End-to-End RTT p50:** `1.41x–5.51x` (geometric mean **`2.65x`**).
  - **End-to-End RTT p99:** `0.85x–2.86x` (geometric mean **`1.43x`**), with **overlapping 95% Student-$t$ CIs ($df=4$) in `8 / 12` configurations** — confirming tail-latency superiority is not established at $n = 5$.
  - **Gateway-Local Overhead p99:** `9.09x–821.30x` (geometric mean **`52.34x`**).
