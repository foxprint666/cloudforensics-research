# RFC 7662 Introspection vs. Broker SSE Re-Benchmark (Work Package D — Stage 7.1)

**Experiment ID:** `wp_d_i_rfc7662_rebenchmark` / `wp_d_i_rfc7662_vs_broker_sse_comparison`  
**Workload Script:** [`exp_rfc7662_rebenchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py)  
**Result Artifacts:**
- [`exp_rebenchmark_sse_local.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_sse_local.json) / [`exp_rebenchmark_sse_local.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_sse_local.csv)
- [`exp_rebenchmark_rfc7662_introspect.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_rfc7662_introspect.json) / [`exp_rebenchmark_rfc7662_introspect.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_rfc7662_introspect.csv)
- [`exp_rfc7662_rebenchmark_comparison.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.json) / [`exp_rfc7662_rebenchmark_comparison.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.csv)

---

## 1. Benchmark Design & Resolved Pre-Fix Defect

Each mode (`sse_local` and `rfc7662_introspect`) was executed across `12` `(requests, concurrency)` configurations (`{100, 500, 1000}` × `{1, 5, 10, 25}`) in randomized order (`RANDOM_SEED = 42`), with `5` repetitions per configuration and `20` excluded warmup requests per repetition (`time.perf_counter_ns()`).

*(Resolved Pre-Fix Finding: An earlier Stage 7.1 run recorded `error_rate_mean = 1.0` on `rfc7662_introspect` because `/api/v1/delegations/check` was unimplemented on `revocation-broker`, causing `mcp-gateway` to fail closed with `503`. Implementing `/api/v1/delegations/check` resolved the defect: **`error_rate_mean == 0.0` across all 12 configurations for BOTH `sse_local` and `rfc7662_introspect`** in the post-fix rebenchmark.)*

---

## 2. Post-Fix Mode Results (`n = 5` Repetitions, `error_rate_mean = 0.0` for Both Modes)

### 2.1 `sse_local` vs. `rfc7662_introspect` Comparison (`exp_rfc7662_rebenchmark_comparison.csv`)

| Reqs | Conc. | `sse` RPS | `rfc7662` RPS | `sse` GW p99 (ms) | `rfc7662` GW p99 (ms) | `gw_p50` Speedup | `gw_p99` Speedup | `rtt_p50` Speedup | `rtt_p99` Speedup | `throughput` Speedup |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `100` | `1` | `123.164` | `42.07` | `2.4391` | `45.6607` | `37.5x` | `18.72x` | `3.16x` | `1.84x` | `2.93x` |
| `100` | `5` | `158.228` | `58.548` | `1.11` | `96.9671` | `171.28x` | `87.36x` | `5.51x` | `1.56x` | `2.70x` |
| `100` | `10` | `153.376` | `101.884` | `10.4589` | `140.5372` | `272.81x` | `13.44x` | `1.41x` | `0.85x` | `1.51x` |
| `100` | `25` | `113.868` | `50.336` | `0.9093` | `746.8052` | `931.65x` | `821.30x` | `2.57x` | `1.45x` | `2.26x` |
| `500` | `1` | `126.426` | `53.414` | `0.7863` | `53.1864` | `32.40x` | `67.64x` | `2.65x` | `2.86x` | `2.37x` |
| `500` | `5` | `163.71` | `92.36` | `0.9559` | `84.6926` | `59.33x` | `88.60x` | `3.68x` | `1.27x` | `1.77x` |
| `500` | `10` | `129.412` | `65.364` | `20.9071` | `207.6979` | `298.33x` | `9.93x` | `1.81x` | `1.14x` | `1.98x` |
| `500` | `25` | `110.518` | `45.982` | `8.2676` | `1063.8938` | `926.51x` | `128.68x` | `2.68x` | `1.76x` | `2.40x` |
| `1000` | `1` | `133.788` | `90.668` | `0.7843` | `19.6924` | `19.50x` | `25.11x` | `1.60x` | `1.36x` | `1.48x` |
| `1000` | `5` | `141.514` | `76.656` | `10.471` | `95.2314` | `67.59x` | `9.09x` | `4.29x` | `1.11x` | `1.85x` |
| `1000` | `10` | `138.67` | `55.478` | `1.0189` | `266.9091` | `344.61x` | `261.96x` | `2.45x` | `1.44x` | `2.50x` |
| `1000` | `25` | `101.424` | `49.484` | `16.6087` | `849.0502` | `827.22x` | `51.12x` | `2.40x` | `1.33x` | `2.05x` |

---

## 3. Container Resource Footprint (Post-Rebenchmark `docker stats --no-stream`)

- `arch03-keycloak`: `832.5 MiB / 1.25 GiB` (`65.04%`)
- `arch03-postgres`: `146 MiB / 384 MiB` (`38.03%`)
- `arch03-revocation-broker`: `71.55 MiB / 384 MiB` (`18.63%`)
- `arch03-mock-mcp-server`: `55.97 MiB / 256 MiB` (`21.86%`)
- `arch03-mcp-gateway`: `47.55 MiB / 384 MiB` (`12.38%`)

---

## 4. Synchronous vs. Asynchronous Consistency Trade-Off

- **Gateway vs. End-to-End Framing:** `sse_local` achieves **`9.09x` to `821.30x`** gateway-overhead p99 speedup (`19.50x` to `931.65x` p50) over synchronous `rfc7662_introspect`, while end-to-end client RTT p99 speedup is **`0.85x` to `2.86x`** (`1.41x` to `5.51x` RTT p50) and throughput speedup is **`1.48x` to `2.93x`** because downstream `mock-mcp-server` + Docker bridge I/O dominates total RTT.
- **Security/Consistency Trade-Off:** `rfc7662_introspect` provides synchronous read-your-writes consistency at the cost of `19.69–1063.89 ms` gateway p99 latency, whereas `sse_local` trades bounded asynchronous propagation (`MAX_STALENESS_MS = 5000 ms`, fail-closed `503`) for sub-millisecond median enforcement (`0.26–0.33 ms` p50).
