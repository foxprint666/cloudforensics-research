# Architecture 03 Benchmark Methodology & Measured Results (Stage 7)

**Scope:** Exact timestamp definitions (`T0..T4`), experimental protocols, negative-result preservation, and measured results from `architecture_03/experiments/results/*.json`.

---

## 1. Timestamp & Metric Definitions (`T0..T4`)

All containers run on the shared WSL2 Linux kernel clock and record nanosecond timestamps via `time.time_ns()` (with `time.monotonic_ns()` for intra-service durations):

| Symbol | Field Name | Service | Definition |
| :---: | :--- | :--- | :--- |
| **`T0`** | `t0_committed_ns` | `revocation-broker` | PostgreSQL transaction commit timestamp for `POST /api/v1/revocations/branch`. |
| **`T1`** | `t1_generated_ns` | `revocation-broker` | Timestamp when the `CAEPStreamEvent` payload is constructed. |
| **`T2`** | `t2_received_ns` | `mcp-gateway` | Timestamp when the SSE client receives the delta/snapshot frame. |
| **`T3`** | `t3_updated_ns` | `mcp-gateway` | Timestamp when `RevocationCache` finishes applying the update in memory. |
| **`T4`** | `t4_enforced_ns` | `mcp-gateway` | Timestamp when `mcp-gateway` enforces `HTTP 401 DENY_REVOKED` on the **first** rejected `Agent C` request. |

**Primary End-to-End Propagation Latency:**
$$L_{\text{prop}} = \frac{T4 - T0}{1{,}000{,}000} \text{ (ms)}$$

---

## 2. Propagation Latency & Sibling Isolation (50 Trials)

**Script:** [`benchmark_propagation.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/benchmark_propagation.py)  
**Artifacts:** [`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json), [`benchmark_propagation_trials.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation_trials.csv)

- **Protocol:** For each of `50` trials, build a 5-node delegation tree (`alice -> agent-a -> {agent-b -> agent-c, agent-d}`), start concurrent polling loops (`poll_interval_s = 0.01`) for `Agent C` (`read_mock_record`) and sibling `Agent D` (`get_status`), warm up for `50 ms`, and trigger `POST /api/v1/revocations/branch` on `Agent B`. A trial fails if `L_prop` is `None` or `> 1,000.0 ms`.
- **Measured Results (`50/50` trials completed):**
  - `min_ms`: **`3.4954 ms`**
  - `median_ms` (p50): **`15.9962 ms`**
  - `p95_ms`: **`22.8652 ms`**
  - `p99_ms`: **`38.3123 ms`**
  - `max_ms`: **`45.0784 ms`**
  - `mean_ms`: **`16.112 ms`**
  - `failure_count`: **`0`** (`failure_rate: 0.0`)
  - `sibling_requests_total`: **`243`**
  - `sibling_errors_total`: **`0`** (`sibling_disruption_rate: 0.0%`)

---

## 3. Concurrent Mint-vs-Revoke Race (100 Trials)

**Script:** [`benchmark_race_100.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/benchmark_race_100.py)  
**Artifacts:** [`benchmark_race_100.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_race_100.json), [`benchmark_race_100_trials.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_race_100_trials.csv)

- **Protocol:** Across `100` trials (`RANDOM_SEED=42`, per-trial seed `42 + trial_id`), `Agent B -> Agent C` token exchange + broker registration races against `POST /api/v1/revocations/branch(Agent B)` with `offset_ms` sampled uniformly in `[-50.0, +50.0]` ms. After `wait_for_gateway_seq`, the harness calls `mcp-gateway` as `Agent C` (if minted) and `Agent D`, and verifies broker consistency.

### Initial Negative Result (Pre-Fix)
Before adding root-row `FOR UPDATE` serialization in `revocation-broker`, the live 100-trial race benchmark caught a real concurrency bug:
- **`9/100` trials** exhibited `unauthorized_accepted: true` and `inconsistent_records: true` (`post_c_status: 200` even after the gateway reached `rev_seq`).

### Post-Fix Measured Results (After `FOR UPDATE` Serialization)
After serializing `create_delegation` and `revoke_branch` on `root_delegation_id` (`SELECT ... FOR UPDATE`), all 100 trials passed:
- `trials`: **`100`**
- `unauthorized_accepted`: **`0`**
- `legitimate_rejected`: **`0`**
- `inconsistent_records`: **`0`**
- `failed_revocations`: **`0`**
- `passed`: **`true`**

---

## 4. Fair RFC 7662 vs. SSE Comparison

**Script:** [`benchmark_rfc7662_vs_sse.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/benchmark_rfc7662_vs_sse.py)  
**Artifacts:** [`benchmark_rfc7662_vs_sse.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_rfc7662_vs_sse.json), [`benchmark_rfc7662_vs_sse.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_rfc7662_vs_sse.csv)

- **Controlled Constants:** Identical `arch03-lab` Compose stack, `200` MCP `read_mock_record` calls alternating `Agent C` and `Agent D`, `concurrency = 10`, `0` errors in both modes.
- **Measured Comparison:**

| Metric | `sse_local` (`broker_sse`) | `rfc7662_introspect` | Comparison |
| :--- | :---: | :---: | :--- |
| **Requests / Concurrency / Errors** | `200` / `10` / `0` | `200` / `10` / `0` | Identical workload |
| **Elapsed Time** | `0.8493 s` | `2.4471 s` | `2.88x` faster |
| **Throughput** | **`235.5 RPS`** | **`81.73 RPS`** | `2.88x` higher |
| **Gateway Overhead — Min** | `0.1285 ms` | `22.2406 ms` | — |
| **Gateway Overhead — Median (p50)** | **`0.1788 ms`** | **`82.9255 ms`** | `463.8x` lower |
| **Gateway Overhead — p95** | `0.2652 ms` | `118.4211 ms` | — |
| **Gateway Overhead — p99** | **`0.4335 ms`** | **`152.6427 ms`** | **`352.12x` speedup** |
| **Gateway Overhead — Max** | `0.5396 ms` | `196.0103 ms` | — |
| **Gateway Overhead — Mean** | `0.1911 ms` | `76.5271 ms` | — |
| **Client RTT — Median (p50)** | `27.1023 ms` | `108.3794 ms` | — |
| **Client RTT — p99** | `159.5584 ms` | `227.1874 ms` | — |

### Consistency vs. Latency Trade-off
- **`rfc7662_introspect`** provides synchronous per-request state checks against Keycloak and the broker, eliminating local-cache staleness windows at the cost of `82.9255 ms` median (`152.6427 ms` p99) per-request gateway overhead and lower throughput (`81.73 RPS`).
- **`sse_local` (`broker_sse`)** eliminates per-request IdP/broker network hops (`0.4335 ms` p99 gateway overhead, `235.5 RPS`), trading synchronous read-your-writes consistency for bounded asynchronous propagation (`38.3123 ms` p99 `L_prop` locally) guarded by fail-closed staleness (`503` if `MAX_STALENESS_MS=5000` is exceeded).
