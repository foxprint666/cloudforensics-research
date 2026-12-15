# Statistical Methodology Review (Work Package I — Stage 7.1)

**Scope:** Stage 7.1 Hardening Experiments (Work Packages A, B, C, D)  
**Shared Statistical Utilities:** [`common.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/common.py)  
**Primary Benchmark Driver:** [`exp_rfc7662_rebenchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py)

---

## 1. Timing & Measurement Controls

### 1.1 Monotonic High-Resolution Clocks (`time.perf_counter_ns()`)
- **Latency & Duration Measurements:** All per-call RTTs, trial durations, and SSE recovery intervals in [`exp_rfc7662_rebenchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py#L69-L86), [`exp_race_expanded.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_race_expanded.py#L61-L175), and [`exp_network_resilience.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_network_resilience.py#L252-L254) use `time.perf_counter_ns()`.
- **Polling Deadlines:** Wait loops (`wait_for_http_ready`, `wait_for_gateway_seq`, `wait_for_gateway_stale`) in [`common.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/common.py#L119-L169) use `time.monotonic()`.
- **Wall-Clock Separation:** `time.time_ns()` is restricted to result-file metadata timestamps (`timestamp_ns`) and gateway staleness comparisons, isolating duration measurements from NTP step adjustments.

### 1.2 Warmup Exclusion
- In [`exp_rfc7662_rebenchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py#L41-L60), each repetition executes **`warmup_requests = 20`** unmeasured `read_mock_record` calls (flagged `"warmup": True`, `correlation_id = "warmup-..."`) before starting `t_start_ns = time.perf_counter_ns()`.
- **Purpose:** Prevents HTTP connection-pool establishment, TLS/JWKS cold-cache fills, and Python/JVM JIT warmup from inflating repetition `rep = 0` or `requests = 100` latencies.

### 1.3 Randomized Configuration Order
- [`exp_rfc7662_rebenchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py#L166-L167) generates all `12` `(requests, concurrency)` pairs and shuffles them via `rng.shuffle(configs)` seeded by `cfg.random_seed` (`42`), recording `"randomized_config_order": true`.
- **Purpose:** Mitigates systematic temporal drift (e.g., thermal throttling, JVM GC accumulation, or SQLite/PostgreSQL growth) across configurations.

---

## 2. Confidence Intervals (`mean_ci95`)

[`mean_ci95()`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/common.py#L53-L86) computes two-sided 95% confidence intervals around the sample mean across `n` repetitions using sample variance (`ddof = 1`) and exact Student-$t$ critical values (`_T_CRIT_95`, `df = n - 1`):

$$\bar{x} \pm t_{0.975,\, n-1} \cdot \frac{s}{\sqrt{n}}$$

For Stage 7.1's `n = 5` repetitions per configuration (`df = 4`), **$t_{0.975, 4} = 2.776$**.

- **Methodological Limitation on Tail Metrics:** Symmetric Student-$t$ intervals assume approximate normality of the sample mean. When `n = 5` and a single repetition experiences a GC/scheduling spike on a right-skewed p99 metric (e.g., `sse_local` at `requests = 100, concurrency = 5`, where `gw_p99 = 10.1325 ± 26.4064 ms`), the lower bound crosses zero (`ci95_low = -16.2739 ms`). Non-parametric bootstrap CIs or reporting median + IQR alongside `mean_ci95` are recommended for future tail-latency reporting.

---

## 3. Zero-Failure Upper Bounds (Without Claiming $p = 0$)

Observing `k = 0` failures in `N` trials **never proves $p = 0$**. Stage 7.1 uses the exact one-sided 95% Clopper-Pearson upper bound $p_{\text{upper}} = 1 - 0.05^{1/N}$ (and its Rule-of-Three approximation $3 / N$):

| Experiment | Trials ($N$) | Observed Failures ($k$) | 95% Clopper-Pearson Upper Bound ($1 - 0.05^{1/N}$) | Rule-of-Three ($3/N$) |
| :--- | :---: | :---: | :---: | :---: |
| **Work Package C (`exp_race_expanded.json`)** | `6,400` | `0` | **`0.0468%`** (`0.000468`) | `0.0469%` |
| **Stage 7 Baseline (`benchmark_race_100.json`)** | `100` | `0` | `2.95%` (`0.0295`) | `3.00%` |
| **Work Package B per-condition (`exp_network_resilience.json`)** | `30` | `0` | `9.50%` (`0.0950`) | `10.00%` |

---

## 4. Epistemic Classification Standard

To prevent conflating empirical measurements with projections, Stage 7.1 reports distinguish four claim categories:

1. **Observed Result:** Direct measurements recorded in `.json`/`.csv` artifacts or tool outputs (e.g., `0/6400` unauthorized acceptances in `exp_race_expanded.json`; `Scenario D` `passed: false` in `exp_fail_closed_503.json`; `352.12x` exact p99 ratio in `benchmark_rfc7662_vs_sse.json`; `error_rate_mean = 1.0` in `exp_rebenchmark_rfc7662_introspect.csv`).
2. **Statistical Estimate:** Sample statistics derived from repeated trials (e.g., `n = 5` mean ± 95% Student-$t$ CI; `0.0468%` 95% Clopper-Pearson upper bound on `0/6400`).
3. **Hypothesis:** Mechanistic explanations inferred from observed behavior (e.g., `docker pause/unpause` preserving the kernel TCP socket causing Scenario D's `stale: false` before `while_disc_b`; `httpx` connection pooling reducing accept-time drops in `AsyncFaultProxy` 1%/5% loss tests).
4. **Future Target:** Planned engineering or experimental improvements not yet executed (e.g., re-running Scenario D with `docker network disconnect`, running `tc netem` in a `NET_ADMIN` sidecar, or investigating the `error_rate_mean = 1.0` status in `rfc7662_introspect`).
