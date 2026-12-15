# Independent Experimental & Statistical Review — Stage 9 (Section 12)

**Reviewer:** `s9-exp-reviewer` (Independent Experimental & Statistical Reviewer)  
**Scope:** Stage 9 Targeted Experimental Validation — E1 (`01_e1_dpop_signed_set/`), E2 (`02_e2_tc_netem/`), E3 (`03_e3_multi_gateway/`), E4 (`04_e4_staleness_cached_introspection/`), and raw datasets in `09_raw_results/*.json`  
**Overall Verdict:** **PASS WITH MINOR METHODOLOGICAL CAVEATS** (E2, E3, and E4 raw vectors and summary statistics are 100% verified with `0.000000 ms` recalculation error; E1 has a Windows `time.monotonic_ns()` timer-quantization defect on `gateway_overhead_ms`, omitted raw vectors, and a reduced `N=30` in-process scope vs. the Stage 9 plan)

---

## 1. Executive Audit Summary

| Experiment | Planned Scope (`00_stage9_execution_plan.md`) | Executed Scope & Sample Sizes | Raw Vectors Persisted? | Summary Math Verified? | Key Statistical / Measurement Verdict |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **E1** (`01_e1_dpop_signed_set/`) | Exp C matrix (`12 configs × 5 reps`, `N ∈ {100,500,1000}`, `c ∈ {1,5,10,25}`) across 4 modes incl. `rfc7662+DPoP` | `N = 30` sequential in-process ASGI calls/mode (`M1`–`M4`), `3` warmup calls; no `rfc7662+DPoP` mode | **No** (raw lists discarded in `run_e1_benchmark.py#L339`) | N/A (summaries only) | **Defective `gateway_overhead_ms`** (`time.monotonic_ns()` ~15.6 ms Windows tick quantization); `client_rtt_ms` & `revocation_proc_ms` valid (`perf_counter_ns()`) |
| **E2** (`02_e2_tc_netem/`) | `N ≥ 200`/cond (delay, jitter, 1%/5% loss, 1% dup) + `> MAX_STALENESS_MS` partition | 10 scenarios: `N=100, c=10` (6 delay/jitter), `N=500, c=20` (4 loss), `5` prop trials & `1` SSE pause/scenario; no 1% dup | **Yes** (`100`/`500` RTTs + `5` prop/scenario) | **Yes** (`0.000000 ms` max diff) | **Strong** for RTTs & TCP retransmissions (`N=500`); **weak** for `prop_p99_ms` (`N=5`) and `sse_reconnect_ms` (`N=1` point estimate) |
| **E3** (`03_e3_multi_gateway/`) | `N = 3` replicas behind reverse proxy + `100` revokes / `1,000` calls + tree scaling | `N = 2` replicas (`:8002`, `:8004`) queried directly; `N = 25` skew trials; `1` restart + `1` `tc` isolation; 8 Part C tree/lock cases | **Yes** (`25` trial rows; Part C `10` same/cross-root) | **Yes** (`0.000000 ms` max diff) | **Adequate** for LAN skew (`N=25`, `0/25` inversions); `2 ms` polling sleep quantizes `t4`/`skew`; Part C `1.73x` contention is single-burst (`N=10`) |
| **E4** (`04_e4_staleness_cached_introspection/`) | `MAX_STALENESS_MS` sweep under `tc netem` jitter + `rfc7662_cached` (`1s`/`5s`) vs `sse_local` | Part A: 6 configs × `50` connected calls (no `tc netem` jitter) + `1` pause/recovery. Parts B/C: `10 reps × 200 reqs = 2,000`/mode | **Yes** (`2,000` RTTs + `2,000` GW overhead/mode) | **Yes** (`0.000000 ms` max diff) | **Strongest dataset in Stage 9**; Student-$t$ CIs (`df=9`, `t=2.262`) accurate; `sse_local` vs `rfc7662_cached` RPS CIs overlap (non-significant RPS diff) |

---

## 2. Measurement Quality & Instrumentation Audit

### 2.1 Timer Resolution (`time.perf_counter_ns()` vs. `time.monotonic_ns()`)
- **E1 Windows Timer-Tick Defect (Critical Finding):** In [`architecture_03/gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L73) (`_deny_response`) and [line 423](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L423), `gateway_overhead_ns` is measured using `time.monotonic_ns()`. Because `run_e1_benchmark.py` executed in-process on **Windows**, Python's `time.monotonic_ns()` maps to `GetTickCount64()`, which has **`~15.6 ms` OS timer-tick granularity**. Consequently, `e1_benchmark_results.json` reports `gateway_overhead_ms` as `0.0` for nearly all iterations and `15.0`/`16.0 ms` when a tick boundary is crossed (`M2` max `15.0 ms`, `M3` max `16.0 ms`, `M4` p95/max `16.0 ms`). The Mann-Whitney U p-values on `gateway_overhead_ms` (`0.317311`, `0.07804`) are therefore testing tick-boundary artifacts rather than cryptographic processing overhead.
- **E1 Valid Client & Revocation Timers:** In [`run_e1_benchmark.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/run_e1_benchmark.py#L239-L280), `client_rtt_ms` and `revocation_proc_ms` used `time.perf_counter_ns()` (Windows `QueryPerformanceCounter`, sub-microsecond resolution), yielding valid deltas (`+0.5783 ms` DPoP RTT p50; `+0.2315 ms` SET sign+verify p50).
- **E2, E3, E4 Linux/Docker Timers:** In E2, E3, and E4, `mcp-gateway` ran inside Linux containers (WSL2), where `time.monotonic_ns()` uses `CLOCK_MONOTONIC` (nanosecond resolution), and all client-side harnesses used `time.perf_counter_ns()`. Sub-millisecond `gw_overhead` values in E4 (`0.3761 ms` p50 for `sse_local`) confirm clean nanosecond resolution.

### 2.2 Raw Vector Persistence & Recalculation Verification
Independent Python verification of [`09_raw_results/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/) confirmed:
- **E2 (`e2_netem_results.json`):** All 10 scenarios persist exact, untruncated `raw_rtts_ms` (`len == 100` or `500`) and `raw_prop_latencies_ms` (`len == 5`). Recalculated `p50` and `p99` match reported summaries with `0.000000 ms` discrepancy.
- **E3 (`e3_multigw_results.json`):** All `25` per-trial skew rows are persisted; recalculated `skew_ms` `p50` (`0.5498 ms`) and `max` (`2.5957 ms`) match exactly.
- **E4 (`e4_cached_introspection_comparison.json`):** All 4 modes persist `2,000` `raw_rtts_ms` and `2,000` `raw_gw_overhead_ms` values (`8,000` total requests). Recalculated `p50`, `p95`, `p99`, and Student-$t$ 95% CIs match reported tables with `0.000000 ms` discrepancy.
- **E1 (`e1_benchmark_results.json`):** Raw per-iteration vectors were **not** saved (`run_e1_benchmark.py#L339` writes only `summary`), preventing independent post-hoc verification of E1's Mann-Whitney U p-values.

---

## 3. Sample Size & Statistical Validity Assessment

1. **E2 Packet Loss (`N = 500`, `c = 20`) vs. Delay (`N = 100`, `c = 10`) & Propagation (`N = 5`):**
   - `N = 500` at `1%` and `5%` loss is **statistically well-powered** to capture Linux kernel TCP retransmission dynamics (`Tcp:RetransSegs` deltas of `21`/`22` on `mcp-gateway` at `1%` loss and `133`/`105` at `5%` loss) and tail-latency amplification (`delay_250ms_loss_5pct` p50 `509.70 ms` vs. p99 `1729.04 ms`).
   - `prop_trials = 5` per scenario is **underpowered** for tail estimation: reporting `prop_p99_ms` from `N = 5` samples is essentially a linear interpolation near the sample maximum (`96%` of the way between rank 4 and rank 5) and should be interpreted as observed max/upper-bound rather than a true 99th percentile. Similarly, `sse_reconnect_ms` (`N = 1` per scenario) provides no variance estimate.

2. **E3 Multi-Gateway Skew (`N = 25`) & Contention (`N = 10`):**
   - `N = 25` trials is sufficient to establish tight LAN convergence (`skew_ms` p50 `0.5498 ms`, max `2.5957 ms`, `0/25` inversions). However, `_poll_until_denied()` in [`run_e3_multigw.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/03_e3_multi_gateway/run_e3_multigw.py#L116) sleeps `2 ms` (`asyncio.sleep(0.002)`) between polls, which quantizes individual gateway enforcement timestamps (`t4_gw1_ms`, `t4_gw2_ms`) to `~2 ms + HTTP RTT` increments.
   - Part C `concurrent_10_revokes_same_root` vs. `concurrent_10_revokes_cross_root` (`N = 10` requests in a single burst) demonstrates the expected `~1.73x` p50 serialization overhead (`81.41 ms` vs. `47.00 ms`), though single-burst `N = 10` lacks across-run confidence intervals, and the remaining 6 tree-scaling cases are `N = 1` point measurements.

3. **E4 (`10 reps × 200 reqs = 2,000 reqs/mode` & `50` connected calls in Part A):**
   - Part B/C's `10` independent repetitions with `20` warmup calls excluded per rep and exact Student-$t$ 95% CIs (`t_{0.975, 9} = 2.262`) is statistically sound.
   - **Important Statistical Caveat on Throughput:** The 95% CIs for mean throughput are:
     - `sse_local`: `51.10 [41.66, 60.54]` RPS (`std = 13.20`)
     - `rfc7662_cached_1000ms`: `46.56 [40.25, 52.87]` RPS (`std = 8.82`)
     - `rfc7662_cached_5000ms`: `47.11 [36.85, 57.37]` RPS (`std = 14.34`)
     - `rfc7662_introspect`: `31.74 [25.72, 37.76]` RPS (`std = 8.42`)
     Because the 95% CIs of `sse_local`, `rfc7662_cached_1000ms`, and `rfc7662_cached_5000ms` **overlap heavily**, the throughput difference between `sse_local` and `rfc7662_cached` is **not statistically significant** at $\alpha = 0.05$. By contrast, `sse_local` vs. uncached `rfc7662_introspect` is statistically significant (`1.61x`, non-overlapping CIs).
   - Part A's `N = 50` connected calls over `2.5 s` (`50 ms` spacing) cleanly proves the `MAX_STALENESS_MS < SSE_HEARTBEAT_SEC` failure mode (`43/50 = 86.0%` false `503`s at `500 ms / 2.0 s`), though `0.0%` false `503`s at `500 ms / 0.2 s` was measured on **zero-jitter LAN** rather than under `150 ms` WAN jitter as specified in `00_stage9_execution_plan.md`.

---

## 4. Benchmark Fairness (`sse_local` vs. `rfc7662_introspect` vs. `rfc7662_cached`)

- **Fairness Strengths:**
  - All 4 modes in E4 ran inside `agent-simulator` against the full live Docker stack (`Keycloak 26.2`, `PostgreSQL`, `revocation-broker`, `mcp-gateway`, `mock-resource`) with `0.0%` HTTP errors across `8,000` requests.
  - `IntrospectTTLCache` was implemented faithfully in `gateway/app/main.py`: JWT cryptographic validation and DPoP checks still execute before cache lookup, and `503` responses are never cached.
- **Fairness Caveats:**
  1. **Single-Token Best-Case Hit Ratio for `rfc7662_cached`:** `run_single_mode_bc()` sends all `200` requests per repetition using a single `agent_d` token (`97.23%` hit ratio at `1000 ms` TTL; `99.45%` at `5000 ms` TTL). This represents a **best-case** scenario for `rfc7662_cached`; under workloads with many concurrent agents or frequent token rotation, cache hit ratios would drop and latency would regress toward `rfc7662_introspect`, whereas `sse_local` performance is invariant to token churn.
  2. **Harness-Dependent Stale-Accept Counts:** In Part C, `16` stale accepts (`1000 ms` TTL) and `141` stale accepts (`5000 ms` TTL) were generated by a single sequential polling loop sleeping `20 ms` (`asyncio.sleep(0.02)`). The *counts* (`16`, `141`) are an artifact of the `20 ms` polling rate (`~1` poll per `~35–60 ms` RTT), whereas the *stale-window durations* (`1096.99 ms`, `5106.45 ms`) are genuine properties of `TTL`.

---

## 5. Unsupported Claims, Weaknesses & Misinterpretations to Flag

1. **E1 `gateway_overhead_ms` Must Not Be Cited:** `0.0 (0.0)` and `0.0 (16.0)` ms in `e1_benchmark_report.md` and `e1_benchmark_results.json` are Windows `time.monotonic_ns()` tick-quantization artifacts (~15.6 ms), not real gateway latency. Only E1's `client_rtt_ms` (`+0.5783 ms` DPoP) and `revocation_proc_ms` (`+0.2315 ms` SET sign+verify) should be cited, and E1 should be explicitly qualified as an `N=30` in-process ASGI microbenchmark (not a full Docker Exp C matrix).
2. **E2 `tc netem` Bidirectional / Harness Coupling:** `tc netem` shaped egress `eth0` on *both* `revocation-broker` and `mcp-gateway`. Consequently, `prop_p50_ms` (`681.49 ms` at `50 ms` delay up to `7034.17 ms` at `500 ms` delay) includes `revoke_branch` HTTP RTT, SSE delivery, `_wait_gateway_seq` polling RTTs, and the `agent-c` check—not pure broker-to-gateway SSE propagation latency.
3. **E4 Part A Zero-Jitter Qualification:** E4 Part A's `0.0%` false `503`s at `MAX_STALENESS_MS = 500 ms` (`SSE_HEARTBEAT_SEC = 0.2 s`) holds under Docker bridge LAN conditions; it was **not** combined with `tc netem` WAN jitter (`150 ms`), so the safe minimum threshold under WAN jitter remains unmeasured.
4. **E4 Throughput Claim Framing:** Reports should state that `sse_local` (`51.10 RPS`) **matches** cached RFC 7662 throughput (`46.56–47.11 RPS`, overlapping 95% CIs) while **eliminating** the `1–5 s` stale-acceptance window (`0` vs. `16`/`141` stale accepts) and outperforming uncached `rfc7662_introspect` (`31.74 RPS`) by `1.61x` (statistically significant).
5. **E3 Scope Delta vs. Plan:** E3 tested `N = 2` replicas directly (not `N = 3` behind a reverse proxy with `100` concurrent revocations / `1,000` tool calls), which should be stated accurately in the final Stage 9 synthesis.
