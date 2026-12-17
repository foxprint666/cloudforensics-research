# Stage 8 Evidence Inventory & Data Integrity Audit

**Scope:** Complete inventory of all immutable experimental artifacts produced in Stage 7 (`architecture_03/experiments/results/stage7_baseline/`) and Stage 7.1 (`architecture_03/experiments/results/stage7_1_hardening/`), covering Experiment A (Expanded Race & Concurrency), Experiment B (Fail-Closed HTTP 503 & Security Hardening), Experiment C (RFC 7662 vs Broker SSE Re-benchmark), and Experiment D (Network Resilience & Fault Injection).

**Source-Data Integrity Rule:** All Stage 8 recalculations and figures read exclusively from these immutable raw artifacts without modifying `architecture_03/` source code or `architecture_03/experiments/results/`.

---

## 1. Master Artifact Inventory Table

| Stage | Artifact File | Experiment / Role | Format & Size | Records / Trials | Integrity Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 7.1** | [exp_race_expanded.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_race_expanded.json) | **Exp A:** Expanded Race & Concurrency Matrix | JSON (500,294 B) | 12 configs; 6,400 total trials; 600 stored `trial_samples` | Verified (0 CSV mismatches) |
| **Stage 7.1** | [exp_race_expanded.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_race_expanded.csv) | **Exp A:** Matrix Summary Table | CSV (1,250 B) | 12 rows (3 trial counts × 4 concurrencies) | Verified against JSON `matrix` |
| **Stage 7.1** | [exp_fail_closed_503.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json) | **Exp B:** Fail-Closed HTTP 503 Verification | JSON (1,982 B) | 4 scenarios (`A`–`D`), `max_staleness_ms=5000` | Verified |
| **Stage 7.1** | [exp_fail_closed_503.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.csv) | **Exp B:** Scenario Status Summary | CSV (235 B) | 4 rows | Verified |
| **Stage 7.1** | [exp_broker_auth.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json) | **Exp B (Aux):** Broker Admin Auth Checks | JSON (1,343 B) | 9 auth checks (missing/invalid/valid key) | Verified |
| **Stage 7.1** | [exp_gateway_bypass.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_gateway_bypass.json) | **Exp B (Aux):** Gateway Bypass Prevention | JSON (1,082 B) | 7 bypass/secret rotation checks | Verified |
| **Stage 7.1** | [exp_rebenchmark_sse_local.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_sse_local.json) | **Exp C:** Broker SSE (`sse_local`) Re-benchmark | JSON (67,401 B) | 12 configs × 5 reps = 60 `raw_repetitions` (32,000 measured reqs) | Verified (0.0000 max diff) |
| **Stage 7.1** | [exp_rebenchmark_sse_local.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_sse_local.csv) | **Exp C:** Broker SSE Summary CSV | CSV (1,199 B) | 12 rows | Verified |
| **Stage 7.1** | [exp_rebenchmark_rfc7662_introspect.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_rfc7662_introspect.json) | **Exp C:** RFC 7662 (`rfc7662_introspect`) Re-benchmark | JSON (68,821 B) | 12 configs × 5 reps = 60 `raw_repetitions` (32,000 measured reqs) | Verified (0.0000 max diff) |
| **Stage 7.1** | [exp_rebenchmark_rfc7662_introspect.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rebenchmark_rfc7662_introspect.csv) | **Exp C:** RFC 7662 Summary CSV | CSV (1,363 B) | 12 rows | Verified |
| **Stage 7.1** | [exp_rfc7662_rebenchmark_comparison.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.json) | **Exp C:** Mode Comparison Ratios | JSON (4,754 B) | 12 paired comparisons | Verified (0.0000 max diff) |
| **Stage 7.1** | [exp_rfc7662_rebenchmark_comparison.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.csv) | **Exp C:** Mode Comparison CSV | CSV (1,047 B) | 12 rows | Verified |
| **Stage 7.1** | [exp_network_resilience.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json) | **Exp D:** Network Resilience & Fault Injection | JSON (3,421 B) | 4 latency levels (120 reqs) + 2 loss levels (60 reqs) + SSE/restart checks | Verified |
| **Stage 7.1** | [exp_network_resilience.csv](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.csv) | **Exp D:** Fault-Injection Summary CSV | CSV (449 B) | 6 rows (4 latency + 2 packet loss) | Verified |
| **Stage 7.1** | [SHA256SUMS.txt](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt) | Stage 7.1 Checksum Manifest | Text (1,512 B, UTF-8 no BOM) | 16 Stage 7.1 hardening files | Verified (added in Stage 10.1) |
| **Stage 7** | [benchmark_race_100.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/benchmark_race_100.json) | Baseline Race Benchmark (pre-hardening) | JSON (43,130 B) | 100 trials (legacy baseline) | Preserved in SHA256SUMS |
| **Stage 7** | [benchmark_rfc7662_vs_sse.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/benchmark_rfc7662_vs_sse.json) | Baseline Single-Run Benchmark (pre-hardening) | JSON (1,304 B) | 200 reqs × 1 run/mode (`c=10`, no warmup exclusion) | Preserved; superseded by Exp C |
| **Stage 7** | [test_failure_security.json](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/test_failure_security.json) | Baseline Failure & Security Suite | JSON (1,212 B) | 9 security checks | Preserved |
| **Stage 7** | [SHA256SUMS.txt](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt) | Baseline Checksum Manifest | Text (949 B, UTF-8 no BOM) | 10 Stage 7 baseline files | Verified (normalized to UTF-8 no BOM in Stage 10.1) |

---

## 2. Per-Experiment Parameters, Trials & Methodology

### Experiment A: Expanded Race & Concurrency (`exp_race_expanded.py`)
- **Parameters:** `trials` $\in \{100, 500, 1000\}$; `concurrency` $\in \{1, 5, 10, 25\}$; total matrix = 12 cells = **6,400 trials**.
- **Scenarios Covered (7):** `mint_vs_revoke_tight_window`, `concurrent_tool_calls_during_revoke`, `out_of_order_late_child_registration`, `duplicate_concurrent_revocations`, `multi_branch_cascade_race`, `stale_token_replay_post_sync`, `sibling_preservation_under_load`.
- **Randomization & Timing:** `rng = random.Random(seed + trial_id)` with default `RANDOM_SEED = 42`, generating jittered timing offsets `offset_ms ~ U(-50.0, 50.0)`. Transient 502/503/504 or transport errors retried up to `max_retries=2` (0 retries observed across all 6,400 trials).
- **Raw vs. Aggregated:** `matrix` and `csv` store per-cell aggregates across all 6,400 trials; `configs[*].trial_samples` stores only the first **50 trials per cell** (600 samples total, **9.38%** of 6,400 trials) to cap JSON file size.

### Experiment B: Fail-Closed HTTP 503 & Security Hardening (`exp_fail_closed_503.py`, `exp_broker_auth.py`, `exp_gateway_bypass.py`)
- **Parameters:** `max_staleness_ms = 5000`; Docker container pause (`docker pause arch03-revocation-broker`) followed by `wait_s = 6.5 s` (`> 5000 ms`) to force gateway staleness.
- **Methodology:** Deterministic functional state-transition verification across 4 scenarios (`A` normal, `B` disconnected fail-closed 503, `C` restore & recovery, `D` revoke while disconnected then restore), paired with 9 broker admin API key checks and 7 gateway-bypass/secret-rotation checks.
- **Raw vs. Aggregated:** Per-scenario HTTP status codes, gateway status snapshots, and upstream audit hit counts (`mock_resource_hits`) are recorded directly in JSON.

### Experiment C: RFC 7662 vs Broker SSE Re-benchmark (`exp_rfc7662_rebenchmark.py`)
- **Parameters:** `requests` $\in \{100, 500, 1000\}$; `concurrency` $\in \{1, 5, 10, 25\}$; `repetitions = 5`; `warmup_excluded = 20` requests per repetition; `randomized_config_order = True` using `random.Random(42)`.
- **Total Workload:** 12 configs × 5 reps = **60 repetitions per mode**, totaling **32,000 measured requests per mode** (**64,000 total measured requests**, plus 2,400 excluded warmup requests).
- **Timing & Statistics:** Client-side timing via `time.perf_counter_ns()`. Gateway-local overhead extracted from response telemetry (`gateway_overhead_ns`). Two-sided 95% Student-$t$ confidence intervals computed with $df = 4$ ($t_{0.975, 4} = 2.7764$).
- **Raw vs. Aggregated:** `raw_repetitions` stores all 60 per-repetition summary records per mode (`throughput_rps`, `elapsed_s`, `errors`, `client_rtt_stats`, `gateway_overhead_stats`). Individual per-request latencies (32,000 samples/mode) are not persisted to disk; only per-repetition percentiles (`min`, `median`, `p95`, `p99`, `max`, `mean`) are stored.

### Experiment D: Network Resilience & Fault Injection (`exp_network_resilience.py`)
- **Parameters:** `calls = 30` requests per fault condition; latency injection $\in \{50, 100, 250, 500\}\text{ ms}$; packet loss $\in \{1\%, 5\%\}$; `seed = 42` (latency) and `42 + loss_pct` (packet loss).
- **Mechanism:** Recorded explicitly as `"async_fault_proxy"` (in-process `AsyncFaultProxy` TCP proxy), used as the documented fallback because `tc netem` / `NET_ADMIN` is unavailable in the slim containers.
- **Important Methodological Detail:** `AsyncFaultProxy.pipe()` injects `await asyncio.sleep(self.latency_ms / 1000.0)` on **both** the client-to-upstream pipe and the upstream-to-client pipe (plus initial connection setup), meaning an injected `latency_ms` parameter of $L$ ms adds $\approx 2L$ ms to round-trip time (confirmed by linear regression slope $2.0386\text{ ms/ms}$).

---

## 3. Identified Data Gaps, Biases & Inconsistencies

1. **Truncated Trial-Level Raw Logs in Exp A:** `exp_race_expanded.json` truncates `trial_samples` to 50 per cell (600 / 6,400 trials). While all aggregate counters (`in_window_calls`, `post_sync_unauthorized_accepted`, `p50/p95/p99/max`) cover all 6,400 trials, independent per-trial latency percentile recalculation from raw trials is only possible on the 600-trial subset.
2. **Per-Request Latency Vectors Omitted in Exp C:** `raw_repetitions` provides exact per-repetition summary statistics (60 records/mode), enabling exact recalculation of cross-repetition means, standard deviations, and 95% CIs, but not pooled empirical CDFs across all 32,000 individual requests.
3. **Single-Host Loopback / Docker Bridge Bias:** All experiments ran on a single Windows 11 host (`Windows-11-10.0.26300-SP0`) with Docker containers on a local bridge network. Absolute RTTs (e.g., 6–195 ms for SSE) reflect local container scheduling and PostgreSQL/ASGI contention rather than wide-area network propagation.
4. **Stage 7 vs. Stage 7.1 Headline Discrepancy:** Stage 7's single-run `benchmark_rfc7662_vs_sse.json` reported a `352.12x` `p99_speedup_x` based solely on **gateway-local** p99 overhead (`0.4335 ms` vs `152.6427 ms`) at a single configuration (`N=200, c=10`, no warmup exclusion). Stage 7.1's 12-config × 5-rep re-benchmark exposes that gateway-local p99 speedup ranges from `9.09x` to `821.30x`, whereas **end-to-end client RTT p99 speedup is `0.85x` to `2.86x`** (median `1.40x`) and **throughput speedup is `1.48x` to `2.93x`** (median `2.155x`).
5. **Checksum Manifest Remediation (Stage 10.1):** `stage7_baseline/` originally shipped `SHA256SUMS.txt` with a UTF-8 BOM, and `stage7_1_hardening/` did not ship a `SHA256SUMS.txt` manifest. In Stage 10.1 (A5), `stage7_baseline/SHA256SUMS.txt` was rewritten as UTF-8 without BOM (10 entries) and `stage7_1_hardening/SHA256SUMS.txt` was created as UTF-8 without BOM (16 entries), both excluding `SHA256SUMS.txt` itself (documented in [09_reproducibility_checklist.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/09_reproducibility_checklist.md)).
