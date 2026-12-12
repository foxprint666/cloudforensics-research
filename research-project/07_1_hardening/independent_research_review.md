# Stage 7.1 Independent Research Review (Section 11)

> [!NOTE]
> **Post-Revalidation Status Update (`#207`):** Following this review, `exp_fail_closed_503` (4/4 scenarios) and `exp_broker_auth` (9/9) were fixed and re-verified (`passed: true`), `exp_race_expanded` (`6,400` trials) was updated with `in_window_*` vs. `post_sync_*` separation (`0` post-sync leaks, `0` errors), and `exp_rfc7662_rebenchmark` was re-run with `error_rate_mean == 0.0` for both `sse_local` and `rfc7662_introspect` (explicitly reporting gateway-overhead p99 speedup `9.09x–821.30x` alongside end-to-end RTT p99 speedup `0.85x–2.86x` and throughput speedup `1.48x–2.93x`).


**Reviewer Role:** Independent Research Reviewer  
**Scope:** Experimental design, statistical methodology, baseline fairness, latency measurement, sample sizes, consistency claims, unsupported novelty claims, and reproducibility across Stage 7.1 hardening workloads and results.  
**Artifacts Inspected:**
- `architecture_03/experiments/workloads/stage7_1/*.py`
- `architecture_03/experiments/results/stage7_1_hardening/*.json` and `*.csv`
- `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt` and `benchmark_rfc7662_vs_sse.json`
- `architecture_03/gateway/app/main.py`, `architecture_03/agent-simulator/app/gateway_client.py`, `architecture_03/experiments/workloads/metrics.py`
- `research-project/07_1_hardening/hardening_overview.md`

---

## 1. Executive Summary

Stage 7.1 makes substantial engineering improvements over the Stage 7 baseline—specifically introducing `time.perf_counter_ns()` in `exp_rfc7662_rebenchmark.py`, 5-repetition Student-$t$ 95% confidence intervals, warmup exclusion (`20` requests), and expanded concurrency matrices (`100/500/1000` requests $\times$ `1/5/10/25` concurrency).

However, **an independent audit of the code and recorded artifacts reveals 3 Critical, 4 High, 3 Medium, and 2 Low severity findings**. Most critically:
1. Two of the six Stage 7.1 experiments (`exp_fail_closed_503.json` and `exp_broker_auth.json`) **actually failed (`"passed": false`)** in the recorded results, invalidating any "zero-failure" framing.
2. The `exp_race_expanded.py` benchmark (6,400 trials) contains **dead/collapsed scenario branches, discarded concurrent tool-call results, and a hardcoded `retries = 0` counter**, and only asserts post-convergence state rather than race-window behavior.
3. The headline **`352.12x` / `~355x` speedup** is an artifact of comparing in-process gateway overhead (`gateway_overhead_ns`) against uncached synchronous HTTP introspection to a CPU-capped Keycloak container; **end-to-end client RTT p99 speedup is only `0.82x–2.10x`** and **throughput speedup is `1.51x–2.00x`**.

| Severity | Count | Finding IDs |
| :--- | :---: | :--- |
| **Critical** | 3 | `F-01`, `F-02`, `F-03` |
| **High** | 4 | `F-04`, `F-05`, `F-06`, `F-07` |
| **Medium** | 3 | `F-08`, `F-09`, `F-10` |
| **Low** | 2 | `F-11`, `F-12` |

---

## 2. Detailed Findings

### F-01: Recorded Experiment Failures Contradict "Zero-Failure" Framing (`exp_fail_closed_503.json`, `exp_broker_auth.json`)
- **Severity:** **Critical**
- **Evidence:**
  - In `architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json`, top-level `"passed"` is `false`. Scenario `D_revoke_while_disconnected_then_restore` failed because `agent_b_http_status_while_disconnected` returned `401` (expected `503`) and `agent_d_http_status_while_disconnected` returned `200` (expected `503`). By the time `wait_for_http_ready` and `sim.revoke_node` completed after unpausing `arch03-revocation-broker`, the gateway SSE stream had already reconnected and cleared `stale`, defeating the test condition.
  - In `architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json`, top-level `"passed"` is `false`. All three valid-key checks (`create_delegation_valid_key`, `get_delegation_valid_key`, `revoke_branch_valid_key`) returned **HTTP `403`** instead of `200`/`201`, indicating a key mismatch between `SimulatorConfig().broker_admin_key` on the host and `BROKER_ADMIN_KEY` inside the running `arch03-revocation-broker` container.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json` lines 4 and 48–56.
  2. Inspect `architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json` lines 4 and 19–59.
- **Recommended Remediation:**
  1. Do not claim all Stage 7.1 checks passed until both suites are fixed and re-run with `"passed": true`.
  2. For `exp_fail_closed_503.py` Scenario D, issue the revocation *or* trigger the `503` check while the broker is still paused/disconnected (or force a deterministic SSE backoff window) rather than after `wait_for_http_ready()`.
  3. For `exp_broker_auth.py`, ensure `BROKER_ADMIN_KEY` is aligned across `.env` / Compose and `SimulatorConfig`.

---

### F-02: Collapsed Scenarios, Discarded Concurrent Results, and Hardcoded `retries = 0` in `exp_race_expanded.py` (6,400 Trials)
- **Severity:** **Critical**
- **Evidence:**
  - `exp_race_expanded.py` declares 7 scenarios (`RACE_SCENARIOS`, lines 41–49) across `(100 + 500 + 1000) × 4 = 6,400` trials, but lines 149–152 collapse scenarios 6 and 7 (`stale_token_replay_post_sync` and `sibling_preservation_under_load`) into a single `else:` branch that only calls `sim.revoke_node(target_node, reason=RevocationReason.TOKEN_TRANSPLANTATION)`—neither replaying stale tokens under distinct pre/post-sync timing nor stressing sibling preservation differently from any other scenario.
  - In `concurrent_tool_calls_during_revoke` (lines 101–114), `burst_calls()` executes 3 `sim.call_tool_as(tree.agent_c, ...)` calls concurrently with `do_rev()` **and discards all return values** (`http_status`, `decision`, errors).
  - In `multi_branch_cascade_race` (lines 141–148), `await call_d()` is executed **sequentially after** `revoke_node` (not concurrently) and its return value is **also discarded**.
  - `retries = 0` (line 62) is **never incremented anywhere** in `exp_race_expanded.py`, yet `retries: 0` is reported as an empirical zero-retry result across all 12 rows of `exp_race_expanded.csv`.
  - Lines 154–155 `await wait_for_gateway_seq(sim, rev_seq, timeout_s=10.0)` **before** running the post-sync checks (`c_out`, `d_out`). Consequently, the 6,400-trial matrix measures **post-convergence enforcement**, not true race-window safety (e.g., whether an in-flight call during SSE propagation was accepted or whether `mint_vs_revoke_tight_window` leaked an active child).
- **Reproduction Steps:**
  1. Read `architecture_03/experiments/workloads/stage7_1/exp_race_expanded.py` lines 62, 101–114, 141–155, and 176–192.
- **Recommended Remediation:**
  1. Implement distinct, verifiable logic for `stale_token_replay_post_sync` and `sibling_preservation_under_load`.
  2. Capture and assert on all concurrent `burst_calls()` and `call_d()` outcomes, and track actual HTTP/network retries if reported.
  3. Separate **in-window race checks** (before `wait_for_gateway_seq`) from **post-convergence consistency checks** (after `wait_for_gateway_seq`).

---

### F-03: Baseline Fairness Distortion & Misleading `352.12x` / `~355x` Speedup Claim (RFC 7662 vs. Broker SSE)
- **Severity:** **Critical**
- **Evidence:**
  - The Stage 7 baseline (`architecture_03/experiments/results/stage7_baseline/benchmark_rfc7662_vs_sse.json`, line 57) reports `"p99_speedup_x": 352.12` from a single unrepeated `n=200, concurrency=10` run by dividing `gateway_overhead_stats.p99_ms`: `152.6427 / 0.4335 = 352.12`.
  - In `gateway/app/main.py` (lines 264–308), `BROKER_SSE` checks an in-memory dictionary (`cache.is_revoked()`), whereas `RFC7662_INTROSPECT` performs an **uncached synchronous HTTP POST** to Keycloak (`/realms/.../protocol/openid-connect/token/introspect`) on every single tool call, against a Keycloak container capped at `1.50` CPU and `1280M` RAM (`hardening_overview.md`, line 42).
  - In Stage 7.1's 5-repetition matrix (`exp_rfc7662_rebenchmark_comparison.json`), `gw_p99_speedup_x` varies by **180×** across configurations—from **`7.42x`** (`100 req, c=5`) to **`1336.03x`** (`100 req, c=25`)—driven by Keycloak introspection queuing (`rfc_gw_p99_ms` climbing from `10.68 ms` at `c=1` to `606.36 ms` at `c=25`).
  - Crucially, when measured **end-to-end at the client** (`exp_rfc7662_rebenchmark_comparison.json`):
    - **Client RTT p99 speedup (`rtt_p99_speedup_x`) is only `0.82x` to `2.10x`** (at `100 req, c=5` it is `0.84x`, and at `1000 req, c=5` it is `0.82x`—meaning SSE had *worse* client p99 RTT than RFC 7662 in those configurations).
    - **Throughput speedup (`throughput_speedup_x`) is only `1.51x` to `2.00x`**.
- **Reproduction Steps:**
  1. Compare `gw_p99_speedup_x`, `rtt_p99_speedup_x`, and `throughput_speedup_x` across all 12 entries in `architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.json`.
  2. Inspect `architecture_03/gateway/app/main.py` lines 264–308.
- **Recommended Remediation:**
  1. Retire the single-point `352.12x` / `~355x` headline; report **end-to-end throughput speedup (`1.51x–2.00x`)** and **end-to-end client RTT speedup (`0.82x–2.10x`)** alongside **in-gateway revocation-check overhead speedup (`7.42x–1336.03x`)**, explicitly noting that the `RFC7662_INTROSPECT` baseline has **zero response caching** (RFC 7662 without short-TTL caching is a worst-case strawman).

---

### F-04: False Methodology Claim in `exp_rfc7662_rebenchmark.py` (Mode Order Not Randomized)
- **Severity:** **High**
- **Evidence:**
  - The module docstring of `exp_rfc7662_rebenchmark.py` (line 7) states: `"Randomizes mode order per repetition when running both modes."`
  - However, `run_rebenchmark_for_active_mode()` (lines 146–223) only benchmarks **one active mode** per invocation (`active_mode = mode_label or str(gw_status.get("enforcement_mode", "unknown"))`) and only shuffles `(requests, concurrency)` pairs (`rng.shuffle(configs)`, line 167). The two modes (`sse_local` and `rfc7662_introspect`) were run in separate sequential passes, leaving host thermal state, Docker daemon load, and JVM/Postgres cache state confounded across modes.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/exp_rfc7662_rebenchmark.py` lines 7 and 146–186.
- **Recommended Remediation:**
  1. Either implement true per-repetition mode-order randomization (e.g., via an admin/test mode-switch or alternating container runs) or correct the docstring and methodology text to state that **configuration order was randomized within each mode**, not mode order per repetition.

---

### F-05: Windows `time.monotonic_ns()` 15.6 ms Quantization Corrupts `exp_network_resilience.py` RTTs
- **Severity:** **High**
- **Evidence:**
  - Unlike `exp_rfc7662_rebenchmark.py` (which uses `time.perf_counter_ns()`), `exp_network_resilience.py` (line 149) records `out.client_rtt_ns / 1_000_000.0`, which is computed in `architecture_03/agent-simulator/app/gateway_client.py` (lines 64–70, 84) using `time.monotonic_ns()`.
  - On Windows (`Microsoft Windows NT 10.0.26300.0`), `time.monotonic_ns()` has ~15.625 ms (64 Hz) tick resolution. Consequently, in `exp_network_resilience.json`:
    - `packet_loss_1pct`: `min_ms: 0.0`, `median_ms: 15.0`, `p95_ms: 16.0`, `p99_ms: 16.0`, `max_ms: 16.0`.
    - `packet_loss_5pct`: `min_ms: 0.0`, `median_ms: 0.0`, `p95_ms: 16.0`, `p99_ms: 16.0`, `max_ms: 16.0`.
  - Sub-15 ms latencies are rounded to `0.0 ms` or `15.0/16.0 ms`, invalidating percentile accuracy.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json` lines 88–113.
  2. Inspect `architecture_03/agent-simulator/app/gateway_client.py` lines 64–70 and `exp_network_resilience.py` line 149.
- **Recommended Remediation:**
  1. Replace `time.monotonic_ns()` with `time.perf_counter_ns()` in `gateway_client.py` (or directly in `_measure_calls` in `exp_network_resilience.py`) and re-run `exp_network_resilience.py`.

---

### F-06: Schema Mismatch Bug in `wait_for_gateway_stale()` (`common.py` vs. `gateway/app/main.py`)
- **Severity:** **High**
- **Evidence:**
  - `common.py` lines 162–164 poll `/api/v1/gateway/status` for `"is_stale"` and `"cache_age_ms"`:
    ```python
    stale = bool(last_status.get("is_stale", False))
    age_ms = float(last_status.get("cache_age_ms", 0.0) or 0.0)
    ```
  - However, `gateway/app/main.py` lines 172–181 return `"stale"` (not `"is_stale"`) and **do not return `"cache_age_ms"` at all**. Therefore, `wait_for_gateway_stale()` never detects staleness and always blocks for the full `timeout_s`.
- **Reproduction Steps:**
  1. Compare `architecture_03/experiments/workloads/stage7_1/common.py` lines 151–169 with `architecture_03/gateway/app/main.py` lines 165–181.
- **Recommended Remediation:**
  1. Update `common.py` to check `last_status.get("stale", last_status.get("is_stale", False))` and optionally compute age from `last_sync_ns`, or expose `cache_age_ms` in `/api/v1/gateway/status`.

---

### F-07: Duplicate/Simulated Checks in `exp_gateway_bypass.py` Overstate Secret Rotation & Replay Coverage
- **Severity:** **High**
- **Evidence:**
  - In `exp_gateway_bypass.py`, Check 3 (`cross_container_replayed_secret`, line 113) sends `"replayed-stale-secret-v1"`, and Check 6 (`secret_rotation_mismatch_rejected`, line 159) sends `"rotated-secret-not-yet-synced"`. Both are arbitrary hardcoded strings that are functionally identical to Check 2 (`"wrong-gateway-secret-000"`, line 102).
  - Neither check actually captures a previously valid `X-Gateway-Secret` and replays it after rotation, nor rotates the secret on `mcp-gateway` / `mock-mcp-server`.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/exp_gateway_bypass.py` lines 100–120 and 157–166.
- **Recommended Remediation:**
  1. Either label Checks 3 and 6 accurately as static invalid-secret probes, or perform an actual secret rotation on `mock-mcp-server` / `mcp-gateway` and test that the prior secret is rejected (`403`) while the newly rotated secret succeeds (`200`).

---

### F-08: Statistical Methodology Gaps in `mean_ci95()` and `compute_mode_comparison()`
- **Severity:** **Medium**
- **Evidence:**
  - `common.py` (`mean_ci95`, lines 53–86) computes symmetric Student-$t$ 95% CIs (`df = 4, t_crit = 2.776` for `n = 5`) on `p95`, `p99`, and `max` latencies. Extreme-value tail quantiles are strongly right-skewed, so symmetric Student-$t$ intervals at `n = 5` can under-cover or produce nonsensical bounds (e.g., in `exp_rebenchmark_sse_local.json` lines 48–55, `gw_p99_ms_ci95` has `mean = 0.8965`, `std = 0.5739`, `ci95_low = 0.184`, `ci95_high = 1.6089`).
  - `sse_local` exhibits unexplained 15–20× tail spikes in specific cells (`gw_p99_ms_mean = 10.1325 ms` at `100/c=5` and `7.6418 ms` at `500/c=10`, vs `0.37–0.53 ms` in adjacent cells), likely from container GC/OS scheduling jitter, which are not investigated or Winsorized/reported as outliers.
  - `compute_mode_comparison()` (`exp_rfc7662_rebenchmark.py`, lines 129–143) divides point estimates (`rfc_mean / sse_mean`) without propagating uncertainty (e.g., Fieller's theorem or bootstrap ratio CI).
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/common.py` lines 53–86 and `exp_rfc7662_rebenchmark.py` lines 129–143.
  2. Inspect `architecture_03/experiments/results/stage7_1_hardening/exp_rfc7662_rebenchmark_comparison.json` lines 23, 93.
- **Recommended Remediation:**
  1. Increase repetitions (e.g., `n >= 10` or `15`), report non-parametric bootstrap 95% CIs (or median + IQR) for tail percentiles and speedup ratios, and document outlier causes for the `c=5` / `c=10` `gw_p99` spikes.

---

### F-09: `AsyncFaultProxy` Semantics Differ from `tc netem` Packet Loss & Double-Count Latency
- **Severity:** **Medium**
- **Evidence:**
  - Because `tc` is unavailable in the slim container (`mechanism: "async_fault_proxy"` in `exp_network_resilience.json`), `exp_network_resilience.py` falls back to `AsyncFaultProxy` (lines 44–104).
  - `AsyncFaultProxy` simulates `drop_prob` by **closing the entire TCP connection on accept** (`writer.close()`, line 71) rather than dropping individual IP packets (which would trigger TCP retransmission delays, not immediate connection resets). Moreover, in `exp_network_resilience.json` (`packet_loss_1pct`, `packet_loss_5pct`), `errors: 0` across 30 sequential calls—meaning `httpx` either transparently retried on a new connection or `0` drops occurred in that small sample.
  - For latency injection, `AsyncFaultProxy` sleeps `latency_ms` on connection accept (line 75) **and** on every `src.read(65536)` chunk in both directions (line 92), which is why `latency_50ms` yields `125.0 ms` median RTT and `latency_500ms` yields `1031.0 ms` median RTT (~2× the nominal one-way/RTT label).
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/exp_network_resilience.py` lines 65–104 and `exp_network_resilience.json` lines 6–114.
- **Recommended Remediation:**
  1. Clearly label `AsyncFaultProxy` latency as **per-hop / bidirectional stream delay** (~2× RTT impact) and note that `drop_prob` models **TCP connection resets**, not packet-level `tc netem` loss.

---

### F-10: Truncated Race Trial Data & Mode Label Inconsistency
- **Severity:** **Medium**
- **Evidence:**
  - `exp_race_expanded.py` line 245 saves only `"trial_samples": rows[:50]` per configuration, discarding `5,800` of the `6,400` individual trial records (`90.6%` of raw data) from `exp_race_expanded.json`.
  - `exp_rebenchmark_sse_local.json` records `"mode": "sse_local"` (passed via `--mode-label`), whereas `gateway/app/main.py` and `exp_fail_closed_503.json` report `"enforcement_mode": "broker_sse"`.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/exp_race_expanded.py` line 245.
  2. Compare `"mode"` in `exp_rebenchmark_sse_local.json` line 3 with `"enforcement_mode"` in `exp_fail_closed_503.json` line 17.
- **Recommended Remediation:**
  1. Persist full per-trial CSV/JSONL logs (e.g., via `append_jsonl` in `metrics.py`) for auditability, and standardize on `"broker_sse"` across all Stage 7.1 outputs.

---

### F-11: UTF-8 BOM in `stage7_baseline/SHA256SUMS.txt` Causes Naive Hash-Verification Mismatch
- **Severity:** **Low**
- **Evidence:**
  - All 10 baseline files in `architecture_03/experiments/results/stage7_baseline/` match their recorded SHA-256 digests (e.g., `benchmark_mode_rfc7662_introspect.json` = `b758e71cb89ac95d120ca55408553f1bfcb4deeb934ef2b1375de705a892f9e8`), **but** `SHA256SUMS.txt` begins with a UTF-8 BOM (`\xef\xbb\xbf`), causing standard `sha256sum -c` or naive Python `read_text()` parsers to report a mismatch on line 1.
- **Reproduction Steps:**
  1. Run a Python hash check reading `SHA256SUMS.txt` with `encoding="utf-8"` (without `-sig`); line 1 fails due to the leading `\ufeff`.
- **Recommended Remediation:**
  1. Re-save `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt` as plain UTF-8 without BOM and LF line endings.

---

### F-12: Underpowered Sample Size (`n=30`) and Lack of Warmup/CI in `exp_network_resilience.py`
- **Severity:** **Low**
- **Evidence:**
  - `exp_network_resilience.py` (`calls_per_condition=30`, `concurrency=1`, no warmup, 1 repetition) runs only 30 sequential calls per condition. At `1%` packet loss (`drop_prob=0.01`), the expected number of drops in 30 trials is `0.3` ($\Pr(0\text{ drops}) = 0.99^{30} \approx 74\%$), meaning the `1%` loss test is overwhelmingly likely to observe zero drops at all.
- **Reproduction Steps:**
  1. Inspect `architecture_03/experiments/workloads/stage7_1/exp_network_resilience.py` lines 169 and 218–244.
- **Recommended Remediation:**
  1. Increase `calls_per_condition` to at least `200–500` (with warmup excluded and multiple repetitions) so `1%` and `5%` fault injection has statistical power to observe and quantify fault recovery.

---

## 3. Challenge Coverage Summary

| Challenge Dimension | Assessment | Primary Findings |
| :--- | :--- | :--- |
| **Experimental Design** | Weakened by collapsed race branches, non-concurrent cascade test, and static dummy secret checks | `F-02`, `F-04`, `F-07`, `F-09` |
| **Statistical Methodology** | `perf_counter_ns` + warmup + 5-rep CIs added in WP-D, but `n=5` Student-$t$ on p99 and unpropagated ratio CIs remain flawed | `F-01`, `F-08` |
| **Baseline Fairness** | `352.12x` / `~355x` compares in-memory check vs. uncached Keycloak HTTP introspection; end-to-end throughput is `1.51x–2.00x` | `F-03` |
| **Latency Measurement** | `exp_network_resilience.py` suffers from 15.6 ms Windows `monotonic_ns()` quantization | `F-05` |
| **Sample Sizes (6,400 race trials)** | Large nominal count (`6,400`), but 2/7 scenarios are no-ops, burst results discarded, and raw trials truncated | `F-02`, `F-10`, `F-12` |
| **Consistency & Zero-Failure Claims** | Contradicted by `"passed": false` in `exp_fail_closed_503.json` and `exp_broker_auth.json` | `F-01`, `F-06` |
| **Unsupported Novelty Claims** | Any claim of 350×+ *end-to-end* speedup or validated 7-scenario race resilience is unsupported by the artifacts | `F-02`, `F-03`, `F-07` |
| **Reproducibility** | Baseline hashes match (aside from BOM), but `sse_local` vs `broker_sse` naming and truncated race logs hinder auditability | `F-10`, `F-11` |
