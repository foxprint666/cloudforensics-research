# Stage 8 Quantitative Analysis: Experiments A, B, and D

All metrics below are independently recalculated by [recalculate_all.py](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/analysis_scripts/recalculate_all.py) directly from the immutable Stage 7.1 raw result files.

---

## 1. Experiment A: Expanded Race & Concurrency (`exp_race_expanded.json`)

### 1.1 Recalculated 12-Cell Matrix (6,400 Total Trials)

Across 3 trial counts ($N \in \{100, 500, 1000\}$) and 4 concurrency levels ($c \in \{1, 5, 10, 25\}$), **6,400 race trials** were executed covering all 7 concurrency/revocation scenarios. Across the entire matrix:
- **`post_sync_unauthorized_accepted` = 0 / 6,400**
- **`unauthorized_accepted` = 0 / 6,400**
- **`legitimate_rejected` = 0 / 6,400** (including `in_window_legitimate_rejected = 0` and `post_sync_legitimate_rejected = 0`)
- **`inconsistent_records` = 0 / 6,400**, **`failed_revocations` = 0 / 6,400**, **`errors` = 0**, **`retries` = 0**
- **`in_window_denied` = 509 / 8,212** concurrent in-window tool calls (**6.1982%**), demonstrating that revocation enforcement actively took effect mid-window before post-sync convergence.

| Trials ($N$) | Concurrency ($c$) | In-Window Calls | In-Window Allowed | In-Window Denied | Post-Sync Unauth Accepted | Legit Rejected | Errors / Retries | Trial p50 (ms) | Trial p95 (ms) | Trial p99 (ms) | Trial Max (ms) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 100 | 1 | 129 | 129 | 0 (0.0%) | 0 | 0 | 0 / 0 | 157.74 | 229.48 | 314.77 | 376.55 |
| 100 | 5 | 129 | 125 | 4 (3.1%) | 0 | 0 | 0 / 0 | 389.62 | 498.04 | 531.56 | 554.16 |
| 100 | 10 | 129 | 117 | 12 (9.3%) | 0 | 0 | 0 / 0 | 962.96 | 1323.84 | 1588.60 | 1590.45 |
| 100 | 25 | 129 | 121 | 8 (6.2%) | 0 | 0 | 0 / 0 | 2899.34 | 3620.58 | 3894.60 | 3895.42 |
| 500 | 1 | 642 | 642 | 0 (0.0%) | 0 | 0 | 0 / 0 | 150.64 | 217.49 | 304.62 | 378.79 |
| 500 | 5 | 642 | 613 | 29 (4.5%) | 0 | 0 | 0 / 0 | 406.81 | 590.46 | 690.71 | 725.04 |
| 500 | 10 | 642 | 547 | 95 (14.8%) | 0 | 0 | 0 / 0 | 923.75 | 1390.43 | 1805.12 | 2311.42 |
| 500 | 25 | 642 | 605 | 37 (5.8%) | 0 | 0 | 0 / 0 | 3308.88 | 3970.79 | 4108.68 | 4217.16 |
| 1000 | 1 | 1,282 | 1,282 | 0 (0.0%) | 0 | 0 | 0 / 0 | 143.99 | 191.28 | 292.57 | 334.84 |
| 1000 | 5 | 1,282 | 1,203 | 79 (6.2%) | 0 | 0 | 0 / 0 | 384.56 | 551.67 | 722.80 | 937.71 |
| 1000 | 10 | 1,282 | 1,101 | 181 (14.1%) | 0 | 0 | 0 / 0 | 804.23 | 1119.44 | 1437.49 | 1762.28 |
| 1000 | 25 | 1,282 | 1,218 | 64 (5.0%) | 0 | 0 | 0 / 0 | 3036.82 | 3532.25 | 3708.51 | 3991.44 |
| **Total** | **All** | **8,212** | **7,703** | **509 (6.2%)** | **0** | **0** | **0 / 0** | — | — | — | — |

![Experiment A Race Trial Matrix](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/figures/fig5_race_trial_matrix.png)

### 1.2 Statistical Rigor: Zero-Failure Upper Bounds & Correlation Caveats

Observing $k = 0$ failures in $N$ trials **never proves true failure probability $p = 0$**. Under an i.i.d. Bernoulli($p$) model, the exact one-sided 95% Clopper-Pearson upper confidence bound is $p_{\text{upper}} = 1 - 0.05^{1/N}$ (two-sided: $1 - 0.025^{1/N}$), and the Rule-of-Three approximation is $3/N$:

| Scope | Trials ($N$) | Observed Failures ($k$) | Clopper-Pearson 95% Upper (1-sided) | Clopper-Pearson 95% Upper (2-sided) | Rule-of-Three ($3/N$) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Overall Matrix (Single-Host, Post-Sync)** | **6,400** | 0 | **0.000468 (0.0468%)** | **0.000576 (0.0576%)** | **0.000469 (0.0469%)** |
| Pooled $N=1000$ | 4,000 | 0 | 0.000749 (0.0749%) | 0.000922 (0.0922%) | 0.000750 (0.0750%) |
| Pooled $N=500$ | 2,000 | 0 | 0.001497 (0.1497%) | 0.001843 (0.1843%) | 0.001500 (0.1500%) |
| Per-Concurrency ($c \in \{1,5,10,25\}$) | 1,600 | 0 | 0.001871 (0.1871%) | 0.002303 (0.2303%) | 0.001875 (0.1875%) |
| Individual Cell ($N=1000$) | 1,000 | 0 | 0.002991 (0.2991%) | 0.003682 (0.3682%) | 0.003000 (0.3000%) |
| Individual Cell ($N=500$) | 500 | 0 | 0.005974 (0.5974%) | 0.007351 (0.7351%) | 0.006000 (0.6000%) |
| Individual Cell ($N=100$) | 100 | 0 | 0.029513 (2.9513%) | 0.036217 (3.6217%) | 0.030000 (3.0000%) |

**Correlation, Scope & Independence Caveats:**
1. Trials within each batch share a single broker, PostgreSQL database, and SSE gateway instance on a single host, introducing temporal and resource-contention correlation (reflected in trial p50 rising from ~150 ms at $c=1$ to ~3,037–3,309 ms at $c=25$).
2. **Single-Host, Post-Sync Estimate with Non-Independence Limitations:** Because trials are not strictly independent ($N_{\text{eff}} \le 6,400$) and ran on a single host, the `0.0468%` one-sided Clopper-Pearson bound is strictly a **single-host, post-sync** estimate and an **optimistic** lower bound on the true upper failure-rate limit. Furthermore, **broker revocation ACK does not equal global gateway convergence or in-flight request closure**: `0 / 6,400` applies only to `post_sync_unauthorized_accepted` after SSE sync convergence, whereas `7,703 / 8,212` concurrent in-window calls were allowed prior to sync convergence (with `509 / 8,212` denied mid-window).
3. In the 600 stored `trial_samples`, `mint_vs_revoke_tight_window` produced 74 expected `409 Conflict` responses when minting a child after parent revocation—confirming atomic broker-side rejection of late child mints.

---

## 2. Experiment B: Fail-Closed HTTP 503 & Security Hardening (`exp_fail_closed_503.json`)

| Scenario / Suite | Condition | Observed Result | Upstream Hits (Stale) | Pass |
| :--- | :--- | :--- | :---: | :---: |
| **Scenario A** (`A_normal_operation`) | Broker connected, SSE active | Agent D: `200`, Agent C: `200` | N/A | Yes |
| **Scenario B** (`B_broker_disconnected_fail_closed_503`) | Broker paused $> 5000\text{ ms}$ (`stale=true`, `sse_connected=false`, `head_seq=13465`) | Agent D: **`503`** | **0** | Yes |
| **Scenario C** (`C_restore_and_verify_recovery`) | Broker unpaused, SSE restored (`stale=false`, `sse_connected=true`, `head_seq=13466`) | Agent D: `200`, Revoked C: `401` | N/A | Yes |
| **Scenario D** (`D_revoke_while_disconnected_then_restore`) | Stale window $\rightarrow$ restore $\rightarrow$ revoke Agent B (`seq=13466`) | Stale B/D: **`503`/`503`**; Restored B/D: `401`/`200` | **0** | Yes |
| **Auxiliary:** `exp_broker_auth.json` | Missing / invalid / valid `X-Admin-Key` across 3 endpoints | **9 / 9** (`401`/`403`/`200`–`201`) | — | Yes |
| **Auxiliary:** `exp_gateway_bypass.json` | Direct calls, replayed/legacy/rotated secrets | **7 / 7** (`403` blocked, `200` mediated) | — | Yes |

**Statistical Interpretation:** Experiment B is a deterministic state-machine verification ($n = 4$ fail-closed scenarios, $k = 0$ bypasses). Because $n = 4$ is small, a frequentist Clopper-Pearson 95% one-sided upper bound yields $1 - 0.05^{1/4} = 0.5271$ (52.71%); therefore, confidence in fail-closed enforcement rests on deterministic code-path coverage and zero upstream hits (`0/2` stale probes) rather than large-$n$ sampling.

---

## 3. Experiment D: Network Resilience & Fault Injection (`exp_network_resilience.json`)

### 3.1 Latency & Packet-Loss Injection (`AsyncFaultProxy`, $n = 30$ requests/condition)

| Condition | Mechanism | Requests | Errors | Error Rate | Min RTT (ms) | Median RTT (ms) | Mean RTT (ms) | p95 RTT (ms) | p99 RTT (ms) | Max RTT (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `latency_50ms` | `async_fault_proxy` | 30 | 0 | 0.0% | 120.39 | 123.22 | 126.05 | 125.97 | 184.60 | 208.47 |
| `latency_100ms` | `async_fault_proxy` | 30 | 0 | 0.0% | 211.58 | 217.46 | 224.10 | 234.34 | 301.33 | 328.54 |
| `latency_250ms` | `async_fault_proxy` | 30 | 0 | 0.0% | 520.99 | 526.77 | 535.05 | 533.09 | 707.61 | 778.18 |
| `latency_500ms` | `async_fault_proxy` | 30 | 0 | 0.0% | 1015.44 | 1024.40 | 1041.54 | 1036.09 | 1393.34 | 1538.47 |
| `packet_loss_1pct` | `async_fault_proxy` | 30 | 0 | 0.0% | 7.30 | 10.13 | 10.42 | 14.38 | 18.66 | 20.28 |
| `packet_loss_5pct` | `async_fault_proxy` | 30 | 0 | 0.0% | 8.58 | 12.16 | 12.36 | 17.10 | 18.22 | 18.37 |

- **Linear RTT Scaling:** Ordinary least-squares regression of Mean RTT against injected proxy delay yields $\text{RTT}_{\text{mean}} = 2.0386 \cdot L + 22.9993\text{ ms}$, matching the expected $2\times$ factor because `AsyncFaultProxy` delays both request and response streams by $L$ ms.
- **Zero-Error Upper Bound:** Across all **180** fault-proxy requests (120 latency + 60 packet loss), 0 errors occurred (one-sided 95% Clopper-Pearson upper bound: $p \le 0.0165$, Rule-of-Three: $0.0167$). Note that at $n=30$ with 1% or 5% TCP connection-drop probability, the expected number of dropped connections per 30-request run is $0.3$ and $1.5$, respectively (client retries or zero-drop realization prevented HTTP errors).

![Experiment D Network Resilience](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/figures/fig4_network_resilience.png)

### 3.2 SSE Drop, Ordering & Service Restart Recovery

- **SSE Drop & Reconnect:** Gateway recovered to `target_seq = 13467` in **`5.152 ms`**, enforcing `401` on revoked Agent C.
- **Duplicate & Out-of-Order Events:** Duplicate revocation replayed idempotently (`true`); out-of-order late child registration rejected with **`http_409`**.
- **Service Restarts:** Both `revocation-broker` and `mcp-gateway` restarted cleanly (`rc=0`, healthy), preserving `401` on revoked Agent B and `200` on healthy Agent D.
