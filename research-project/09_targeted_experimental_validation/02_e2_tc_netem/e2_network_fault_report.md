# Stage 9 — E2: Kernel-Level Network Fault Injection (`tc netem`) Report

**Verdict:** **`PASS`**  
**Branch:** `stage-9-targeted-validation`  
**Compose Override:** [`infrastructure/compose/arch03.e2-netem.override.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.e2-netem.override.yaml)  
**Runner Script:** [`run_e2_netem.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/02_e2_tc_netem/run_e2_netem.py)  
**Raw Artifacts:** [`e2_netem_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e2_netem_results.json), [`e2_netem_results.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e2_netem_results.csv)

---

## 1. Objective & Kernel Fault-Injection Setup

Stage 7.1 Exp D relied on a user-space `AsyncFaultProxy` (`N = 30` requests/condition). Stage 9 E2 replaces user-space proxying with **Linux kernel `tc netem` (`sch_netem`)** inside Docker containers (`CAP_NET_ADMIN` + `iproute2`) on WSL2 (`6.6.87.2-microsoft-standard-WSL2`), shaping egress traffic on `eth0` of both `arch03-revocation-broker` and `arch03-mcp-gateway`.

Each of the 10 scenarios executes:
1. **`N` concurrent `agent-d` tool calls** (`N = 100, c = 10` for delay/jitter scenarios; `N = 500, c = 20` for all packet-loss scenarios), recording full raw per-request RTT vectors via `time.perf_counter_ns()`.
2. **5 revocation propagation trials** (`revoke(agent-b)` $\rightarrow$ gateway `head_seq` sync $\rightarrow$ `agent-c` `401` check $\rightarrow$ `agent-d` `200` check).
3. **1 SSE pause/unpause recovery trial** (`docker pause arch03-revocation-broker` 1.0 s $\rightarrow$ `unpause` $\rightarrow$ revoke `agent-c` $\rightarrow$ gateway convergence).
4. **Linux `/proc/net/snmp` `Tcp:RetransSegs` delta** on both `arch03-revocation-broker` and `arch03-mcp-gateway`.

---

## 2. Observed Results (All 10 Scenarios)

| Scenario | $N$ | Conc | 200 OK | 503 | Err | RTT p50 (ms) | RTT p95 (ms) | RTT p99 (ms) | RTT Max (ms) | Prop p50 (ms, $n=5$) | Prop p95/p99 | SSE Rec (ms) | Unauth | Legit Denied | Retrans (Broker / GW) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `delay_0ms_loss_0pct` | 100 | 10 | 100 | 0 | 0 | 51.58 | 93.52 | 128.01 | 205.23 | 23.92 | *superseded ($n=5$)* | 19.52 | 0 | 0 | 0 / 0 |
| `delay_50ms_loss_0pct` | 100 | 10 | 100 | 0 | 0 | 114.39 | 235.86 | 246.72 | 247.03 | 681.49 | *superseded ($n=5$)* | 624.42 | 0 | 0 | 0 / 0 |
| `delay_100ms_loss_0pct` | 100 | 10 | 100 | 0 | 0 | 211.46 | 428.30 | 435.63 | 435.94 | 1329.29 | *superseded ($n=5$)* | 1323.69 | 0 | 0 | 0 / 0 |
| `delay_250ms_loss_0pct` | 100 | 10 | 100 | 0 | 0 | 510.27 | 1033.14 | 1037.09 | 1040.00 | 3532.58 | *superseded ($n=5$)* | 3277.99 | 0 | 0 | 1 / 0 |
| `delay_500ms_loss_0pct` | 100 | 10 | 100 | 0 | 0 | 1011.27 | 2038.65 | 2045.97 | 2046.37 | 7034.17 | *superseded ($n=5$)* | 6527.71 | 0 | 0 | 1 / 0 |
| `delay_0ms_loss_1pct` | 500 | 20 | 500 | 0 | 0 | 97.14 | 303.47 | 466.65 | 605.61 | 21.19 | *superseded ($n=5$)* | 15.64 | 0 | 0 | 3 / 21 |
| `delay_0ms_loss_5pct` | 500 | 20 | 500 | 0 | 0 | 89.92 | 314.48 | 547.34 | 1075.38 | 23.42 | *superseded ($n=5$)* | 221.56 | 0 | 0 | 15 / 133 |
| `delay_100ms_loss_1pct` | 500 | 20 | 500 | 0 | 0 | 210.90 | 436.36 | 667.58 | 691.14 | 1337.60 | *superseded ($n=5$)* | 1322.29 | 0 | 0 | 2 / 22 |
| `delay_250ms_loss_5pct` | 500 | 20 | 500 | 0 | 0 | 509.70 | 1305.53 | 1729.04 | 2536.02 | 4010.81 | *superseded ($n=5$)* | 3768.97 | 0 | 0 | 26 / 105 |
| `delay_50ms_jitter_10ms` | 100 | 10 | 100 | 0 | 0 | 118.33 | 223.20 | 239.33 | 256.63 | 706.13 | *superseded ($n=5$)* | 601.39 | 0 | 0 | 0 / 0 |

---

## 3. Key Findings

1. **Zero Unauthorized Accepts & Zero Errors Across 2,600 Tool Calls + 50 Revocation Trials:** Every scenario achieved `200/200` (or `500/500`) HTTP `200 OK` on healthy `agent-d` traffic, `0` false-positive `503`s (`MAX_STALENESS_MS = 5000 ms`, broker heartbeat `2 s`), `0` unauthorized `agent-c` accepts post-revocation, and `0` legitimate sibling denials.
2. **Real Kernel TCP Retransmission Behavior:** Unlike user-space `AsyncFaultProxy`, `tc netem` triggered genuine Linux kernel TCP retransmissions (`Tcp:RetransSegs` deltas of `21` and `133` on `mcp-gateway` at `1%` and `5%` loss), producing realistic tail-latency amplification (`delay_250ms_loss_5pct`: p50 `509.70 ms` vs. p99 `1729.04 ms`, max `2536.02 ms`).
3. **Propagation Scaling Under WAN Delay:** Because `tc netem` shaped egress on both `revocation-broker` and `mcp-gateway`, end-to-end measured propagation (`revoke_branch` HTTP round-trip + SSE event delivery + gateway status poll + `agent-c` check) scaled linearly with WAN delay (`23.92 ms` at `0 ms` to `7034.17 ms` at `500 ms`), while SSE pause/unpause recovery completed cleanly in every scenario.
4. **Methodology & Statistical Scope Notes (Stage 10.1 A6):**
   - **Underpowered `prop_trials=5` (`p95`/`p99` Removed/Superseded):** Because each scenario ran only $n=5$ revocation propagation trials, `p95`/`p99` propagation claims are statistically underpowered and have been removed from Table 2 (marked as **superseded pending Stage 10.1 B2** high-$N$ propagation testing).
   - **Boundary & Metric Distinction:** `RTT` columns measure end-to-end client request latency, whereas `Prop` measures end-to-end revocation-to-gateway enforcement visibility. **Broker revocation ACK does not equal global gateway convergence or in-flight request closure.**
   - In an initial run, `delay_250ms_loss_5pct` hit a stale HTTP/1.1 keep-alive disconnect (`RemoteProtocolError`) during unmeasured `build_delegation_tree` setup; adding keep-alive setup retries (without retrying measured tool calls) allowed all 10 scenarios to complete cleanly.
