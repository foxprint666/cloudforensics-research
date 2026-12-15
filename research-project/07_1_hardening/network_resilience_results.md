# Network Resilience & Fault-Injection Results (Work Package B — Stage 7.1)

**Experiment ID:** `wp_b_network_resilience`  
**Workload Script:** [`exp_network_resilience.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_network_resilience.py)  
**Result Artifacts:** [`exp_network_resilience.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json), [`exp_network_resilience.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.csv)  
**Timestamp (`timestamp_ns`):** `1797056974838650900` *(Post-Fix Revalidation)*  
**Overall Suite Status (`passed`):** **`true`**

---

## 1. Fault-Injection Mechanism (`async_fault_proxy`)

[`exp_network_resilience.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_network_resilience.py) uses **`AsyncFaultProxy`** (`mechanism: "async_fault_proxy"`, `RANDOM_SEED=42`) with `time.perf_counter_ns()` timing because `tc` (`iproute2`) is absent in `python:3.12-slim`.

---

## 2. Single-Variable Latency & Packet-Loss Measurements (`N = 30` / Condition, `0` Errors)

| Condition | Mechanism | Requests | Errors | Min (ms) | Median / p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Mean (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`latency_50ms`** | `async_fault_proxy` | `30` | `0` | `120.3921` | `123.216` | `125.9738` | `184.6011` | `208.4728` | `126.0518` |
| **`latency_100ms`** | `async_fault_proxy` | `30` | `0` | `211.5778` | `217.4634` | `234.3435` | `301.3348` | `328.5424` | `224.0973` |
| **`latency_250ms`** | `async_fault_proxy` | `30` | `0` | `520.9868` | `526.7704` | `533.0944` | `707.6114` | `778.183` | `535.0496` |
| **`latency_500ms`** | `async_fault_proxy` | `30` | `0` | `1015.4442` | `1024.3964` | `1036.0894` | `1393.3378` | `1538.4664` | `1041.5415` |
| **`packet_loss_1pct`** | `async_fault_proxy` | `30` | `0` | `7.2963` | `10.1303` | `14.3825` | `18.6603` | `20.282` | `10.4174` |
| **`packet_loss_5pct`** | `async_fault_proxy` | `30` | `0` | `8.5762` | `12.1643` | `17.0952` | `18.2183` | `18.3683` | `12.3627` |

---

## 3. Protocol Resilience & Recovery Tests (`passed: true`)

- **SSE Drop & Reconnect (`sse_drop_reconnect`):** `sse_recovery_ms = 5.152 ms`, `gateway_head_seq = 13467`, `revoked_c_status = 401`, `passed = true`.
- **Duplicate & Out-of-Order (`duplicate_and_out_of_order`):** `duplicate_idempotent_replay = true`, `out_of_order_passed = true` (`"http_409"`), `passed = true`.
- **Broker & Gateway Restarts (`service_restarts`):** `broker_restart_rc = 0` (`broker_healthy: true`), `gateway_restart_rc = 0` (`gateway_healthy: true`), `revoked_b_status = 401`, `healthy_d_status = 200`, `passed = true`.

---

## 4. Consistency Model & Limitations

Under `broker_sse`, `mcp-gateway` provides **bounded-staleness eventual consistency** (`MAX_STALENESS_MS = 5000 ms`) with fail-closed `503` enforcement, monotonic `seq` deduplication, and snapshot resync across restarts. Limitations: `async_fault_proxy` operates at TCP accept/pipe rather than kernel `tc netem`, and `N = 30` with `0` errors yields a 95% Clopper-Pearson upper bound of `9.50%` while HTTP keep-alive reduces new TCP handshakes exposed to accept-time `drop_prob`.
