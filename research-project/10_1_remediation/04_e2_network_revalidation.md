# Stage 10.1 Experiment B2: Kernel `tc netem` Network Fault Revalidation

**Status:** `PASS`  
**Runner Script:** [`architecture_03/experiments/workloads/b2_netem_revalidation.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/b2_netem_revalidation.py)  
**Raw Results:** [`research-project/10_1_remediation/07_raw_results/b2_netem_raw.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b2_netem_raw.json)  
**Summary JSON:** [`research-project/10_1_remediation/07_raw_results/b2_netem_summary.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b2_netem_summary.json)

---

## 1. Remediation Objectives (Addressing Stage 9 E2 Gaps)

Stage 9 E2 (`e2_netem_results.json`) suffered from two methodological limitations:
1. **Underpowered propagation sample size (`prop_trials = 5`):** `p95` and `p99` propagation latencies were statistically invalid at $n = 5$ and had to be retracted in A6.
2. **Container-wide `/proc/net/snmp` `TcpRetransSegs`:** Mixed non-SSE traffic (e.g., host-to-container HTTP API calls) with the `revocation-broker` $\leftrightarrow$ `mcp-gateway` SSE stream.

Experiment B2 remediates both on the updated `arch03-lab` stack (with A1–A4 security and timer fixes):
- **High-$N$ Propagation Trials:** $N = 100$ revocation propagation trials per `tc netem` condition ($800$ total propagation trials across 8 conditions), justifying `p50`, `p95`, and `p99` percentiles.
- **Link-Isolated Kernel `tc netem`:** Uses `prio` (`priomap 0 ... 0`) + `u32` destination-IP filtering on `eth0` in both `arch03-revocation-broker` (`172.19.0.5`) and `arch03-mcp-gateway` (`172.19.0.6`) so fault injection targets **only** traffic between the broker and gateway.
- **SSE-Port-Isolated TCP Retransmissions:** Uses `ss -ti` filtered specifically to port `8001` between `172.19.0.5` and `172.19.0.6`, parsing `retrans:<curr>/<total>` before and after each condition.
- **Separate Disconnect/Reconnect Recovery:** $N = 10$ `docker pause`/`unpause` trials on `arch03-revocation-broker`, reporting all 10 individual values alongside `min`, `median`, `max`, and `mean` (without `p95`/`p99` since $N < 100$).

---

## 2. Exact Commands & Verification Evidence

### Stack Startup & Teardown
```powershell
docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml up -d --build --wait
.venv\Scripts\python.exe architecture_03/experiments/workloads/b2_netem_revalidation.py
docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml down
```

### Kernel `tc netem` Link-Isolation Example (`jitter_100ms_25ms_normal`)
Applied inside `arch03-revocation-broker` (targeting `172.19.0.6/32`) and symmetrically inside `arch03-mcp-gateway` (targeting `172.19.0.5/32`):
```sh
tc qdisc del dev eth0 root 2>/dev/null || true
tc qdisc add dev eth0 root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc add dev eth0 parent 1:3 handle 30: netem delay 100ms 25ms distribution normal
tc filter add dev eth0 protocol ip parent 1:0 prio 1 u32 match ip dst 172.19.0.6/32 flowid 1:3
```
Verified `tc qdisc show dev eth0`:
```text
qdisc prio 1: root refcnt 25 bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
qdisc netem 30: parent 1:3 limit 1000 delay 100ms  25ms seed 14976296151349052123
```
Cleaned up after each condition (`tc qdisc del dev eth0 root`) and verified `qdisc noqueue 0: root refcnt 2`.

### SSE-Port-Isolated `ss -ti` Evidence (`loss_5pct` on `arch03-revocation-broker`)
Command: `ss -ti "sport = :8001 and dst 172.19.0.6"`
- **Before `loss_5pct`:**
  `ESTAB 0 0 172.19.0.5:8001 172.19.0.6:58448 ... bytes_retrans:1036 ... segs_out:3196 segs_in:813 ... retrans:0/2`
- **After `loss_5pct`:**
  `ESTAB 0 0 172.19.0.5:8001 172.19.0.6:58448 ... bytes_retrans:2072 ... segs_out:3298 segs_in:907 ... retrans:0/4`
- **Delta:** `+2` SSE-port TCP retransmissions (`+1,036` bytes retransmitted), `sse_socket_reconnected: false`.

---

## 3. Per-Condition Results ($N = 100$ Propagation Trials Each)

Each trial measures `total_prop_ms` (from `revoke_node(agent_b)` start through gateway `head_seq >= rev.seq` convergence to `agent_c` enforcement check), `sse_converge_ms` (broker ACK to gateway `head_seq` sync), `Agent C` HTTP status, `Agent D` (unaffected sibling) HTTP status, gateway staleness, and SSE-port TCP retransmissions.

| Condition | $N$ | Total Prop p50 (ms) | Total Prop p95 (ms) | Total Prop p99 (ms) | Total Prop Max (ms) | SSE Converge p50 (ms) | Agent C `401` | Agent D `200` | False `503` (Agent D) | Unauth Accept | Stale Obs / Max (ms) | SSE Retrans (Broker / GW) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_0ms_0pct` | 100 | 20.12 | 32.99 | 75.31 | 83.95 | 4.22 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 0 / 0 |
| `delay_50ms` | 100 | 74.37 | 81.03 | 86.80 | 89.63 | 59.95 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 0 / 0 |
| `delay_100ms` | 100 | 125.61 | 138.20 | 149.67 | 179.01 | 109.68 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 0 / 0 |
| `delay_250ms` | 100 | 272.41 | 282.69 | 324.08 | 337.73 | 258.05 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 1 / 0 |
| `delay_500ms` | 100 | 522.36 | 530.56 | 534.84 | 543.63 | 507.42 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 1 / 0 |
| `jitter_100ms_25ms_normal` | 100 | 123.18 | 166.32 | 177.44 | 194.14 | 108.51 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 0 / 0 |
| `loss_1pct` | 100 | 18.50 | 27.83 | 73.93 | 84.60 | 4.17 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 0 / 0 |
| `loss_5pct` | 100 | 17.36 | 23.19 | 237.22 | 242.14 | 3.98 | 100/100 | 100/100 | 0 (0.0%) | 0 | 0 / 0.0 | 2 / 0 |

---

## 4. Disconnection & SSE Reconnection Recovery ($N = 10$)

Each trial paused `arch03-revocation-broker` for `1.0 s`, unpaused it, revoked `Agent C`, waited for gateway `head_seq >= rev.seq`, and verified `Agent C` (`401`) and `Agent D` (`200`). Because $N = 10 < 100$, only `min`, `median`, `max`, `mean`, and all 10 individual values are reported:

- **All 10 Recovery Latencies (ms):** `21.91`, `17.14`, `19.69`, `27.94`, `21.97`, `31.45`, `16.13`, `17.69`, `18.54`, `20.68`
- **Summary (ms):** `min = 16.13`, `median = 20.18`, `max = 31.45`, `mean = 21.31`
- **Security & Availability:** `10/10` `Agent C` denied (`401`), `10/10` `Agent D` allowed (`200`), `0` unauthorized acceptances, `0` false `503`s.

---

## 5. Key Findings & Limitations

1. **Linear Propagation Scaling Under Link-Isolated Delay:** `sse_converge_ms` p50 tracked the injected one-way `tc netem` delay (`4.22 ms` $\rightarrow$ `59.95 ms` $\rightarrow$ `109.68 ms` $\rightarrow$ `258.05 ms` $\rightarrow$ `507.42 ms`), confirming that Stage 9 E2's multi-second propagation times (`7,034 ms` at `500 ms`) were largely inflated by shaping all container egress (including host $\leftrightarrow$ container setup/polling calls) rather than only the SSE link.
2. **Kernel TCP RTO Tail Under 5% Packet Loss:** `loss_5pct` preserved low median propagation (`17.36 ms` p50) while exhibiting a sharp `p99` tail jump (`237.22 ms`, `max = 242.14 ms`) consistent with the observed `rto:208 ms` and `+2` SSE-port TCP retransmissions on `arch03-revocation-broker`.
3. **Zero Security or Availability Regressions Across 810 Trials:** Across all `800` `tc netem` trials and `10` pause/unpause recovery trials, `Agent C` was denied (`401`) in `810/810` cases (`0` unauthorized acceptances), `Agent D` succeeded (`200`) in `810/810` cases (`0` false `503`s), and `gw_stale` remained `false` (`0` stale observations) under `MAX_STALENESS_MS = 5000 ms` and `SSE_HEARTBEAT_SEC = 2 s`.
4. **Limitations:**
   - Single-host Docker bridge network (`arch03_isolated_net` on Windows 11 + WSL2); `tc netem` emulates WAN delay/jitter/loss synthetically.
   - `MAX_STALENESS_MS` (`5000 ms`) was never breached because `500 ms` delay and `1.0 s` broker pause both recovered well within `5000 ms`.
   - `sse_pause_unpause_recovery` used $N = 10$ trials, so `p95`/`p99` are intentionally omitted for reconnect recovery.
