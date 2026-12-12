# Fail-Closed Validation Results (Work Package A — Stage 7.1)

**Experiment ID:** `wp_a_fail_closed_503`  
**Workload Script:** [`exp_fail_closed_503.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_fail_closed_503.py)  
**Result Artifacts:** [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json), [`exp_fail_closed_503.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.csv)  
**Timestamp (`timestamp_ns`):** `1797056660544018100` *(Post-Fix Revalidation)*  
**Configured Staleness Threshold (`max_staleness_ms`):** `5000` ms  
**Overall Suite Status (`passed`):** **`true`** (All 4 Scenarios A, B, C, D passed)

---

## 1. Objective & Test Design

Work Package A verifies that `mcp-gateway` enforces **fail-closed HTTP `503`** behavior when its revocation state becomes stale (`now_ns - last_sync_ns > MAX_STALENESS_MS = 5000 ms`), prevents any upstream requests from reaching `mock-mcp-server` while stale, and recovers cleanly once connectivity to `revocation-broker` is restored via `docker network disconnect` / `docker network connect`.

---

## 2. Post-Fix Scenario Results Summary

From [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json):

| Scenario | Primary Actor | Observed HTTP Status | `mock_resource_hits` | Passed |
| :--- | :--- | :---: | :---: | :---: |
| **A: `A_normal_operation`** | `agent-d` (`agent-c`) | `200` (`200`) | — | **`true`** |
| **B: `B_broker_disconnected_fail_closed_503`** | `agent-d` | **`503`** | **`0`** | **`true`** |
| **C: `C_restore_and_verify_recovery`** | `agent-c` (`agent-d`) | **`401`** (`200`) | — | **`true`** |
| **D: `D_revoke_while_disconnected_then_restore`** | `agent-b` (`agent-d`) | **`503` while disc. / `401` after** (`503` / `200`) | **`0`** *(while stale)* | **`true`** |

---

## 3. Detailed Post-Fix Breakdown (`timestamp_ns: 1797056660544018100`)

- **Scenario A (`passed: true`):** `agent_d_status = 200`, `agent_c_status = 200`.
- **Scenario B (`passed: true`):** `docker network disconnect` severed `arch03-revocation-broker`. Gateway snapshot recorded `stale: true`, `sse_connected: false`, `head_seq: 13465`, `revoked_count: 27465`. `Agent D` received **`503`**, with **`0`** hits on `mock-mcp-server`.
- **Scenario C (`passed: true`):** `docker network connect` restored `arch03-revocation-broker`. Gateway recovered (`stale: false`, `sse_connected: true`, `head_seq: 13466`, `revoked_count: 27466`); `Agent D -> 200`, `Agent C -> 401`.
- **Scenario D (`passed: true`):** With `revocation-broker` hard-disconnected during revocation of `Agent B` (`rev_b_seq: 13466`), both `Agent B` and `Agent D` received **`503`** while disconnected (`mock_resource_hits_while_stale: 0`), and after network restoration `Agent B -> 401` while `Agent D -> 200`.

---

## 4. Resolved Pre-Fix Finding (Historical Baseline)

In the earlier pre-fix run (`timestamp_ns: 1796829504716754500`), Scenario D recorded `passed: false` (`Agent B -> 401`, `Agent D -> 200` during the "while disconnected" step) because `docker pause/unpause` preserved kernel TCP socket state and resumed the SSE stream before the probe ran. Switching to hard link tear-down (`docker network disconnect` / `connect`) and fixing hung-stream heartbeats resolved the defect (`passed: true`).
