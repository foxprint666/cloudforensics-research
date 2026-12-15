# Stage 9 — E3: Multi-Gateway Consistency & Deep-Tree `FOR UPDATE` Contention Report

**Verdict:** **`PASS`**  
**Branch:** `stage-9-targeted-validation`  
**Compose Override:** [`infrastructure/compose/arch03.e3-multigw.override.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.e3-multigw.override.yaml)  
**Runner Script:** [`run_e3_multigw.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/03_e3_multi_gateway/run_e3_multigw.py)  
**Raw Artifacts:** [`e3_multigw_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_multigw_results.json), [`e3_multigw_results.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_multigw_results.csv), [`e3_tree_scaling_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_tree_scaling_results.json), [`e3_tree_scaling_results.csv`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_tree_scaling_results.csv)

---

## 1. Parts A & B: Multi-Gateway Consistency Skew ($N = 2$ Replicas)

Deployed two independent `mcp-gateway` replicas (`arch03-mcp-gateway` on `:8002` and `arch03-mcp-gateway-2` on `:8004`), each maintaining its own in-memory `RevocationFilterCache` and SSE stream to `revocation-broker` (`:8001`).

### 1.1 Cross-Gateway Skew Distribution ($25$ Trials)
| Metric | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Mean (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **GW1 Enforcement ($T_{4,\text{gw1}} - T_0$)** | 16.7830 | 21.8032 | 24.4951 | 65.7216 | 78.6855 | 23.8396 |
| **GW2 Enforcement ($T_{4,\text{gw2}} - T_0$)** | 16.2165 | 22.1210 | 25.8412 | 65.3384 | 77.6905 | 24.1532 |
| **Cross-Gateway Skew ($|T_{4,\text{gw1}} - T_{4,\text{gw2}}|$)** | 0.4779 | **0.5498** | 1.5351 | 2.3458 | 2.5957 | 0.7658 |

- **Inversion Trials / Skew Accepts:** `0 / 25` trials showed any `200`/`401` inversion (`total_accepted_during_skew: 0`), and `0 / 25` trials had sibling (`agent-d`) errors.

### 1.2 Restart & Partition Recovery Checks
- **GW1 Restart During Revocation:** Restarted `arch03-mcp-gateway` while revoking `agent-b`. Both GW1 and GW2 converged and returned `401` for `agent-b` and `200` for `agent-d` (`passed: true`).
- **GW2 Isolation Past `MAX_STALENESS_MS` (`5000 ms`):** Applied a `tc` `u32` filter on `arch03-mcp-gateway-2` dropping 100% of egress packets to `revocation-broker` (`172.19.0.5`) for `6.2 s`, then revoked `agent-b`:
  - During isolation: GW1 returned **`401`** for `agent-b`, while isolated GW2 failed closed with **`503`** for both `agent-b` and `agent-d`.
  - After removing the `tc` filter: GW2 reconciled via snapshot/SSE and returned **`401`** for `agent-b` and **`200`** for `agent-d` (`passed: true`).

---

## 2. Part C: Deep/Wide Trees & `FOR UPDATE` Lock Contention

| Test Case | Revoked Nodes / Outcome | Latency (ms) | Passed |
| :--- | :---: | :---: | :---: |
| `shallow_wide_50` (1 root $\rightarrow$ 50 children) | 51 revoked | 21.5088 | `true` |
| `deep_10` (depth-10 chain) | 10 revoked | 11.8301 | `true` |
| `deep_20` (depth-20 chain) | 20 revoked | 12.9178 | `true` |
| `large_126_nodes` (1 $\rightarrow$ 5 $\rightarrow$ 24) | 126 revoked | 31.7040 | `true` |
| `multi_branch_1_root_101_nodes` (revoke B1, keep B2) | 50 revoked, B2 leaf `ACTIVE` | 19.3161 | `true` |
| `concurrent_20_reg_plus_revoke` (20 reg + 1 revoke) | `0` `ACTIVE` leaks | 49.1788 | `true` |
| `concurrent_10_revokes_same_root` (10 branches, 1 root) | `0` errors | p50 **81.4100**, p95 121.2512, max 125.2810 | `true` |
| `concurrent_10_revokes_cross_root` (10 distinct roots) | `0` errors | p50 **46.9988**, p95 57.4130, max 59.1364 | `true` |

### Key Takeaway on `FOR UPDATE` Contention
- Root-row `SELECT ... FOR UPDATE` serialization scales cleanly up to `126`-node trees (`31.70 ms` total revocation latency) with `0` leaks under concurrent child registration.
- Under `10` concurrent revocations targeting **the same root**, `FOR UPDATE` serializes the transactions as expected (`p50 = 81.41 ms`, `max = 125.28 ms`, `0` deadlocks/errors), compared to `p50 = 47.00 ms` (`max = 59.14 ms`) across **10 independent roots** (`~1.73x` serialization overhead at 10-way same-root contention).
