# Independent Distributed Systems & Research Review — Stage 9 (Section 12)

**Reviewer:** `s9-dist-res-reviewer` (Independent Distributed Systems & Research Reviewer)  
**Branch:** `stage-9-targeted-validation`  
**Scope:** Stage 9 Experiments E1–E4 ([`01`–`04` reports](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/00_stage9_execution_plan.md), [`09_raw_results/*.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e2_netem_results.json)) evaluated against Stage 8 ([`STAGE_8_FINAL_REPORT.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/STAGE_8_FINAL_REPORT.md))  
**Recommended Section 14 Gate:** **`A. READY FOR SUBMISSION`** *(with explicit Threats-to-Validity scoping for E1 ASGI-harness and E3 post-ack polling boundaries)*

---

## 1. Distributed Systems Evaluation

### 1.1 Multi-Gateway Consistency & `200`/`401` Skew (E3 Parts A & B)

In [`e3_multi_gateway_report.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/03_e3_multi_gateway/e3_multi_gateway_report.md) and [`e3_multigw_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_multigw_results.json), two independent `mcp-gateway` replicas (`arch03-mcp-gateway` on `:8002` and `arch03-mcp-gateway-2` on `:8004`) maintained separate in-memory `RevocationFilterCache` instances subscribed to `revocation-broker` (`:8001`):

- **Cross-Replica Convergence & Skew ($25$ Trials):**
  - **GW1 Enforcement ($T_{4,\text{gw1}} - T_0$):** p50 `21.8032 ms`, p95 `24.4951 ms`, p99 `65.7216 ms`, max `78.6855 ms`, mean `23.8396 ms`.
  - **GW2 Enforcement ($T_{4,\text{gw2}} - T_0$):** p50 `22.1210 ms`, p95 `25.8412 ms`, p99 `65.3384 ms`, max `77.6905 ms`, mean `24.1532 ms`.
  - **Cross-Gateway Skew ($|T_{4,\text{gw1}} - T_{4,\text{gw2}}|$):** min `0.4779 ms`, p50 `0.5498 ms`, p95 `1.5351 ms`, p99 `2.3458 ms`, max `2.5957 ms`, mean `0.7658 ms`.
  - **Inversions & Sibling Safety:** `0 / 25` inversion trials (`total_accepted_during_skew: 0`) and `0` sibling (`agent-d`) errors.
- **Restart & Asymmetric Partition Recovery:**
  - Restarting GW1 during an active revocation converged cleanly (`401` on `agent-b`, `200` on `agent-d` across both replicas).
  - Isolating GW2 from `revocation-broker` (`172.19.0.5`) via a `tc u32` filter for `6.2 s` (`> MAX_STALENESS_MS = 5000 ms`) produced **strictly safe asymmetric behavior**: connected GW1 enforced `401` on `agent-b`, while isolated GW2 failed closed with `503` for both `agent-b` and `agent-d`, then reconciled cleanly (`401`/`200`) upon filter removal.

**Distributed Systems Critique:**
1. **Post-Acknowledge Polling vs. Continuous In-Flight Traffic:** Inspection of [`run_e3_multigw.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/03_e3_multi_gateway/run_e3_multigw.py#L136-L143) shows that `await sim.revoke_node(...)` completes its HTTP round-trip to `revocation-broker` *before* `_poll_until_denied()` begins polling `gw1` and `gw2`. Because the broker commits to PostgreSQL and pushes the SSE event during that `~22 ms` window, both replicas have already converged by the first poll—explaining why `total_accepted_during_skew == 0`. Thus, E3 proves **tight post-acknowledge convergence (`0.55 ms` p50 skew)**, but does not directly measure `200`/`401` inversions for concurrent requests arriving *during* the `T_0 -> T_commit + T_sse` propagation window, nor did it deploy the originally planned `N = 3` replicas behind an L7 round-robin proxy (`00_stage9_execution_plan.md`).
2. **Process-Local Replay Caches:** As noted in [`security_review_stage9.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/07_independent_reviews/security_review_stage9.md#L61), `DPoPReplayCache` and `SETReplayCache` are process-local. Multi-replica deployments with DPoP enabled require sticky routing or a shared replay store (e.g., Redis) to prevent cross-replica `jti` replay.

---

### 1.2 SSE Event Propagation & Recovery Under Kernel `tc netem` (E2)

[`e2_network_fault_report.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/02_e2_tc_netem/e2_network_fault_report.md) and [`e2_netem_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e2_netem_results.json) replace Stage 7.1's user-space `AsyncFaultProxy` (`N = 30`) with Linux kernel `sch_netem` on `eth0` of both `arch03-revocation-broker` and `arch03-mcp-gateway` across 10 scenarios (`2,600` tool calls, `50` revocation propagation trials, `10` pause/unpause recovery trials):

- **Correctness & Kernel Retransmissions:** `0` unauthorized accepts, `0` legitimate sibling denials, `0` HTTP errors, and `0` false-positive `503`s across all 10 scenarios. Unlike `AsyncFaultProxy`, `tc netem` triggered genuine kernel `Tcp:RetransSegs` deltas (`21` and `133` on `mcp-gateway` at `1%` and `5%` loss; `26` broker / `105` gateway at `delay_250ms_loss_5pct`), producing realistic tail amplification (`delay_250ms_loss_5pct`: RTT p50 `509.70 ms` vs. p99 `1729.04 ms`, max `2536.02 ms`).
- **Propagation & Reconnect Scaling:** Because `tc netem` shaped egress on *both* broker and gateway, propagation latency scaled linearly with WAN RTT (`prop_p50`: `23.92 ms` at `0 ms` delay up to `7034.17 ms` at `500 ms` one-way delay) and SSE pause/unpause recovery (`sse_reconnect_ms`) reached `3277.99 ms` at `250 ms` delay and `6527.71 ms` at `500 ms` delay. Note that at `500 ms` one-way delay (`1000 ms` RTT), `sse_reconnect_ms` (`6.53 s`) exceeds `MAX_STALENESS_MS = 5000 ms`, demonstrating that extreme transcontinental WAN delays during a reconnect require a correspondingly larger staleness budget to avoid transient `503`s.
- **Methodology Note:** Unmeasured setup (`build_delegation_tree`) encountered a stale HTTP/1.1 keep-alive `RemoteProtocolError` under `delay_250ms_loss_5pct`, mitigated via setup-only retries without retrying measured tool calls.

---

### 1.3 `MAX_STALENESS_MS` vs. `SSE_HEARTBEAT_SEC` Coupling (E4 Part A)

[`e4_staleness_and_cached_report.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/04_e4_staleness_cached_introspection/e4_staleness_and_cached_report.md) and [`e4_staleness_sweep.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_staleness_sweep.json) empirically validate the liveness/freshness coupling of the fail-closed gateway:

- **Properly Coupled Regime (`SSE_HEARTBEAT_SEC = 0.2 s`):** Across `MAX_STALENESS_MS ∈ {500, 1000, 2000, 3000, 5000}` ms, connected traffic achieved **`0.0%` (`0 / 50`) false-positive `503`s**, while broker pause triggered fail-closed `503` strictly within `<= MAX_STALENESS_MS` (`374.34 ms` at `500 ms` up to `4929.92 ms` at `5000 ms`), recovering in `12.35–32.40 ms` (and `628.03 ms` at `5000 ms`).
- **Mismatched Regime (`500ms_hb2.0s_mismatch`):** Setting `MAX_STALENESS_MS = 500 ms < SSE_HEARTBEAT_SEC = 2.0 s` caused **`86.0%` (`43 / 50`) false-positive `503`s** while the SSE connection was healthy, and prevented normal propagation measurement (`prop_delay_ms = -1.0` sentinel).
- **Operational Invariant:** Because `SSESyncWorker` advances `last_sync_ns` on verified SSE events/heartbeats, liveness requires `MAX_STALENESS_MS > SSE_HEARTBEAT_SEC * 1000 + RTT_p99 + jitter_budget` (practically `>= 2.5x` the heartbeat interval to survive a single delayed/retransmitted heartbeat without false `503`s).

---

### 1.4 PostgreSQL `FOR UPDATE` Contention & Tree Scaling (E3 Part C)

[`e3_tree_scaling_results.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e3_tree_scaling_results.json) characterizes the PostgreSQL root-row `SELECT ... FOR UPDATE` serialization mechanism beyond Stage 7.1's 4-agent topology:

- **Tree Depth & Breadth Scaling:** `shallow_wide_50` (`51` revoked, `21.51 ms`), `deep_10` (`11.83 ms`), `deep_20` (`12.92 ms`), `large_126_nodes` (`126` revoked, `31.70 ms`), `multi_branch_1_root_101_nodes` (`50` revoked, unaffected B2 leaf `ACTIVE`, `19.32 ms`), and `concurrent_20_reg_plus_revoke` (`49.18 ms`, `0` `ACTIVE` leaks).
- **Same-Root vs. Cross-Root Lock Contention (`10` Concurrent Revocations):**
  - `concurrent_10_revokes_same_root`: `0` errors/deadlocks, p50 **`81.4100 ms`**, p95 `121.2512 ms`, max `125.2810 ms` (mean `80.8377 ms`).
  - `concurrent_10_revokes_cross_root`: `0` errors/deadlocks, p50 **`46.9988 ms`**, p95 `57.4130 ms`, max `59.1364 ms` (mean `45.3356 ms`).
- **Assessment:** Same-root `FOR UPDATE` introduces a **`1.73x` p50 serialization overhead** (`1.78x` mean) at 10-way contention, which is a clean, predictable trade-off: it eliminates phantom child registrations (`0` leaks) and scales horizontally across independent delegation roots, while bounding single-root burst contention to `~125 ms` max at 10 concurrent revocations.

---

## 2. Research Contribution & Section 14 Final Decision Gate

### 2.1 Do E1–E4 Materially Strengthen the Contribution Beyond Stage 8 Verdict B?

**Yes — substantially.** Stage 8 ([`STAGE_8_FINAL_REPORT.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/STAGE_8_FINAL_REPORT.md)) rated the work as a `Moderate` systems-security contribution held at **Verdict B** by six specific publication blockers. E1–E4 directly resolve the core empirical and architectural weaknesses:

1. **Eliminates the "Uncached Strawman" Critique (E4 Parts B/C — Highest Research Impact):** In Stage 8, `sse_local` was only compared against uncached `rfc7662_introspect`. E4's 4-mode comparison (`2,000` requests/mode with full raw vectors in [`e4_cached_introspection_comparison.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/e4_cached_introspection_comparison.json)) shows that short-TTL caching (`rfc7662_cached_1000ms` / `5000ms`) recovers throughput to `46.56–47.11 RPS` (overlapping `sse_local`'s `51.10 RPS` `[41.66, 60.54]` 95% CI), **but at the direct cost of `16` and `141` stale-token acceptances** (`1096.99 ms` and `5106.45 ms` revocation visibility delay). `sse_local` achieves `51.10 RPS`, `0.7771 ms` p99 gateway overhead (`145.92x` lower than uncached introspection's `113.3931 ms`), `37.68 ms` revocation visibility, and **`0` stale accepts**—empirically proving that push-based local enforcement eliminates the throughput–freshness trade-off rather than merely outperforming an uncached baseline.
2. **Closes the Runtime Security Gap (E1):** Implements and verifies (`21/21` tests) RFC 9449 DPoP (`cnf.jkt`, `(jti, jkt)` replay, Bearer downgrade rejection) and JWS-signed RFC 8417 SETs (with signed heartbeats), demonstrating sub-millisecond cryptographic overhead (`+0.5235 ms` client RTT p50, `+0.2307 ms` revocation sign+verify p50 in [`e1_benchmark_report.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/e1_benchmark_report.md)).
3. **Replaces User-Space Proxy Bias with Kernel WAN Emulation (E2):** `2,600` requests under `tc netem` with real kernel TCP retransmissions (`Tcp:RetransSegs` up to `133`) and `0` unauthorized accepts.
4. **Quantifies Multi-Replica & Lock-Contention Scaling (E3) + Liveness Coupling (E4 Part A):** Establishes `0.55 ms` p50 cross-gateway skew, asymmetric `503`/`401` partition safety, `126`-node tree scaling (`31.70 ms`), `1.73x` same-root `FOR UPDATE` contention, and the `86%` false-503 heartbeat-coupling invariant.

### 2.2 Recommended Section 14 Final Decision Gate

**Recommendation: `A. READY FOR SUBMISSION`** *(proceed to paper drafting and submission targeting a peer-reviewed systems-security venue such as ACM CODASPY, ACSAC, or USENIX CSET).*

**Explicit Justification:**
- **Why `A` (and not `B`):** All six Stage 8 blockers have been empirically addressed with reproducible artifacts and full raw vectors (`e2_netem_results.json`, `e3_multigw_results.json`, `e3_tree_scaling_results.json`, `e4_staleness_sweep.json`, `e4_cached_introspection_comparison.json`). Remaining caveats do not invalidate any core claim and do not require another experimental stage before submission.
- **Why not `C` or `D`:** The architecture, security controls, and empirical trade-offs (especially E4's cached-introspection comparison and E2's kernel `tc netem` evaluation) are sound, verified against raw JSONs, and clearly differentiated from prior art.
- **Required Threats-to-Validity Disclosures in the Paper:**
  1. **E1 Harness Scope:** E1's Part D benchmark (`N = 30`) ran in-process via ASGI `httpx` (with coarse `0.0 / 16.0 ms` `gateway_overhead_ms` quantization) rather than the full Docker Compose Exp C matrix with live Keycloak `dpop.bound.access.tokens=true`; `DPoPReplayCache` and `SETReplayCache` are process-local.
  2. **E3 Skew Measurement Scope:** E3 tested `N = 2` replicas with post-`revoke_node()` polling rather than `N = 3` behind an L7 round-robin proxy under continuous in-flight load during the `T_0 -> T_sse` window.
