# Stage 10.1 Independent Adversarial Review (`09_independent_review.md`)

**Reviewer:** `s101-challenger` (Independent Adversarial Reviewer)  
**Branch:** `stage-10-1-remediation`  
**Recommended Stage 10.1 Final Decision:** **`READY FOR PAPER DRAFTING`**

---

## 1. Executive Summary & Per-Item Verdicts

All Category A (A1–A6) and Category B (B1–B4) deliverables were independently audited via `git diff` inspection, offline `pytest` execution, raw-JSON metric recalculation, and `SHA256SUMS.txt` verification. Zero historical raw result files or immutable baseline commits (`ca84363`, `e7814ef`, `a0dc1f2`, `97a40ef`) were altered, and `0` Docker containers remain running.

| Item | Scope | Verdict | Key Verification Evidence |
|---|---|---|---|
| **A1** | Broker SSE/Snapshot auth & signed snapshot SET | **PASS** | `require_broker_subscriber` fail-closed (`401`/`403`) + `application/secevent+jwt` snapshot; `.env` gitignored (`git check-ignore`) |
| **A2** | SSE `_last_event_id` & snapshot rollback guard | **PASS** | `_advance_last_event_id` (`max(current, seq)`) + `revocation_cache.py` `head_seq < self.head_seq` guard; 4/4 tests in `test_security_a1_a2.py` |
| **A3** | Reject expired parent delegations | **PASS** | `PostgresBrokerRepository` & `FakeBrokerRepository` reject `EXPIRED` / `expires_at <= now_utc` (HTTP `409`) |
| **A4** | High-resolution `perf_counter_ns()` timer fix | **PASS** | All 5 `time.monotonic_ns()` calls in `gateway/app/main.py` replaced; 0 `time.monotonic_ns()` remain across all services |
| **A5** | Provenance & `SHA256SUMS.txt` manifest repair | **PASS** | All 4 manifests UTF-8 without BOM, excluding self, 100% hash match (`10/10`, `16/16`, `11/11`, `9/9`) |
| **A6** | Statistical & scope claim corrections | **PASS** | E2 `n=5` `p95`/`p99` removed; Stage 8 `0.0468%` bound scoped; E4 single-token & E1 `monotonic_ns` disclosures added |
| **B1** | Live-stack E1 cryptographic benchmark | **PASS WITH LIMITATIONS** | 4,000 live-stack requests (`0` errors) + 200 revocations recalculated exactly; gateway-integrated DPoP limitation disclosed |
| **B2** | Improved `tc netem` network revalidation | **PASS** | 800 trials across 8 conditions + 10 pause/unpause trials recalculated; `0` unauth accepts, `0` false 503s, `ss -ti` retransmits logged |
| **B3** | Distributed multi-gateway + Redis DPoP | **PASS WITH LIMITATIONS** | 8 scenarios verified (LB split, cross-replica replay `401`, GW2 restart `44/44`, Redis outage `503`, `0.0 ms` skew); single-host & synthetic JWKS noted |
| **B4** | Multi-token E4 comparison (`K in {1, 50, 500}`) | **PASS** | 18,000 live-stack requests (`0` errors) + 36 revocation trials recalculated; honest trade-off analysis (memory vs. freshness/RPS) |

---

## 2. Offline Regression Test Suite (`pytest`)

Executed `.venv\Scripts\python.exe -m pytest` across all `architecture_03/` services:

| Service / Suite | Command | Result |
|---|---|---|
| Gateway (incl. `test_b3_redis_dpop.py`) | `.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py architecture_03/gateway/tests/test_security_a1_a2.py architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py architecture_03/gateway/tests/test_b3_redis_dpop.py -v` | **43 passed** (2.31s) |
| Revocation Broker | `.venv\Scripts\python.exe -m pytest architecture_03/revocation-broker/tests -v` | **25 passed** (0.81s) |
| Mock Resource | `.venv\Scripts\python.exe -m pytest architecture_03/mock-resource/tests -v` | **7 passed** (0.53s) |
| Agent Simulator | `.venv\Scripts\python.exe -m pytest architecture_03/agent-simulator/tests -v` | **7 passed** (0.39s) |
| **Total** | *(per-service / clean `app` namespace)* | **82 passed, 0 failed, 0 skipped** |

*Pre-existing test-isolation note:* Running `pytest architecture_03/` in one process or running `test_e1_signed_set.py` before `test_gateway.py` hits a pre-existing `sys.modules["app"]` namespace collision across services (`test_gateway.py` imports `mock-resource`'s `app.main` without clearing `gateway`'s `app` first). All 82 tests pass cleanly when run per-service with `test_gateway.py` ordered first.

---

## 3. Independent Raw-JSON Metric Recalculation (B1–B4)

All metrics were recalculated directly from `research-project/10_1_remediation/07_raw_results/b*_raw.json` and compared against `b*_summary.json` and `03_*`–`06_*` reports:

- **B1 (`b1_live_crypto_raw.json`, 4 modes × 1,000 reqs = 4,000 reqs, 0 errors):**
  - `baseline`: gw p50 `0.2221 ms`, p95 `0.3901 ms`, p99 `0.4732 ms`, mean `0.2411 ms`; RTT p50 `4.0119 ms`; `216.386 RPS`; rev p50 `9.3858 ms` — exact match.
  - `dpop_only`: gw p50 `0.5588 ms`, p95 `0.9351 ms`, p99 `1.2641 ms`, mean `0.6308 ms`; RTT p50 `4.6748 ms`; `179.283 RPS`; rev p50 `8.2098 ms` — exact match.
  - `signed_set_only`: gw p50 `0.2339 ms`, p95 `0.3929 ms`, p99 `0.5124 ms`, mean `0.2575 ms`; RTT p50 `4.4578 ms`; `194.770 RPS`; rev p50 `8.8560 ms` — exact match.
  - `dpop_and_signed_set`: gw p50 `0.5873 ms`, p95 `1.1320 ms`, p99 `1.5891 ms`, mean `0.6805 ms`; RTT p50 `5.0018 ms`; `159.778 RPS`; rev p50 `8.3270 ms` — exact match.
- **B2 (`b2_netem_raw.json`, 8 conditions × 100 trials = 800 trials + 10 pause/unpause):**
  - All 8 conditions (`baseline_0ms_0pct` through `loss_5pct`) matched recalculated `sse_converge_summary_ms` and `total_prop_summary_ms` (`p50`, `p95`, `mean`, `max`) to 4 decimal places.
  - `0` unauthorized accepts, `0` false 503s, `0` legitimate denials across all 810 trials.
  - TCP `ss -ti` retransmit deltas: `retrans_broker=1` at `delay_250ms` and `delay_500ms`, `2` at `loss_5pct` (`0` elsewhere).
- **B3 (`b3_distributed_raw.json`, 8 scenarios):**
  - S1: `20/20` `200 OK` (`10` `172.19.0.3:8002`, `10` `172.19.0.2:8004`).
  - S2: `gw1_initial=200`, `gw2_replay=401`, `lb_replay=401`, `mock_resource_audit_delta=1`.
  - S3: `gw1_head_seq=21108`, `gw2_head_seq=21108`, `agent_c=401`, `agent_d=200`, `replayed_frames=2`.
  - S4: `44/44` `200 OK` during `gw2` restart (`2,737.36 ms` recovery; 2 in-flight requests transparently retried by Nginx `proxy_next_upstream`).
  - S5: `stale_503_count=4`, `stale_audit_delta=0`, `recovered_200_count=4`.
  - S6: `outage_503_count=10`, `mock_resource_audit_delta=0`, `recovered_200_count=4`.
  - S7: `gw2_partitioned_503_count=5`, `gw1_healthy_200_count=5`, `audit_delta=0`, `gw2_healed_200_count=4`.
  - S8: `5` trials, `max_skew_ms=0.0`, `median_convergence_ms=18.674`, `unauth_accepts=0`, `sibling_disruptions=0`.
- **B4 (`b4_multi_token_raw.json`, 4 modes × 3 cardinalities × 1,500 reqs = 18,000 reqs, 0 errors):**
  - All 12 `(mode, K)` cells matched recalculated `gw_p50_ms`, `gw_p95_ms`, `gw_p99_ms`, `rps_mean`, `cache_hit_ratio`, `vis_delay_mean_ms`, and `stale_accepts_mean` to 4 decimal places.

---

## 4. Checksum Manifest Verification

Generated `research-project/10_1_remediation/08_SHA256SUMS.txt` (952 bytes, UTF-8 without BOM, excluding self, covering all 9 files in `07_raw_results/`) and re-verified all 4 manifests:

- `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt`: `10/10` matched (`949 B`, no BOM, self excluded)
- `architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt`: `16/16` matched (`1512 B`, no BOM, self excluded)
- `research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt`: `11/11` matched (`1025 B`, no BOM, self excluded)
- `research-project/10_1_remediation/08_SHA256SUMS.txt`: `9/9` matched (`952 B`, no BOM, self excluded)

---

## 5. Remaining Limitations (For Honest Paper Framing)

1. **DPoP Issuance Boundary (B1 & B3):** Gateway-side RFC 9449 DPoP verification (`cnf.jkt` binding, `htm`/`htu`/`ath`/`iat` checks, and Redis `SET NX EX` replay protection) is fully exercised, but B1 DPoP modes and B3 used gateway-integrated/synthetic JWKS RS256 tokens rather than live Keycloak 26.2-issued DPoP-bound tokens (`realm-arch03` returned `Bearer` without `cnf.jkt`).
2. **Single-Host Docker Compose Topology (B1–B4):** All multi-container experiments (including B2 `tc netem` and B3 dual-gateway + Redis + Nginx) ran on a single Docker Desktop host; multi-AZ/WAN clock skew and physical NIC contention are not empirically tested.
3. **B2 `docker pause`/`unpause` Socket Behavior:** Unpausing the broker resumed the existing `ESTAB` SSE socket without a TCP reset; actual SSE reconnect + `Last-Event-ID` replay is instead demonstrated in B3 Scenario 3 and unit tests.
4. **Workspace Untracked Files:** `b4_cell_*.json` scratch/intermediate files exist in `architecture_03/experiments/results/` (untracked) alongside the archived `07_raw_results/b4_multi_token_*.json` deliverables.
