# Stage 9 Execution Plan — Targeted Experimental Validation (`OQ-03.3`)

**Branch:** `stage-9-targeted-validation` (branched cleanly from `stage-8-research-validation` commit `a0dc1f2`; Stage 7 `ca84363` and Stage 7.1 `e7814ef` untouched)  
**Owner:** Stage 9 Execution Planner & Environment/Protocol Owner (`s9-plan-prep`)  
**Objective:** Close the critical publication blockers identified in Stage 8 (`Verdict: B. READY WITH ADDITIONAL EXPERIMENTS`) through four serialized, reproducible empirical studies (**E1–E4**) with independent security and statistical reviews.

---

## 1. Stage 8 Carried-Forward Findings & Publication Blockers

Stage 8 ([`STAGE_8_FINAL_REPORT.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/STAGE_8_FINAL_REPORT.md)) verified Stage 7.1 (`0` CSV mismatches, `0.0000` max recalculation diff across `32,000` requests/mode in Exp C, `0 / 6,400` post-sync race leaks in Exp A, `4/4` fail-closed `503` scenarios in Exp B, `0.0%` HTTP errors across `180` `AsyncFaultProxy` requests in Exp D) and established a **`Moderate`** systems-security contribution. However, all three independent Stage 8 reviewers (#224, #225, #226) concurred on **Verdict `B. READY WITH ADDITIONAL EXPERIMENTS`** due to six blockers:

1. **E1 (P0 — Runtime RFC 9449 DPoP & RFC 8417 JWS-Signed SETs):** Stage 7.1 left DPoP unenforced at runtime (`SEC-02`) and SSE events as unsigned JSON (`SEC-03`). The latency/throughput overhead of per-request DPoP verification and JWS SET verification vs. `rfc7662_introspect` is unmeasured.
2. **E2 (P1 — Kernel `tc netem` WAN Emulation):** Stage 7.1 Exp D used user-space `AsyncFaultProxy` (`N=30`/condition) on a single-host Docker bridge. Kernel-level `tc netem` testing with larger sample sizes is needed to characterize TCP retransmission, jitter, and fail-closed `503` behavior.
3. **E3 (P1 — Multi-Gateway Consistency Skew):** Stage 7.1 ran a single `mcp-gateway` instance; cross-replica `head_seq` lag and `401`/`200` inversion windows across `N >= 2` replicas are unmeasured.
4. **E4 (P2 — `MAX_STALENESS_MS` Sensitivity & Cached RFC 7662 Baseline):** Stage 7.1 fixed `MAX_STALENESS_MS = 5000 ms`, omitted raw per-request latency vectors in Exp C, and compared `sse_local` only against uncached `rfc7662_introspect` (not short-TTL cached introspection).
5. **Statistical & Reproducibility Rigor:** Stage 9 must persist **full raw per-request latency vectors** (no `trial_samples` truncation), log host hardware/Docker image SHA-256 digests, and report geometric means + exact Student-$t$ CIs (or non-parametric quantiles/bootstraps on full vectors).

---

## 2. Host Environment, Resource Limits & `tc netem` Probe

### 2.1 Host Hardware & Runtime Profile
| Component | Observed Value |
| :--- | :--- |
| **OS / Kernel** | Windows 11 + WSL2 (`6.6.87.2-microsoft-standard-WSL2`) |
| **Container Engine** | Docker `29.7.2` (build `a7dcaa6`) |
| **Total Host RAM** | `16,478,072 KB` (~`15.71 GiB`) |
| **Free Physical RAM (pre-run)** | `4,789,532 KB` (~`4.57 GiB`) |

### 2.2 Resource Limits & Serialization Policy
Because free host RAM is `~4.57 GiB` and the Architecture 03 stack (Keycloak 26.2 + PostgreSQL + `revocation-broker` + `mcp-gateway` + `mock-resource` + `agent-simulator`) consumes `~1.15 GiB` active RAM:
- **Strict Serialization:** Only **one** Compose stack / experiment phase (E1, then E2, then E3, then E4) may run live containers at any time. Tear down (`docker compose down`) between phases.
- **No Parallel Heavy Builds:** Avoid concurrent Docker builds or multi-replica scale-ups while other experiments are running.
- **E3 Replica Cap:** Scale `mcp-gateway` to `N = 3` replicas (lightweight Python/FastAPI containers) with explicit memory monitoring; do not duplicate Keycloak or PostgreSQL.

### 2.3 `tc netem` (`sch_netem`) Capability Probe
Executed ephemeral probe (`--rm`) with `CAP_NET_ADMIN`:
```powershell
docker run --rm --cap-add=NET_ADMIN alpine:3.21 sh -c "apk add -q iproute2 && tc qdisc ls && tc qdisc add dev eth0 root netem delay 10ms && tc qdisc show dev eth0"
```
**Result:** **SUPPORTED (`exit code 0`)**.
- `tc qdisc add dev eth0 root netem delay 10ms` succeeded cleanly inside the container:
  `qdisc netem 8001: root refcnt 25 limit 1000 delay 10ms seed 9963386641298425496`
- Ephemeral container was automatically removed via `--rm`.

---

## 3. Serialized Execution Plan (Phase 1 → Phase 4)

All four experiments execute **sequentially** on `stage-9-targeted-validation` to prevent container/port collisions and RAM exhaustion, while documentation and static design reviews proceed cleanly at gates:

```
Phase 1 (E1: DPoP + Signed SETs)
  ├── 1A: Design Spec (e1_design_spec.md)
  ├── 1B: Independent Security Review Gate (@s9-sec-reviewer approval required)
  └── 1C: Implementation, 20+ Security Tests, 4-Mode Benchmark -> Raw Results
        │
        ▼
Phase 2 (E2: Kernel tc netem WAN Emulation)
  └── Container NET_ADMIN netem profiles (delay, jitter, loss, dup) + disconnect 503 test -> Raw Results
        │
        ▼
Phase 3 (E3: Multi-Gateway Consistency Skew)
  └── N=3 mcp-gateway replicas behind proxy + 100 revocations / 1,000 tool calls -> Raw Results
        │
        ▼
Phase 4 (E4: MAX_STALENESS_MS Sweep & Cached RFC 7662 Baseline)
  └── Sweep {500, 1000, 2500, 5000} ms + cached introspection (TTL 1s/5s) + full raw vectors
        │
        ▼
Phase 5 (Synthesis, Figures, Reproducibility & Independent Reviews)
  ├── Update 08_figures/, 06_reproducibility/ (SHA-256 + image digests)
  ├── Independent Security Review (07_independent_reviews/security_review_stage9.md)
  └── Independent Statistical/Experimental Review + Final Stage 9 Report
```

---

## 4. E1–E4 Experimental Protocols & Acceptance Criteria

### E1 (P0): RFC 9449 DPoP + JWS-Signed RFC 8417 SETs (`01_e1_dpop_signed_set/`)
- **Goal:** Implement runtime DPoP proof generation/validation (`typ="dpop+jwt"`, `htm`, `htu`, `iat`, `jti`, `ath`, `cnf.jkt`, `(jti, jkt)` replay cache) and broker JWS SET signing (`typ="secevent+jwt"`, `iss`, `aud`, `iat`, `jti`, `kid`, `/.well-known/jwks.json` with key rotation), gated by `REQUIRE_DPOP` and `REQUIRE_SIGNED_SET` toggles.
- **Security Verification:** 10 DPoP tests (missing proof, Bearer downgrade `401 DENY_DPOP`, wrong `htm`/`htu`/`ath`, expired/future `iat`, `(jti, jkt)` replay, mismatched `cnf.jkt`, `alg=none`/confusion) + 10 SET tests (unsigned reject, bad sig, wrong `iss`/`aud`, expired `iat`, `jti` replay, key rotation, unknown `kid`) + combined subtree revocation tests.
- **4-Way Benchmark:** Run Exp C matrix (`12` configs × `5` reps, `N ∈ {100, 500, 1000}`, `c ∈ {1, 5, 10, 25}`, `20` warmup excluded) across 4 modes:
  1. `sse_local` (baseline)
  2. `sse_local + DPoP`
  3. `sse_local + DPoP + JWS SET`
  4. `rfc7662_introspect + DPoP`
- **Acceptance Criteria:** `0` stolen-token replays (`401 DENY_DPOP`), `0` forged SET accepts, `0.0%` benchmark errors, full raw per-request latency vectors saved to `09_raw_results/`, and quantified DPoP+SET overhead relative to `rfc7662+DPoP`.

### E2 (P1): Linux Kernel `tc netem` WAN Emulation (`02_e2_tc_netem/`)
- **Goal:** Replace `AsyncFaultProxy` with kernel-level `tc netem` applied to `revocation-broker` ↔ `mcp-gateway` traffic inside Docker (`NET_ADMIN`).
- **Conditions (`N >= 200` requests/condition + disconnect fault test):**
  - Baseline (`0 ms`, `0%` loss)
  - WAN Low/Med/High delay + jitter (`25 ms ± 5 ms`, `75 ms ± 15 ms`, `150 ms ± 20 ms`)
  - Packet loss (`1%`, `5%`) and packet duplication (`1%`)
  - Broker partition `> MAX_STALENESS_MS` during active revocation
- **Acceptance Criteria:** `0` post-sync unauthorized accepts, `0` upstream `mock-resource` hits during `> MAX_STALENESS_MS` partition, and kernel RTT CDFs / SSE reconnect timings persisted with full raw vectors.

### E3 (P1): Multi-Gateway Consistency Skew (`03_e3_multi_gateway/`)
- **Goal:** Measure cross-replica convergence lag and `401`/`200` decision skew across `N = 3` `mcp-gateway` replicas behind a round-robin reverse proxy subscribed to `revocation-broker`.
- **Protocol:** Inject `100` concurrent subtree revocations alongside `1,000` continuous tool calls; log per-replica `head_seq`, `t3_updated_ns`, and HTTP decision timestamps.
- **Acceptance Criteria:** Bounded inter-gateway convergence (`< 100 ms` on LAN), `0` post-sync unauthorized accepts across all 3 replicas, and quantified inversion-window distribution.

### E4 (P2): `MAX_STALENESS_MS` Sweep & Cached RFC 7662 Baseline (`04_e4_staleness_cached_introspection/`)
- **Goal:** Quantify the availability vs. stale-acceptance trade-off and benchmark `sse_local` against a fair short-TTL cached RFC 7662 introspection baseline.
- **Protocol:**
  - Sweep `MAX_STALENESS_MS ∈ {500, 1000, 2500, 5000}` ms under `tc netem` jitter (`50–200 ms`) and transient broker pauses; measure false-positive `503` rate vs. worst-case stale exposure.
  - Benchmark `rfc7662_cached` (`TTL = 1000 ms`, `TTL = 5000 ms`) vs. `sse_local` and `rfc7662_introspect` (capturing stale-acceptance count during revocation).
- **Acceptance Criteria:** Empirical Pareto curve for `MAX_STALENESS_MS` identifying minimum threshold with `< 0.1%` false-positive `503`s under `150 ms` WAN jitter, plus full raw per-request latency vectors in `09_raw_results/`.

---

## 5. Directory Structure (`research-project/09_targeted_experimental_validation/`)

- `00_stage9_execution_plan.md` — This execution plan & environment probe record
- `01_e1_dpop_signed_set/` — E1 design spec, implementation notes, security test & 4-way benchmark reports
- `02_e2_tc_netem/` — E2 `tc netem` scripts, WAN fault-injection analysis
- `03_e3_multi_gateway/` — E3 `N=3` replica Compose override, skew & convergence analysis
- `04_e4_staleness_cached_introspection/` — E4 `MAX_STALENESS_MS` Pareto & cached RFC 7662 analysis
- `06_reproducibility/` — SHA-256 manifest, Docker image digests, host hardware/Python telemetry
- `07_independent_reviews/` — Security (`security_review_stage9.md`) & experimental/statistical reviews
- `08_figures/` — Publication-ready Stage 9 PNG figures
- `09_raw_results/` — Full, untruncated JSON/CSV raw experimental outputs
