# Peer Review Report — Reviewer C (Adversarial Experimental & Statistical Reviewer)

**Target Manuscript:** *Lineage-Indexed Subtree Revocation for Delegated AI Agents: Breaking the Consistency-vs-Performance Trade-Off at Mediated MCP Gateways* (`01_manuscript_draft.md`, `02_abstract.md`)  
**Audited Supporting Artifacts:** `03_claim_ledger.md`, `06_figure_inventory.md`, `07_table_inventory.md`, `08_statistical_review.md`  
**Baseline Commit:** `46496ed` (Stage 10.1)  
**Recommendation:** **Major Revision**

---

## Summary Assessment

The manuscript presents **Architecture 03**, a lineage-indexed revocation broker (PostgreSQL 16 `SELECT ... FOR UPDATE` + ES256-signed SETs over SSE) paired with a fail-closed MCP gateway and Redis-backed DPoP replay cache. To the authors' credit, the statistical audit (`08_statistical_review.md`) and limitations register (`Table 11`) demonstrate commendable transparency regarding synthetic JWKS tokens (`L1`), single-host Docker execution (`L2`), and admission-time-only enforcement (`L4`).

However, from an **experimental design and statistical rigor** standpoint, the manuscript suffers from severe methodological flaws that prevent immediate acceptance. Most critically: (1) the centerpiece **E4** benchmark uses a worst-case uniform round-robin access pattern at $n=3$ repetitions with **probable cross-repetition cache state leakage** (explaining the `SD = 40.64 RPS` bimodality at $K=500$); (2) **B1** measures "throughput" at `concurrency=1` while confounding token issuers (Keycloak 26.2 vs. synthetic JWKS) across modes; (3) the statistical analysis misapplies Gaussian Student-$t$ CIs to $n=3$ skewed/bimodal data (producing a physically impossible negative latency bound `[-6.43, 73.20] ms`) and pools heterogeneous fault regimes into a single Clopper-Pearson bound while omitting clustering caveats in the main text; and (4) **E4 interpretation (`Issue 3`)** leaves the `-12.7%` throughput drop (`+11.82 ms` RTT p50 jump) of `sse_local` at $K=500$ unexplained and fails to test the `100,000`-entry `RevocationFilterCache` eviction boundary (`L7`), which would fail *open* under memory pressure.

---

## 1. Major Concerns (8)

### M1. E4 Cache Configuration & Probable Cross-Repetition State Leakage ($n=3$ Independence Violation)
In E4 (`b4_multi_token_raw.json`), each cell consists of $n=3$ repetitions of `500` requests (`N = 1,500` per cell). At $K=500$, each repetition visits each of the `500` tokens **at most once**. Yet `rfc7662_cached_5000ms` at $K=500$ records `550 / 1,500` cache hits (`36.67%`) and exhibits extreme repetition-to-repetition variance: `105.46`, **`178.79`**, and `111.75 RPS` (`SD = 40.64 RPS`, 95% CI `[31.04, 232.96] RPS`). Similarly, `rfc7662_cached_1000ms` at $K=500$ records `50 / 1,500` hits (`3.33%`).
- **The flaw:** If each repetition is `500` requests over `500` unique tokens, a cold cache at the start of a repetition must yield **0% hits** (`0/500`). The only way `36.67%` (or `3.33%`) hits occur is if **the introspection cache was not flushed between repetitions (or after warmup)**, coupling Rep 0, Rep 1, and Rep 2 temporally depending on inter-repetition wall-clock gaps relative to the `5000 ms` TTL.
- **Impact:** Non-independent repetitions invalidate the i.i.d. assumption of the Student-$t$ CI ($df=2$). Furthermore, `01_manuscript_draft.md` and `07_table_inventory.md` omit critical cache configuration details: cache `maxsize`, eviction policy (LRU vs. FIFO vs. unbounded dict), and whether the cache is process-local or shared.

### M2. Benchmark Fairness: Adversarial Uniform Round-Robin & Missing Baselines in E4
E4 evaluates only **uniform round-robin** access across $K \in \{1, 50, 500\}$ tokens. As the authors' own formula ($\tau = K / \text{RPS}$) shows, uniform round-robin is the **exact worst-case adversarial workload** for a fixed-TTL cache.
- Real multi-agent workloads exhibit strong temporal locality (bursts of tool calls by an active sub-agent within a single second) and **Zipfian popularity skew** (e.g., orchestrator/high-frequency tokens). Without a skewed or bursty workload, claiming that `rfc7662_cached` universally "collapses" at $K=500$ overstates the generality of E4.
- Additionally, `sse_local` (which performs an in-process Python dict/set lookup without DPoP/Redis in E4) is compared against HTTP introspection calls to a CPU-capped (`1.50` CPU) Keycloak 26.2 JVM container, while omitting obvious intermediate baselines: **(a)** push-invalidated `rfc7662` cache (SSE invalidation of cached introspection entries), **(b)** short-lived JWTs (`exp = 30 s` / `60 s`) without introspection, and **(c)** Redis-cached introspection.

### M3. B1 Experimental Confounding: `concurrency=1` and Asymmetric Token Issuers
In B1 (`b1_live_crypto_raw.json`, Table 7):
1. **Sequential Load (`concurrency=1`):** Measuring "throughput (RPS)" at `concurrency=1` does not measure gateway capacity, CPU saturation, or Redis contention—it is merely $1 / \text{mean RTT}$ (`216.39 RPS` $\leftrightarrow$ `4.01 ms` vs. `179.28 RPS` $\leftrightarrow$ `4.68 ms`). Reporting `concurrency=1` RPS as a throughput benchmark is misleading.
2. **Issuer Confounding Across Modes:** `baseline` and `signed_set_only` use **live Keycloak 26.2**, whereas `dpop_only` and `dpop_and_signed_set` use a **synthetic JWKS server** (`:18080` in `agent-simulator`). Because the token issuer, JWKS fetch path, and token payload differ across modes, cross-mode RTT and propagation differences (`8.21 ms` vs. `9.39 ms` prop p50; `72.54 ms` prop p99 in `dpop_only`) are confounded.

### M4. Statistical Methodology: $n=3$ / $n=5$ Normality Violations & Impossible Confidence Intervals
Using $n=3$ ($df=2, t_{0.975,2}=4.3027$) in E4 and $n=5$ ($df=4, t_{0.975,4}=2.7764$) in B1/B3 assumes that repetition means are **normally distributed**.
- For `sse_local` ($K=50$) visibility delay in E4, this yields a 95% Student-$t$ CI of **`[-6.43, 73.20] ms`** (Table 10)—a **physically impossible negative latency bound**.
- For `rfc7662_cached_5000ms` ($K=500$), the 95% CI spans **`[31.04, 232.96] RPS`** (>150% of the mean).
- In B1, `01_manuscript_draft.md` (§XI-A) notes that `baseline` (`219.40 ± 35.78`) and `signed_set_only` (`195.86 ± 20.07`) have overlapping 95% CIs, **but fails to note that `baseline` and `dpop_and_signed_set` (`164.81 ± 39.70`, `[125.11, 204.51]`) also overlap!**
- Pooled request-level percentiles (`p95`, `p99`) in Tables 6 and 7 are reported without repetition-level dispersion or block-bootstrap CIs, despite `08_statistical_review.md` (§2.1) acknowledging that request-level observations are temporally and resource-clustered.

### M5. Clopper-Pearson Misapplication: Heterogeneous Pooling & Omitted Clustering Caveats
1. **Heterogeneous Pooling in B2:** Table 5, Table 8, and §XI-B compute a single Clopper-Pearson upper bound (`0.3692%`) by pooling `800` `tc netem` trials (across 8 distinct delay/jitter/loss conditions) with `10` `docker pause/unpause` trials (`N = 810`). This violates the **identically distributed** requirement of a binomial proportion; per-condition ($N=100$) and recovery ($N=10$) bounds are `2.95%` and `25.89%`, respectively.
2. **Weak Sample Sizes & Omitted Clustering Caveat in Main Text:** `08_statistical_review.md` (§2.2) rightly warns that single-host trials are clustered ($N_{\text{eff}} \le N$), making Clopper-Pearson bounds *optimistic*. Yet `01_manuscript_draft.md` and `02_abstract.md` repeatedly cite `28.31%` (`0/9` in E4), `45.07%` (`0/5` in B3 S8), and `0.3692%` (`0/810` in B2) without stating the clustering caveat inline. Moreover, `28.31%` and `45.07%` upper bounds are far too weak to substantiate reliability claims.

### M6. E4 Interpretation Gaps (`Issue 3`): Unexplained `sse_local` Degradation & Untested Cache Eviction
Even after reframing E4 around consistency-vs-performance (`Issue 3`), two critical gaps remain:
1. **Unexplained `sse_local` Slowdown at $K=500$:** `sse_local` throughput drops `-12.7%` (`218.74` $\rightarrow$ `191.01 RPS`) and pooled RTT p50 jumps by **`+11.82 ms`** (`26.03` $\rightarrow$ `37.85 ms`, +45%) from $K=1$ to $K=500$, while gateway-local overhead increases by only `+0.02 ms` (`0.18` $\rightarrow$ `0.20 ms`). The manuscript never diagnoses where the extra `11.8 ms` comes from (simulator token selection, Keycloak minting, or `mock-mcp-server`).
2. **Static vs. Scaling Memory Cost & Fail-Open Eviction Risk (`L7`):** The `~13–14 MiB` memory overhead (`59.35–60.13 MiB` vs. `44.64–46.34 MiB`) does not scale with $K$ or revoked count in E4 (`K=1` is `60.13 MiB`, `K=500` is `59.35 MiB`), because E4 only revokes a handful of tokens. The manuscript does not evaluate memory growth or behavior when `RevocationFilterCache` hits its `100,000`-entry cap (`L7`). If `RevocationFilterCache` evicts active revocations before token `exp`, the gateway **silently fails open** (accepting revoked tokens)!

### M7. Generalizability: Single-Host Contention, `FOR UPDATE` Lock Bottleneck, and Multi-AZ Latency
All five benchmarks—including "distributed" B3—ran on a single Windows 11 / WSL2 laptop (`15.71 GiB` RAM) with `9` CPU-throttled containers competing on the same host scheduler. Beyond `L2`, two architectural bottlenecks threaten generalizability:
1. **Root-Row `SELECT ... FOR UPDATE` Serialization:** Locking `root_delegation_id` serializes *every* `create_delegation` and `revoke_branch` within the same delegation tree. Under high-fanout concurrent agent spawning (`concurrency > 1`), this creates a single-row lock bottleneck in PostgreSQL that is never stress-tested for throughput/latency degradation.
2. **Synchronous Redis `SET EX NX` on Every Request:** In multi-AZ deployments, a synchronous Redis round-trip per tool call adds cross-AZ RTT and couples all gateway replicas to a single Redis failure domain (`503` blast radius).

### M8. Missing Raw-Data Diagnostics & External Artifact Availability
- Neither `01_manuscript_draft.md` nor `08_statistical_review.md` provides per-component latency breakdowns (client vs. LB vs. gateway vs. upstream) to explain anomalies like B1's `72.54 ms` `dpop_only` propagation `p99` (5.4x higher than `baseline`'s `13.48 ms`) or E4's `sse_local` RTT p50 jump at $K=500$.
- B3 Scenarios 4–7 report only raw pass counts (`44/44`, `4/4`, `10/10`, `5/5`) without latency distributions during/after recovery or CIs.
- `01_manuscript_draft.md` cites local filenames (`b4_multi_token_raw.json`, `08_statistical_review.md`) without a public repository/artifact DOI or supplementary data link for external reviewers.

---

## 2. Minor Concerns (7)

1. **m1 (Internal Workflow Artifacts in Manuscript Prose):** `01_manuscript_draft.md` embeds internal review/audit tags—`(`Issue 1`)`, `(`Issue 2`)`, `(`Issue 3`)`, `(`A1`)`–`(`A5`)`, `(`L1`)`–`(`L12`)`—and defers all 12 tables to an external file (`*(See Table 1 in 07_table_inventory.md)*`). A self-contained IEEE manuscript must inline its tables and remove internal issue trackers.
2. **m2 (Unexplained B1 `dpop_only` Tail Propagation Spike):** In Table 7, `dpop_only` propagation `p99` spikes to `72.54 ms` (vs. `13.48 ms` in `baseline`, `14.94 ms` in `signed_set_only`, and `12.59 ms` in `dpop_and_signed_set`). This anomaly is never mentioned or explained.
3. **m3 (B3 Scenario 8 `0.0 ms` Skew Artifact):** Reporting `0.0 ms` max cross-gateway skew in B3 S8 is a quantization artifact of the `5 ms` polling interval (`L11`); any skew `< 5 ms` is censored to `0.0 ms`. It should be reported as `< 5 ms` (bounded by poll resolution), not `0.0 ms`.
4. **m4 (Unnormalized Stale-Accept Counts in E4):** Comparing raw stale-accept counts (`79` at `1000 ms` vs. `547` at `5000 ms`) across modes with different RPS confounds stale-window duration with request rate. Stale accepts should also be normalized as **stale-accept probability per post-revocation request** during the window.
5. **m5 (Abstract & Conclusion Density):** `02_abstract.md` is ~400 words—exceeding typical ACM SACMAT / IEEE 150–250 word abstract limits—and packs 15+ numerical metrics into one paragraph.
6. **m6 (Stage 9 E1/E2 Superseded Data):** `01_manuscript_draft.md` (§IX) notes that Stage 10.1 supersedes Stage 9 `E1`/`E2` (`time.monotonic_ns()` and `n=5` tails) without briefly quantifying what changed or confirming that no Stage 9 numbers leaked into the draft.
7. **m7 (Expired Draft Citation `[34]`):** Citing an expired IETF draft (`draft-liu-oauth-chain-delegation-00`) in the formal References section is non-standard; if retained as historical context, it should be a footnote rather than a numbered reference.

---

## 3. Unsupported Claims

| Location | Claim / Framing | Why It Is Unsupported |
| :--- | :--- | :--- |
| `02_abstract.md`, `01_manuscript_draft.md` (§I, §X, §XV) | *"Breaking the Consistency-vs-Performance Trade-Off"* / `rfc7662_cached` collapses at $K=500$ | Tested **only** under worst-case uniform round-robin access (`K <= 500`) with probable un-flushed cache state across $n=3$ reps (M1, M2). Skewed/Zipfian workloads and push-invalidated caches were not tested. |
| `01_manuscript_draft.md` (§X-B, §XV) | *"zero stale accepts across all tested SSE workloads"* (`0/9` in E4, `0/5` in B3 S8) | `0/9` and `0/5` have 95% Clopper-Pearson upper bounds of **`28.31%`** and **`45.07%`**—statistically consistent with a ~1-in-3 failure rate. Framing this as strong evidence of zero staleness overstates the sample size (M5). |
| `01_manuscript_draft.md` (§XI-B), `Table 5`, `Table 8` | Pooled B2 Clopper-Pearson `0.3692%` (`0/810`) | Pools `800` heterogeneous `tc netem` trials (8 distinct regimes) with `10` `pause/unpause` trials, violating i.i.d. assumptions (M5). |
| `01_manuscript_draft.md` (§XI-A), `Table 7` | B1 throughput drops from `216.39` to `179.28 RPS` (`159.78 RPS` combined) due to DPoP | Measured at **`concurrency=1`** (just $1/\text{mean RTT}$), confounded across **different token issuers** (Keycloak vs. synthetic JWKS), and `baseline` vs. `dpop_and_signed_set` rep-level 95% RPS CIs **overlap** (M3, M4). |
| `01_manuscript_draft.md` (§XI-C), `Table 9` | B3 S8 *"0.0 ms max skew"* across replicas | Measurement poll interval is `5 ms`; sub-5 ms skew is unobserved/censored, so `0.0 ms` is an artifact of coarse polling (m3). |
| `03_claim_ledger.md` (`C1`, `C3`), `01_manuscript_draft.md` (§X-A) | Student-$t$ 95% CIs on E4 throughput (`[31.04, 232.96] RPS`) and visibility (`[-6.43, 73.20] ms`) | Violates normality at $n=3$ on bimodal/skewed data, yielding a negative latency bound (M4). |

---

## 4. Missing Citations

1. **Exact Binomial Bounds:** C. J. Clopper and E. S. Pearson, *"The use of confidence or fiducial limits illustrated in the case of the binomial,"* *Biometrika*, vol. 26, no. 4, pp. 404–413, 1934 (used throughout §X–XI and `08_statistical_review.md` without citation).
2. **Systems Benchmarking & Geometric Mean Rigor:** A. Georges, D. Buytaert, and L. Eeckhout, *"Statistically rigorous Java performance evaluation,"* *ACM SIGPLAN OOPSLA*, 2007; T. Hoefler and R. Belli, *"Scientific benchmarking of parallel computing systems,"* *SC '15*; and P. J. Fleming and J. J. Wallace, *"How not to lie with statistics: the correct way to summarize benchmark results,"* *CACM*, 1986 (especially relevant to `Exp C` geometric means and repetition-level CIs).
3. **TTL Caching & Zipfian Access:** L. Breslau et al., *"Web caching and Zipf-like distributions: evidence and implications,"* *IEEE INFOCOM*, 1999; and H. Che, Y. Tung, and Z. Wang, *"Hierarchical Web caching systems: modeling, design and experimental results,"* *IEEE JSAC*, 2002 (essential for contextualizing $\tau = K / \text{RPS}$ under uniform vs. skewed workloads).
4. **Server-Sent Events (SSE) Standard:** WHATWG, *"HTML Living Standard — Section 9.2 Server-sent events"* (or W3C Recommendation, 2015), as `Last-Event-ID` and SSE framing are core protocol mechanisms.
5. **Distributed Leases & Fail-Closed Caching:** C. G. Gray and D. R. Cheriton, *"Leases: An efficient fault-tolerant mechanism for distributed file cache consistency,"* *ACM SOSP*, 1989 (directly underpins the `MAX_STALENESS_MS = 5000 ms` fail-closed lease).
6. **Snapshot Isolation & Concurrency Control:** H. Berenson et al., *"A critique of ANSI SQL isolation levels,"* *ACM SIGMOD*, 1995 (relevant to PostgreSQL `REPEATABLE READ` + `FOR UPDATE` serialization in §VI).

---

## 5. Required Revisions

1. **Fix E4 Cache Hygiene & Increase Repetitions:** Flush the `rfc7662_cached_*` cache explicitly between every repetition and warmup, document `maxsize`/eviction policy, and increase E4 repetitions from $n=3$ to **$n \ge 10$** (and revocation trials to $\ge 30$/cell) so Student-$t$ or non-parametric bootstrap CIs are narrow, positive, and informative.
2. **Add Skewed Workload & Fair Baselines in E4:** Evaluate a **Zipfian** (e.g., $\alpha = 0.8\text{–}1.0$) or bursty-session token access distribution alongside uniform round-robin, and include a **push-invalidated introspection cache** (or short-TTL JWT) baseline.
3. **Fix B1 Concurrency & Issuer Confounding:** Re-run B1 at **`concurrency > 1`** (e.g., `concurrency = 16, 32`) to measure true saturation throughput, and use a **single uniform token issuer** (either synthetic JWKS across all 4 modes or a DPoP-capable IdP) to eliminate issuer confounding. Also explain the `72.54 ms` `p99` propagation spike in `dpop_only`.
4. **Replace/Supplement Gaussian $n=3$ CIs & Fix B2 Pooling:** Use non-parametric bootstrap or log-normal CIs for skewed latencies (eliminating `[-6.43, 73.20] ms`), report repetition-level CIs for `p95`/`p99`, compute B2 Clopper-Pearson bounds **per condition** ($N=100$) rather than pooling heterogeneous fault regimes, and state the **clustering caveat** inline whenever Clopper-Pearson bounds are reported in the main text.
5. **Diagnose E4 `sse_local` Slowdown & Test `RevocationFilterCache` Bounds:** Provide a component-level latency breakdown explaining why `sse_local` RTT p50 jumped `+11.82 ms` at $K=500$, and evaluate `RevocationFilterCache` memory scaling and behavior at/above the `100,000`-entry cap (ensuring it fails closed or scales rather than silently evicting active revocations).
6. **Stress-Test `FOR UPDATE` Contention & Clean Up Manuscript:** Add a microbenchmark measuring `create_delegation` + `revoke_branch` throughput under concurrent fan-out on a single `root_delegation_id`; report B3 S8 skew as `< 5 ms` (poll-bounded); inline all tables into `01_manuscript_draft.md`; remove internal tags (`Issue 1–3`, `A1–A5`); shorten the abstract to $\le 250$ words; and add a public artifact repository URL and the missing citations in Section 4.

---

## 6. Recommendation

**Major Revision.** The core system architecture (`FOR UPDATE` lineage locking, signed SETs over SSE, fail-closed `503` leases, and Redis DPoP replay protection) is well-engineered and addresses a timely problem in delegated AI agent security. However, the experimental methodology (E4 cache-state coupling at $n=3$, uniform-only workload bias, B1 `concurrency=1` and issuer confounding), statistical reporting (negative $df=2$ latency CIs, heterogeneous B2 Clopper-Pearson pooling, omitted clustering caveats), and unexplained E4/B1 latency anomalies require substantial empirical and analytical revision before the paper is ready for publication.
