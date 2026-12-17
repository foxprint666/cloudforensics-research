# Stage 8 Performance Comparison: Experiment C (RFC 7662 vs. Broker SSE)

All statistics below are independently recalculated by [recalculate_all.py](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/analysis_scripts/recalculate_all.py) from `raw_repetitions` (60 runs per mode; **32,000 measured requests per mode**; 2,400 excluded warmup requests; **0 errors** in both modes; `max_diff_vs_stored = 0.0000`).

---

## 1. Full 12-Configuration Comparison Table ($n = 5$ Repetitions per Cell)

| Config ($N, c$) | SSE Throughput (req/s, Mean ± 95% CI) | RFC 7662 Throughput (req/s, Mean ± 95% CI) | Tput Speedup | SSE RTT p50 / p99 (ms) | RFC RTT p50 / p99 (ms) | RTT Speedup (p50 / p99) | SSE GW p50 / p99 (ms) | RFC GW p50 / p99 (ms) | GW p99 Speedup |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `N=100, c=1` | 123.16 ± 21.96 | 42.07 ± 8.83 | **2.93x** | 6.70 / 32.26 | 21.14 / 59.51 | 3.16x / 1.84x | 0.32 / 2.44 | 12.11 / 45.66 | 18.72x |
| `N=100, c=5` | 158.23 ± 24.04 | 58.55 ± 4.88 | **2.70x** | 16.21 / 96.21 | 89.32 / 149.78 | 5.51x / 1.56x | 0.29 / 1.11 | 50.46 / 96.97 | 87.36x |
| `N=100, c=10` | 153.38 ± 27.36 | 101.88 ± 3.48 | **1.51x** | 68.24 / 216.56 | 95.92 / 184.60 | 1.41x / **0.85x** | 0.26 / 10.46 | 71.67 / 140.54 | 13.44x |
| `N=100, c=25` | 113.87 ± 14.96 | 50.34 ± 3.43 | **2.26x** | 172.38 / 679.05 | 443.50 / 982.94 | 2.57x / 1.45x | 0.29 / 0.91 | 270.92 / 746.81 | 821.30x |
| `N=500, c=1` | 126.43 ± 6.04 | 53.41 ± 12.56 | **2.37x** | 6.65 / 22.16 | 17.60 / 63.34 | 2.65x / 2.86x | 0.31 / 0.79 | 10.06 / 53.19 | 67.64x |
| `N=500, c=5` | 163.71 ± 12.74 | 92.36 ± 17.43 | **1.77x** | 14.85 / 99.60 | 54.70 / 126.83 | 3.68x / 1.27x | 0.27 / 0.96 | 16.09 / 84.69 | 88.60x |
| `N=500, c=10` | 129.41 ± 19.70 | 65.36 ± 2.00 | **1.98x** | 76.70 / 262.53 | 138.71 / 299.57 | 1.81x / 1.14x | 0.30 / 20.91 | 90.90 / 207.70 | 9.93x |
| `N=500, c=25` | 110.52 ± 7.73 | 45.98 ± 9.14 | **2.40x** | 186.01 / 800.43 | 498.50 / 1408.80 | 2.68x / 1.76x | 0.30 / 8.27 | 281.38 / 1063.89 | 128.68x |
| `N=1000, c=1` | 133.79 ± 9.34 | 90.67 ± 12.23 | **1.48x** | 6.18 / 21.82 | 9.90 / 29.77 | 1.60x / 1.36x | 0.30 / 0.78 | 5.77 / 19.69 | 25.11x |
| `N=1000, c=5` | 141.51 ± 29.45 | 76.66 ± 12.01 | **1.85x** | 18.29 / 138.17 | 78.42 / 153.18 | 4.29x / 1.11x | 0.31 / 10.47 | 20.73 / 95.23 | 9.09x |
| `N=1000, c=10` | 138.67 ± 12.66 | 55.48 ± 3.67 | **2.50x** | 73.81 / 256.90 | 181.01 / 369.80 | 2.45x / 1.44x | 0.29 / 1.02 | 99.08 / 266.91 | 261.96x |
| `N=1000, c=25` | 101.42 ± 4.13 | 49.48 ± 3.18 | **2.05x** | 194.94 / 850.39 | 467.40 / 1134.49 | 2.40x / 1.33x | 0.33 / 16.61 | 275.22 / 849.05 | 51.12x |

![Experiment C End-to-End RTT Comparison](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/figures/fig1_rtt_comparison.png)

![Experiment C Throughput Comparison](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/figures/fig2_throughput_comparison.png)

---

## 2. Summary Ranges & Bottleneck Analysis (CPU / Memory / DB-Bound)

Across all 12 configurations (using **geometric mean** for ratio aggregation across configurations, alongside median):
- **Throughput Speedup (`SSE / RFC 7662`):** **1.48x to 2.93x** (geometric mean **2.10x**, median **2.155x**). SSE sustains **101.42–163.71 req/s**, whereas RFC 7662 sustains **42.07–101.88 req/s**.
- **End-to-End Client RTT Speedup:**
  - **p50 RTT:** **1.41x to 5.51x** (geometric mean **2.65x**, median **2.61x**).
  - **p99 RTT:** **0.85x to 2.86x** (geometric mean **1.43x**, median **1.40x**). **Tail-latency superiority is not established at $n = 5$:** 95% Student-$t$ confidence intervals ($df = 4$, $t_{0.975,4} = 2.7764$) for `sse_local` and `rfc7662_introspect` p99 RTT overlap in **8 of 12 configurations** (`N=100, c∈{1,5,10}`; `N=500, c∈{5,10,25}`; `N=1000, c∈{1,5}`), with CVs up to 78.2% (`N=100, c=1` SSE: `32.26 ms`, 95% CI `[0.95, 63.57]`).
- **Gateway-Local Overhead Speedup (p99):** **9.09x to 821.30x** (geometric mean **52.34x**, median **59.38x**).

> [!NOTE]
> **Per-Repetition p99 Averaging Limitation:** Because raw per-request latency vectors are omitted from the stored Experiment C JSONs, `recalculate_all.py` and Table 1 average the 5 per-repetition `p99_ms` values per configuration rather than computing pooled percentiles across all $5 \times N$ requests. At `N=100`, a single-run p99 is effectively the run maximum, making per-rep p99 averages sensitive to single-request GC/scheduling outliers and preventing pooled CDF or bootstrap ratio CIs.

### Bottleneck Decomposition
1. **Gateway-Local Check (Memory-Bound vs. Network/DB-Bound):** In `sse_local` mode, the gateway checks an in-memory revocation set (`gw_p50` = **0.26–0.33 ms** across all concurrencies). In `rfc7662_introspect` mode, every request incurs an outbound synchronous HTTP POST to the broker's `/introspect` endpoint, which queries PostgreSQL—causing `gw_p50` to climb from **5.77–12.11 ms** ($c=1$) to **270.92–281.38 ms** ($c=25$).
2. **End-to-End Saturation (CPU & Downstream-Bound):** Despite sub-millisecond gateway overhead, SSE end-to-end RTT still rises from **6.18–6.70 ms** ($c=1$) to **172.38–194.94 ms** ($c=25$), and SSE throughput peaks at $c=5$ (**163.71 req/s**) before declining at $c=25$ (**101.42–113.87 req/s**). This demonstrates that once gateway revocation lookup is moved in-memory, end-to-end performance is bounded by downstream mock-MCP-server/ASGI event-loop scheduling and single-host CPU contention—not revocation lookup.
3. **Tail-Latency Spikes in SSE (`gw_p99`):** Even in `sse_local` mode, occasional `gw_p99` spikes occur (e.g., `10.46 ms` at `N=100, c=10`; `20.91 ms` at `N=500, c=10`; `16.61 ms` at `N=1000, c=25`) due to Python GC / asyncio loop scheduling jitter, which caused end-to-end RTT p99 at `N=100, c=10` to be `216.56 ms` (SSE) vs `184.60 ms` (RFC 7662), yielding a `0.85x` p99 ratio in that single cell.

![Experiment C Speedup Divergence and CV](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/figures/fig3_config_variation_ci.png)

---

## 3. Consistency Trade-Off & Retiring Gateway-Local Speedup as Primary Headline

- **Why the Stage 7 Headline (`352.12x`) Must Be Retired:** Stage 7's `benchmark_rfc7662_vs_sse.json` cited `352.12x` based exclusively on gateway-local p99 overhead in a single unrepeated run (`N=200, c=10`). Reporting `352x` (or Stage 7.1's `821.30x` gateway-local p99 ratio) as the system speedup misrepresents user-visible performance because gateway-local overhead is only one component of end-to-end request latency.
- **Defensible Primary Headline:** Under multi-configuration, repeated, warmup-excluded benchmarking, **Broker SSE achieves 1.48x–2.93x higher sustained throughput (median 2.16x) and 1.41x–5.51x lower median end-to-end RTT (median 2.61x)** than per-request RFC 7662 introspection, while eliminating per-request broker/database round-trips.
- **Metric & Boundary Scope:** Gateway-local lookup overhead (`gw_p50`/`gw_p99`) is strictly distinct from end-to-end client RTT (`p50`/`p99`) and sustained throughput; only end-to-end client metrics reflect user-visible performance. Additionally, broker revocation ACK does not imply instantaneous global gateway convergence or in-flight request closure—in `sse_local` mode, enforcement occurs asynchronously upon SSE event delivery within the bounded staleness window.
- **The Fundamental Consistency Trade-Off:**
  - **RFC 7662 Introspection** provides synchronous read-your-writes consistency at the cost of $O(1)$ network + DB round-trip per tool call (degrading to `270–281 ms` p50 / `747–1064 ms` p99 gateway overhead at $c=25$).
  - **Broker SSE (`sse_local`)** trades a bounded asynchronous propagation window for sub-millisecond local lookups (`~0.30 ms` p50), paired with **fail-closed HTTP 503** if SSE sync staleness exceeds `MAX_STALENESS_MS = 5000 ms`—preserving security without per-request DB load.
