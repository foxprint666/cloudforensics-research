# Open Questions

Unresolved technical, design, and empirical questions updated with **Stage 9 (Targeted Experimental Validation)** outcomes (`STAGE_9_FINAL_REPORT.md`).

## Architecture 03: Stage 9 Outcomes & Remaining Future-Work Questions
- **E1–E4 (`Answered in Stage 9`)**:
  - `E1`: Runtime DPoP (`+0.5783 ms` client RTT p50) + JWS SET sign+verify (`+0.2315 ms` p50) verified (`21/21` pytest). *Remaining*: full Compose `Exp C` re-benchmark with DPoP+SET enabled and Linux-only `perf_counter_ns()` gateway timing.
  - `E2`: Kernel `tc netem` (`1%–5%` loss, `50–500 ms` delay) confirmed `0` errors / `0` unauthorized accepts under real `Tcp:RetransSegs`. *Remaining*: multi-region physical WAN testing and `prop_trials >= 50` tail CIs.
  - `E3`: `N=2` replicas achieved `0.5498 ms` p50 skew (`0/25` inversions) and `1.73x` same-root `FOR UPDATE` contention at 10-way burst. *Remaining*: shared Redis/sticky routing for `DPoPReplayCache` across replicas, `N=3` behind L7 proxy, and concurrent in-flight inversion measurement during `T_0 -> T_sse`.
  - `E4`: `MAX_STALENESS_MS > SSE_HEARTBEAT_SEC * 1000` invariant verified (`0.0%` vs `86.0%` false `503`s); `sse_local` matches `rfc7662_cached` throughput (`51.10` vs `46.56–47.11` RPS) while eliminating `16`/`141` stale accepts. *Remaining*: `MAX_STALENESS_MS` sweep under `150 ms` WAN jitter.
- **Protocol / Production Gaps**: Signed `/api/v1/events/snapshot` + mTLS/SPIFFE replacing `X-Gateway-Secret`, and Keycloak Event Listener SPI unregistered-exchange interception.

## Architecture 02, 04, 05 & 01 *(Pending User Decision / Deferred)*
- **Arch 02 (`OQ-02.1`–`OQ-02.3`)**: Validation of $\ge 70\%$ hot-byte savings with `0.0%` causal-pivot loss, `opa eval` `unmapped` drift gating, and `100%/50%/25%/0%` anchor-ablation hybrid stitching in the 2-profile Compose lab.
- **Arch 04 (`OQ-04.1`–`OQ-04.2` — `DEFER`)**: EU DPA acceptance of per-subject AEAD crypto-shredding; canonicalized tokenization F1 and `DFIR-IRIS` dual-track privilege isolation.
- **Arch 05 (`OQ-05.1`–`OQ-05.4` — `DEFER`)**: Billion-vector HNSW provenance; 70B+ `safetensors` hashing latency; `<15 ms` OTel/MCP escrow + `CAR`/`RAGOrigin` (`8 GB` VRAM ceiling).
- **Arch 01 (`OQ-01.1` — `RESEARCH ONLY` `16–32 GB`)**: `16–32 GB` CRIU + `upperdir` churn vs. 30 s eviction is physically blocked on `15.71 GiB` RAM.
