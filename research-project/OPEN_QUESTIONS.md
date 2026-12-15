# Open Questions

Unresolved technical, design, and empirical questions updated with **Stage 8 (Research Validation)** Verdict B (`E1`–`E4`) and independent review findings (`#224`, `#225`, `#226`).

## Architecture 03: Stage 8 Verdict B Empirical Questions (`E1`–`E4`)
- **E1 (P0 — DPoP + JWS SETs)**: What is the latency/throughput cost of runtime RFC 9449 DPoP (`dpop.bound.access.tokens=true`, `gateway/app/dpop.py`) + JWS-signed SETs (`RFC 8417`) vs. RFC 7662, and does `sse_local` retain $\ge 1.3\times$ throughput advantage?
- **E2 (P1 — Kernel `tc netem` WAN)**: How do propagation latency, SSE reconnect, and fail-closed `503` behave under Linux kernel `tc netem` WAN conditions (`25–150 ms ± 20 ms`, `1%–5%` loss, `1%` duplicate)?
- **E3 (P1 — Multi-Gateway Skew & Deep-Tree Contention)**: What cross-gateway staleness skew (`head_seq` / `t3_updated_ns`) occurs with `N >= 2` `mcp-gateway` replicas, and how does `FOR UPDATE` root-row locking scale under deeper/wider single-root trees?
- **E4 (P2 — `MAX_STALENESS_MS` & Baselines)**: How does `MAX_STALENESS_MS` (`500, 1000, 2500, 5000 ms`) trade off false-positive `503`s vs. stale-acceptance window, and how does `sse_local` compare against a cached RFC 7662 / bounded-TTL baseline with full raw latency vectors?

## Architecture 02, 04, 05 & 01 *(Pending User Decision / Deferred)*
- **Arch 02 (`OQ-02.1`–`OQ-02.3`)**: Validation of $\ge 70\%$ hot-byte savings with `0.0%` causal-pivot loss, `opa eval` `unmapped` drift gating, and `100%/50%/25%/0%` anchor-ablation hybrid stitching in the 2-profile Compose lab.
- **Arch 04 (`OQ-04.1`–`OQ-04.2` — `DEFER`)**: EU DPA acceptance of per-subject AEAD crypto-shredding; canonicalized tokenization F1 and `DFIR-IRIS` dual-track privilege isolation.
- **Arch 05 (`OQ-05.1`–`OQ-05.4` — `DEFER`)**: Billion-vector HNSW provenance; 70B+ `safetensors` hashing latency; `<15 ms` OTel/MCP escrow + `CAR`/`RAGOrigin` (`8 GB` VRAM ceiling).
- **Arch 01 (`OQ-01.1` — `RESEARCH ONLY` `16–32 GB`)**: `16–32 GB` CRIU + `upperdir` churn vs. 30 s eviction is physically blocked on `15.71 GiB` RAM.
