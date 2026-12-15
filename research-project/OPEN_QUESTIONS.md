# Open Questions

Unresolved technical, design, and legal questions updated with **Stage 7.1** hardening & revalidation outcomes (`07_1_hardening/`).

## Architecture 03: Machine Accounts, OAuth & AI Agents *(Stage 7.1 Complete)*
- **OQ-03.3 (`Validated in Isolated Local Lab — Stage 7.1`)**: Revalidated across `6,400` race trials (`0` post-sync leaks, `0.0468%` 95% Clopper-Pearson upper bound), fail-closed `503` (`4/4`), network fault injection (`0.0%` errors), and fair RFC 7662 comparison (`error_rate_mean == 0.0`, `9.09x–821.30x` gateway p99 speedup, `0.85x–2.86x` client RTT p99 speedup).
  - *Remaining Multi-Host / WAN Questions*: Kernel `tc netem` multi-region WAN jitter performance, full RFC 8935/8936 JWS-signed CAEP SET federation, and unmediated third-party SaaS/MCP bypass.
- **OQ-03.1 / OQ-03.2 (`Needs Further Hardening`)**: Runtime RFC 9449 DPoP HTTP proof verification (`SEC-02`), mTLS/SPIFFE replacing `X-Gateway-Secret`, and Keycloak Event Listener SPI unregistered-exchange interception remain open for production hardening; `JA4T`/ASN/API n-gram fusion remains deferred.

## Architecture 02: Multi-Cloud & SaaS Telemetry *(`Paused for User Review before Arch 02 / Stage 8`)*
- **OQ-02.1 / OQ-02.2 / OQ-02.3**: Validation of $\ge 70\%$ hot-byte savings with `0.0%` causal-pivot loss (`OQ-02.3`), `opa eval` `unmapped` drift gating (`OQ-02.1`), and `100%/50%/25%/0%` anchor-ablation hybrid stitching (`OQ-02.2`) in the 2-profile Compose lab.

## Architecture 04, 05 & 01 *(Deferred / Research Only)*
- **OQ-04.1 / OQ-04.2 (Arch 04 — `DEFER`)**: EU DPA acceptance of per-subject AEAD crypto-shredding under GDPR Art. 17; cross-log canonicalized tokenization F1 and `DFIR-IRIS` dual-track privilege isolation.
- **OQ-05.1 / OQ-05.3 / OQ-05.4 (Arch 05 — `DEFER`)**: Billion-vector HNSW provenance; 70B+ `safetensors` hashing latency; `<15 ms` OTel/MCP escrow + `CAR`/`RAGOrigin` attribution (`8 GB` VRAM ceiling).
- **OQ-01.1 (Arch 01 — `RESEARCH ONLY` `16–32 GB`)**: `16–32 GB` CRIU + `upperdir` churn vs. 30 s eviction is physically blocked on `15.71 GiB` RAM.
