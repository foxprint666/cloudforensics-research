# Open Questions

Unresolved technical, design, and legal questions updated with **Stage 7 (Architecture 03 PoC)** empirical results and independent review findings (`#149`, `#150`, `#151`).

## Architecture 03: Machine Accounts, OAuth & AI Agents *(Stage 7 PoC Verified)*
- **OQ-03.3 (`Answered Locally — Stage 7`)**: On the local WSL2 Compose lab, the lineage-indexed broker + SSE MCP gateway achieved `L_prop` p50 `16.0 ms` / p99 `38.3 ms` (`0/50` failures), `0%` sibling disruption (`0/243`), `0/100` mint-vs-revoke race leaks (via root-row `FOR UPDATE`), and `0.43 ms` p99 vs. `152.6 ms` p99 RFC 7662 (`352.12x` speedup).
  - *Remaining External Scope*: Multi-region WAN jitter sweeps (`50–250 ms`), full RFC 8935/8936 CAEP/SSF federation, and unmediated third-party SaaS/MCP servers (where stateless JWTs remain valid until `exp`).
- **OQ-03.1 / OQ-03.2 (`Unresolved Hardening`)**: Stage 7 extracted `cnf.jkt` but left HTTP `DPoP` proof header validation (`dpop.bound.access.tokens=false`) and Keycloak Event Listener SPI unregistered-exchange interception for future hardening; `JA4T`/ASN/API n-gram fusion remains deferred.

## Architecture 02: Multi-Cloud & SaaS Telemetry *(`Paused for User Review before Arch 02`)*
- **OQ-02.1 / OQ-02.2 / OQ-02.3**: Validation of $\ge 70\%$ hot-byte savings with `0.0%` causal-pivot loss (`OQ-02.3`), `opa eval` `unmapped` drift gating (`OQ-02.1`), and `100%/50%/25%/0%` anchor-ablation hybrid stitching (`OQ-02.2`) in the 2-profile Compose lab.

## Architecture 04, 05 & 01 *(Deferred / Research Only)*
- **OQ-04.1 / OQ-04.2 (Arch 04 — `DEFER`)**: EU DPA acceptance of per-subject AEAD crypto-shredding under GDPR Art. 17; cross-log canonicalized tokenization F1 and `DFIR-IRIS` dual-track privilege isolation.
- **OQ-05.1 / OQ-05.3 / OQ-05.4 (Arch 05 — `DEFER`)**: Billion-vector HNSW provenance; 70B+ `safetensors` hashing latency; `<15 ms` OTel/MCP escrow + `CAR`/`RAGOrigin` attribution (`8 GB` VRAM ceiling).
- **OQ-01.1 (Arch 01 — `RESEARCH ONLY` `16–32 GB`)**: `16–32 GB` CRIU + `upperdir` churn vs. 30 s eviction is physically blocked on `15.71 GiB` RAM.
