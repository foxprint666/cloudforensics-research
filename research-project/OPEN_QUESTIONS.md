# Open Questions

Unresolved technical, design, and empirical questions updated with **Stage 10.1** remediation outcomes (`11_remaining_limitations.md`).

## Architecture 03: Stage 10.1 Outcomes & Remaining Future-Work Questions
- **Resolved in Stage 10.1 (`A1`–`A6`, `B1`–`B4`)**:
  - `A1`–`A4`: Subscriber auth + JWS-signed snapshots, monotonic `_last_event_id` / `head_seq`, expired-parent `409` rejection, and `time.perf_counter_ns()` across all services.
  - `B1`–`B4`: Live-stack DPoP+SET overhead (`0.5873 ms` GW p50), `N=100`/cond `tc netem` (`0` unauth accepts, `ss -ti` retransmits), `nginx-lb` + `RedisDPoPReplayCache` (`8/8` scenarios, `503` on Redis outage), and multi-token `K in {1, 50, 500}` comparison (`sse_local` `0` stale accepts vs. `rfc7662_cached` hit-ratio collapse).
- **Remaining Future-Work Questions (`11_remaining_limitations.md`)**:
  - **Keycloak `cnf.jkt` Issuance**: Why `quay.io/keycloak/keycloak:26.2` `realm-arch03` returned `Bearer` without `cnf.jkt` on `password`/`client_credentials`/`token-exchange` grants (requiring gateway-integrated JWKS `cnf.jkt` in `B1`/`B3`).
  - **Multi-Host / WAN & Large-$K$ Scale**: Physical multi-AZ clock skew, mTLS/SPIFFE replacing static internal secrets (`X-Gateway-Secret`, `X-Broker-*-Key`), shared `SETReplayCache`, and `K > 500` / `10,000+` token eviction behavior.
  - **Unmediated Boundary**: Stateless JWTs remain valid until `exp` on external MCP/resource servers bypassing `mcp-gateway`.

## Architecture 02, 04, 05 & 01 *(Pending User Decision / Deferred)*
- **Arch 02 (`OQ-02.1`–`OQ-02.3`)**: Validation of $\ge 70\%$ hot-byte savings with `0.0%` causal-pivot loss, `opa eval` `unmapped` drift gating, and `100%/50%/25%/0%` anchor-ablation hybrid stitching in the 2-profile Compose lab.
- **Arch 04 (`OQ-04.1`–`OQ-04.2` — `DEFER`)**: EU DPA acceptance of per-subject AEAD crypto-shredding; canonicalized tokenization F1 and `DFIR-IRIS` dual-track privilege isolation.
- **Arch 05 (`OQ-05.1`–`OQ-05.4` — `DEFER`)**: Billion-vector HNSW provenance; 70B+ `safetensors` hashing latency; `<15 ms` OTel/MCP escrow + `CAR`/`RAGOrigin` (`8 GB` VRAM ceiling).
- **Arch 01 (`OQ-01.1` — `RESEARCH ONLY` `16–32 GB`)**: `16–32 GB` CRIU + `upperdir` churn vs. 30 s eviction is physically blocked on `15.71 GiB` RAM.
