# Technical Decisions Log

Architecture Decision Records (ADRs) for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## TD-001 to TD-011 (Stages 0–7.1)
- **TD-001–TD-003**: Open-source/single-dev scope; 5-architecture decomposition; strict separation of cryptographic integrity vs. legal admissibility.
- **TD-004–TD-007**: Stage 3 Retain/Narrow/Redesign decisions; Arch 03 (`OQ-03.3`) primary prototype; Composable Sidecar & Shared-Contract platform; `TDR-01`–`TDR-10`.
- **TD-008–TD-010**: Stage 5/6 workstation guardrails (`.wslconfig` `6GB/3GB`, `Python 3.12.13` `uv`); root-row `FOR UPDATE` serialization fixing `9/100` mint-vs-revoke race to `0/100`.
- **TD-011**: Stage 7.1 hardening remediation (`6/6` suites green, `error_rate_mean == 0.0` on both `sse_local` and `rfc7662_introspect`).

## TD-012: Stage 8 Final Decision Gate — Verdict `B. READY WITH ADDITIONAL EXPERIMENTS`
- **Status**: Accepted (Stage 8 — `08_research_validation/STAGE_8_FINAL_REPORT.md`, `#224`, `#225`, `#226`)
- **Context**: Stage 8 independent audit verified Stage 7.1 calculations (`0.0000` diff) and established a **`Moderate`** architectural/integration/evaluation contribution (`C1`–`C3`), while identifying specific reviewer rejection vectors for peer-reviewed publication (*ACM CODASPY*, *ACSAC*, *USENIX Security/CSET*).
- **Decision**:
  1. **Retire `352.12x` Gateway-Only Headline**: Report **`1.48x–2.93x` throughput**, **`1.41x–5.51x` p50 RTT**, **`0.85x–2.86x` p99 RTT**, and **`9.09x–821.30x` gateway-local p99** speedup transparently, noting overlapping p99 RTT CIs at `n=5`.
  2. **Accept Verdict `B. READY WITH ADDITIONAL EXPERIMENTS`**: Gate peer-reviewed conference submission on closing four empirical gaps:
     - **P0 (`E1`)**: Runtime RFC 9449 DPoP + JWS-signed SETs (`RFC 8417`) overhead vs. RFC 7662.
     - **P1 (`E2`, `E3`)**: Kernel `tc netem` WAN fault testing (`E2`) and `N >= 2` multi-gateway consistency skew (`E3`).
     - **P2 (`E4` + Reviewer Additions)**: `MAX_STALENESS_MS` sweep + full raw latency vectors (`E4`), cached RFC 7662 / bounded-TTL baseline, and deep/wide single-root `FOR UPDATE` contention test.
  3. **Pause for User Decision**: Pause before executing `E1`–`E4` vs. proceeding to Stage 9 / Arch 02 MVRD.
