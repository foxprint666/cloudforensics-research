# Technical Decisions Log

Architecture Decision Records (ADRs) for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## TD-001 to TD-010 (Stages 0–7)
- **TD-001–TD-003**: Open-source/single-dev scope; 5-architecture decomposition; strict separation of cryptographic integrity vs. legal admissibility.
- **TD-004–TD-007**: Stage 3 Retain/Narrow/Redesign decisions; Arch 03 (`OQ-03.3`) primary prototype; Composable Sidecar & Shared-Contract platform; `TDR-01`–`TDR-10`.
- **TD-008–TD-009**: Stage 5/6 workstation guardrails (`.wslconfig` `6GB/3GB`, `Python 3.12.13` `uv`, `Arch 03` `BUILD NOW` 1st at `8.75/10`).
- **TD-010**: Root-row `FOR UPDATE` serialization fixing `9/100` mint-vs-revoke race to `0/100` (`stage7_baseline/`).

## TD-011: Stage 7.1 Hardening Remediation & Strategic Verdict (`07_1_hardening/`)
- **Status**: Accepted (Stage 7.1 — `stage7_1_executive_summary.md`, `#207`)
- **Decision**:
  1. **Resolved Hardening Defects**: Implemented `/api/v1/delegations/check` on `revocation-broker` (fixing `rfc7662_introspect` `1.0` error rate to **`0.0`** across all 12 configs), removed legacy hardcoded `GATEWAY_SECRET` fallback (`7/7` bypass checks), enforced `X-Broker-Admin-Key` (`9/9` auth checks), switched Scenario D fail-closed testing to `docker network disconnect` (`4/4` scenarios), and separated `in_window_*` vs. `post_sync_*` race accounting (`6,400/6,400` trials).
  2. **Multi-Level Benchmark Framing**: Report **both** gateway-overhead p99 speedup (`9.09x–821.30x`) and end-to-end client RTT p99 speedup (`0.85x–2.86x`, throughput `1.48x–2.93x`), alongside the `0.0468%` Clopper-Pearson upper bound.
  3. **Strategic Readiness Gate**: Classify Architecture 03 as **`READY FOR RESEARCH PUBLICATION PREPARATION`** and **`READY FOR CONTROLLED INDUSTRY DEMONSTRATION`** (isolated single-host lab), and **`NEEDS FURTHER HARDENING`** (RFC 9449 DPoP runtime proof verification, JWS-signed SETs, mTLS/SPIFFE, WAN `tc netem`) prior to multi-host/cloud deployment.
