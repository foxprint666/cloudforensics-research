# Technical Decisions Log

Architecture Decision Records (ADRs) for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## TD-001 to TD-012 (Stages 0–8)
- **TD-001–TD-003**: Open-source/single-dev scope; 5-architecture decomposition; strict separation of cryptographic integrity vs. legal admissibility.
- **TD-004–TD-007**: Stage 3 Retain/Narrow/Redesign decisions; Arch 03 (`OQ-03.3`) primary prototype; Composable Sidecar & Shared-Contract platform; `TDR-01`–`TDR-10`.
- **TD-008–TD-011**: Stage 5/6 workstation guardrails; `FOR UPDATE` root-row serialization (`0/100` race); Stage 7.1 hardening (`6/6` suites green).
- **TD-012**: Stage 8 Verdict `B. READY WITH ADDITIONAL EXPERIMENTS` (`E1`–`E4` prioritized plan).

## TD-013: Stage 9 Targeted Validation (`E1`–`E4`) & Verdict B Paper-Drafting Gate
- **Status**: Accepted (Stage 9 — `09_targeted_experimental_validation/STAGE_9_FINAL_REPORT.md`, `07_independent_reviews/*.md`)
- **Context**: Stage 9 implemented and evaluated all four Stage 8 Verdict B experiments (`E1` RFC 9449 DPoP + JWS RFC 8417 SETs, `E2` kernel `tc netem`, `E3` multi-gateway skew + deep-tree `FOR UPDATE`, `E4` `MAX_STALENESS_MS` sweep + `rfc7662_cached` baseline).
- **Decision**:
  1. **Close Stage 9 with Verdict `B. READY FOR PAPER DRAFTING WITH EXPLICIT LIMITATIONS`**: E1–E4 collectively close the primary reviewer gaps (cryptographic token binding, signed revocation events, kernel packet loss/retransmissions, multi-replica consistency, staleness-vs-heartbeat coupling, and cached-introspection parity + freshness superiority).
  2. **Enforce Strict Measurement & Reporting Discipline in Paper Drafting**:
     - Cite E1's valid `perf_counter_ns()` deltas (`+0.5783 ms` DPoP client RTT p50, `+0.2315 ms` SET sign+verify p50) from the `N=30` in-process ASGI microbenchmark, and **omit** E1's Windows `time.monotonic_ns()` `gateway_overhead_ms` artifact.
     - Claim **throughput parity** between `sse_local` (`51.10 RPS`) and `rfc7662_cached` (`46.56–47.11 RPS`, overlapping 95% CIs) paired with **elimination** of the `1–5 s` TTL stale-acceptance window (`0` vs. `16`/`141` stale accepts).
     - Explicitly disclose process-local `DPoPReplayCache`/`SETReplayCache` across replicas, unsigned `/api/v1/events/snapshot`, single-host WSL2 `tc netem`, and `E2` `prop_trials=5` / `E3` post-ack polling boundaries.
