# Technical Decisions Log

Architecture Decision Records (ADRs) for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## TD-001 to TD-013 (Stages 0–9)
- **TD-001–TD-007**: Open-source/single-dev scope; 5-architecture decomposition; cryptographic integrity vs. legal admissibility separation; Stage 3 Retain/Narrow/Redesign (`Arch 03` `OQ-03.3` primary); Composable Sidecar & Shared-Contract platform (`TDR-01`–`TDR-10`).
- **TD-008–TD-011**: Workstation guardrails (`.wslconfig` `6GB/3GB`, `Python 3.12.13` `uv`); root-row `FOR UPDATE` serialization (`0/100` race); Stage 7.1 hardening (`6/6` suites green).
- **TD-012–TD-013**: Stage 8 Verdict B (`E1`–`E4` plan); Stage 9 `E1`–`E4` validation (`STAGE_9_FINAL_REPORT.md`).

## TD-014: Stage 10.1 Remediation, Redis DPoP & Paper-Drafting Gate (`10_1_remediation/`)
- **Status**: Accepted (Stage 10.1 on branch `stage-10-1-remediation` — `STAGE_10_1_FINAL_REPORT.md`, `09_independent_review.md`)
- **Context**: Stage 8/9 reviews identified remaining security, timer, provenance, and experimental-design gaps (`A1`–`A6`, `B1`–`B4`), plus process-local `DPoPReplayCache` across multi-gateway replicas.
- **Decision**:
  1. **Security & Measurement Hardening (`A1`–`A4`)**: Enforce `require_broker_subscriber` and JWS-signed `application/secevent+jwt` snapshots on `/api/v1/events/{stream,snapshot}` (`A1`), monotonic `_last_event_id` & `head_seq` guards (`A2`), HTTP `409` on expired parent delegations (`A3`), and `time.perf_counter_ns()` across all gateway timings (`A4`).
  2. **Distributed Replay Store (`B3`)**: Implement `RedisDPoPReplayCache` (`SET dpop:jti:<sha256> 1 EX <ttl> NX`) behind `nginx-lb` with strict fail-closed HTTP `503` (`DPOP_REPLAY_STORE_UNAVAILABLE`) on Redis outage—never falling back to local memory.
  3. **Provenance & Paper-Drafting Gate (`A5`–`A6`, `B1`–`B4`)**: Preserve immutable ancestor commits (`ca84363`, `e7814ef`, `a0dc1f2`, `97a40ef`), enforce UTF-8 (no BOM, self-excluded) `SHA256SUMS.txt` manifests across all 4 result directories, and issue **`READY FOR PAPER DRAFTING`** grounded in `10_updated_claim_evidence_matrix.md` and `11_remaining_limitations.md`.
