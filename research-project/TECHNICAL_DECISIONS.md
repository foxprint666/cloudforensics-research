# Technical Decisions Log

Architecture Decision Records (ADRs) for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## TD-001 to TD-009 (Stages 0–6)
- **TD-001**: Open-Source-First & Single-Developer Scope.
- **TD-002**: Modular 5-Architecture Decomposition with Unified Primitives.
- **TD-003**: Strict Separation of Cryptographic Integrity and Legal Admissibility (`TAMPER_EVIDENCE_ONLY_NOT_AUTOMATIC_ADMISSIBILITY`).
- **TD-004**: Stage 3 Per-Architecture Scope Decisions (Narrow Arch 01/03/05, Retain/Reframe Arch 02, Redesign Arch 04).
- **TD-005**: Selection of Arch 03 Component 4 (`OQ-03.3`) as Strongest Independent Research Prototype Candidate.
- **TD-006**: Composable Sidecar & Shared-Contract Platform Architecture.
- **TD-007**: Stage 4 Technology Stack (`TDR-01`–`TDR-10`) & Priority 1/2/3 Ordering.
- **TD-008**: Stage 5 Workstation Guardrails (Python `3.12` `uv` pinning, `.wslconfig` RAM caps) & Empirical Build Prioritization (`Arch 03` `BUILD NOW`, `Arch 02` 2nd).
- **TD-009**: Stage 6 Local Lab Baseline (`.wslconfig` `6GB/3GB`, `Python 3.12.13`, `arch03.compose.yaml` `2,944 MiB` limits, 5-milestone protocol).

## TD-010: Architecture 03 PoC Serialization & Local-Lab Empirical Baseline (Stage 7)
- **Status**: Accepted (Stage 7 — `07_prototype/architecture_03/`, `architecture_03/experiments/results/`)
- **Context**: Live 100-trial concurrency testing of `create_delegation` vs. `revoke_branch` uncovered a `9/100` mint-vs-revoke race leak under concurrent PostgreSQL transactions.
- **Decision**:
  1. **Root-Row `FOR UPDATE` Serialization**: Serialize both `create_delegation` and `revoke_branch` in `PostgresBrokerRepository` by locking `root_delegation_id` via `SELECT ... FOR UPDATE` prior to parent/target row evaluation, eliminating the `9/100` race leak to **`0/100`** (`benchmark_race_100.json`).
  2. **Empirical `OQ-03.3` Validation (Local WSL2 Compose Lab)**: Under `arch03_isolated_net`, `sse_local` achieved `L_prop` **p50 `16.0 ms` / p99 `38.3 ms`** (`0/50` failures, **`0%` sibling disruption** across `243` requests), and **`0.43 ms` p99** gateway overhead (`235.5 RPS`) vs. **`152.6 ms` p99** (`81.73 RPS`) for `rfc7662_introspect` (**`352.12x`** p99 speedup).
  3. **Explicit PoC Boundary**: `CAEPStreamEvent` over SSE is retained as a SET-aligned local experimental adapter (not full RFC 8935/8936 federation), and non-critical hardening items from `#149`/`#150`/`#151` are logged in `OPEN_QUESTIONS.md` and `RISK_REGISTER.md` prior to any shared/production deployment.
