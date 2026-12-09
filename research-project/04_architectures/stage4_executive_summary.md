# Stage 4 Executive Summary (Section 11 Final Output)

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Stage:** Stage 4 — Architecture Redesign & Cross-Architecture Synthesis  
**Date:** December 7, 2026  
**Governing Decisions:** `TD-001`–`TD-005`, `RSK-01`–`RSK-07`

---

## 1. Five Redesigned Architectures

Each architecture in `research-project/04_architectures/architecture_01..05/` has been redesigned to eliminate Stage 3 **Category E (Unsupported/Infeasible)** claims while isolating testable **Category D** research contributions:

1. **Architecture 01 — Ephemeral Cloud & Container Triage *(Narrowed, Priority 3)*:** Scoped strictly to managed-node Kubernetes (`v1.30+` KEP-2008, `containerd` 2.x) with `Falco Talon` defender-sequenced capture, pre-built `dwarf2json` ISF symbol caches, offline-only `checkpointctl`/`Volatility 3`/`Velociraptor` triage, and experimental `<30 s` bounded CRIU + `upperdir` streaming (`OQ-01.1`). Excludes K8s finalizer `SIGKILL` pausing, Spot/Fargate ASG hooks, and serverless Fargate/Autopilot RAM capture (`OQ-01.2`).
2. **Architecture 02 — Edge-Pruned OCSF Lakehouse & Causality Stitcher *(Retained & Reframed, Priority 1 Runner-Up)*:** Uses `Tenzir`, `OTel Weaver`/`OPA Rego` drift gating (`OQ-02.1`), `Apache Iceberg` (`PyIceberg` + `DuckDB` + `Parquet/Zstd`), and `Timesketch` (`<150` timelines/Sketch). Drops universal deterministic cross-cloud lineage where upstream IdPs omit `sts:SourceIdentity`/`SessionIndex`/`sid`, replacing it with a tagged Hybrid Deterministic/Probabilistic Stitcher (`OQ-02.2`) and forensic-safe entropy pruning (`OQ-02.3`) with lossless cold `raw_data`.
3. **Architecture 03 — Federated Token-Lineage & Cascading Delegation Revocation Broker *(Narrowed, Priority 1 Primary)*:** Centered on `OQ-03.3`—sub-second (`<1 s`), branch-level pruning of already-minted stateless downstream JWTs across `Human -> Agent -> MCP` DAGs using `Keycloak 26.2+`, `OpenID SSF/CAEP` (`draft-nandakumar-oauth-delegation-revocation-01`), and `SSE` delta filters at an inline MCP gateway (`0%` sibling disruption, zero per-request RFC 7662 polling). Excludes passive origin-only `JA4` behind TLS 1.3 ECH/CDNs (`OQ-03.2`).
4. **Architecture 04 — Sovereign Evidence Custody & Dual-Track Decision-Support Sidecar *(Redesigned, Priority 2)*:** Operates strictly as a human-in-the-loop sidecar combining `OPA` residency gates, `Presidio` + schema-canonicalized `HMAC-SHA-256` tokenization with detached original-payload proofs (`Problem 4.4`), private `Rekor v2`/`immudb` + `C2SP` witness, automated **ETSI EN 319 142 LTV** RFC 3161 re-timestamping (`RSK-04`), and `DFIR-IRIS` dual-track dossiers (`OQ-04.2`). Explicitly excludes automatic FRE 901/902 admissibility, automatic GDPR compliance (`OQ-04.1`), and privilege immunity (*Capital One* / *Rutter's*).
5. **Architecture 05 — AI Execution Flight Recorder *(Narrowed, Priority 2)*:** Targets self-hosted open-weight agents (`vLLM` `VLLM_BATCH_INVARIANT=1` / `LLM-42`, `Qdrant`, `OpenSSF Model Signing` + `Safetensors` + `Fickling`) with an OTel `SpanProcessor` + MCP middleware writing `AES-256-GCM` blobs to content-addressed escrow (`<15 ms` p99 target, `OQ-05.4`) for `CAR`/`RAGOrigin` counterfactual attribution. Excludes bitwise replay of closed-weight SaaS LLM APIs (`OQ-05.2`) and defers billion-vector HNSW provenance (`OQ-05.1`).

---

## 2. Common Platform Architecture

As detailed in [`unified_framework_architecture.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/unified_framework_architecture.md), the five architectures share a **Composable Sidecar & Shared-Contract** platform with **zero forced runtime coupling**:
- **Shared Storage & Policy Substrate:** S3-compatible Object Lock (`MinIO` locally / AWS S3), `Apache Iceberg` REST catalog, `OPA/Rego` policy evaluation, and a lightweight `IntegrityCore` (`SHA-256`/`SHA-384` manifest/hash-chain library).
- **Strict Latency Isolation:** Hot inline paths (Arch 03 `<1 s` SSE filter, Arch 05 `<15 ms` OTel/MCP escrow, Arch 01 `<30 s` capture) never block on Arch 04's Merkle/TSA sidecar or `DuckDB`/`Timesketch`.

---

## 3. Recommended Technology Stack

Full justifications, alternatives, costs, and limitations are documented in [`technology_decision_records.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/technology_decision_records.md) (`TDR-01` through `TDR-10`):
- **Streaming & Lakehouse:** `Tenzir` (TQL) + `OCSF v1.x` + `Apache Iceberg` (`PyIceberg` + `DuckDB` + `Parquet/Zstd`) + `MinIO` / `S3 Object Lock`.
- **Identity & Revocation:** `Keycloak 26.2+` + `OpenID SSF 1.0 / CAEP 1.0` + `SSE` delta push + `Python`/`Go` inline MCP Gateway.
- **Governance, Custody & Case Spine:** `OPA/Rego`, `Microsoft Presidio`, `SoftHSM2`/KMS (`SignerInterface`), `immudb`/`Rekor v2`, `sigstore/timestamp-authority`, `DFIR-IRIS`, `Timesketch`.
- **Container & AI Forensics:** `KEP-2008 /checkpoint` + `CRIU` (offline-only) + `AVML` + `Volatility 3` + `Velociraptor`; `vLLM` + `Qdrant` + `OpenTelemetry` + `OpenSSF Model Signing` + `CAR`/`RAGOrigin`.

---

## 4. API & Data Contracts

- **Shared Schemas ([`shared_data_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/shared_data_model.md)):** Three Draft 2020-12 JSON Schemas (`CommonEvidenceMetadata` with `sha256`/`sha384` agility, `CommonIdentityRelationship` with explicit `deterministic` vs. `probabilistic` provenance, and `CommonForensicEvent`).
- **Integration Contracts ([`integration_contracts.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/integration_contracts.md)):** Async-only handoffs, unified `StandardErrorResponse` (mapping Category E boundaries to `403`/`422`), and `mTLS` + `OAuth 2.0` / `DPoP` / Dual-Track RBAC requirements.

---

## 5. Unresolved Design Decisions

1. **`OQ-04.1` (GDPR Art. 17 vs. Merkle Immutability):** EDPB vs. CNIL divergence on whether key-destroyed encrypted PII remains personal data; requires legal/DPA review before production EU deployment (`RSK-04`).
2. **`OQ-02.1` (Autonomous vs. CI-Gated Schema Promotion):** Thresholds for `unmapped_key_ratio` spike alerts and whether offline LLM-proposed TQL templates require mandatory human PR sign-off.
3. **`OQ-03.3` vs. Ultra-Short TTLs (`RSK-03`):** Empirical crossover point where 60–120 s JWT TTLs outperform brokered revocation if gateway coverage is partial.
4. **`OQ-05.1` (Billion-Vector HNSW Provenance):** Deferred until multi-node GPU/vector cluster benchmarking is funded.
5. **`OQ-01.1` (16–32 GB CRIU + `upperdir` vs. 30 s Eviction):** Whether prioritized dirty-page fallback yields forensically useful triage artifacts without >5% tarball corruption (`RSK-01`).

---

## 6. Implementation Dependency Map

See [`architecture_comparison.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_comparison.md) Section 8.3:
- **Phase 0 (Week 1):** Shared Draft 2020-12 JSON Schemas + `MinIO` + `OPA` base.
- **Priority 1 (Weeks 2–7):** **Arch 03** (`OQ-03.3` local prototype) followed by **Arch 02** (`OQ-02.3` / `OQ-02.2` lakehouse + stitcher).
- **Priority 2 (Weeks 8–14):** **Arch 05** (AI flight recorder, pairing with Arch 03) and **Arch 04** (sovereign custody sidecar).
- **Priority 3 (Week 15+):** **Arch 01** (local `kind` triage first, deferring cloud EKS Spot `OQ-01.1` benchmarks).

---

## 7. Recommendation for Stage 5 Single-Developer Feasibility

**Proceed immediately to Stage 5 prototyping with Architecture 03 (`OQ-03.3`) as the first build target**, followed by **Architecture 02 (`OQ-02.3` / `OQ-02.2`)**:
- **Why Arch 03 First:** Runs on a single 4 vCPU / 8 GB RAM laptop via Docker Compose (`Keycloak 26.2+` + Python/Go Broker & MCP Gateway + SQLite/DuckDB), requires **$0 cloud spend** and **0 GPUs**, and delivers a falsifiable, publication-grade systems benchmark (`<1 s` propagation, `0%` sibling disruption) in **2–3 weeks**.
- **Scope Guardrail (`RSK-07`):** Do **not** attempt to build all five architectures in parallel. Complete and benchmark Arch 03 (and optionally Arch 02) before allocating GPU/EKS budget to Arch 05 or Arch 01.
