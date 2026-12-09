# Architecture Comparison & Implementation Prioritization (Section 8)

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4 Cross-Architecture Synthesis)  
**Governing Decisions:** `TD-001` (Single-Developer OSS), `TD-004` (Stage 3 Narrow/Retain/Redesign), `TD-005` (Prototype Candidate Ranking), `RSK-01`–`RSK-07`.

---

## 8.1 Cross-Architecture Comparison Matrix

| Dimension | Arch 03 (Token Lineage & Revocation) | Arch 02 (OCSF Lakehouse & Stitcher) | Arch 05 (AI Execution Flight Recorder) | Arch 04 (Sovereign Custody Sidecar) | Arch 01 (Container & Cloud Triage) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 4 Priority** | **Priority 1** (#1 Candidate, 33/35; 14/15 Prototype Subset) | **Priority 1** (Runner-Up, 30/35; 12/15 Prototype Subset) | **Priority 2** | **Priority 2** | **Priority 3** |
| **Stage 3 Decision (`TD-004`)** | **Narrow in scope** (`OQ-03.3` core) | **Retain** (reframe lineage claim) | **Narrow in scope** (open-weight self-hosted) | **Redesign** (decision-support sidecar) | **Narrow in scope** (managed-node K8s) |
| **Primary Category D Research Gap** | `OQ-03.3`: `<1 s` branch-level pruning of stateless downstream JWTs (`0%` sibling disruption) | `OQ-02.3`: Forensic-safe entropy pruning (zero pivot drop); `OQ-02.2`: Hybrid stitcher | `OQ-05.4`: `<15 ms` p99 OTel/MCP escrow + $\ge 95\%$ `CAR`/`RAGOrigin` attribution | `Problem 4.4` + `RSK-04`: Canonicalized tokenization + detached proofs + ETSI LTV | `OQ-01.1`: `<30 s` bounded CRIU + `upperdir` capture for 16–32 GB containers |
| **Explicit Category E Exclusions** | Origin-only `JA4` behind ECH/CDNs; uninstrumented cross-cloud lineage; non-SSF SaaS | Universal deterministic lineage without `SourceIdentity`/`SessionIndex`/`sid` | Bitwise replay of closed-weight SaaS LLM APIs (`OQ-05.2`) | Automatic FRE 901/902 admissibility, automatic GDPR compliance, privilege immunity | K8s Finalizer `SIGKILL` freeze; Spot/Fargate ASG freeze; Fargate/Autopilot RAM (`OQ-01.2`) |
| **Single-Dev Hardware Envelope** | **4 vCPU, 8 GB RAM** (2.5 GB active) | **8 vCPU, 32 GB RAM**, 200 GB NVMe | **GPU VM (16–24 GB VRAM)** for 7B–8B `vLLM` | **4 vCPU, 8–16 GB RAM** (<4 GB active) | **16–32 GB RAM** (`kind`) + EKS Spot for `OQ-01.1` |
| **Estimated Codebase Scope** | ~1,800–2,500 LOC | ~1,500–2,200 LOC (TQL/Rego/Python) | ~1,200–1,600 LOC Python | ~1,500–2,200 LOC Python/Rego | ~1,200–1,800 LOC Go/Python + IaC |
| **Solo-Dev Timeline** | **2–3 weeks** | **3–4 weeks** | **3–4 weeks** | **3–4 weeks** | **4+ weeks** (cloud Spot benchmarks) |
| **Key Falsification Risk** | `RSK-03`: Sync lag > 60–120 s TTLs; gateway bypass | `RSK-02`: Over-pruning rare pivots; NAT explosion | `RSK-05`/`06`: Inline escrow $>2\times$ latency; `nullifAI` | `RSK-04`: EDPB Art. 17 rejection (`OQ-04.1`) | `RSK-01`: `>5%` corrupt tarballs or `>30 s` at 16 GB |

---

## 8.2 Prioritization Rationale (`TD-005` & `RSK-07`)

1. **Priority 1 — Arch 03 (`OQ-03.3`) & Arch 02 (`OQ-02.3` / `OQ-02.2`):**
   - **Arch 03** is the strongest independent research prototype (`14/15` Prototype Readiness Subset): it runs on a single 8 GB RAM laptop with zero GPU or cloud spend, has crisp quantitative falsification thresholds (`<1 s` propagation, `0%` sibling disruption, p99 latency vs. RFC 7662), and directly implements `draft-nandakumar-oauth-delegation-revocation-01`.
   - **Arch 02** is the runner-up (`12/15` Prototype Subset): it establishes the shared OCSF + Iceberg + DuckDB + Timesketch analytical substrate and validates forensic-safe entropy pruning (`OQ-02.3`) against `RADAR` using synthetic/public telemetry without cloud infrastructure.
2. **Priority 2 — Arch 05 & Arch 04:**
   - **Arch 05** pairs naturally with Arch 03 (solving confused-deputy semantic/RAG attribution where Arch 03 stops at identity lineage), but requires GPU VRAM for `vLLM` batch-invariant counterfactual replay (`OQ-05.4`).
   - **Arch 04** provides the sovereign custody, canonicalized PII tokenization, ETSI EN 319 142 LTV renewal, and `DFIR-IRIS` dual-track dossier spine that wraps outputs from Arch 01/02/03/05, but its core value (`OQ-04.1`, `OQ-04.2`) is governance/legal-technical rather than a standalone runtime detection breakthrough.
3. **Priority 3 — Arch 01:**
   - **Arch 01**'s supported paths (`KEP-2008 /checkpoint`, `dwarf2json` ISF cache, `Falco Talon` sequencing) work locally on `kind`, but proving its Category D research gap (`OQ-01.1` at 16–32 GB under 30 s eviction) requires multi-node EKS/Spot infrastructure (`RSK-01`, `RSK-07`).

---

## 8.3 Implementation Dependency Map

```mermaid
flowchart LR
    subgraph P0["Phase 0: Shared Contracts & Local Substrate (Week 1)"]
        SCH["Shared JSON Schemas<br/>(Draft 2020-12: Metadata, Identity, Event, Error)"]
        S3["MinIO (S3 Object Lock) + OPA/Rego Base"]
    end

    subgraph P1["Priority 1: Core Research Prototypes (Weeks 2–7)"]
        A3["Arch 03: Token-Lineage &<br/>CAEP/SSF Revocation Broker (OQ-03.3)"]
        A2["Arch 02: Tenzir OCSF + Entropy Pruner +<br/>Iceberg/DuckDB + Timesketch (OQ-02.3 / OQ-02.2)"]
    end

    subgraph P2["Priority 2: AI Provenance & Sovereign Custody (Weeks 8–14)"]
        A5["Arch 05: AI Flight Recorder<br/>(vLLM + OTel Escrow + Qdrant + CAR/RAGOrigin)"]
        A4["Arch 04: Sovereign Custody Sidecar<br/>(Presidio + KMS + Rekor/immudb + ETSI LTV + DFIR-IRIS)"]
    end

    subgraph P3["Priority 3: Cloud-Scale Container Triage (Week 15+)"]
        A1["Arch 01: Managed-Node K8s Triage<br/>(kind local -> EKS Spot OQ-01.1 Benchmark)"]
    end

    SCH --> A3 & A2 & A5 & A4 & A1
    S3 --> A2 & A5 & A4 & A1
    A3 -->|"Audit & Lineage Events"| A2
    A3 <-->|"Identity + Semantic Attribution"| A5
    A2 & A3 & A5 -.->|"Optional Async Custody Ingest"| A4
    A1 -.->|"Optional Async Custody Ingest"| A4
```
