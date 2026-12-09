# Architecture 02: Edge-Pruned OCSF Lakehouse & Causality Stitcher

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4: Individual Architecture Redesign)  
**Priority:** Priority 1 (Stage 3 Decision: **Retain** — *Reframe Lineage Claim*; Runner-Up Prototype Candidate, 30/35)  
**Target Substrate:** `Tenzir` (TQL) + `OTel Weaver` / `OPA Rego` + `Apache Iceberg` (`PyIceberg` + `DuckDB` + `Parquet/Zstd`) + `Timesketch` (`Apache-2.0` Open-Source Stack)

---

## Section A: Executive Summary & Scope Alignment

### A.1 Stage 3 Alignment & Reframed Architectural Posture
Following the Stage 3 adversarial prior-art review ([`novelty_arch02.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch02.md)) and Technical Decision [`TD-004`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L17-L25), Architecture 02 is **retained** with an explicit reframing of its cross-cloud lineage claim and a rigorous mathematical/cryptographic contract for edge telemetry reduction:

1. **Open-Source Lakehouse Substrate (`Category A/C`):** Replaces $2.05–$4.30/GB hot SIEM ingestion (e.g., Microsoft Sentinel Analytics) and proprietary lock-in (UDM/XDM) with an `Apache-2.0`, JVM-free stack: **Tenzir** (in-flight OCSF normalization & dual-routing), **OTel Weaver + OPA/Rego** (adapted for OCSF `unmapped` schema drift CI/CD gating, `OQ-02.1`), **Apache Iceberg** (`PyIceberg` + `DuckDB` + `Parquet/Zstd` on S3/MinIO) satisfying the **180-day (6-month) CISA CSRB** retention baseline, and **Timesketch** (`timesketch-api-client`) for collaborative DFIR timelines.
2. **Explicit Category E Exclusion (No Universal Deterministic Lineage):** Architecture 02 **explicitly drops** any claim of *universal deterministic cross-cloud lineage* where upstream IdP or SaaS providers omit `sts:SourceIdentity`, SAML `SessionIndex`, or OIDC `sid` (e.g., `AssumeRoleWithWebIdentity`, legacy IAM trust policies, Salesforce/Google Workspace audit logs). Instead, it implements a **Hybrid Deterministic-Anchor + Probabilistic-Fallback Causality Stitcher** (`OQ-02.2`, **Category D**) that tags every graph edge with an explicit provenance class (`deterministic` vs. `probabilistic`) and bounded confidence score $[0.0, 1.0]$, exporting only minimal Points-of-Interest (POI) subgraphs to Timesketch to stay well below OpenSearch's ~150-timeline/Sketch shard ceiling.
3. **Forensic-Safe Entropy Pruning with Exact Information-Loss Measurement (`OQ-02.3`, `Category D`):** Unlike observability-only RL/entropy samplers such as `RADAR` (`arXiv:2609.31292`, which drops 14.4% of rare traces), Architecture 02 enforces a **zero-pivot-drop structural invariant** on identity/control-plane/cross-boundary events while applying Shannon-entropy field reduction to high-volume repetitive telemetry. Every reduced hot-tier Iceberg record retains a cryptographic `raw_sha256` digest, `metadata.uid`, and `raw_uri` pointer to its **Zstd-compressed full-fidelity `raw_data`** in the cold Iceberg sidecar table.

### A.2 Open Questions & Risk Register Mapping

| Stage 2/3 ID | Focus Area | Architectural Mechanism in Stage 4 Design |
| :--- | :--- | :--- |
| **`OQ-02.1`** | OCSF `unmapped` SaaS drift | Adaptive OCSF Schema Compiler + Weaver-style OPA/Rego CI/CD drift gate (`component_design.md`, `api_specification.md`) |
| **`OQ-02.2`** | Hybrid cross-cloud stitching | Deterministic-first (`SourceIdentity`/`SessionIndex`/`sid`) + probabilistic fallback stitcher & Timesketch subgraph exporter (`component_design.md`, `sequence_diagrams.md`) |
| **`OQ-02.3`** | Forensic-safe entropy pruning | Exact information-loss metrics ($H(X_f)$, $\Delta I_{\text{rel}}$, pivot-retention invariant) + `metadata.uid`/`raw_sha256` cold Zstd link (`component_design.md`, `data_flow.md`) |
| **`RSK-02`** | Over-pruning & NAT explosion | Mandatory control-plane allowlist in hot tier + lossless cold `raw_data` + explicit edge confidence bounds (`security_model.md`, `limitations.md`) |
| **`TD-001` / `TD-003`** | Single-dev OSS & integrity vs. admissibility | Single-VM Docker Compose stack (`PyIceberg`+`DuckDB`+`Tenzir`+`MinIO`+`Timesketch`); cryptographic hashes provide tamper-evidence only, not automatic legal admissibility (`architecture_overview.md`, `security_model.md`) |

---

## Document & Section Index (Sections A–Q Across 9 Files)

| File | Sections Covered | Technical Diagram Included |
| :--- | :--- | :--- |
| [`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/README.md) | **Section A:** Executive Summary & Scope Alignment | — |
| [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/architecture_overview.md) | **Section B:** System Architecture & OSS Substrate; **Section C:** Single-Developer Feasibility & Cost Model | **Diagram 1:** High-Level System Architecture |
| [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/component_design.md) | **Section D:** Component Specifications; **Section E:** Exact Information-Loss & Entropy Model (`OQ-02.3`) | **Diagram 2:** Detailed Component Architecture |
| [`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/data_flow.md) | **Section F:** End-to-End Dual-Path Data Flow & Rehydration; **Section G:** Iceberg Layout & 180-Day Retention | **Diagram 3:** End-to-End Data-Flow Diagram |
| [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/api_specification.md) | **Section H:** Internal/External APIs & SDK Contracts; **Section I:** Formal JSON Schemas (Draft 2020-12) | — |
| [`security_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/security_model.md) | **Section J:** Trust Boundaries & Threat Model; **Section K:** Cryptographic Integrity & Access Control | **Diagram 5:** Trust-Boundary Architecture |
| [`sequence_diagrams.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/sequence_diagrams.md) | **Section L:** Ingestion, Stitching & Rehydration Sequences; **Section M:** Confidence Scoring Walkthrough | **Diagram 4:** End-to-End Sequence Diagram |
| [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/limitations.md) | **Section N:** Category E Exclusions & Boundaries; **Section O:** Failure Modes & Recovery Architecture | **Diagram 6:** Failure & Recovery Architecture |
| [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/testing_strategy.md) | **Section P:** Proving Experiments & Falsification Criteria; **Section Q:** Single-Dev Testbed & Verification Plan | — |
