# Architecture 05: AI Execution Flight Recorder (Stage 4 Redesign)

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Architecture:** Architecture 05 — AI Execution Flight Recorder & Weight/RAG Provenance Engine *(Priority 2)*  
**Stage:** Stage 4 — Individual Architecture Redesign  
**Status:** Complete (Pending Independent Architecture Review)  
**Last Updated:** 2026-12-07

---

## Section A: Executive Summary & Stage 3 Scope Narrowing

Architecture 05 defines a lightweight, single-developer-viable **AI Execution Flight Recorder** for **self-hosted open-weight AI agents**. It closes the forensic blind spots between model supply-chain attestation, runtime agent telemetry, mutable Retrieval-Augmented Generation (RAG) vector stores, and post-incident causal root-cause attribution.

In accordance with Stage 3 decisions ([`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md), [`TD-004`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L17-L25), and [`novelty_arch05.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch05.md)), this Stage 4 redesign enforces three strict scope boundaries:

1. **Narrowed Target Environment (Self-Hosted Open-Weight Stack):** The architecture targets self-hosted open-weight agents running on **`vLLM`** (`VLLM_BATCH_INVARIANT=1`) or **`LLM-42`**-enabled serving, **`Qdrant`** vector storage, an **OpenTelemetry (OTel) `SpanProcessor`** + **Model Context Protocol (MCP)** middleware writing to **encrypted content-addressed escrow**, and **`OpenSSF Model Signing v1.0` / `Safetensors` / `Fickling`** for model weight verification.
2. **Exclusion of Category E Claims (`OQ-05.2`):** Bitwise deterministic counterfactual replay of closed-weight third-party SaaS LLM APIs (e.g., OpenAI, Anthropic, Google Gemini) is **structurally infeasible (Category E)** due to multi-tenant dynamic batching, floating-point non-associativity, and silent provider model/kernel updates. Architecture 05 makes **no claim** of deterministic replay for closed-weight APIs and strictly separates **Recorded Execution** (immutable causal DAG + frozen Qdrant snapshot/retrieval metadata) from **Simulated Counterfactual Replay** (explicitly bounded to self-hosted batch-invariant inference with documented non-determinism bounds).
3. **Explicit Deferral of Billion-Vector HNSW Provenance (`OQ-05.1`):** Continuous, low-overhead query-time HNSW neighborhood preservation and delta-manifesting at billion-vector enterprise scale is **explicitly deferred** until multi-node GPU/vector cluster infrastructure is available. This design targets single-node/lab-scale Qdrant collections using per-query retrieval manifests and on-demand `Qdrant Snapshots API` freezing.

Architecture 05 establishes **cryptographic integrity and tamper-evidence**—not automatic legal admissibility (which remains governed by human-in-the-loop procedures under Architecture 04 per [`TD-003`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L13-L15)).

---

## Section B: Index of Artifacts, Navigation & Traceability

This package consists of **9 files** covering **Sections A–Q**, **6 technical Mermaid diagrams**, and **canonical JSON Schemas**:

| File | Sections | Key Contents & Diagrams |
| :--- | :--- | :--- |
| [README.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/README.md) | **A, B** | Executive summary, Stage 3 scope narrowing, artifact & requirement traceability |
| [architecture_overview.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/architecture_overview.md) | **C, D** | Threat model, design goals, scope boundaries, **Diagram 1: High-Level System Architecture** |
| [component_design.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/component_design.md) | **E, F** | 4 core component specs, **Diagram 2: Detailed Component Architecture**, single-developer topology |
| [data_flow.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/data_flow.md) | **G, H** | **Diagram 3: End-to-End Data Flow**, escrow lifecycle, Recorded Execution vs. Simulated Replay |
| [api_specification.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/api_specification.md) | **I, J** | Hook/API contracts (OTel, MCP, Qdrant, `model-signing`, `CAR`/`RAGOrigin`), JSON Schemas |
| [security_model.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/security_model.md) | **K, L** | **Diagram 5: Trust-Boundary Architecture**, adversary model, AEAD escrow, capability gating |
| [sequence_diagrams.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/sequence_diagrams.md) | **M, N** | **Diagram 4: End-to-End Sequence**, **Diagram 6: Failure & Recovery Flow**, circuit breakers |
| [limitations.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/limitations.md) | **O** | Category E exclusions (`OQ-05.2`), deferred `OQ-05.1`, semantic attribution gap, insider limits |
| [testing_strategy.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/testing_strategy.md) | **P, Q** | `OQ-05.3` & `OQ-05.4` proving experiments, falsification thresholds, solo-dev testbed |

### Traceability to Stage 1–3 Open Questions & Risks

| ID | Description | Addressed In |
| :--- | :--- | :--- |
| **`OQ-05.1`** | Billion-vector HNSW snapshot/manifest overhead | **Explicitly Deferred** ([`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/limitations.md)) |
| **`OQ-05.2`** | Closed-weight third-party API bitwise replay | **Excluded as Category E** ([`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/data_flow.md), [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/limitations.md)) |
| **`OQ-05.3`** | 70B+ `safetensors` + `model-signing` startup latency | [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/component_design.md), [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/testing_strategy.md) |
| **`OQ-05.4`** | OTel escrow + MCP proxy latency (`<15 ms` p99) & $\ge 95\%$ attribution | [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/component_design.md), [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/testing_strategy.md) |
| **`RSK-05`** | Closed-weight non-determinism & inline escrow latency | [`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/data_flow.md), [`sequence_diagrams.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/sequence_diagrams.md) |
| **`RSK-06`** | Pickle bypasses (`nullifAI`) & insider RAG replacement | [`security_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/security_model.md), [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/limitations.md) |
