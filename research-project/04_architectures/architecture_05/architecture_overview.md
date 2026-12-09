# Architecture Overview: AI Execution Flight Recorder

**Architecture:** Architecture 05 (`AI Execution Flight-Recorder & Weight/RAG Provenance Engine`)  
**Sections Covered:** Section C (Problem Statement, Threat Model & Design Goals), Section D (High-Level System Architecture & Scope Boundaries)

---

## Section C: Problem Statement, Threat Model & Design Goals

### 1. Operational Problem Statement

Enterprise Digital Forensics and Incident Response (DFIR) teams deploying self-hosted open-weight AI agents and RAG pipelines face five interlocking forensic blind spots identified in [Stage 1](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/01_industry_research/stage1_arch05_ai_forensics.md) and [Stage 2](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/02_competitor_analysis/competitor_arch05_ai_forensics.md):

1. **Authorized-Identity Agent Hijacking:** Indirect prompt injection (e.g., *EchoLeak*, CVE-2025-32711) causes an agent to invoke MCP tools using valid OAuth/service credentials. Standard IAM logs show an authorized principal, leaving no record of *which* retrieved document or reasoning step triggered the action.
2. **OTel Payload Omission:** OpenTelemetry GenAI Semantic Conventions (`invoke_agent`, `chat`, `execute_tool`) omit prompt bodies, retrieved RAG chunks, and tool payloads by default to protect PII and prevent APM index bloat.
3. **Mutable Vector Neighborhoods:** Live Qdrant/vector-DB upserts and deletions overwrite or evict poisoned chunks (e.g., *PoisonedRAG*) before SOC triage begins, erasing the exact top-$k$ context seen at query time $T_0$.
4. **Model Supply-Chain & Deserialization Blindness:** Inference spans do not record which verified weight manifest served a request, while legacy `.pt`/`.pkl` artifacts remain vulnerable to archive-mismatch scanner evasions (`nullifAI`).
5. **The Semantic Attribution Gap:** Even when a retrieved chunk hash is logged, cryptographic inclusion proves only that chunk $D_i$ was *present* in context $C$—not that $D_i$ was *causally necessary* for tool call $T$.

### 2. Design Goals

* **DG-1 (Cross-Layer Forensic Binding):** Cryptographically bind verified `OpenSSF Model Signing` weight manifests, query-time `Qdrant` retrieval manifests, OTel `gen_ai.*` spans, and synchronous `MCP` tool-call records into a single content-addressed causal DAG.
* **DG-2 (PII-Safe, Low-Overhead Escrow):** Decouple sensitive prompt/chunk/tool payloads from APM traces by writing AES-256-GCM encrypted blobs to content-addressed escrow (`forensic.escrow.sha256`) with $<15\text{ ms}$ p99 inline proxy overhead (`OQ-05.4`).
* **DG-3 (Recorded vs. Counterfactual Separation):** Preserve **Recorded Execution** immutably, and support **Simulated Counterfactual Replay** (`CAR` + `RAGOrigin`) strictly on self-hosted batch-invariant `vLLM` (`VLLM_BATCH_INVARIANT=1`) or `LLM-42` endpoints.
* **DG-4 (Single-Developer Open-Source Viability):** Built entirely from open-source primitives (`model-signing`, `safetensors`, `fickling`, `opentelemetry-python`, `Qdrant`, `vLLM`, `Langfuse`, `CAR`, `RAGOrigin`) with zero proprietary SaaS/CNAPP dependencies.

---

## Section D: High-Level System Architecture & Scope Boundaries

Architecture 05 is organized into four loosely coupled planes so that inline inference and tool execution remain fast while forensic preservation and counterfactual attribution run asynchronously or post-incident.

### Diagram 1: High-Level System Architecture

```mermaid
flowchart TB
    subgraph P1["Plane 1: Model Admission & Weight Verification"]
        REG["Model Registry / Local Weights\n(Safetensors + .sig DSSE Bundle)"]
        ADM["Admission & Triage Hook\n(model_signing verify + Safetensors / Fickling)"]
        REG --> ADM
    end

    subgraph P2["Plane 2: Runtime Telemetry & Escrow Capture"]
        AGENT["Self-Hosted Agent Runtime\n(LangGraph / MCP Client)"]
        VLLM["vLLM Serving Engine\n(VLLM_BATCH_INVARIANT=1 / LLM-42)"]
        MCP["Capability-Scoped MCP Proxy\n(Pre/Post Tool Hook)"]
        OTEL["Forensic OTel SpanProcessor\n(gen_ai.* + SHA-256 Pointers)"]
        ESCROW[("Content-Addressed Encrypted Escrow\n(AES-256-GCM Blobs + Hash Chain)")]
        APM["OTLP Trace Store\n(Langfuse / Jaeger - Metadata Only)"]

        AGENT -->|"Inference"| VLLM
        AGENT -->|"JSON-RPC Tool Call"| MCP
        AGENT -.->|"Spans"| OTEL
        MCP -.->|"Tool Args/Results"| OTEL
        OTEL -->|"Encrypted Payloads"| ESCROW
        OTEL -->|"Lightweight Pointers"| APM
    end

    subgraph P3["Plane 3: RAG Vector Provenance & Freezing"]
        INGEST["Ingestion Pipeline\n(SHA-256 + Source URI Metadata)"]
        QDRANT[("Qdrant Vector DB\n(Payload Indexes + Snapshots API)")]
        INGEST --> QDRANT
        AGENT -->|"Top-k Query + Manifest"| QDRANT
    end

    subgraph P4["Plane 4: Post-Incident Counterfactual Replay Sandbox"]
        SNAP["Frozen Qdrant Snapshot\n+ Escrow Bundle Loader"]
        CAR["CAR / RAGOrigin Engine\n(do_context / Shapley Attribution)"]
        REPORT["Forensic Attribution Report\n(Causal DAG + Top-1 Root Cause)"]

        ESCROW --> SNAP
        QDRANT -->|"Snapshots API"| SNAP
        SNAP --> CAR
        VLLM -->|"Batch-Invariant Replay"| CAR
        CAR --> REPORT
    end

    ADM -->|"Verified Manifest Digest\n(forensic.model.manifest_digest)"| VLLM
    ADM -->|"Attestation Pointer"| OTEL
```

### Scope Boundaries (Stage 3 Narrowing Enforcement)

| Capability | Classification | Stage 4 Disposition |
| :--- | :--- | :--- |
| Self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1`) / `LLM-42` replay | **Category C** | **In Scope:** Core replay backend in Plane 4 |
| OTel `SpanProcessor` + encrypted content-addressed escrow | **Category C** | **In Scope:** Core capture mechanism in Plane 2 (`OQ-05.4`) |
| `Safetensors` + `Fickling` + `OpenSSF Model Signing` binding | **Category A/C** | **In Scope:** Plane 1 admission & `forensic.model.manifest_digest` (`OQ-05.3`) |
| `Qdrant` provenance metadata + `Snapshots API` + `RAGOrigin` | **Category B** | **In Scope (Lab Scale):** Plane 3 & 4 attribution |
| Billion-vector HNSW neighborhood provenance (`OQ-05.1`) | **Category D** | **Explicitly Deferred:** Requires multi-node cluster infrastructure |
| Bitwise replay of closed-weight 3rd-party LLM APIs (`OQ-05.2`) | **Category E** | **Explicitly Excluded:** Mathematically/structurally infeasible |
| Automated legal admissibility (FRE 901/902) | **Category E** | **Out of Scope:** Handled via human-in-the-loop Arch 04 (`TD-003`) |
