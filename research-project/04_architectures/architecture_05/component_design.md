# Component Design & Single-Developer Topology

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section E (Detailed Component Specifications), Section F (Single-Developer Feasibility & Deployment Topology)

---

## Section E: Detailed Component Specifications

### Diagram 2: Detailed Component Architecture

```mermaid
flowchart LR
    subgraph C1["1. Model Weight & Serialization Inspector"]
        M1["model_signing.verifying\n(DSSE / in-toto .sig Check)"]
        M2["Safetensors Loader\n(use_safetensors=True, mmap)"]
        M3["Isolated Triage Sandbox\n(Fickling --check-safety / ModelScan)"]
        M1 --> M2
        M1 -.->|"Legacy .pt/.pkl Fallback"| M3
    end

    subgraph C2["2. Trajectory & Causal DAG Recorder"]
        O1["OTel SDK TracerProvider"]
        O2["ForensicEscrowSpanProcessor\n(on_end: SHA-256 + AEAD Encrypt)"]
        O3["MCP Forensic Middleware\n(Capability Policy + Pre/Post Hook)"]
        O4["LangChain BaseCallbackHandler\n(on_llm_start / on_tool_start)"]
        O5[("Local/MinIO S3 Escrow\n(Immutable Blobs + Merkle/Chain)")]
        O1 --> O2
        O3 --> O2
        O4 --> O2
        O2 --> O5
    end

    subgraph C3["3. RAG Vector-Chunk Provenance Engine"]
        R1["Ingestion Attestor\n(source_uri, content_sha256, ingested_by)"]
        R2[("Qdrant Collection\n(Keyword/Datetime Payload Indexes)")]
        R3["Retrieval Manifest Hook\n(Top-k Point IDs + Scores + Hashes)"]
        R4["Qdrant Snapshots API\n(POST /snapshots on Incident)"]
        R1 --> R2
        R2 --> R3
        R2 --> R4
    end

    subgraph C4["4. Counterfactual Replay Sandbox"]
        S1["Bundle Reconstructor\n(Decrypt Escrow + Mount Snapshot)"]
        S2["STRACE / AER DAG Builder\n(Backward Causal Slicing)"]
        S3["CAR + RAGOrigin Driver\n(do_context / Shapley Ablation)"]
        S4["vLLM Batch-Invariant Worker\n(VLLM_BATCH_INVARIANT=1, seed=42)"]
        S1 --> S2 --> S3 --> S4
    end

    C1 -->|"manifest_digest"| O2
    R3 -->|"rag_manifest_sha256"| O2
    O5 --> S1
    R4 --> S1
```

### Component 1: Model Weight & Serialization Inspector
* **Purpose:** Ensure no unverified or deserialization-unsafe weights serve inference, and cryptographically bind the verified model digest to runtime OTel spans.
* **Mechanism:**
  * At container startup / model load, invokes `model_signing.verifying` (OpenSSF Model Signing v1.0) against the detached `.sig` DSSE/`in-toto` bundle.
  * Enforces `safetensors` (`use_safetensors=True`) for zero-opcode `mmap` loading.
  * Legacy `.pt`/`.pkl` checkpoints are **never** loaded in the production inference container; they are routed to an isolated, network-disabled triage container running `fickling --check-safety` and `modelscan -p` (mitigating `nullifAI`-style archive mismatches via strict ZIP/container validation).
  * Emits a `ModelAttestationRecord` whose `manifest_digest` is injected into `vLLM` worker metadata and attached to every OTel `chat` / `invoke_agent` span as `forensic.model.manifest_digest`.
* **Open Question Link:** `OQ-05.3` (benchmarking shard-hashing startup latency for 70B+ parameter models).

### Component 2: Immutable Agent Trajectory & Causal DAG Recorder
* **Purpose:** Capture complete, tamper-evident causal trajectories without bloating APM indices or leaking PII into standard observability backends.
* **Mechanism:**
  * **OTel `ForensicEscrowSpanProcessor`:** Implements `opentelemetry.sdk.trace.SpanProcessor`. On `on_end(span)`, if `span.name` or attributes match `gen_ai.*` (`invoke_agent`, `chat`, `execute_tool`, `RETRIEVER`), extracts raw `gen_ai.input.messages`, `gen_ai.output.messages`, and tool arguments/results, serializes them canonically (RFC 8785 JCS), encrypts with AES-256-GCM, writes to content-addressed escrow keyed by `SHA-256(plaintext)`, and strips raw bodies from the exported OTel span—leaving only `forensic.escrow.sha256`, `forensic.parent_step.sha256`, and `forensic.model.manifest_digest`.
  * **Synchronous MCP & LangChain Hooks:** `mcp.server.Server` middleware and `BaseCallbackHandler` capture `CallToolRequestParams` / `CallToolResult` and enforce capability-scoped allowlists *before* tool side-effects occur.
  * **Causal DAG Export:** Produces `AER` (`arXiv:2603.21692`) and `STRACE` (`arXiv:2607.07702`) compatible parent-child execution graphs.
* **Open Question Link:** `OQ-05.4` (inline proxy/escrow latency target `<15 ms` p99).

### Component 3: RAG Vector-Chunk & Poisoning Attribution Engine
* **Purpose:** Preserve exact query-time retrieved chunks and source provenance even if the live Qdrant collection is subsequently mutated or purged.
* **Mechanism:**
  * **Ingestion Provenance:** Every upserted Qdrant point must carry indexed payload fields: `source_uri`, `content_sha256`, `ingested_by`, `ingested_at`, and `trust_tier`.
  * **Query-Time Retrieval Manifest:** The agent's retriever wrapper records the exact ordered list of `(point_id, score, content_sha256, source_uri)` returned at $T_0$ into a `RetrievalManifest` blob written to escrow, attaching `forensic.rag.manifest_sha256` to the OTel `RETRIEVER` / `execute_tool` span.
  * **Snapshot Freezing:** On high-severity tool invocation or SOC alert, an async worker triggers `POST /collections/{collection_name}/snapshots` via the Qdrant Snapshots API and records `forensic.rag.snapshot_id`.
* **Scope Boundary:** Billion-vector HNSW delta-manifesting (`OQ-05.1`) is explicitly deferred.

### Component 4: Counterfactual Inference Replay Sandbox
* **Purpose:** Resolve the *Semantic Attribution Gap* by testing whether a specific retrieved chunk $D_i$ or reasoning step was **causally necessary** for an unauthorized tool call $T$.
* **Mechanism:**
  * **Frozen State Assembly:** Reconstructs the exact trajectory from the encrypted escrow (`ForensicEscrowEnvelope`), frozen `RetrievalManifest` chunks, and recorded tool outputs.
  * **Causal Slicing & Intervention:** Uses `STRACE` backward slicing to prune irrelevant turns, then runs `CAR` (`do_context` / `do_resample`) and `RAGOrigin` impact scoring by ablating suspect chunks ($do(D_i \notin C)$).
  * **Batch-Invariant Execution:** Executes replay against self-hosted `vLLM` configured with `VLLM_BATCH_INVARIANT=1` (or `LLM-42` selective determinism) and fixed `seed` / `temperature=0`.

---

## Section F: Single-Developer Feasibility & Deployment Topology

Architecture 05 is designed to run on a **single developer workstation or single GPU VM** (e.g., 1x NVIDIA A10G/L4/RTX 4090, 32 GB RAM) via Docker Compose:

| Service | Open-Source Component | Role | Est. Footprint |
| :--- | :--- | :--- | :--- |
| **Inference** | `vLLM` (`VLLM_BATCH_INVARIANT=1`) | Self-hosted 7B–14B quantized/FP16 open-weight LLM | 12–20 GB VRAM |
| **Vector DB** | `Qdrant` (single-node container) | Vector search + payload indexes + Snapshots API | 1–2 GB RAM |
| **Telemetry UI** | `Langfuse` OSS (or `Jaeger` + OTel Collector) | Metadata-only OTLP trace viewer (no raw PII) | 2–4 GB RAM |
| **Escrow Store** | `MinIO` (Object Lock / WORM) or local FS | Content-addressed AES-256-GCM forensic blobs | < 1 GB RAM |
| **Agent + Proxy** | Python (`LangGraph` + `mcp` + OTel SDK) | Instrumented agent + `ForensicEscrowSpanProcessor` | < 1 GB RAM |
| **Replay Worker** | Offline Python CLI (`CAR` + `RAGOrigin`) | Post-incident counterfactual attribution | On-demand |

No Kubernetes cluster, commercial CNAPP (`Wiz`, `Prisma AIRS`), or paid observability SaaS (`LangSmith Enterprise`) is required.
