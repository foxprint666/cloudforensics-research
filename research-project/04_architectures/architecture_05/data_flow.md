# Data Flow & Replay Semantics

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section G (End-to-End Data Flows & Escrow Lifecycle), Section H (Recorded Execution vs. Simulated Counterfactual Replay Semantics)

---

## Section G: End-to-End Data Flows & Escrow Storage Lifecycle

### Diagram 3: End-to-End Data-Flow Diagram

```mermaid
flowchart TD
    A["1. Model Artifact\n(Safetensors + .sig)"] -->|"model_signing verify"| B["ModelAttestationRecord\n(manifest_digest)"]
    C["2. Corpus Document\n(PDF/Markdown/Email)"] -->|"Chunk + SHA-256"| D["Qdrant Upsert\n(source_uri, content_sha256)"]

    E["3. User / External Trigger"] --> F["Agent Runtime\n(LangGraph)"]
    F -->|"Top-k Query"| D
    D -->|"Chunks + Scores"| G["RetrievalManifest\n(frozen top-k hashes)"]
    G -->|"Canonical JSON + AES-GCM"| H[("Content-Addressed Escrow\n(MinIO WORM / Local FS)")]

    B -->|"manifest_digest"| I["vLLM Inference\n(VLLM_BATCH_INVARIANT=1)"]
    F -->|"Prompt + Frozen Chunks"| I
    I -->|"Completion + Tool Call"| J["MCP Forensic Proxy"]
    J -->|"Pre/Post Args & Result"| K["ForensicEscrowSpanProcessor"]

    K -->|"Encrypted Payload Blob\nkey = SHA-256(plaintext)"| H
    K -->|"Metadata-Only OTel Span\n(forensic.escrow.sha256)"| L["OTLP Store\n(Langfuse / Jaeger)"]

    J -.->|"High-Risk Tool / Alert"| M["Qdrant Snapshots API\n(POST /snapshots)"]
    M -.->|"snapshot_id"| L

    H -->|"Decrypt & Reconstruct"| N["CAR / RAGOrigin Sandbox"]
    M -->|"Frozen Collection"| N
    I -->|"Batch-Invariant Replay"| N
    N --> O["AttributionReport\n(Top-1 Root Cause)"]
```

### Lifecycle Stages
1. **Ingestion & Admission (Pre-Runtime):** Documents entering Qdrant are hashed (`content_sha256`) and tagged with `source_uri`, `ingested_by`, and `ingested_at`. Model weights are verified via `model_signing verify` prior to `safetensors` `mmap` loading, producing `manifest_digest`.
2. **Inline Runtime Capture (Hot Path):** The `ForensicEscrowSpanProcessor` intercepts `invoke_agent`, `chat`, `RETRIEVER`, and `execute_tool` spans. Raw payloads are canonicalized (RFC 8785), encrypted with AES-256-GCM using a per-session Data Encryption Key (DEK), and stored in content-addressed escrow (`sha256/<digest>.enc`). Only the 64-char hex digest (`forensic.escrow.sha256`) and causal parent pointer (`forensic.parent_step.sha256`) are forwarded to the OTLP backend.
3. **Incident Freezing (Warm Path):** On policy violation or SOC trigger, `POST /collections/{name}/snapshots` freezes the Qdrant collection state, preventing subsequent upserts/deletions from erasing adversarial corpus evidence.
4. **Post-Incident Attribution (Cold Path):** The offline replay worker fetches the `ForensicEscrowEnvelope` chain and `RetrievalManifest`, reconstructs the `STRACE`/`AER` causal DAG, and runs `CAR` / `RAGOrigin` interventions against the self-hosted `vLLM` endpoint.

---

## Section H: Recorded Execution vs. Simulated Counterfactual Replay Semantics

A core Stage 3/4 requirement is **never conflating historical evidence with counterfactual simulation**. Architecture 05 enforces a strict semantic boundary:

| Dimension | Recorded Execution (Immutable Evidence) | Simulated Counterfactual Replay (Causal Hypothesis Testing) |
| :--- | :--- | :--- |
| **What it represents** | What *actually happened* at $T_0$ | What *would have happened* under intervention $do(D_i \notin C)$ |
| **Artifacts used** | Immutable causal DAG (`OTel` + `AER`), encrypted `ForensicEscrowEnvelope` blobs, frozen `RetrievalManifest` + `Qdrant` snapshot | Reconstructed prompt/state fed into `CAR` (`do_context`, `do_resample`) + `RAGOrigin` |
| **Execution engine** | Original serving instance (`forensic.model.manifest_digest`) | Self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1`) or `LLM-42` matching `manifest_digest` |
| **Determinism guarantee** | **Exact (100%):** Cryptographically hashed verbatim inputs, chunks, and tool outputs | **Bounded (Self-Hosted Only):** Bitwise reproducible *only* when hardware architecture, quantization, `vLLM` version, `VLLM_BATCH_INVARIANT=1`, `temperature=0`, and `seed` match |
| **Closed-weight SaaS APIs** | Recorded verbatim if proxied (inputs/outputs only) | **Category E — Excluded (`OQ-05.2`):** Bitwise counterfactual replay is impossible on third-party multi-tenant APIs |

### Explicit Non-Determinism Bounds for Simulated Replay
1. **Zero-Intervention Baseline Check:** Before running any counterfactual ablation $do(D_i \notin C)$, the sandbox **must** first execute a *zero-intervention baseline replay* ($do(\emptyset)$) with the exact recorded prompt, `manifest_digest`, `temperature=0`, and `seed`.
2. **Drift Threshold:** If the zero-intervention baseline replay diverges from the recorded `gen_ai.output.messages` (e.g., due to a different GPU architecture or unpinned kernel), the sandbox flags `replay_mode: "PROBABILISTIC_BOUNDED"` and requires $N$-sample Monte-Carlo Shapley estimation rather than claiming deterministic attribution.
3. **Tool Side-Effect Stubbing:** During counterfactual replay, external MCP tools are **never** re-executed live; recorded `CallToolResult` payloads from escrow are replayed as deterministic stubs unless a counterfactual branch diverges into a new tool call (which is intercepted and logged as a terminal counterfactual action).
