# Sequence Diagrams & Failure Recovery

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section M (Operational & Forensic Sequence Flows), Section N (Failure Modes, Degraded Operation & Recovery)

---

## Section M: Operational & Forensic Sequence Flows

### Diagram 4: End-to-End Execution, Capture & Counterfactual Replay Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Adm as Admission Hook
    participant vLLM as vLLM (Batch-Invariant)
    participant Agent as Agent Runtime
    participant Qdrant as Qdrant Vector DB
    participant MCP as MCP Forensic Proxy
    participant OTel as OTel SpanProcessor
    participant Escrow as WORM Encrypted Escrow
    participant Sandbox as CAR / RAGOrigin Sandbox

    Note over Adm,vLLM: Phase 1: Verified Startup
    Adm->>Adm: model_signing verify (.sig) + Safetensors check
    Adm->>vLLM: Load weights + attach manifest_digest

    Note over Agent,Escrow: Phase 2: Runtime Execution & Capture
    Agent->>Qdrant: Top-k similarity query
    Qdrant-->>Agent: Chunks + provenance metadata
    Agent->>OTel: End RETRIEVER span (RetrievalManifest)
    OTel->>Escrow: Write AES-GCM RetrievalManifest (sha256)

    Agent->>vLLM: Prompt + retrieved chunks (seed, temp=0)
    vLLM-->>Agent: Tool call decision
    Agent->>MCP: JSON-RPC CallToolRequest
    MCP->>MCP: Evaluate capability policy
    MCP-->>Agent: CallToolResult
    MCP->>OTel: End execute_tool span (args + result + manifest_digest)
    OTel->>Escrow: Write ForensicEscrowEnvelope (chained sha256)

    Note over Agent,Sandbox: Phase 3: Incident Freeze & Counterfactual Replay
    MCP->>Qdrant: POST /collections/{name}/snapshots (on alert)
    Sandbox->>Escrow: Fetch & decrypt ForensicEscrowEnvelope chain
    Sandbox->>Qdrant: Mount frozen snapshot
    Sandbox->>vLLM: Zero-intervention baseline replay (do(empty))
    vLLM-->>Sandbox: Baseline output (verify match)
    Sandbox->>vLLM: Counterfactual ablations (do(D_i not in C))
    vLLM-->>Sandbox: Ablated outputs -> Shapley & RAGOrigin scores
```

---

## Section N: Failure Modes, Degraded Operation & Recovery

### Diagram 6: Failure & Recovery Flow

```mermaid
flowchart TD
    START["Runtime Event\n(Model Load / Span / Snapshot / Replay)"] --> CHECK_M{"Model Admission\nFailure?"}

    CHECK_M -->|"Invalid .sig / Unsafe Pickle"| M_FAIL["Fail-Closed: Block Load\nQuarantine to Fickling Sandbox"]
    CHECK_M -->|"Verified"| CHECK_E{"Escrow Write\n(MinIO / FS)?"}

    CHECK_E -->|"Timeout / Disk Full"| E_RETRY["Bounded Async Queue\n(Max 256 Spans, 2x Backoff)"]
    E_RETRY -->|"Queue Full"| E_POLICY{"Tool Risk Tier?"}
    E_POLICY -->|"High-Risk MCP Write/Exec"| E_BLOCK["Fail-Closed: Deny Tool Call\nEmit forensic.degraded_mode=true"]
    E_POLICY -->|"Read-Only / Low-Risk"| E_SPILL["Local Ring-Buffer Spill\n+ Alert SOC"]

    CHECK_E -->|"Success"| CHECK_Q{"Qdrant Snapshot\nAPI?"}
    CHECK_Q -->|"Timeout / 5xx"| Q_FALLBACK["Fallback: Rely on Frozen\nRetrievalManifest Chunks in Escrow\n+ Retry Snapshot 3x"]

    CHECK_Q -->|"Success"| CHECK_R{"Replay Baseline\nMatch (do=empty)?"}
    CHECK_R -->|"Exact Match"| R_DET["Mode: DETERMINISTIC_BATCH_INVARIANT"]
    CHECK_R -->|"Output Drift Detected"| R_PROB["Mode: PROBABILISTIC_BOUNDED\n(Run N-Sample Shapley)"]
```

### Failure Mode Summary
1. **Model Verification Failure (`TB1→TB2`):** Always **fail-closed**. Unverified or `.pkl` artifacts never enter the production `vLLM` process.
2. **Escrow Backpressure / Outage (`RSK-05`):** Uses a bounded in-memory ring buffer so transient I/O jitter does not break `<15 ms` p99 latency. If the buffer saturates, **high-risk MCP tools fail-closed** while low-risk read-only spans spill to local encrypted fallback storage with `forensic.degraded_mode=true`.
3. **Qdrant Snapshot Failure:** Because `RetrievalManifest` already escrows the exact top-$k$ chunk text and `content_sha256` at query time $T_0$, a delayed or failed Qdrant snapshot degrades *corpus-wide* inspection without losing the *query-time* prompt evidence.
4. **Replay Baseline Divergence:** If hardware/kernel differences cause `do(\emptyset)` to diverge from recorded output, the sandbox automatically downgrades `replay_mode` to `PROBABILISTIC_BOUNDED` rather than reporting false determinism.
