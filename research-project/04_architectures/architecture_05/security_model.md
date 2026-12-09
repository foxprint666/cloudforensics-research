# Security Model & Trust Boundaries

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section K (Trust Boundaries & Adversary Model), Section L (Cryptographic Controls, Privacy & Access Control)

---

## Section K: Trust Boundaries & Adversary Model

### Diagram 5: Trust-Boundary Architecture

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: Untrusted Model & Corpus Supply Chain"]
        U_MOD["External Model Weights\n(Potential nullifAI / Pickle RCE)"]
        U_DOC["External RAG Documents\n(Potential PoisonedRAG / EchoLeak XPIA)"]
    end

    subgraph TB2["Trust Boundary 2: Verified Admission & Ingestion Gate"]
        GATE_M["model_signing + Safetensors Gate\n(Fickling Isolated Triage)"]
        GATE_R["Ingestion Attestor\n(SHA-256 + Trust Tier Tagging)"]
    end

    subgraph TB3["Trust Boundary 3: Agent Execution Zone (Semi-Trusted)"]
        AGENT["Agent Runtime + vLLM\n(Susceptible to Prompt Hijack)"]
        MCP["Capability-Scoped MCP Proxy\n(Enforces Least-Privilege Policy)"]
        OTEL["ForensicEscrowSpanProcessor\n(Captures Pre-Hijack & Post-Hijack State)"]
    end

    subgraph TB4["Trust Boundary 4: Immutable Forensic Custody Zone"]
        ESCROW[("WORM Encrypted Escrow\n(AES-256-GCM + Hash Chain)")]
        KMS["Local KMS / Key Vault\n(Separate Read-Only DFIR Key)"]
        REPLAY["Offline Counterfactual Sandbox\n(Read-Only Escrow + Frozen Snapshot)"]
    end

    U_MOD -->|"TB1->TB2"| GATE_M
    U_DOC -->|"TB1->TB2"| GATE_R
    GATE_M -->|"Verified Weights"| AGENT
    GATE_R -->|"Tagged Chunks"| AGENT
    AGENT -->|"TB3: Tool Call"| MCP
    AGENT -->|"Spans"| OTEL
    MCP -->|"Audit"| OTEL
    OTEL -->|"TB3->TB4: Append-Only Write"| ESCROW
    KMS -.->|"Write-Only Public/Wrap Key"| OTEL
    KMS -.->|"Decrypt Key (DFIR Role)"| REPLAY
    ESCROW -->|"Read-Only"| REPLAY
```

### Adversary Model
1. **Malicious Model Publisher (`nullifAI` / Pickle RCE):** Attempts to execute arbitrary Python code during `torch.load()`. Mitigated at **TB1→TB2** by rejecting `.pt`/`.pkl` in production, enforcing `safetensors`, verifying `OpenSSF Model Signing` DSSE bundles, and quarantining legacy artifacts in a network-disabled `Fickling` container.
2. **External Indirect Prompt Injection / Corpus Poisoner (*EchoLeak*, *PoisonedRAG*):** Injects adversarial instructions into emails, web pages, or vector chunks to hijack the agent's valid OAuth/MCP credentials. Mitigated at **TB3** by capability-scoped MCP allowlists and preserved across **TB3→TB4** via immutable `RetrievalManifest` + escrow capture.
3. **Compromised Agent Runtime Attempting Log Tampering:** Once hijacked, an agent or attacker with runtime shell access may attempt to delete or alter local traces. Mitigated by **TB3→TB4** separation: the agent holds write-only/append-only credentials to MinIO Object Lock (WORM) escrow and cannot decrypt or overwrite prior `ForensicEscrowEnvelope` blobs.
4. **Authorized Insider In-Place Document Replacement (`RSK-06`):** An insider with valid ingestion credentials replaces a signed document in-place. Cryptography alone cannot detect this; Architecture 05 pairs ingestion provenance with post-incident `RAGOrigin` + `CAR` counterfactual attribution.

---

## Section L: Cryptographic Controls, Privacy & Access Control

* **Authenticated Encryption (AEAD):** Every `ForensicEscrowEnvelope` payload is encrypted with **AES-256-GCM** using a unique 96-bit random IV and per-session DEK wrapped by a DFIR-only Key Encryption Key (KEK). The agent process never holds the unwrap KEK.
* **Tamper-Evident Hash Chaining:** Each envelope includes `content_sha256` (over RFC 8785 canonical JSON plaintext) and `prev_chain_sha256` (linking to the preceding span's envelope), forming a per-trace hash chain anchored to `forensic.model.manifest_digest`.
* **PII Separation:** Standard APM backends (`Langfuse` / `Jaeger`) receive only `OTelForensicSpanExtension` metadata (zero prompt/PII bodies), satisfying least-privilege observability.
* **Integrity vs. Legal Admissibility Boundary (`TD-003`):** These controls establish **cryptographic integrity and tamper-evidence** only. Automated legal admissibility (FRE 901/902) and GDPR Article 17 crypto-shredding governance remain outside Architecture 05 and are handled by human-in-the-loop procedures in Architecture 04.
