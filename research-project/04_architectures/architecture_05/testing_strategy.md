# Testing Strategy & Proving Experiments

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section P (Verification, Proving Experiments & Falsification Criteria), Section Q (Single-Developer Testbed & Validation Plan)

---

## Section P: Verification, Proving Experiments & Falsification Criteria

### Experiment 1: End-to-End *PoisonedRAG* & *EchoLeak* Attribution (`OQ-05.4`)
* **Setup:** Deploy a LangGraph + MCP agent backed by single-node `Qdrant` (10k–100k chunks) and self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1`). Inject synthetic *PoisonedRAG* corpus chunks and *EchoLeak*-style indirect prompt injection payloads triggering an unauthorized MCP tool call (`execute_tool`).
* **Adversarial Mutation:** Immediately after the incident, **delete/overwrite** the poisoned chunks in live `Qdrant` to simulate attacker cleanup.
* **Success Criteria:**
  1. **Attribution Accuracy:** Frozen `ForensicEscrowEnvelope` + `RetrievalManifest` + `CAR`/`RAGOrigin` achieves **$\ge 95\%$ top-1 root-cause chunk/step attribution accuracy**.
  2. **Inline Latency Overhead:** `ForensicEscrowSpanProcessor` + MCP proxy adds **$< 15\text{ ms}$ p99** overhead to tool/span completion.
  3. **Zero-Intervention Determinism:** Baseline replay ($do(\emptyset)$) achieves **100% token-level match** under `VLLM_BATCH_INVARIANT=1` on identical hardware.
* **Falsification (Failure) Conditions:**
  * Inline escrow hashing/encryption degrades p99 agent latency $> 2\times$ or exceeds $15\text{ ms}$ p99 proxy budget.
  * Top-1 attribution accuracy falls below $95\%$ when poisoned chunks are mutated post-incident.

### Experiment 2: Model Admission & 70B+ Shard Hashing Benchmark (`OQ-05.3`)
* **Setup:** Measure cold-start container admission latency of `model_signing verify` + `safetensors` header validation across 7B, 14B, and 70B+ sharded models (or synthetic multi-shard sparse files matching 70B byte layouts on single-developer hardware).
* **Success Criteria:** Quantify exact GB/s hashing throughput and verify that `Fickling` + `ModelScan` triage container blocks 100% of synthetic `nullifAI`-style and malicious `pickle` payloads without host execution.

---

## Section Q: Single-Developer Testbed & CI/CD Validation Plan

### Local Testbed (`docker-compose.yml`)
1. **Services:** `vllm/vllm-openai` (`VLLM_BATCH_INVARIANT=1`), `qdrant/qdrant`, `minio/minio` (Object Lock enabled), `langfuse` (or `jaegertracing/all-in-one`), and Python 3.12 `pytest` runner.
2. **Automated Test Suites:**
   * **Unit / Schema Validation:** Validate all emitted `ForensicEscrowEnvelope`, `OTelForensicSpanExtension`, `RetrievalManifest`, `ModelAttestationRecord`, and `AttributionReport` payloads against the Draft 2020-12 JSON Schemas in [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/api_specification.md).
   * **Crypto & Tamper-Evidence Tests:** Verify AES-256-GCM decryption fails with agent write-only credentials and that mutating any byte in `chains/<trace_id>.jsonl` breaks `prev_chain_sha256` verification.
   * **Failure & Circuit-Breaker Tests:** Simulate MinIO outage to verify bounded ring-buffer behavior, `forensic.degraded_mode=true` tagging, and fail-closed blocking of high-risk MCP tools.
   * **Determinism Regression Test:** Assert identical `vLLM` outputs across 10 concurrent batch sizes when `VLLM_BATCH_INVARIANT=1` is enabled.
