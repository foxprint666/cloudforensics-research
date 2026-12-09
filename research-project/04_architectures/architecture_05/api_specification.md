# API Specification & Canonical JSON Schemas

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section I (Internal & External Interfaces), Section J (Canonical JSON Schemas)

---

## Section I: Internal & External Interfaces

| Interface | Protocol / Surface | Direction | Contract Summary |
| :--- | :--- | :--- | :--- |
| **Model Admission** | Python `model_signing.verifying` / CLI | Startup | Verifies `.sig` DSSE bundle against weights; outputs `ModelAttestationRecord` (`manifest_digest`). |
| **OTel SpanProcessor** | `opentelemetry.sdk.trace.SpanProcessor` | Inline (`on_end`) | Strips raw `gen_ai.{input,output}.messages`, writes AES-GCM blob to escrow, injects `forensic.*` attributes. |
| **MCP Forensic Middleware** | `mcp.server.Server` async middleware | Inline (Sync) | Evaluates capability policy on `CallToolRequestParams`, logs pre/post payloads to escrow. |
| **Qdrant Provenance & Snapshots** | Qdrant REST/gRPC (`/points`, `/snapshots`) | Ingestion & Incident | Enforces indexed payload fields (`content_sha256`, `source_uri`); triggers `POST /collections/{c}/snapshots`. |
| **Escrow Storage** | S3-compatible (`MinIO`) or POSIX FS | Write-Once | Stores blobs at `blobs/sha256/<digest>.enc` and hash-chained manifests at `chains/<trace_id>.jsonl`. |
| **Counterfactual Replay** | Local CLI / FastAPI (`POST /v1/replay`) | Post-Incident | Accepts `CounterfactualReplayRequest`, runs `CAR`/`RAGOrigin` on `vLLM`, returns `AttributionReport`. |

---

## Section J: Canonical JSON Schemas (Draft 2020-12)

### 1. `ForensicEscrowEnvelope` (Encrypted Blob Wrapper)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ForensicEscrowEnvelope",
  "type": "object",
  "required": ["schema_version", "trace_id", "span_id", "content_sha256", "prev_chain_sha256", "cipher", "dek_id", "iv_b64", "ciphertext_b64", "tag_b64", "captured_at"],
  "properties": {
    "schema_version": { "type": "string", "const": "1.0.0" },
    "trace_id": { "type": "string", "pattern": "^[a-f0-9]{32}$" },
    "span_id": { "type": "string", "pattern": "^[a-f0-9]{16}$" },
    "content_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "prev_chain_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "cipher": { "type": "string", "const": "AES-256-GCM" },
    "dek_id": { "type": "string" },
    "iv_b64": { "type": "string" },
    "ciphertext_b64": { "type": "string" },
    "tag_b64": { "type": "string" },
    "captured_at": { "type": "string", "format": "date-time" }
  },
  "additionalProperties": false
}
```

### 2. `OTelForensicSpanExtension` (Metadata-Only Span Attributes)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "OTelForensicSpanExtension",
  "type": "object",
  "required": ["gen_ai.operation.name", "forensic.escrow.sha256", "forensic.model.manifest_digest"],
  "properties": {
    "gen_ai.operation.name": { "type": "string", "enum": ["invoke_agent", "chat", "execute_tool", "RETRIEVER"] },
    "gen_ai.agent.id": { "type": "string" },
    "gen_ai.tool.name": { "type": "string" },
    "forensic.escrow.sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "forensic.parent_step.sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "forensic.model.manifest_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
    "forensic.rag.manifest_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "forensic.rag.snapshot_id": { "type": "string" },
    "forensic.degraded_mode": { "type": "boolean", "default": false }
  }
}
```

### 3. `QdrantProvenancePayload` & `RetrievalManifest`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "RetrievalManifest",
  "type": "object",
  "required": ["collection_name", "query_sha256", "retrieved_at", "top_k"],
  "properties": {
    "collection_name": { "type": "string" },
    "query_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "snapshot_id": { "type": ["string", "null"] },
    "retrieved_at": { "type": "string", "format": "date-time" },
    "top_k": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["point_id", "score", "source_uri", "content_sha256", "ingested_by", "ingested_at"],
        "properties": {
          "point_id": { "type": ["string", "integer"] },
          "score": { "type": "number" },
          "source_uri": { "type": "string", "format": "uri" },
          "content_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "ingested_by": { "type": "string" },
          "ingested_at": { "type": "string", "format": "date-time" },
          "trust_tier": { "type": "string", "enum": ["trusted_internal", "external_untrusted", "unknown"] }
        }
      }
    }
  }
}
```

### 4. `ModelAttestationRecord`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ModelAttestationRecord",
  "type": "object",
  "required": ["model_id", "serialization_format", "manifest_digest", "signature_verified", "verified_at"],
  "properties": {
    "model_id": { "type": "string" },
    "serialization_format": { "type": "string", "enum": ["safetensors", "pickle_triaged_quarantine"] },
    "manifest_digest": { "type": "string", "pattern": "^sha256:[a-f0-9]{64}$" },
    "signature_verified": { "type": "boolean" },
    "sigstore_rekor_log_index": { "type": ["integer", "null"] },
    "fickling_status": { "type": ["string", "null"], "enum": ["SAFE", "SUSPICIOUS", "MALICIOUS", null] },
    "verified_at": { "type": "string", "format": "date-time" }
  }
}
```

### 5. `CounterfactualReplayRequest` & `AttributionReport`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "AttributionReport",
  "type": "object",
  "required": ["trace_id", "target_tool_span_id", "replay_mode", "baseline_matched", "attributions", "generated_at"],
  "properties": {
    "trace_id": { "type": "string", "pattern": "^[a-f0-9]{32}$" },
    "target_tool_span_id": { "type": "string", "pattern": "^[a-f0-9]{16}$" },
    "replay_mode": { "type": "string", "enum": ["DETERMINISTIC_BATCH_INVARIANT", "PROBABILISTIC_BOUNDED"] },
    "baseline_matched": { "type": "boolean" },
    "vllm_batch_invariant": { "type": "boolean" },
    "attributions": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["artifact_type", "artifact_id", "content_sha256", "shapley_score", "ragorigin_impact"],
        "properties": {
          "artifact_type": { "type": "string", "enum": ["rag_chunk", "user_prompt", "tool_output"] },
          "artifact_id": { "type": "string" },
          "content_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "shapley_score": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
          "ragorigin_impact": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        }
      }
    },
    "generated_at": { "type": "string", "format": "date-time" }
  }
}
```
