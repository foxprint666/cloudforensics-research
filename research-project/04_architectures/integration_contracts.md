# Integration Contracts & Cross-Architecture APIs

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4 Cross-Architecture Synthesis)  
**Scope:** Module I/O contracts, common API endpoints, standardized error responses, and AuthN/AuthZ requirements across **Architectures 01–05**.

---

## 1. Module I/O Contracts & Cross-Architecture Handoffs

Each architecture operates independently via well-defined I/O boundaries. Cross-architecture composition is strictly asynchronous or post-incident (never blocking inline enforcement or capture paths):

| Integration Pair | Trigger / Mechanism | Input Contract | Output Contract | Latency / Coupling Rule |
| :--- | :--- | :--- | :--- | :--- |
| **Arch 01 $\rightarrow$ Arch 04** | Optional async custody anchoring after S3 WORM upload | `EvidenceManifest` mapped to `CommonEvidenceMetadata` (`POST /v1/evidence/ingest`) | `EvidenceCustodyReceipt` (`custody_id`, `merkle_proof`) | **Async only:** Never blocks `<30 s` K8s/Spot eviction budget. |
| **Arch 02 $\leftrightarrow$ Arch 03** | Post-hoc correlation of OAuth/STS/MCP logs | `LineageNodeEvent` + Gateway tool audit $\rightarrow$ `CommonIdentityRelationship` / `CommonForensicEvent` | `HybridCausalitySubgraph` exported to `Timesketch` (`<150` timelines) | **Decoupled:** Arch 03's `<1 s` SSE revocation filter never queries Iceberg/DuckDB. |
| **Arch 03 + Arch 05** | Confused-deputy / prompt-injection incident response | Arch 03 `jti` / `root_jti` + Arch 05 `trace_id` / `AttributionReport` (`CAR`/`RAGOrigin`) | `POST /api/v1/revocations/branch` (prunes compromised `Agent B -> Agent C` subtree) | **Complementary:** Arch 03 proves *which* branch ran; Arch 05 proves *which* RAG chunk caused it. |
| **Arch 05 $\rightarrow$ Arch 04** | Legal hold or statutory dossier packaging of AI incident | `ForensicEscrowEnvelope` / `AttributionReport` $\rightarrow$ `POST /v1/evidence/ingest` | `EvidenceCustodyReceipt` + `DualTrackDossier` (Track A/B in `DFIR-IRIS`) | **Async only:** Never blocks `<15 ms` p99 inline OTel/MCP proxy. |
| **Arch 02 / 03 / 05 $\rightarrow$ Timesketch** | Analyst POI investigation export | Minimal POI `HybridCausalitySubgraph` / `AttributionReport` | `timesketch_sketch_id` (`timeline_count <= 149`) | **Hard Guard:** Consolidated DataFrames enforce `<150` timelines/Sketch. |

---

## 2. Common API Endpoints Summary

All control-plane and sidecar endpoints use JSON over HTTPS (TLS 1.3 in production; isolated Docker network in local dev).

| Surface | Method & Path | Owner | Purpose |
| :--- | :--- | :--- | :--- |
| **Container Capture** | `POST /v1/capture/trigger` | Arch 01 | Accepts `CaptureTriggerEvent`; rejects `fargate` / `autopilot_serverless` with `422`. |
| **Triage Sandbox** | `POST /v1/triage/jobs` | Arch 01 | Runs offline-only `checkpointctl`, `Volatility 3`, and `Velociraptor` VQL. |
| **Schema Drift Gate** | `POST /v1/schema/validate` | Arch 02 | Evaluates OCSF batch against OPA/Rego (`ocsf_drift.rego`), returning `OCSFDriftReport`. |
| **Causality Stitcher** | `POST /v1/stitch/subgraph` | Arch 02 | Builds `HybridCausalitySubgraph` in `DuckDB`/`NetworkX` with optional `Timesketch` export. |
| **Cold Rehydration** | `POST /v1/rehydrate` | Arch 02 | Fetches byte-exact `raw_data` from `ocsf_cold_raw` and verifies `raw_sha256`. |
| **Branch Revocation** | `POST /api/v1/revocations/branch` | Arch 03 | Triggers BFS subtree pruning from `target_jti` with `0%` sibling disruption. |
| **Filter Sync (SSE)** | `GET /api/v1/filter/stream?since_seq={n}` | Arch 03 | Pushes `RevocationFilterDelta` frames (`<1 s` propagation) and 2 s heartbeats. |
| **SSF / CAEP** | `GET /.well-known/ssf-configuration`, `POST /ssf/poll` | Arch 03 | OpenID SSF 1.0 / CAEP 1.0 signed `DelegationRevocationSET` delivery. |
| **Sovereign Ingest** | `POST /v1/evidence/ingest` | Arch 04 | Evaluates OPA residency gate $\rightarrow$ Vault + Presidio canonical tokenizer + KMS/Merkle anchor. |
| **Custody Verify** | `GET /v1/evidence/{custody_id}/verify` | Arch 04 | Verifies KMS sig, Merkle inclusion/consistency, C2SP witness, and ETSI LTV `.tsr`. |
| **Dossier Compile** | `POST /v1/dossier/compile` | Arch 04 | Compiles Track A (Factual/Statutory + FRE 902 draft) or Track B (Counsel-Privileged) in `DFIR-IRIS`. |
| **Counterfactual Replay** | `POST /v1/replay` | Arch 05 | Runs `CAR`/`RAGOrigin` on batch-invariant `vLLM` (`VLLM_BATCH_INVARIANT=1`), returning `AttributionReport`. |

---

## 3. Standardized Cross-Architecture Error Response

All services return a unified `StandardErrorResponse` (Draft 2020-12) so orchestrators and analysts receive consistent, machine-readable failure semantics—especially for **Category E boundaries**:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://cloud-forensics.local/schemas/standard-error-response.v1.json",
  "title": "StandardErrorResponse",
  "type": "object",
  "required": ["error_code", "http_status", "source_architecture", "message", "retryable", "timestamp_utc"],
  "additionalProperties": false,
  "properties": {
    "error_code": {
      "type": "string",
      "enum": [
        "CATEGORY_E_UNSUPPORTED_RUNTIME",
        "CATEGORY_E_CLOSED_WEIGHT_REPLAY_EXCLUDED",
        "CATEGORY_E_RESIDENCY_POLICY_DENIED",
        "AUTH_INVALID_OR_EXPIRED",
        "AUTH_DPOP_DOWNGRADE_REJECTED",
        "AUTH_RBAC_TRACK_FORBIDDEN",
        "BUDGET_EXCEEDED",
        "KUBELET_CHECKPOINT_FAILED",
        "INTEGRITY_HASH_MISMATCH",
        "SCHEMA_DRIFT_BLOCKED",
        "TIMELINE_SHARD_LIMIT_GUARD",
        "LEGAL_HOLD_SHRED_BLOCKED",
        "UPSTREAM_RATE_LIMITED"
      ]
    },
    "http_status": { "type": "integer", "minimum": 400, "maximum": 599 },
    "source_architecture": { "type": "string", "enum": ["arch01", "arch02", "arch03", "arch04", "arch05"] },
    "message": { "type": "string" },
    "retryable": { "type": "boolean" },
    "correlation_id": { "type": ["string", "null"] },
    "timestamp_utc": { "type": "string", "format": "date-time" }
  }
}
```

### Canonical HTTP Status Mapping
* **`401 Unauthorized` / `403 Forbidden`:** `AUTH_INVALID_OR_EXPIRED`, `AUTH_DPOP_DOWNGRADE_REJECTED` (Arch 03), `AUTH_RBAC_TRACK_FORBIDDEN` (Arch 04 Track B counsel-only isolation), `CATEGORY_E_RESIDENCY_POLICY_DENIED` (Arch 04 OPA gate).
* **`409 Conflict`:** `LEGAL_HOLD_SHRED_BLOCKED` (Arch 04 Art. 17(3) hold).
* **`422 Unprocessable Entity`:** `CATEGORY_E_UNSUPPORTED_RUNTIME` (Arch 01 Fargate/Autopilot), `CATEGORY_E_CLOSED_WEIGHT_REPLAY_EXCLUDED` (Arch 05 closed-weight SaaS API), `SCHEMA_DRIFT_BLOCKED` (Arch 02 Weaver/Rego).
* **`429 Too Many Requests` / `503 Service Unavailable`:** `UPSTREAM_RATE_LIMITED`, `BUDGET_EXCEEDED`, `KUBELET_CHECKPOINT_FAILED` (`retryable: true` where applicable).
* **`500 Internal Server Error`:** `INTEGRITY_HASH_MISMATCH` (Arch 02 cold rehydration or Arch 04/05 verification failure).

---

## 4. Authentication & Authorization (AuthN / AuthZ) Requirements

| Boundary | AuthN Mechanism | AuthZ / Scoping Rule |
| :--- | :--- | :--- |
| **Service-to-Service (Control Plane)** | **mTLS** (TLS 1.3 client certificates) + optional `HMAC-SHA256` webhook signature (Arch 01 Talon, Arch 03 Keycloak SPI) | Least-privilege endpoint allowlists; `Capture Controller` and `Revocation Broker` reject unsigned webhooks. |
| **AI Agent $\rightarrow$ MCP Gateway (Arch 03 / 05)** | **OAuth 2.0 JWT + RFC 9449 DPoP** (`cnf.jkt` proof-of-possession) | Inline gateway enforces $O(1)$ `jti` revocation filter, verifies DPoP `jkt` (zero silent bearer fallback), and applies capability policy on `CallToolRequestParams`. |
| **Operator / Counsel / Auditor (Arch 04 / 02)** | **OAuth 2.0 / OIDC Bearer Token** with role claims | **Dual-Track RBAC:** `soc_analyst` / `compliance_officer` may access Track A (`TRACK_A_FACTUAL_STATUTORY`) and redacted tokenized views only; `outside_counsel` role is required for Track B (`TRACK_B_COUNSEL_PRIVILEGED`) and unredacted sovereign vault access; `crypto-shred` requires **Dual-Approval** (`privacy_officer` + `legal_hold_clear`). |
| **Cloud Provider APIs (Arch 01 / 02 / 04)** | Short-lived IAM Roles (`sts:AssumeRole` / Workload Identity) | Scoped to read-only `ebs:List*`/`ebs:GetSnapshotBlock` (tagged `ForensicCaseId`), S3 Object Lock `PutObject` (no `DeleteObject` under Compliance Mode), and `kms:Sign` (no `kms:Decrypt` outside sovereign enclave). |
