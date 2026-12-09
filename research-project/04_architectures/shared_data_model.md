# Shared Data Model & Canonical JSON Schemas (Draft 2020-12)

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4 Cross-Architecture Synthesis)  
**Scope:** Common evidence metadata, identity relationship, and event schemas compatible across **Architectures 01–05**.

---

## 1. Cross-Architecture Compatibility Design

Each architecture retains its specialized schemas (documented in `architecture_01..05/api_specification.md`), while adopting three **canonical shared envelope schemas** so artifacts, identity graphs, and telemetry events can be correlated in `DuckDB`, anchored in `Arch 04`, or exported to `Timesketch` / `DFIR-IRIS` without custom per-pair translation:

| Shared Schema | Primary Purpose | Arch 01 Mapping | Arch 02 Mapping | Arch 03 Mapping | Arch 04 Mapping | Arch 05 Mapping |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`CommonEvidenceMetadata`** | Tamper-evident artifact descriptor, hash algorithm agility (`sha256` / `sha384`), storage URI, and custody flags | `EvidenceManifest` items (`full_criu_kep2008`, `avml_node_ram`, etc.) | `ocsf_cold_raw` / `raw_uri` + `raw_sha256` | Signed SET / audit export bundle | `EvidenceCustodyReceipt` (`original_sha384`, `redacted_sha384`, `merkle_proof`) | `ForensicEscrowEnvelope` / `ModelAttestationRecord` / `RetrievalManifest` |
| **`CommonIdentityRelationship`** | Unified node/edge model for cross-plane identity & causal graphs | `pod_uid` $\leftrightarrow$ `node_instance_id` attribution | `HybridCausalitySubgraph` (`deterministic` vs. `probabilistic`) | `LineageNodeEvent` (`root_jti` $\rightarrow$ `parent_jti` $\rightarrow$ `jti`) | Tokenized entity (`hmac_canonical_token`) | `trace_id` $\rightarrow$ `span_id` $\rightarrow$ `forensic.parent_step.sha256` |
| **`CommonForensicEvent`** | Normalized OCSF-aligned + OTel-bridgeable event envelope | `CaptureTriggerEvent` / `TriageReport` finding | `OCSFHotPrunedEvent` (`class_uid`, `metadata.uid`) | `LineageNodeEvent` / Gateway tool audit | `OPA` Masked Decision Log / Custody event | `OTelForensicSpanExtension` (`gen_ai.*`, `forensic.*`) |

> **Hash Agility Note:** Architectures 01, 02, and 05 use `SHA-256` (64 hex chars) for content addressing and manifests, whereas Architecture 04 uses `SHA-384` (96 hex chars) for `ECDSA_SHA_384` KMS/TSA custody signing. `CommonEvidenceMetadata` supports both via an explicit `digest.algorithm` + `digest.hex` structure.

---

## 2. Shared Schema 1: `CommonEvidenceMetadata` (`common_evidence_metadata.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://cloud-forensics.local/schemas/common-evidence-metadata.v1.json",
  "title": "CommonEvidenceMetadata",
  "type": "object",
  "required": [
    "schema_version",
    "evidence_id",
    "incident_id",
    "source_architecture",
    "artifact_type",
    "captured_at_utc",
    "digest",
    "storage_uri",
    "integrity_classification"
  ],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "type": "string", "const": "1.0.0" },
    "evidence_id": { "type": "string", "format": "uuid" },
    "incident_id": { "type": "string", "minLength": 1 },
    "source_architecture": {
      "type": "string",
      "enum": ["arch01", "arch02", "arch03", "arch04", "arch05"]
    },
    "artifact_type": {
      "type": "string",
      "enum": [
        "criu_checkpoint_tar",
        "avml_memory_lime",
        "ebs_snapshot_diff",
        "ocsf_cold_raw_parquet",
        "delegation_revocation_set",
        "encrypted_escrow_blob",
        "qdrant_snapshot",
        "model_attestation_dsse",
        "custody_receipt",
        "triage_or_attribution_report"
      ]
    },
    "captured_at_utc": { "type": "string", "format": "date-time" },
    "collector_identity": {
      "type": "object",
      "required": ["collector_id", "environment"],
      "properties": {
        "collector_id": { "type": "string" },
        "environment": { "type": "string" },
        "region": { "type": ["string", "null"] },
        "clock_sync_offset_ms": { "type": ["number", "null"] }
      }
    },
    "digest": {
      "type": "object",
      "required": ["algorithm", "hex"],
      "properties": {
        "algorithm": { "type": "string", "enum": ["sha256", "sha384"] },
        "hex": { "type": "string", "pattern": "^([a-f0-9]{64}|[a-f0-9]{96})$" }
      }
    },
    "prev_chain_hex": {
      "type": ["string", "null"],
      "pattern": "^([a-f0-9]{64}|[a-f0-9]{96})$"
    },
    "storage_uri": { "type": "string", "format": "uri" },
    "size_bytes": { "type": "integer", "minimum": 0 },
    "truncated": { "type": "boolean", "default": false },
    "truncation_reason": { "type": ["string", "null"] },
    "integrity_classification": {
      "type": "string",
      "const": "TAMPER_EVIDENCE_ONLY_NOT_AUTOMATIC_ADMISSIBILITY"
    },
    "arch04_custody_id": { "type": ["string", "null"], "format": "uuid" }
  }
}
```

---

## 3. Shared Schema 2: `CommonIdentityRelationship` (`common_identity_relationship.schema.json`)

Supports Arch 03's `jti` delegation DAGs, Arch 02's hybrid deterministic/probabilistic cross-cloud edges, Arch 01's cgroup-to-pod attribution, Arch 04's tokenized entities, and Arch 05's agent-to-tool causal chains.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://cloud-forensics.local/schemas/common-identity-relationship.v1.json",
  "title": "CommonIdentityRelationship",
  "type": "object",
  "required": [
    "schema_version",
    "relationship_id",
    "observed_at_utc",
    "source_entity",
    "target_entity",
    "relationship_type",
    "provenance_class",
    "confidence",
    "anchor_mechanism"
  ],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "type": "string", "const": "1.0.0" },
    "relationship_id": { "type": "string", "format": "uuid" },
    "observed_at_utc": { "type": "string", "format": "date-time" },
    "source_entity": {
      "type": "object",
      "required": ["entity_id", "entity_type"],
      "properties": {
        "entity_id": { "type": "string" },
        "entity_type": {
          "type": "string",
          "enum": ["human_user", "workload_identity", "ai_agent", "token_jti", "k8s_pod", "mcp_tool", "rag_chunk", "tokenized_pii"]
        },
        "issuer_or_cluster": { "type": ["string", "null"] }
      }
    },
    "target_entity": {
      "type": "object",
      "required": ["entity_id", "entity_type"],
      "properties": {
        "entity_id": { "type": "string" },
        "entity_type": {
          "type": "string",
          "enum": ["human_user", "workload_identity", "ai_agent", "token_jti", "k8s_pod", "mcp_tool", "rag_chunk", "tokenized_pii"]
        },
        "issuer_or_cluster": { "type": ["string", "null"] }
      }
    },
    "relationship_type": {
      "type": "string",
      "enum": [
        "delegated_token_exchange",
        "assumed_cloud_role",
        "invoked_mcp_tool",
        "retrieved_rag_context",
        "executed_in_container",
        "session_transition"
      ]
    },
    "provenance_class": {
      "type": "string",
      "enum": ["deterministic", "probabilistic", "counterfactual_bounded"]
    },
    "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
    "anchor_mechanism": {
      "type": "string",
      "enum": [
        "rfc8693_jti_parent",
        "dpop_cnf_jkt",
        "sts_source_identity",
        "saml_session_index",
        "oidc_sid",
        "cgroup_pod_uid",
        "otel_escrow_sha256",
        "car_ragorigin_shapley",
        "temporal_ip_asn_ua_heuristic"
      ]
    },
    "nat_ambiguity_flag": { "type": "boolean", "default": false },
    "evidence_refs": {
      "type": "array",
      "items": { "type": "string" }
    }
  }
}
```

---

## 4. Shared Schema 3: `CommonForensicEvent` (`common_forensic_event.schema.json`)

Provides an OCSF-aligned + OTel-compatible common event envelope for `DuckDB` correlation and `Timesketch` export.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://cloud-forensics.local/schemas/common-forensic-event.v1.json",
  "title": "CommonForensicEvent",
  "type": "object",
  "required": [
    "schema_version",
    "event_uid",
    "time_ms",
    "source_architecture",
    "source_vendor",
    "ocsf_class_uid",
    "ocsf_activity_id",
    "raw_digest_sha256"
  ],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "type": "string", "const": "1.0.0" },
    "event_uid": { "type": "string", "format": "uuid" },
    "time_ms": { "type": "integer", "minimum": 0 },
    "source_architecture": {
      "type": "string",
      "enum": ["arch01", "arch02", "arch03", "arch04", "arch05"]
    },
    "source_vendor": { "type": "string" },
    "ocsf_class_uid": { "type": "integer", "minimum": 1000 },
    "ocsf_activity_id": { "type": "integer", "minimum": 0 },
    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low", "informational"] },
    "correlation": {
      "type": "object",
      "properties": {
        "incident_id": { "type": ["string", "null"] },
        "trace_id": { "type": ["string", "null"], "pattern": "^[a-f0-9]{32}$" },
        "span_id": { "type": ["string", "null"], "pattern": "^[a-f0-9]{16}$" },
        "jti": { "type": ["string", "null"] },
        "root_jti": { "type": ["string", "null"] },
        "pod_uid": { "type": ["string", "null"] },
        "custody_id": { "type": ["string", "null"], "format": "uuid" }
      }
    },
    "actor_principal": { "type": ["string", "null"] },
    "src_ip": { "type": ["string", "null"] },
    "edge_ja4": {
      "type": ["string", "null"],
      "description": "Edge-forwarded JA4 only (e.g., CF-JA4); never passive origin-only behind ECH/CDN"
    },
    "raw_digest_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "raw_uri": { "type": ["string", "null"] },
    "pii_tokenized": { "type": "boolean", "default": false }
  }
}
```
