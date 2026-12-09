# API Specification & Formal JSON Schemas

## Section H: Internal & External APIs, TQL & SDK Contracts

Architecture 02 exposes four programmatic interfaces across its pipeline, lakehouse, stitcher, and DFIR workbench layers:

### H.1 Schema Drift Gate CLI / HTTP Endpoint (`drift-guard`)
* **`POST /v1/schema/validate`** (CI/CD & Runtime Probe): Accepts a batch of OCSF-mapped JSON events and a pinned connector baseline (`source_vendor`, `ocsf_version`), runs OPA/Rego policy `policies/ocsf_drift.rego`, and returns a `DriftReport` (`pass` / `warn` / `block`).
* **Exit Codes (CI/CD CLI):** `0` = compliant; `2` = `unmapped_key_ratio` threshold exceeded (blocks TQL pipeline deployment); `3` = missing mandatory `F_core` field.

### H.2 Apache Iceberg REST Catalog & `PyIceberg` / `DuckDB` Interface
* **Standard Endpoints:** Uses the open Iceberg REST Catalog HTTP spec (`GET /v1/config`, `GET /v1/namespaces/{ns}/tables/{table}`, `POST /v1/namespaces/{ns}/tables/{table}/commit`).
* **DuckDB SQL Bridge:** Registers Iceberg metadata pointers via `PyIceberg` Arrow/Parquet scan (`table.scan(row_filter=...).to_duckdb("hot_events")`), enabling zero-JVM predicate and projection pushdown on `[class_uid, day(time)]`.

### H.3 Causality Stitcher & Cold Rehydration API (`stitcher-api`)
* **`POST /v1/stitch/subgraph`**:
  * **Input:** `{ "seed_principals": [...], "seed_ips": [...], "start_time": "...", "end_time": "...", "max_hops": 4, "min_prob_confidence": 0.45, "export_to_timesketch": true }`
  * **Output:** `CausalitySubgraph` JSON containing typed nodes, `deterministic` / `probabilistic` edges with confidence scores, and optional `timesketch_sketch_id` + `timeline_count` (enforcing `< 150` timelines/Sketch).
* **`POST /v1/rehydrate`**:
  * **Input:** `{ "requests": [{ "metadata_uid": "...", "day_partition": "2026-12-07", "expected_raw_sha256": "..." }] }`
  * **Output:** Byte-exact `raw_data` JSON payloads with `hash_verified: true | false`.

### H.4 Timesketch Export Bridge (`timesketch-api-client`)
* Uses `timesketch_api_client.client.TimesketchApi` to create/reuse a Sketch and upload the minimal stitched POI subgraph as a consolidated Pandas DataFrame (`import_data_frame`) grouped by investigation phase (e.g., `idp_auth`, `cloud_sts`, `saas_actions`), capping total timelines per Sketch strictly below OpenSearch's ~150-timeline limit.

---

## Section I: Formal JSON Schemas (Draft 2020-12)

### I.1 Hot-Pruned OCSF Event with Cold-Tier Pointer (`ocsf_hot_event.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch02.cloudforensics.local/schemas/ocsf_hot_event.schema.json",
  "title": "OCSFHotPrunedEvent",
  "type": "object",
  "required": [
    "metadata",
    "time",
    "class_uid",
    "activity_id",
    "raw_sha256",
    "raw_uri",
    "pruning_status"
  ],
  "properties": {
    "metadata": {
      "type": "object",
      "required": ["uid", "version", "product"],
      "properties": {
        "uid": { "type": "string", "format": "uuid" },
        "version": { "type": "string", "pattern": "^1\\.[0-9]+\\.[0-9]+$" },
        "product": {
          "type": "object",
          "required": ["name", "vendor_name"],
          "properties": {
            "name": { "type": "string" },
            "vendor_name": { "type": "string" }
          }
        }
      }
    },
    "time": { "type": "integer", "description": "Epoch milliseconds UTC" },
    "class_uid": { "type": "integer", "enum": [3001, 3002, 4001, 6003] },
    "activity_id": { "type": "integer", "minimum": 0 },
    "status_id": { "type": "integer", "minimum": 0 },
    "actor": {
      "type": "object",
      "properties": {
        "user": {
          "type": "object",
          "properties": {
            "uid": { "type": "string" },
            "name": { "type": "string" }
          }
        },
        "session": {
          "type": "object",
          "properties": {
            "uid": { "type": "string" },
            "credential_uid": { "type": "string" },
            "issuer": { "type": "string" }
          }
        }
      }
    },
    "src_endpoint": {
      "type": "object",
      "properties": {
        "ip": { "type": "string" },
        "autonomous_system": {
          "type": "object",
          "properties": { "number": { "type": "integer" } }
        }
      }
    },
    "raw_sha256": {
      "type": "string",
      "pattern": "^[a-f0-9]{64}$"
    },
    "raw_uri": {
      "type": "string",
      "pattern": "^iceberg://ocsf_cold_raw#[0-9]{4}-[0-9]{2}-[0-9]{2}/[0-9a-f-]+$"
    },
    "pruning_status": {
      "type": "string",
      "enum": ["full_pivot_retained", "entropy_pruned"]
    },
    "pruning_manifest": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["field_path", "normalized_entropy", "delta_info_loss"],
        "properties": {
          "field_path": { "type": "string" },
          "normalized_entropy": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
          "delta_info_loss": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
        }
      }
    }
  }
}
```

### I.2 Weaver/Rego Schema Drift Report (`drift_report.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch02.cloudforensics.local/schemas/drift_report.schema.json",
  "title": "OCSFDriftReport",
  "type": "object",
  "required": [
    "report_id",
    "timestamp",
    "source_vendor",
    "ocsf_version",
    "sample_size",
    "unmapped_key_ratio",
    "unmapped_spike_delta",
    "gate_decision"
  ],
  "properties": {
    "report_id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_vendor": { "type": "string" },
    "ocsf_version": { "type": "string" },
    "sample_size": { "type": "integer", "minimum": 1 },
    "unmapped_key_ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
    "unmapped_spike_delta": { "type": "number" },
    "top_unmapped_keys": {
      "type": "array",
      "items": { "type": "string" }
    },
    "missing_core_fields": {
      "type": "array",
      "items": { "type": "string" }
    },
    "gate_decision": { "type": "string", "enum": ["pass", "warn", "block"] }
  }
}
```

### I.3 Hybrid Causality Subgraph & Edge Schema (`causality_subgraph.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch02.cloudforensics.local/schemas/causality_subgraph.schema.json",
  "title": "HybridCausalitySubgraph",
  "type": "object",
  "required": ["subgraph_id", "generated_at", "nodes", "edges", "timesketch_export"],
  "properties": {
    "subgraph_id": { "type": "string", "format": "uuid" },
    "generated_at": { "type": "string", "format": "date-time" },
    "nodes": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["node_id", "metadata_uid", "class_uid", "time", "source_vendor"],
        "properties": {
          "node_id": { "type": "string" },
          "metadata_uid": { "type": "string", "format": "uuid" },
          "class_uid": { "type": "integer" },
          "time": { "type": "integer" },
          "source_vendor": { "type": "string" },
          "principal": { "type": "string" },
          "raw_uri": { "type": "string" }
        }
      }
    },
    "edges": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["source_node_id", "target_node_id", "edge_type", "confidence", "anchor_mechanism"],
        "properties": {
          "source_node_id": { "type": "string" },
          "target_node_id": { "type": "string" },
          "edge_type": { "type": "string", "enum": ["deterministic", "probabilistic"] },
          "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
          "anchor_mechanism": {
            "type": "string",
            "enum": [
              "sts_source_identity",
              "saml_session_index",
              "oidc_sid",
              "sts_credential_uid",
              "temporal_ip_asn_ua_heuristic"
            ]
          },
          "nat_ambiguity_flag": { "type": "boolean", "default": false }
        }
      }
    },
    "timesketch_export": {
      "type": "object",
      "required": ["exported", "timeline_count"],
      "properties": {
        "exported": { "type": "boolean" },
        "sketch_id": { "type": "integer" },
        "timeline_count": { "type": "integer", "maximum": 149 }
      }
    }
  }
}
```

### I.4 Cold Rehydration Request & Response (`cold_rehydration.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch02.cloudforensics.local/schemas/cold_rehydration.schema.json",
  "title": "ColdRehydrationResponse",
  "type": "object",
  "required": ["results"],
  "properties": {
    "results": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["metadata_uid", "raw_sha256", "hash_verified", "raw_data"],
        "properties": {
          "metadata_uid": { "type": "string", "format": "uuid" },
          "raw_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "hash_verified": { "type": "boolean" },
          "raw_data": { "type": "string", "description": "Original UTF-8 JSON payload" }
        }
      }
    }
  }
}
```
