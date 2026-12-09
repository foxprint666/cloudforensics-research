# API Specification & Canonical JSON Schemas (Sections I, J)

## Section I: Internal & External API Contracts

All internal control-plane endpoints use JSON over HTTPS (mTLS or HMAC-SHA256 signed webhooks). External cloud and Kubernetes integrations use documented native APIs.

### I.1 Falco Talon / EventBridge -> Capture Controller
* **Endpoint:** `POST /v1/capture/trigger`
* **Auth:** mTLS client certificate + `X-Arch01-Signature` (HMAC-SHA256 over raw body).
* **Request Body:** `CaptureTriggerEvent` (Section J.1).
* **Response (`202 Accepted`):** Returns `{ "incident_id": "...", "policy": TimeBudgetPolicy, "status": "dispatched" }`.
* **Error (`400` / `422` / `503`):** Returns `ErrorResponse` (Section J.6). Note: If `target.runtime_class == "fargate"` or `"autopilot_serverless"`, the controller immediately rejects with `422 Unprocessable Entity` (`"UNSUPPORTED_SERVERLESS_RUNTIME"` — Category E boundary).

### I.2 Capture Controller -> Node Acquisition Agent
* **Endpoint:** `POST /v1/agent/acquire` (on node-local `DaemonSet` service via cluster-internal mTLS)
* **Request Body:** `{ "trigger": CaptureTriggerEvent, "policy": TimeBudgetPolicy, "upload_target": { "bucket": "...", "prefix": "...", "presigned_manifest_url": "..." } }`
* **Behavior:**
  1. Checks `policy.remaining_budget_ms` against container RSS and estimated `upperdir` size.
  2. Executes Kubelet `POST https://127.0.0.1:10250/checkpoint/{namespace}/{pod}/{container}?timeout={s}` (supported path) or `OQ-01.1` bounded partial capture.
  3. Streams artifact(s) to Clean-Room S3 and uploads `EvidenceManifest` (Section J.3).
* **Response (`200 OK` / `206 Partial Content`):** Returns `EvidenceManifest`.

### I.3 Kubernetes Kubelet KEP-2008 Checkpoint API (External)
* **Endpoint:** `POST https://<node-ip>:10250/checkpoint/{namespace}/{pod}/{container}`
* **Auth:** Kubernetes ServiceAccount Bearer token with scoped RBAC `nodes/checkpoint` `create` permission (or node-local Kubelet client cert).
* **Output:** `{"items": ["/var/lib/kubelet/checkpoints/checkpoint-<pod>_<ns>-<container>-<timestamp>.tar"]}`

### I.4 AWS EBS Direct APIs (External, Enclave-Side)
* **Primitives:** `ebs:ListSnapshotBlocks`, `ebs:ListChangedBlocks` (comparing against base worker AMI snapshot), and `ebs:GetSnapshotBlock`.
* **Auth:** Clean-Room Enclave IAM Role (`sts:AssumeRole` scoped to `ebs:List*` and `ebs:GetSnapshotBlock` on snapshots tagged `ForensicCaseId`).

### I.5 Automated Triage Sandbox Job API
* **Endpoint:** `POST /v1/triage/jobs`
* **Request Body:** `TriageJobRequest` (Section J.4).
* **Response (`200 OK` / `202 Accepted`):** Returns `TriageReport` (Section J.5) once offline `checkpointctl`, `Volatility 3`, and `Velociraptor` VQL complete.

---

## Section J: Canonical JSON Schemas (Draft 2020-12)

### J.1 `CaptureTriggerEvent`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/capture-trigger-event.json",
  "title": "CaptureTriggerEvent",
  "type": "object",
  "required": ["incident_id", "source", "timestamp_utc", "target", "lifecycle_context"],
  "additionalProperties": false,
  "properties": {
    "incident_id": { "type": "string", "format": "uuid" },
    "source": { "type": "string", "enum": ["falco_talon", "guardduty_eventbridge", "spot_imds", "asg_lifecycle_hook", "manual_ir"] },
    "timestamp_utc": { "type": "string", "format": "date-time" },
    "rule_name": { "type": "string", "maxLength": 256 },
    "severity": { "type": "string", "enum": ["critical", "high", "medium", "low"] },
    "target": {
      "type": "object",
      "required": ["cluster_id", "node_name", "namespace", "pod_name", "container_name", "runtime_class"],
      "properties": {
        "cluster_id": { "type": "string" },
        "node_name": { "type": "string" },
        "node_instance_id": { "type": "string" },
        "namespace": { "type": "string" },
        "pod_name": { "type": "string" },
        "pod_uid": { "type": "string" },
        "container_name": { "type": "string" },
        "container_id": { "type": "string" },
        "runtime_class": { "type": "string", "enum": ["managed_eks", "managed_gke", "self_managed_k8s", "kind_k3d", "fargate", "autopilot_serverless"] }
      }
    },
    "lifecycle_context": {
      "type": "object",
      "required": ["trigger_type", "defender_kill_deferred"],
      "properties": {
        "trigger_type": { "type": "string", "enum": ["defender_alert", "pod_eviction", "spot_2min_notice", "spot_30s_notice", "asg_scale_in"] },
        "defender_kill_deferred": { "type": "boolean" },
        "termination_grace_seconds": { "type": "integer", "minimum": 0, "maximum": 3600 },
        "spot_reclaim_eta_ms": { "type": ["integer", "null"], "minimum": 0 }
      }
    }
  }
}
```

### J.2 `TimeBudgetPolicy`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/time-budget-policy.json",
  "title": "TimeBudgetPolicy",
  "type": "object",
  "required": ["remaining_budget_ms", "safety_margin_ms", "selected_strategy", "allow_avml_node_dump", "experimental_oq01_1_enabled"],
  "additionalProperties": false,
  "properties": {
    "remaining_budget_ms": { "type": "integer", "minimum": 0 },
    "safety_margin_ms": { "type": "integer", "minimum": 500, "default": 3000 },
    "estimated_full_criu_ms": { "type": "integer", "minimum": 0 },
    "selected_strategy": { "type": "string", "enum": ["full_criu_kep2008", "partial_bounded_oq01_1", "avml_plus_criu", "ebs_snapshot_only"] },
    "allow_avml_node_dump": { "type": "boolean" },
    "experimental_oq01_1_enabled": { "type": "boolean" },
    "max_upload_concurrency": { "type": "integer", "minimum": 1, "maximum": 16, "default": 4 }
  }
}
```

### J.3 `EvidenceManifest`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/evidence-manifest.json",
  "title": "EvidenceManifest",
  "type": "object",
  "required": ["manifest_version", "incident_id", "created_utc", "collector_identity", "kernel_banner", "artifacts"],
  "additionalProperties": false,
  "properties": {
    "manifest_version": { "type": "string", "const": "1.0.0" },
    "incident_id": { "type": "string", "format": "uuid" },
    "created_utc": { "type": "string", "format": "date-time" },
    "collector_identity": {
      "type": "object",
      "required": ["node_name", "agent_pod_uid"],
      "properties": {
        "cluster_id": { "type": "string" },
        "node_name": { "type": "string" },
        "node_instance_id": { "type": "string" },
        "agent_pod_uid": { "type": "string" }
      }
    },
    "kernel_banner": { "type": "string" },
    "artifacts": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["artifact_id", "capture_mode", "s3_uri", "sha256", "size_bytes", "duration_ms", "truncated"],
        "properties": {
          "artifact_id": { "type": "string" },
          "capture_mode": { "type": "string", "enum": ["full_criu_kep2008", "partial_bounded_oq01_1", "avml_node_ram", "ebs_direct_diff"] },
          "s3_uri": { "type": "string", "format": "uri" },
          "sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "size_bytes": { "type": "integer", "minimum": 0 },
          "duration_ms": { "type": "integer", "minimum": 0 },
          "truncated": { "type": "boolean" },
          "truncation_reason": { "type": ["string", "null"] }
        }
      }
    }
  }
}
```

### J.4 `TriageJobRequest`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/triage-job-request.json",
  "title": "TriageJobRequest",
  "type": "object",
  "required": ["job_id", "incident_id", "manifest_s3_uri", "analyzers", "offline_only"],
  "additionalProperties": false,
  "properties": {
    "job_id": { "type": "string", "format": "uuid" },
    "incident_id": { "type": "string", "format": "uuid" },
    "manifest_s3_uri": { "type": "string", "format": "uri" },
    "isf_override_s3_uri": { "type": ["string", "null"], "format": "uri" },
    "analyzers": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string", "enum": ["checkpointctl_overlayfs", "volatility3_cgroup", "velociraptor_vql"] }
    },
    "offline_only": { "type": "boolean", "const": true }
  }
}
```

### J.5 `TriageReport`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/triage-report.json",
  "title": "TriageReport",
  "type": "object",
  "required": ["job_id", "incident_id", "completed_utc", "isf_resolution_status", "findings", "artifact_integrity_verified"],
  "additionalProperties": false,
  "properties": {
    "job_id": { "type": "string", "format": "uuid" },
    "incident_id": { "type": "string", "format": "uuid" },
    "completed_utc": { "type": "string", "format": "date-time" },
    "artifact_integrity_verified": { "type": "boolean" },
    "isf_resolution_status": { "type": "string", "enum": ["cached_hit", "not_needed_criu_only", "missing_fallback_failed"] },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["source_analyzer", "category", "summary", "pod_attribution"],
        "properties": {
          "source_analyzer": { "type": "string", "enum": ["checkpointctl_overlayfs", "volatility3_cgroup", "velociraptor_vql"] },
          "category": { "type": "string", "enum": ["process_injection", "fileless_memfd", "upperdir_drift", "whiteout_deletion", "network_socket", "credential_artifact"] },
          "summary": { "type": "string" },
          "pod_attribution": { "type": "string" },
          "evidence_refs": { "type": "array", "items": { "type": "string" } }
        }
      }
    }
  }
}
```

### J.6 `ErrorResponse`
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch01.forensics.local/schemas/error-response.json",
  "title": "ErrorResponse",
  "type": "object",
  "required": ["error_code", "message", "retryable", "timestamp_utc"],
  "additionalProperties": false,
  "properties": {
    "error_code": { "type": "string", "enum": ["UNSUPPORTED_SERVERLESS_RUNTIME", "BUDGET_EXCEEDED", "KUBELET_CHECKPOINT_FAILED", "UPPERDIR_RACE_TRUNCATED", "S3_UPLOAD_FAILED", "ISF_NOT_FOUND", "AUTH_INVALID"] },
    "message": { "type": "string" },
    "retryable": { "type": "boolean" },
    "timestamp_utc": { "type": "string", "format": "date-time" }
  }
}
```
