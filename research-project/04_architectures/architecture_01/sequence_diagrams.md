# Sequence Diagrams & Failure Recovery (Section M)

## Section M: Operational & Failure-Recovery Sequence Flows

### M.1 Primary Defender-Sequenced Capture & Clean-Room Triage Flow
When a runtime alert (`Falco`) or cloud finding (`GuardDuty`) fires on a managed-node container, **Architecture 01 enforces capture-before-termination** (matching the CUSTOS FMP sequencing pattern) so automated pod deletion never outruns volatile acquisition.

#### Diagram 4: Primary End-to-End Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Pod as Target Container (containerd)
    participant Falco as Falco eBPF Sensor
    participant Talon as Falco Talon + Controller
    participant Agent as Acquisition Agent (DaemonSet)
    participant Kubelet as Kubelet :10250 (KEP-2008)
    participant S3 as Clean-Room S3 (WORM)
    participant Sandbox as Offline Triage Sandbox

    Falco->>Talon: Syscall/Drift Alert JSON (incident_id)
    Talon->>Pod: Apply Quarantine NetworkPolicy (egress/ingress deny)
    Note over Talon: Defender SIGKILL deferred until capture completes
    Talon->>Agent: POST /v1/agent/acquire (CaptureTriggerEvent + TimeBudgetPolicy)
    Agent->>Kubelet: POST /checkpoint/{ns}/{pod}/{container}
    Kubelet->>Pod: CRIU freeze + dump RAM & OverlayFS upperdir
    Kubelet-->>Agent: 200 OK (/var/lib/kubelet/checkpoints/*.tar)
    Agent->>S3: TLS Multipart Upload (.tar) + Streaming SHA-256
    Agent->>S3: PutObject EvidenceManifest (JSON)
    Agent-->>Talon: 200 OK (EvidenceManifest)
    Talon->>Pod: Execute deferred Pod Delete (if auto-remediate=true)
    S3->>Sandbox: S3 Event -> TriageJobRequest (offline_only=true)
    Sandbox->>S3: Pull .tar + Pre-Built ISF (.json.xz)
    Sandbox->>Sandbox: Run checkpointctl + Volatility 3 + Velociraptor VQL
    Sandbox-->>S3: Store TriageReport (JSON)
```

---

### M.2 Failure & Recovery Flows (Eviction Races, `upperdir` Truncation & Missing ISF)
Under provider-initiated evictions (`kubelet` `terminationGracePeriodSeconds` = `30 s` or Azure Spot `30 s`), Architecture 01 **cannot** pause the eviction deadline (Category E). Instead, it degrades gracefully through explicit fallback branches and logs every truncation/failure in `EvidenceManifest` and `TriageReport`.

#### Diagram 6: Failure & Recovery Flow

```mermaid
flowchart TD
    START["Trigger Received<br/>(Compute remaining_budget_ms)"] --> CHK_RT{"runtime_class ==<br/>fargate / autopilot?"}
    CHK_RT -->|"Yes (Category E)"| REJ["Reject 422:<br/>UNSUPPORTED_SERVERLESS_RUNTIME<br/>(Rely on Control-Plane Logs)"]
    CHK_RT -->|"No (Managed Node)"| CHK_BUDGET{"estimated_full_criu_ms<br/><= remaining_budget_ms?"}

    CHK_BUDGET -->|"Yes"| FULL_CRIU["Invoke KEP-2008<br/>POST /checkpoint"]
    FULL_CRIU -->|"Success"| UPLOAD["S3 Multipart Upload<br/>+ SHA-256 Manifest"]
    FULL_CRIU -->|"Timeout / Kubelet Error"| FALLBACK_OQ

    CHK_BUDGET -->|"No (OQ-01.1 <30s Race)"| FALLBACK_OQ["Experimental Fallback:<br/>Prioritized Partial Capture<br/>(upperdir + anon/heap/memfd)"]
    FALLBACK_OQ -->|"upperdir Unmount Race"| MARK_TRUNC["Set truncated=true,<br/>UPPERDIR_RACE_TRUNCATED<br/>+ Upload Available Chunks"]
    FALLBACK_OQ -->|"Partial OK"| UPLOAD_PART["Upload .tar.zst<br/>(capture_mode=partial_bounded_oq01_1)"]

    UPLOAD --> S3_CHK{"S3 Upload<br/>200 OK?"}
    UPLOAD_PART --> S3_CHK
    MARK_TRUNC --> S3_CHK

    S3_CHK -->|"Transient 5xx / Network"| RETRY["Exponential Backoff Retry<br/>(Within remaining_budget_ms)<br/>Else AbortMultipartUpload"]
    S3_CHK -->|"200 OK"| UNLINK["Unlink Local Temp<br/>& Trigger Triage Sandbox"]

    UNLINK --> ISF_CHK{"Pre-Built ISF<br/>Cache Hit?"}
    ISF_CHK -->|"Yes (or CRIU-only)"| TRIAGE_OK["Emit Complete TriageReport"]
    ISF_CHK -->|"No (Missing AVML ISF)"| TRIAGE_DEG["Set isf_resolution_status=<br/>missing_fallback_failed;<br/>Run checkpointctl + VQL Only"]
```
