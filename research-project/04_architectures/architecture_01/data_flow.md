# Data Flow & Storage Integrity (Sections G, H)

## Section G: End-to-End Evidence Data Flow & State Transitions

Evidence flows strictly **unidirectionally** from the Production Cluster into the Clean-Room Enclave and then into the Offline Triage Sandbox. Live production nodes never pull from or execute artifacts stored in the Enclave.

1. **Detection & Trigger Ingestion:**
   * `Falco` emits an eBPF syscall/drift JSON event to `Falco Talon`, or `EventBridge` routes a `GuardDuty` / `EC2 Spot Interruption` / `ASG Terminating:Wait` event to the `Capture Controller`.
   * The `Capture Controller` generates a `CaptureTriggerEvent` with a unique `incident_id`, `target` (`namespace`, `pod`, `container`, `node`), and computed `TimeBudgetPolicy`.
2. **Pre-Containment Sequencing & Acquisition:**
   * For defender-triggered alerts, `Falco Talon` applies a `NetworkPolicy` quarantine first, then invokes the node-local `Acquisition Agent`.
   * **Path A (Standard / Supported):** `Kubelet` invokes `containerd` -> `CRIU`, writing `checkpoint-<pod>.tar` (protobuf process state + memory pages + `OverlayFS` `upperdir`) to `/var/lib/kubelet/checkpoints/`.
   * **Path B (`OQ-01.1` Experimental Bounded Fallback):** If estimated full CRIU + upload exceeds `remaining_budget_ms`, the agent streams `OverlayFS` `upperdir` deltas + prioritized `[heap]`/`[anon]`/`memfd:` regions into a `.tar.zst` bundle.
   * **Path C (Node-Level, Non-Evicting):** On quarantined or `ASG Terminating:Wait`-held nodes, `AVML` writes a compressed `.lime` physical RAM image, and an Enclave worker calls `ebs:ListChangedBlocks` + `ebs:GetSnapshotBlock` against the node's EBS snapshot.
3. **Streaming Hash & Clean-Room Staging:**
   * As each artifact streams via TLS 1.3 S3 Multipart Upload, the `Acquisition Agent` computes a streaming `SHA-256` digest and writes an `EvidenceManifest` JSON record to the Enclave WORM bucket.
   * Local temporary checkpoint files on the worker node are unlinked only *after* S3 `CompleteMultipartUpload` returns `200 OK` with matching `ETag`/checksum.
4. **Offline Triage & Correlation:**
   * An S3 Event / queue notification triggers the `Automated Triage Sandbox` to pull the `EvidenceManifest`, match the node's Linux kernel banner to the pre-built `dwarf2json` `.json.xz` ISF in `S3 ISF Cache`, and run `checkpointctl`, `Volatility 3`, and `Velociraptor` VQL.
   * Outputs are consolidated into a `TriageReport` JSON bundle.

### Diagram 3: Data-Flow Diagram

```mermaid
flowchart LR
    SRC1["Falco / GuardDuty /<br/>Spot IMDS"] -->|"CaptureTriggerEvent<br/>(JSON)"| CTRL["Capture Controller<br/>+ Budget Guard"]
    CTRL -->|"TimeBudgetPolicy<br/>(JSON)"| AGENT["Node Acquisition Agent"]

    AGENT -->|"KEP-2008 .tar<br/>(CRIU + upperdir)"| HASH["Streaming SHA-256<br/>& Manifest Builder"]
    AGENT -->|"OQ-01.1 Partial<br/>.tar.zst"| HASH
    AGENT -->|"AVML .lime.zst<br/>(Node RAM)"| HASH
    EBS_SNAP["EBS Snapshot<br/>(Out-of-Band)"] -->|"ListChangedBlocks +<br/>GetSnapshotBlock"| HASH

    HASH -->|"TLS 1.3 Multipart<br/>+ KMS-SSE"| WORM[("Clean-Room S3<br/>WORM Bucket")]
    HASH -->|"EvidenceManifest<br/>(JSON + SHA-256)"| WORM

    WORM -->|"Read-Only Pull"| CKPT["checkpointctl +<br/>OverlayFS Parser"]
    WORM -->|"Read-Only Pull"| VOL3["Volatility 3<br/>Analyzer"]
    ISF_DB[("Pre-Built ISF Cache<br/>.json.xz")] -->|"Kernel Banner Match"| VOL3

    CKPT -->|"Process & upperdir<br/>JSON"| VQL["Velociraptor VQL<br/>Correlator"]
    VOL3 -->|"Pod-Mapped RAM<br/>JSON"| VQL
    WORM -->|"EBS Block Deltas"| VQL
    VQL -->|"TriageReport<br/>(JSON / OCSF)"| CASE[("Case Artifact<br/>Store")]
```

---

## Section H: Storage, Retention & Evidence Integrity

### H.1 WORM Staging & Encryption
* **S3 Object Lock:** All raw evidence artifacts (`*.tar`, `*.tar.zst`, `*.lime.zst`, EBS block chunks) and `EvidenceManifest` files are written to an S3 bucket configured with **Object Lock (Governance mode for dev/test; Compliance mode for production)** and a default retention period (e.g., 90 days for raw memory, 365 days for manifests and `TriageReport`s).
* **Encryption at Rest & In Transit:** TLS 1.3 (`aws:SecureTransport: true` bucket policy) is enforced for all uploads/downloads. Server-side encryption uses a dedicated Clean-Room **AWS KMS CMK** (`aws:kms`) with key policy restricting `kms:Decrypt` strictly to the Triage Sandbox IAM role.

### H.2 Cryptographic Integrity & Chain-of-Custody Metadata (`TD-003`)
* Every artifact entry in `EvidenceManifest` records:
  * `sha256`: Hex-encoded SHA-256 digest computed during streaming upload.
  * `size_bytes`: Exact byte count verified against S3 `Content-Length`.
  * `capture_mode`: Explicit provenance tag (`"full_criu_kep2008"`, `"partial_bounded_oq01_1"`, `"avml_node_ram"`, `"ebs_direct_diff"`).
  * `truncation_reason`: Non-null if a 30 s budget cut off capture (e.g., `"spot_30s_budget_exceeded"`).
  * `collector_identity`: Node instance ID, DaemonSet pod UID, and K8s cluster ARN.
* **Legal Boundary (`TD-003`):** Per [`TECHNICAL_DECISIONS.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md), these SHA-256 manifests and Object Lock timestamps provide **cryptographic tamper-evidence and engineering chain-of-custody** only; they do **not** constitute automatic legal admissibility under FRE 901/902 without qualified human testimony and governance controls (covered in Architecture 04).
