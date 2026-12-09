# Security Model & Trust Boundaries (Sections K, L)

## Section K: Trust Boundaries & Threat Model

Architecture 01 assumes **active compromise** of the target container and potentially the underlying worker node's user space. Therefore, forensic collection and analysis are separated across four strict trust boundaries:

1. **Boundary 1 — Compromised Workload vs. Node Acquisition Agent (`TB-1`):**
   * *Threat:* An attacker inside a compromised container attempts to tamper with `/var/lib/kubelet/checkpoints/`, forge `OverlayFS` `upperdir` files, or exhaust node I/O to stall capture.
   * *Control:* Checkpoints are written to root-owned `/var/lib/kubelet/checkpoints/` (`0700`) outside the container's mount namespace. `Falco Talon` applies a `NetworkPolicy` quarantine *before* capture begins to sever C2 egress.
2. **Boundary 2 — Production Cluster vs. Control & Interceptor Plane (`TB-2`):**
   * *Threat:* Unauthorized pods or compromised nodes spoof `/v1/capture/trigger` webhooks to trigger DoS checkpointing or overwrite S3 evidence.
   * *Control:* `Capture Controller` requires mTLS + HMAC-SHA256 webhook signatures from `Falco Talon` and scopes `DaemonSet` S3 credentials strictly to `s3:PutObject` on a unique `incident_id` prefix (no `s3:DeleteObject`, no `s3:GetObject` on other incidents).
3. **Boundary 3 — Production Cluster vs. Clean-Room Enclave (`TB-3`):**
   * *Threat:* A compromised worker node attempts to read, delete, or tamper with previously captured forensic artifacts or KMS keys in the Enclave.
   * *Control:* Cross-account/isolated VPC boundary with **S3 Object Lock (WORM)**, write-once `PutObject` IAM policies, and KMS CMK `Decrypt` restricted exclusively to the Offline Triage Sandbox role.
4. **Boundary 4 — Raw Untrusted Artifacts vs. Triage Sandbox (`TB-4`):**
   * *Threat:* A maliciously crafted binary or manipulated CRIU checkpoint triggers **capability/`seccomp` bypass** or host escape if live-restored (`criu restore`), as warned by Kubernetes SIG-Node.
   * *Control:* **Zero live restore.** `TriageJobRequest.offline_only` is hardcoded `true`. Analysis runs exclusively via static/offline parsers (`checkpointctl`, `Volatility 3`, `Velociraptor` VQL) inside an air-gapped, egress-denied sandbox container.

### Diagram 5: Trust-Boundary Diagram

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: Untrusted Workload"]
        COMP["Compromised Container<br/>(Untrusted Rootfs / Memory)"]
    end

    subgraph TB2["Trust Boundary 2: Managed Worker Node & Control Plane"]
        KUBE["Kubelet + Acquisition Agent<br/>(Write-Only S3 PutObject + KMS Encrypt)"]
        TALON["Falco Talon + Capture Controller<br/>(mTLS + HMAC-SHA256 Auth)"]
        COMP -->|"NetworkPolicy Quarantine<br/>(No Egress to Enclave)"| KUBE
        TALON -->|"Authenticated Trigger"| KUBE
    end

    subgraph TB3["Trust Boundary 3: Clean-Room Enclave (Isolated AWS Account / VPC)"]
        S3_WORM[("S3 WORM Bucket<br/>(Object Lock: No Delete/Overwrite)")]
        KMS["KMS CMK<br/>(Encrypt: Node | Decrypt: Sandbox Only)"]
        KUBE -->|"TLS 1.3 Write-Once Stream"| S3_WORM
        KUBE -.->|"kms:GenerateDataKey"| KMS
    end

    subgraph TB4["Trust Boundary 4: Air-Gapped Triage Sandbox"]
        SAND["Offline Parsers Only<br/>(checkpointctl + Vol3 + VQL)<br/>NO criu restore / NO Internet Egress"]
        S3_WORM -->|"Read-Only Pull"| SAND
        KMS -.->|"kms:Decrypt"| SAND
    end
```

---

## Section L: Least-Privilege IAM, RBAC, Network Isolation & Key Management

### L.1 Kubernetes RBAC (Least Privilege)
* **`Acquisition Agent` ServiceAccount:** Granted `nodes/checkpoint` (`create` only) via `ClusterRole`, plus read-only `pods` (`get`, `list`) metadata for cgroup-to-pod attribution. No `pods/exec`, no `secrets` read access, and no `cluster-admin`.
* **`Falco Talon` ServiceAccount:** Scoped to `networkpolicies` (`create`, `patch`) and `pods` (`delete` only when `defender_kill_deferred` completes).

### L.2 Cloud IAM & Key Management
* **Node Acquisition Role (IRSA / Pod Identity):**
  * Allowed: `s3:PutObject`, `s3:AbortMultipartUpload` on `arn:aws:s3:::<enclave-bucket>/incidents/${aws:PrincipalTag/cluster_id}/*`, and `kms:GenerateDataKey` on the Enclave CMK.
  * Denied: `s3:GetObject`, `s3:DeleteObject`, `s3:PutObjectRetention`, `kms:Decrypt`.
* **Enclave EBS Extractor Role:** Allowed `ebs:ListSnapshotBlocks`, `ebs:ListChangedBlocks`, `ebs:GetSnapshotBlock` only on snapshots with tag `ForensicCaseId`.
* **Triage Sandbox Role:** Allowed `s3:GetObject` and `kms:Decrypt` inside the isolated Enclave VPC only (via VPC Gateway/Interface Endpoints with `aws:SourceVpce` condition).

### L.3 Network Isolation
* **Quarantine `NetworkPolicy`:** Applied by `Falco Talon` before capture; denies all ingress and egress for the target pod except DNS (optional) and Kubelet health probes, preventing attacker data exfiltration or lateral movement during the capture window.
* **Triage Sandbox VPC:** Zero Internet Gateway (`IGW`), zero NAT Gateway; communicates solely with S3 and KMS via PrivateLink/VPC Endpoints.
