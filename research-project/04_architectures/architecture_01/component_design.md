# Component Design (Section F)

## Section F: Core Component Specifications

Architecture 01 comprises four modular, single-purpose components built from open-source primitives and thin glue services.

### F.1 Drift-Checked IaC Clean-Room Enclave & Pre-Built `dwarf2json` ISF Cache
* **Responsibility:** Provision an isolated forensic landing zone and pre-compile Volatility 3 Intermediate Symbol Format (ISF `.json.xz`) tables for all managed Kubernetes worker AMIs before incidents occur.
* **Implementation:**
  * **IaC & Drift Guard:** OpenTofu/Terraform modules defining an isolated VPC (no ingress, restricted egress to S3/KMS VPC endpoints), an S3 bucket with **Object Lock (Compliance/Governance mode)**, a dedicated KMS CMK, and a scheduled `tofu plan -detailed-exitcode` CI drift check.
  * **Pre-Built ISF Cache (`dwarf2json`):** An automated CI/AMI-build hook that fetches matching `vmlinux` + `System.map` (from Amazon Linux/Ubuntu/COS debuginfo repositories) for every approved EKS/GKE/kind kernel release, runs `dwarf2json linux --elf vmlinux --system-map System.map`, compresses the output to `<kernel_banner_sha256>.json.xz`, and publishes it to `s3://<enclave-isf-bucket>/isf/`.
* **Interfaces:** S3 Presigned/Multipart Upload API (for evidence ingestion), S3 Read-Only API (for Triage Sandbox ISF lookup).

### F.2 Control-Plane Termination & Alert Interceptor
* **Responsibility:** Sequence forensic capture **before** defender-initiated pod termination (solving the defender `SIGKILL` race) and calculate remaining time budgets during provider-initiated evictions.
* **Sub-Modules:**
  * **Falco + Falco Talon Custom Actioner:** Falco detects runtime anomalies (e.g., `memfd_create`, reverse shell, `/proc/*/mem` access, drift binary execution) and emits JSON alerts to Falco Talon. Talon executes a two-step **Defender Sequencing Barrier** (inspired by **CUSTOS**, `arXiv:2608.17068`):
    1. Immediately applies a quarantine `NetworkPolicy` (egress/ingress deny except forensic control traffic) in milliseconds.
    2. Calls the **Capture Controller** webhook (`POST /v1/capture/trigger`) and *waits* for capture completion (or budget expiry) before issuing `kubectl delete pod` (if auto-remediation is enabled).
  * **Cloud & Node Termination Watcher:** Subscribes to AWS `EventBridge` (GuardDuty findings, EC2 Spot 2-min interruption warnings, ASG `EC2 Instance-terminate Lifecycle Action`) and node-local IMDS/Scheduled Events (`http://169.254.169.254/latest/meta-data/spot/instance-action`). For **On-Demand EC2 ASG scale-in only**, issues `autoscaling:RecordLifecycleActionHeartbeat` to hold `Terminating:Wait` while node-level `AVML`/EBS snapshots run.
  * **Time-Budget Calculator:** Computes `remaining_budget_ms = min(pod_termination_grace_ms, spot_reclaim_eta_ms) - safety_margin_ms` (default safety margin: `3,000 ms`).

### F.3 Time-Bounded Acquisition Agent (`DaemonSet`)
* **Responsibility:** Execute container or node forensic capture within `remaining_budget_ms` and stream artifacts out-of-band to the Clean-Room Enclave.
* **Sub-Modules:**
  * **Supported KEP-2008 Checkpointer:** Calls the node-local Kubelet HTTPS API (`POST https://127.0.0.1:10250/checkpoint/{namespace}/{pod}/{container}`) to invoke `containerd` 2.x + CRIU, producing `/var/lib/kubelet/checkpoints/checkpoint-<pod>_<ns>-<container>-<ts>.tar` containing CRIU memory pages, process tree protobufs, and `OverlayFS` `upperdir` rootfs delta.
  * **Experimental Bounded-Budget Adapter (`OQ-01.1`):** Before invoking full KEP-2008 on containers with RSS `> 4 GB` under `< 30 s` eviction pressure, checks estimated `freeze + tar + S3 upload` time against `remaining_budget_ms`:
    * *Within budget:* Runs full KEP-2008 `/checkpoint` + streaming multipart S3 upload.
    * *Budget exceeded:* Falls back to **Prioritized Partial Capture**—snapshots `OverlayFS` `upperdir` diff (excluding large static caches) and dumps dirty/anonymous process memory regions (`/proc/<pid>/maps` `[heap]`, `[anon]`, `memfd:`) via `process_vm_readv` / CRIU pre-dump, tagging the manifest `capture_mode: "partial_bounded"`.
  * **Conditional `AVML` Node RAM Dumper:** Invoked *only* on quarantined/non-evicting nodes or ASG `Terminating:Wait`-held On-Demand EC2 nodes (`avml --compress /tmp/node.lime` -> S3 multipart). Never invoked under `<30 s` Spot eviction.
  * **Out-of-Band EBS Direct Extractor (Enclave-side Lambda/Worker):** After `ec2:CreateSnapshot` on an affected node's EBS volume, calls `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` (and `ebs:ListChangedBlocks` against the base AMI snapshot) to extract only modified blocks into the Clean-Room Enclave.

### F.4 Automated Triage Sandbox
* **Responsibility:** Perform strictly **offline** forensic parsing of CRIU tarballs, `AVML` images, and EBS deltas into unified, investigator-ready JSON/OCSF reports.
* **Sub-Modules:**
  * **`checkpointctl` & `OverlayFS` Whiteout Reconstructor:** Unpacks KEP-2008 `.tar` archives offline (never calling `criu restore`), inspects process trees (`checkpointctl show`), extracts `memfd`/anonymous segments, and reconstructs `OverlayFS` `upperdir` additions, modifications, and `.wh.*` whiteout deletions.
  * **Volatility 3 + Cgroup-to-Pod Mapper:** Loads the exact pre-cached `dwarf2json` `.json.xz` ISF from S3, runs `linux.pslist`, `linux.psaux`, `linux.netstat`, and `linux.malfind` on `AVML` `.lime` dumps, and maps kernel `cgroup` paths (`/kubepods.slice/.../cri-containerd-<id>.scope`) to Kubernetes `namespace/pod/container` metadata.
  * **Velociraptor Headless VQL Orchestrator:** Executes custom VQL artifacts across unpacked `upperdir` trees, extracted EBS block deltas, and Volatility/checkpoint outputs to hunt for persistence, webshells, and credential access, emitting a unified `TriageReport`.

---

### Diagram 2: Detailed Component Architecture

```mermaid
flowchart LR
    subgraph INTERCEPT["Control & Interceptor Plane"]
        FALCO["Falco eBPF<br/>DaemonSet"] -->|"Alert Webhook"| TALON["Falco Talon<br/>Response Engine"]
        TALON -->|"1. Quarantine"| K8S_NP["K8s API:<br/>NetworkPolicy"]
        TALON -->|"2. Trigger"| CTRL["Capture Controller<br/>(Budget Calculator)"]
        EB["AWS EventBridge<br/>(Spot / ASG / GD)"] --> CTRL
        CTRL -->|"3. Post-Capture Delete"| K8S_DEL["K8s API:<br/>Delete Pod"]
        CTRL -->|"ASG Scale-In Only"| ASG_HB["ASG Heartbeat<br/>Terminating:Wait"]
    end

    subgraph NODE["Managed Worker Node (DaemonSet + Kubelet)"]
        AGENT["Acquisition Agent<br/>(Go/Rust Binary)"]
        CTRL -->|"gRPC/HTTPS Trigger<br/>+ TimeBudgetPolicy"| AGENT
        AGENT -->|"Budget >= Full Est."| KEP["Kubelet :10250<br/>POST /checkpoint"]
        AGENT -->|"Budget < Full Est.<br/>(OQ-01.1 Fallback)"| PARTIAL["Prioritized Partial<br/>(upperdir + anon/heap)"]
        AGENT -->|"Quarantined / ASG-Held<br/>Nodes Only"| AVML["AVML<br/>(LiME Node RAM)"]
        KEP -->|"CRIU + upperdir .tar"| STREAM["SHA-256 Hasher &<br/>S3 Multipart Uploader"]
        PARTIAL -->|"Partial .tar.zst"| STREAM
        AVML -->|".lime.zst"| STREAM
    end

    subgraph ENCLAVE["Clean-Room Enclave (OpenTofu / Terraform)"]
        S3_EV[("S3 WORM Bucket<br/>(Object Lock)")]
        S3_ISF[("S3 ISF Cache<br/>(dwarf2json .json.xz)")]
        EBS_EXT["EBS Direct Worker<br/>(List/GetSnapshotBlock)"]
        STREAM -->|"TLS + KMS CMK"| S3_EV
    end

    subgraph TRIAGE["Automated Triage Sandbox (Offline)"]
        CKPT_MOD["checkpointctl +<br/>Whiteout Parser"]
        VOL_MOD["Volatility 3 +<br/>Cgroup-to-Pod Mapper"]
        VELO_MOD["Velociraptor VQL<br/>Aggregator"]
        S3_EV --> CKPT_MOD
        S3_EV --> VOL_MOD
        S3_ISF --> VOL_MOD
        EBS_EXT --> VELO_MOD
        CKPT_MOD --> VELO_MOD
        VOL_MOD --> VELO_MOD
        VELO_MOD --> OUT[("TriageReport JSON<br/>+ Case Bundle")]
    end
```
