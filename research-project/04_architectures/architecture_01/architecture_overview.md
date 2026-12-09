# Architecture Overview (Sections C, D, E)

## Section C: High-Level System Architecture

Architecture 01 is organized into four decoupled planes that isolate live production workloads from forensic analysis and pre-stage kernel symbols before an incident occurs:

1. **Control & Interceptor Plane:** Receives runtime eBPF alerts (`Falco` -> `Falco Talon`), cloud findings (`GuardDuty` -> `EventBridge`), or defender-initiated containment requests. Sequences **capture-before-containment** (network isolation via `NetworkPolicy`, delaying defender-initiated pod deletion until checkpointing finishes) and, for EC2 On-Demand ASG scale-in events only, holds `Terminating:Wait` hooks.
2. **Managed-Node Execution Plane:** Runs on EKS/GKE/kind worker nodes (`containerd` 2.x, Kubelet `v1.30+` with KEP-2008 enabled). Hosts the **Time-Bounded Capture Agent** (`DaemonSet`), which queries remaining pod/node TTL, invokes Kubelet `POST /checkpoint/{ns}/{pod}/{container}` (or bounded-budget fallback under `OQ-01.1`), optionally invokes `AVML` for node RAM on isolated/non-evicting nodes, and streams artifacts directly to the Clean-Room Enclave.
3. **Drift-Checked IaC Clean-Room Enclave:** Provisioned via Terraform/OpenTofu in an isolated forensic AWS account/VPC (or local MinIO + isolated Docker network for single-dev testing). Houses:
   * **WORM Evidence Bucket (S3 + Object Lock)** for CRIU `.tar`, `AVML` `.lime`, and SHA-256 manifests.
   * **Pre-Built `dwarf2json` ISF Symbol Cache** compiled at AMI-build/node-rollout time for exact managed-cloud kernel versions.
   * **Out-of-Band EBS Direct Extractor** (`ListSnapshotBlocks` / `GetSnapshotBlock`) for block-level disk inspection without volume attachment.
4. **Automated Triage Sandbox Plane:** Ephemeral, network-isolated analysis workers running `checkpointctl` + `OverlayFS` whiteout reconstruction, `Volatility 3` (with custom cgroup-to-pod mapping and pre-cached ISF symbols), and headless `Velociraptor` VQL hunts to emit structured JSON/OCSF triage reports.

### Diagram 1: High-Level System Architecture

```mermaid
flowchart TB
    subgraph PROD["Production Managed-Node K8s Cluster (EKS / GKE / kind)"]
        direction TB
        POD["Target Pod / Container<br/>(containerd 2.x + OverlayFS)"]
        KUBELET["Kubelet v1.30+<br/>(KEP-2008 /checkpoint API)"]
        FALCO["Falco eBPF Sensor<br/>(Syscall & Drift Alerts)"]
        AGENT["Time-Bounded Capture Agent<br/>(DaemonSet: Budget Guard + Streamer + AVML)"]
        FALCO -->|"Alert JSON"| TALON
        AGENT -->|"POST /checkpoint"| KUBELET
        KUBELET -->|"CRIU + upperdir .tar"| AGENT
        POD -.->|"OverlayFS + /proc/kcore"| AGENT
    end

    subgraph CTRL["Control & Interceptor Plane"]
        TALON["Falco Talon + Capture Controller<br/>(Defender Sequencing + TTL Budget)"]
        EB["Cloud Control Plane<br/>(EventBridge / ASG Terminating:Wait*)"]
        TALON -->|"1. Apply NetworkPolicy Isolate"| KUBELET
        TALON -->|"2. Trigger Capture (Before Delete)"| AGENT
        EB -->|"Scale-In / GuardDuty Trigger"| TALON
    end

    subgraph ENCLAVE["Drift-Checked IaC Clean-Room Enclave (Isolated Account / VPC)"]
        S3["WORM Evidence Store<br/>(S3 Object Lock + KMS CMK)"]
        ISF["Pre-Built ISF Cache<br/>(dwarf2json .json.xz per AMI)"]
        EBS["EBS Direct Extractor<br/>(List/GetSnapshotBlock)"]
        AGENT -->|"TLS Multipart Stream + SHA-256"| S3
    end

    subgraph SANDBOX["Automated Triage Sandbox (Offline, Air-Gapped)"]
        CKPT["checkpointctl + OverlayFS<br/>Whiteout Reconstructor"]
        VOL3["Volatility 3 + Cgroup-to-Pod<br/>Plugin"]
        VELO["Velociraptor Headless VQL<br/>Orchestrator"]
        REPORT["Structured Triage Bundle<br/>(JSON / OCSF / Timeline)"]
        S3 -->|"Read-Only Pull"| CKPT
        S3 -->|"Read-Only Pull"| VOL3
        ISF -->|"Kernel Symbols"| VOL3
        EBS -->|"Block Deltas"| VELO
        CKPT --> VELO
        VOL3 --> VELO
        VELO --> REPORT
    end
```
*\*Note: `ASG Terminating:Wait` applies strictly to EC2 On-Demand ASG scale-in, never to Spot reclaims, Fargate `stopTimeout`, or K8s pod `SIGKILL`.*

---

## Section D: Supported vs. Experimental Acquisition Matrix

To prevent Stage 3 Category E overclaiming, Architecture 01 strictly separates production-supported acquisition primitives from experimental `OQ-01.1` research mechanisms and excluded infeasibilities:

| Mechanism / Capability | Stage 3 Status | Target Scope | Operational Behavior in Arch 01 |
| :--- | :--- | :--- | :--- |
| **KEP-2008 `/checkpoint` (Standard Containers $\le 4\text{ GB}$)** | **Supported** (Cat A/C) | Managed K8s `v1.30+` (`containerd` 2.x) | Primary container RAM + `OverlayFS` `upperdir` capture when remaining TTL $\ge 15\text{ s}$ or defender-sequenced. |
| **Defender-Triggered Sequencing (Talon -> Capture -> Delete)** | **Supported** (Cat C) | Falco/GuardDuty-initiated containment | Applies `NetworkPolicy` isolation immediately, completes capture, and *only then* issues pod deletion (CUSTOS FMP pattern). |
| **Pre-Built `dwarf2json` ISF Cache** | **Supported** (Cat B) | Stripped EKS/GKE/AKS worker AMIs | Built in CI/AMI pipeline from debuginfo/headers before incidents; eliminates ad-hoc `vmlinux` lookup failures. |
| **EBS Direct APIs (`GetSnapshotBlock`)** | **Supported** (Cat A) | AWS EC2/EKS EBS volumes | Out-of-band block diff extraction into Clean-Room Enclave without attaching volumes to live hosts. |
| **`AVML` Node Physical RAM Capture** | **Supported** (Cat A, *conditional*) | Isolated / On-Demand ASG-held nodes | Used when node is quarantined (not under `<30 s` Spot eviction); full 16–64+ GB dumps exceed 30 s eviction windows. |
| **ASG `Terminating:Wait` Lifecycle Hook** | **Supported** (Cat A, *narrow*) | EC2 On-Demand ASG scale-in **only** | Holds EC2 instance termination (30–7,200 s) for node-level `AVML`/EBS snapshot completion. |
| **Bounded-Budget (`<30 s`) Adaptive CRIU + `upperdir` Streaming (`OQ-01.1`)** | **Experimental** (Cat D) | Large containers (`>8–16+ GB`) under `30 s` K8s/Spot eviction | Measures remaining TTL; if full CRIU + tar + S3 exceeds budget, falls back to prioritized dirty/anonymous pages + `upperdir` diff. Requires empirical validation (`testing_strategy.md`). |
| **K8s Finalizer `SIGKILL` Freeze / Spot-Fargate ASG Freeze / Fargate RAM (`OQ-01.2`)** | **Excluded** (Cat E) | Serverless / Spot Hibernation / `kubelet` | **Not implemented.** Impossible via customer control plane; documented in `limitations.md`. |

---

## Section E: Single-Developer Feasibility & Deployment Topology

Per [`TD-001`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) and [`TD-005`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md), Architecture 01 is ranked **Priority 3** for full prototyping because validating `OQ-01.1` at 16–32 GB scale requires multi-node cloud Spot/EKS infrastructure. However, the **entire architecture** is designed so a single developer can build, run, and verify all supported paths locally before incurring cloud costs:

* **Local Single-Developer Mode (`kind` / `k3d` on 16–32 GB Workstation):**
  * **Cluster:** 1-control-plane + 1-worker `kind` node running `containerd` `2.x` with `CRIU` installed and `ContainerCheckpoint` feature enabled.
  * **Control & Detection:** Helm-installed `Falco` + `Falco Talon` + lightweight Go/Python `Capture Controller` (~400 LOC).
  * **Clean-Room Enclave Emulation:** Local `MinIO` (with Object Lock enabled) + `OpenTofu`/`Terraform` local modules + pre-generated `dwarf2json` ISF for the `kind` node kernel.
  * **Triage Sandbox:** Single Docker Compose stack running `checkpointctl`, `Volatility 3` (Python library), and `Velociraptor` server in headless VQL mode.
* **Cloud Mode (AWS EKS Managed Node Groups):**
  * Same container images and OpenTofu modules swap `MinIO` for cross-account `S3 Object Lock`, `EventBridge` + `ASG Terminating:Wait`, and `EBS Direct APIs`. Estimated idle cost for single-dev validation: `<$20/month` (ephemeral EKS node group spun up only during benchmark runs).
