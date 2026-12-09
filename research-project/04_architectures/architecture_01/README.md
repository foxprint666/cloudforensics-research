# Architecture 01: Ephemeral Cloud & Container Triage *(Stage 4 Redesigned Blueprint)*

**Architecture Name:** Bounded-Budget Managed-Node Container & Clean-Room Triage Fabric  
**Stage 3 Decision:** **Narrow in scope** ([`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md), [`TD-004`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md))  
**Priority:** Priority 3 (Single-Developer R&D Portfolio — deferred behind Arch 03 `OQ-03.3` and Arch 02 `OQ-02.3`/`OQ-02.2` per [`TD-005`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) and `RSK-07`)  
**Target Environments:** Managed-node Kubernetes with node/Kubelet access (AWS EKS Managed Node Groups, GKE Standard, self-managed K8s, and local `kind`/`k3d` with `containerd` 2.x + Kubernetes v1.30+ KEP-2008 enabled).

---

## Documentation Index & Coverage Map

| File | Sections Covered | Mermaid Diagrams | Primary Purpose |
| :--- | :--- | :--- | :--- |
| [`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/README.md) | **A, B** | — | Scope, Stage 3 narrowing, design principles, navigation index |
| [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/architecture_overview.md) | **C, D, E** | **Diagram 1** (High-Level System Architecture) | System planes, supported vs. experimental (`OQ-01.1`) matrix, single-dev feasibility |
| [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/component_design.md) | **F** | **Diagram 2** (Detailed Component Architecture) | Detailed design of Enclave/ISF cache, Interceptor, Capture Agent, Triage Sandbox |
| [`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/data_flow.md) | **G, H** | **Diagram 3** (Data-Flow Diagram) | Artifact pipelines, WORM/S3 staging, SHA-256 chain-of-custody (`TD-003`) |
| [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/api_specification.md) | **I, J** | — | REST/Webhook/CRI/AWS contracts + JSON Schema Draft 2020-12 definitions |
| [`security_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/security_model.md) | **K, L** | **Diagram 5** (Trust-Boundary Diagram) | Threat model, offline-only CRIU rule, RBAC/IAM/KMS/NetworkPolicy controls |
| [`sequence_diagrams.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/sequence_diagrams.md) | **M** | **Diagram 4** (Primary Sequence), **Diagram 6** (Failure & Recovery) | Defender-sequenced capture, `<30 s` eviction budget, failure recovery flows |
| [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/limitations.md) | **N, O** | — | Explicit Category E exclusions, CRIU/AVML/Volatility 3 constraints, risk mitigations |
| [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/testing_strategy.md) | **P, Q** | — | Supported integration tests + `OQ-01.1` 1–32 GB benchmark & falsification criteria |

---

## Section A: Problem Statement & Forensic Scope

### A.1 Problem Statement
In managed-node Kubernetes environments (e.g., EKS Managed Node Groups, GKE Standard), compromised containers frequently execute fileless payloads, in-memory credential harvesting, or ephemeral `OverlayFS` filesystem modifications before terminating. When an automated defender (e.g., Falco Talon, GuardDuty) or cluster autoscaler issues a pod termination or node scale-in, the **"forensic shredder effect"** (formalized in **CUSTOS**, `arXiv:2608.17068`) causes `kubelet` `SIGKILL` (~9 ms after grace expiry) or container teardown to destroy volatile process memory and un-flushed `OverlayFS` `upperdir` deltas before human responders or slow node-wide memory dumps can preserve them. Simultaneously, managed cloud worker AMIs ship stripped Linux kernels without `vmlinux` debuginfo, causing reactive Volatility 3 symbol resolution to fail during active incidents.

### A.2 Strictly Narrowed Scope (Stage 3 Alignment)
Per [`novelty_arch01.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch01.md) and [`TD-004`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md), Architecture 01 is **strictly scoped** to environments where node-level and Kubelet-level forensic access is technically supported:
* **In-Scope Environments:**
  * Managed-node Kubernetes clusters (AWS EKS Managed Node Groups, GKE Standard, AKS Standard) running Kubernetes `v1.30+` (KEP-2008 Beta enabled by default) and `containerd` `2.x` (or `CRI-O`) with `OverlayFS` backing storage.
  * Local reproducible single-developer testbeds (`kind` or `k3d` with `containerd` + CRIU enabled).
  * EC2 Auto Scaling Groups (standard On-Demand scale-in) where `Terminating:Wait` lifecycle hooks legally apply to **EC2 node scale-in** (not Spot or pods).
* **Explicitly Out-of-Scope (Category E Exclusions):**
  * **No K8s Finalizer `SIGKILL` Pausing:** Kubernetes finalizers block *only* `etcd` API object deletion and **cannot** pause or extend `kubelet` `SIGKILL` after `terminationGracePeriodSeconds` (default `30 s`).
  * **No Spot/Fargate Eviction Pausing:** AWS ASG `Terminating:Wait` hooks **cannot** pause EC2 Spot 2-minute reclaims, 0-second Spot Instance Hibernation, Azure Spot 30-second evictions, or AWS Fargate `stopTimeout` (`30 s` default / `120 s` max).
  * **No Serverless Container RAM/CRIU Capture (`OQ-01.2`):** AWS Fargate and restricted GKE Autopilot abstract away the host node and block privileged `DaemonSet`s, `AVML`, and Kubelet `/checkpoint` APIs.

---

## Section B: Design Principles & Architectural Constraints

1. **Explicit Separation of Supported vs. Experimental Mechanisms:**
   * **Supported (Category A/B/C):** KEP-2008 `POST /checkpoint` for standard-sized containers, `AVML` node RAM capture (for non-urgent/post-isolation nodes), AWS EBS Direct APIs (`ListSnapshotBlocks`/`GetSnapshotBlock`), pre-built AMI-pinned `dwarf2json` ISF `.json.xz` symbol caching, Falco + Falco Talon defender-triggered sequencing (suppressing defender `SIGKILL` until capture completes, analogous to CUSTOS FMP), and offline `checkpointctl` + Volatility 3 + Velociraptor VQL triage.
   * **Experimental (`OQ-01.1`, Category D):** Bounded-budget (`<30 s`) adaptive CRIU + `OverlayFS` `upperdir` streaming and prioritized dirty/anonymous page fallback for large (`>16 GB`) containers racing `kubelet` or Spot eviction deadlines.
2. **Offline-Only CRIU Inspection (Zero Live Restore):** Per Kubernetes SIG-Node security guidance, untrusted container checkpoints **must never** be live-restored (`criu restore`) due to `seccomp`/capability bypass risks. All CRIU tarballs are inspected strictly offline via `checkpointctl` and `OverlayFS` whiteout parsers inside an isolated Clean-Room Triage Sandbox.
3. **Open-Source-First & Single-Developer Feasibility (`TD-001`):** Every component uses open-source primitives (Terraform/OpenTofu, Falco, Falco Talon, KEP-2008/CRIU, `AVML`, `checkpointctl`, `dwarf2json`, Volatility 3, Velociraptor) and can be developed and tested by one engineer on a local `kind`/`k3d` cluster before optional AWS EKS deployment.
4. **Tamper-Evidence, Not Automatic Admissibility (`TD-003`):** SHA-256 manifests and S3 Object Lock (WORM) provide cryptographic integrity and chain-of-custody metadata only; they do not claim automatic legal admissibility.
