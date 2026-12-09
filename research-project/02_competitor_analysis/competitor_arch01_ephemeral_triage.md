# Stage 2 Competitor & Existing-Solution Analysis: Architecture 01 (Ephemeral Cloud & Container Triage)

**Scope:** Commercial CNAPP/EDR platforms, cloud-native IR tooling, and open-source Kubernetes/Linux forensic frameworks relevant to **Architecture 01 (`Lifecycle-Intercepting Clean-Room Snapshot Fabric`)**.  
**Epistemological Standard:** Documented capabilities and technical constraints are separated from unverified vendor marketing claims. Where a limitation stems from **architectural/technical unavailability** (e.g., lack of container-scoped physical RAM capture or inability to pause Spot/Fargate termination), it is explicitly distinguished from **enterprise licensing, tiering, or configuration requirements** (e.g., paid add-ons or elevated DaemonSet privileges). All living documentation citations include `Accessed 2026-12-07`.

---

## 1. Executive Landscape & Classification

Architecture 01 targets four core capabilities: (1) **Drift-Checked IaC Enclave**, (2) **Control-Plane Termination Interceptor** (K8s finalizers/preStop, AWS ASG hooks, Azure Scheduled Events), (3) **Agentless/CoW Memory & Disk Dumper** (hypervisor snapshots, CRIU, OverlayFS `upperdir`), and (4) **Automated Triage Sandbox** (Volatility 3, Velociraptor). Existing solutions cluster into five functional classifications:

| Solution | Provider | Classification | Primary Focus Relative to Arch 01 |
| :--- | :--- | :--- | :--- |
| **CrowdStrike Falcon** (Cloud Security / Forensics / RTR) | CrowdStrike | **Direct Competitor** (Enterprise CNAPP/EDR) | Runtime container telemetry, host/process memory dump via RTR, Falcon Forensics collector. |
| **Wiz** (Wiz Defend / Runtime Sensor / Snapshot Scanning) | Wiz | **Direct Competitor** (Enterprise CNAPP) | eBPF runtime threat detection + automated targeted forensic package capture + EBS/cloud disk snapshot orchestration. |
| **Prisma Cloud & Cortex XSIAM** | Palo Alto Networks | **Direct Competitor** (Enterprise CNAPP/XSIAM) | Container runtime defenders, XSIAM/XSOAR automated container forensics playbooks, K8s cluster telemetry. |
| **Microsoft Defender for Cloud / MDE** | Microsoft | **Direct Competitor** (Cloud-Native CNAPP/EDR) | Defender for Containers pod isolation/termination + MDE Live Response on underlying VM nodes. |
| **AWS Native IR Stack** (GuardDuty, EBS Direct APIs, SSM, ASG) | Amazon Web Services | **Infrastructure Provider** | Native runtime detection (EKS/ECS/Fargate), block-level snapshot reading, SSM Automation, ASG lifecycle holds. |
| **Velociraptor** | Velocidex (Rapid7) | **Complementary / Integration Partner** | Open-source VQL-based live triage, artifact collection, and orchestration of `avml`/CRIU/host forensics. |
| **Volatility 3 & `dwarf2json`** | Volatility Foundation | **Complementary / Integration Partner** | Open-source physical/kernel memory analysis engine; core component of Arch 01's Triage Sandbox. |
| **Kubernetes KEP-2008 / CRIU & `checkpointctl`** | Kubernetes SIG-Node / CRIU | **Research Project / Infrastructure Primitive** | Native Kubelet Checkpoint API (`/checkpoint`) for userspace process memory + OverlayFS `upperdir` tarballs. |
| **Aqua Tracee** | Aqua Security | **Complementary** | Open-source eBPF syscall tracing and runtime behavioral forensics. |
| **CNCF Falco & Falco Talon** | CNCF / Falco Community | **Complementary / Integration Partner** | Open-source eBPF runtime alerting (Falco) + millisecond no-code Kubernetes response engine (Talon). |
| **Kubeshark** | Kubeshark | **Complementary** | Open-source eBPF L4–L7 cluster traffic capture, TLS decryption, and PCAP snapshot forensics. |
| **`kdigger`** | Quarkslab | **Complementary** | Open-source pod context-discovery and RBAC/mount enumeration tool for post-compromise assessment. |
| **`AVML` & `LiME`** | Microsoft / 504ensicsLabs | **Complementary / Integration Partner** | Open-source volatile Linux node RAM acquisition tools (`avml` static Rust binary; `LiME` LKM). |

---

## 2. Detailed Solution Profiles

### 2.1 CrowdStrike Falcon (Cloud Security, Container Sensor, RTR & Falcon Forensics)
* **Classification:** Direct Competitor (Enterprise CNAPP / EDR).
* **Capabilities & Technical Architecture:**
  * **Sensors:** Deploys a kernel/eBPF **Falcon Sensor** as a Kubernetes `DaemonSet` on worker nodes, or an unprivileged user-space **Falcon Container Sensor** (via `falcon-operator` / Helm) for serverless runtimes like AWS Fargate [CrowdStrike Falcon Operator](https://github.com/CrowdStrike/falcon-operator); [CrowdStrike Falcon Helm](https://artifacthub.io/packages/helm/crowdstrike/falcon-helm).
  * **Telemetry & Drift:** Captures process execution, file modifications, network sockets, Kubernetes metadata, and container drift indicators (unauthorized binaries introduced post-deployment) [CrowdStrike Developer Center](https://developer.crowdstrike.com/).
  * **Response & Forensics:** **Real Time Response (RTR)** provides API-driven shell/script execution and `memdump` (process-specific or host memory utilities) on standard Linux/Windows hosts. **Falcon Forensics** collects point-in-time host forensic artifacts.
* **Documented Limitations:**
  * *Architectural:* Falcon Container Security captures runtime telemetry and container metadata rather than full physical container-scoped RAM dumps; physical memory acquisition (`memdump` / `xmemdump`) targets the underlying Linux/Windows host node, not isolated CRIU/namespace checkpoints.
  * *Licensing / Config:* Full Falcon Cloud Security, Falcon Forensics, and RTR capabilities require paid enterprise modules; detailed Falcon Forensics Collector documentation is gated behind the authenticated customer portal (`falcon.crowdstrike.com/documentation`).
* **APIs & Extension Points:** OAuth2 REST APIs (`/container-security/...`, `/real-time-response/...`) and official **FalconPy** Python SDK (`ContainerSecurity`, `RealTimeResponse` service classes) [FalconPy GitHub](https://github.com/CrowdStrike/falconpy).
* **Overlap with Arch 01 & Research Gaps:** Overlaps on runtime drift/detection and host-level scripted memory capture, but **lacks** automated pre-termination lifecycle interception (30s K8s/Spot/Fargate holds) and CRIU + OverlayFS `upperdir` clean-room checkpointing.

### 2.2 Wiz (Wiz Defend, Wiz Runtime Sensor & Snapshot Scanning)
* **Classification:** Direct Competitor (Enterprise CNAPP).
* **Capabilities & Technical Architecture:**
  * **Hybrid Model:** Combines **agentless cloud disk/snapshot scanning** (API-driven block storage clones analyzed out-of-band) with the **Wiz Runtime Sensor** (eBPF `DaemonSet` or managed GKE add-on) and **Wiz Kubernetes Sensor** (read-only K8s API metadata) [Wiz Cloud Security](https://www.wiz.io/).
  * **Wiz Defend (CDR):** Correlates eBPF runtime signals with the Wiz Security Graph. Upon detecting suspicious behavior (e.g., reverse shell, fileless execution), the Runtime Sensor captures a **targeted forensics package** (triggering scripts, process trees, command history, in-memory payloads, container drift layers, and network metadata) before ephemeral pods terminate.
  * **Disk Snapshots & Isolation:** Supports triggering cloud-level volume snapshots (EBS, Azure Disk, GCP Persistent Disk) and routing/copying volumes to isolated forensic accounts or partner platforms (e.g., Cado Security).
* **Documented Limitations:**
  * *Architectural:* The Runtime Sensor captures *targeted* runtime forensic packages (triggered at detection time) rather than full CRIU process-tree + OverlayFS `upperdir` checkpoints or full host physical RAM images; relies on cloud-provider disk snapshot APIs for full block-level imaging, which only captures disk state (missing volatile RAM).
  * *Licensing / Config:* Wiz Defend and Runtime Sensor require enterprise CNAPP licensing and `DaemonSet` deployment (excluded from purely agentless base tiers).
* **APIs & Extension Points:** Wiz GraphQL/REST platform APIs for alert ingestion, snapshot scan triggers, and SOAR/SIEM webhooks; native cloud-account forensic snapshot workflows.
* **Overlap with Arch 01 & Research Gaps:** Strongest commercial overlap on ephemeral runtime artifact capture at alert time and isolated forensic-account snapshot routing. Gap remains in **lifecycle-interception** (pausing scale-in/eviction events when alerts lag) and **open-standard CRIU + Volatility/Velociraptor** clean-room triage.

### 2.3 Palo Alto Networks (Prisma Cloud Compute & Cortex XSIAM / XSOAR)
* **Classification:** Direct Competitor (Enterprise CNAPP / XSIAM).
* **Capabilities & Technical Architecture:**
  * **Prisma Cloud Defenders:** Deployed as node daemons or embedded app Defenders on Kubernetes/containers, enforcing runtime models (process, network, filesystem drift) [Prisma Cloud Docs](https://docs.prismacloud.io/).
  * **Cortex XSIAM / XSOAR Orchestration:** Ingests Prisma Cloud Compute runtime audits and Kubernetes cluster telemetry via the **Kubernetes Connector** (Helm chart) and the *Prisma Cloud Compute* integration pack [Palo Alto PAN.dev](https://pan.dev/).
  * **Automated Playbooks:** Includes the **Prisma Cloud Compute - Container Forensics** sub-playbook, executing `prisma-cloud-compute-profile-container-list` and `prisma-cloud-compute-profile-container-forensic-list` to pull container runtime profiles, process trees, and audit trails.
* **Documented Limitations:**
  * *Architectural:* Container forensics commands retrieve behavioral profiles and runtime audit logs from the Compute Console rather than acquiring raw container RAM dumps, CRIU checkpoints, or OverlayFS `upperdir` tarballs.
  * *Licensing / Config:* Requires both Prisma Cloud Compute (Defender licensing) and Cortex XSIAM/XSOAR for automated playbook orchestration.
* **APIs & Extension Points:** Prisma Cloud Compute REST APIs (`/api/v1/audits/runtime/pod`, `/api/v1/profiles/containers` via `x-redlock-auth` / Bearer JWT); Cortex XSIAM REST APIs (`/public_api/v1/incidents/`) and XQL queries.
* **Overlap with Arch 01 & Research Gaps:** Overlaps on automated SOAR-driven container triage workflows, but lacks hypervisor/CRIU memory & CoW disk acquisition and pre-termination lifecycle holds.

### 2.4 Microsoft Defender for Cloud (Defender for Containers & MDE Live Response)
* **Classification:** Direct Competitor (Cloud-Native CNAPP / EDR).
* **Capabilities & Technical Architecture:**
  * **Defender for Containers:** Monitors AKS, EKS, and GKE clusters via sensor DaemonSets and Kubernetes audit log ingestion, surfacing alerts in the Microsoft Defender portal and KQL Advanced Hunting (`CloudProcessEvents`, `CloudAuditEvents`) [Defender for Containers](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-containers-introduction).
  * **Pod Response Actions:** Supports portal/API actions to **Isolate Pod**, **Terminate Pod**, or **Restrict Pod Access**.
  * **MDE Live Response:** On underlying Linux/Windows VM nodes, MDE provides an interactive/API-driven Live Response shell to run scripts and retrieve files [MDE Live Response API](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/mde-live-response-api).
* **Documented Limitations:**
  * *Architectural:* Documented lack of native, single-click container memory dump APIs (containers share the host kernel). MDE Live Response enforces explicit execution timeouts and a **3 GB file download cap**, preventing direct retrieval of large (>3 GB) full physical RAM dumps without external staging (e.g., blob/S3 upload).
  * *Licensing / Config:* Requires Defender for Containers / Defender for Servers P2 / MDE licensing; Live Response requires VM-level MDE onboarding (not available in serverless Fargate-style nodes).
* **APIs & Extension Points:** Defender for Cloud REST APIs ([Microsoft Learn REST API](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/)), MDE Live Response API (`POST /api/machines/{id}/liveresponse`, `/commands`), and Defender XDR / Sentinel Logic Apps playbooks.
* **Overlap with Arch 01 & Research Gaps:** Pod isolation preserves ephemeral disk state on live nodes, but cannot stop Spot eviction (30s Azure Scheduled Events) or capture CRIU/node RAM >3 GB natively.

### 2.5 AWS Native IR Stack (GuardDuty Runtime Monitoring, EBS Direct APIs, SSM Automation, ASG Hooks)
* **Classification:** Infrastructure Provider.
* **Capabilities & Technical Architecture:**
  * **Detection:** **GuardDuty Runtime Monitoring** uses a DaemonSet on EKS and an AWS-managed agent on ECS/Fargate to detect reverse shells, credential access, and privilege escalation [AWS GuardDuty Runtime Monitoring](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html).
  * **Orchestration:** Findings route via **Amazon EventBridge** to **AWS Systems Manager (SSM) Automation** runbooks to quarantine Security Groups, cordon EKS nodes, revoke IAM sessions, or trigger EBS snapshots [AWS SSM Automation Reference](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-runbook-reference.html).
  * **Disk Acquisition:** **EBS Direct APIs** (`ebs:ListSnapshotBlocks`, `ebs:GetSnapshotBlock`) allow forensic tools to read snapshot blocks directly without attaching volumes to an EC2 instance [AWS EBS Direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-apis.html).
  * **Lifecycle Holds:** ASG `Terminating:Wait` hooks pause EC2 scale-in for 30–7,200s (max 48h/100× via heartbeat) [Stage 1 Report](../01_industry_research/stage1_arch01_02_ephemeral_telemetry.md).
* **Documented Limitations:**
  * *Architectural:* ASG hooks **do not** apply to EC2 Spot 2-minute reclaims (0s on Spot Hibernation), Fargate `stopTimeout` (30s default / 120s max), or K8s pod evictions. GuardDuty Runtime Monitoring does not perform memory or CRIU acquisition; EBS Direct APIs capture block storage only (no volatile RAM).
  * *Licensing / Config:* GuardDuty Runtime Monitoring, EBS Snapshots, and EBS Direct API calls (`GetSnapshotBlock`) incur per-node/per-GB/per-API usage fees.
* **APIs & Extension Points:** EventBridge rules, SSM Automation Documents, EC2 `CreateSnapshot`, and EBS Direct APIs (`ListSnapshotBlocks`, `GetSnapshotBlock`).
* **Overlap with Arch 01 & Research Gaps:** Provides the underlying control-plane primitives for Arch 01 on AWS, but leaves a major integration gap between GuardDuty alerts, K8s/Fargate/Spot termination windows, and automated volatile RAM + OverlayFS capture.

### 2.6 Velociraptor (Velocidex)
* **Classification:** Complementary / Integration Partner (Open-Source DFIR).
* **Capabilities & Technical Architecture:**
  * **Single Static Binary & VQL:** Written in Go, distributing both server and client. Uses **Velociraptor Query Language (VQL)** to query OS state, parse artifacts, and orchestrate collection across Linux hosts and Kubernetes nodes (via `DaemonSet` or embedded container binary) [Velociraptor Docs](https://docs.velociraptor.velocidex.com/); [Velociraptor GitHub](https://github.com/Velocidex/velociraptor).
  * **Container & Memory Triage:** Can execute external acquisition binaries (`avml`, `LiME`, `checkpointctl`/CRIU) via VQL artifacts, map container processes to host PIDs via `containerd`/`CRI-O`, and stream collected artifacts back to the server or cloud object storage.
* **Documented Limitations:**
  * *Architectural:* Not a lifecycle interceptor—cannot pause K8s `SIGKILL` or Spot preemption. Running a Velociraptor `DaemonSet` for deep host/container forensics requires privileged security contexts (`hostPID`, `SYS_ADMIN`), which are blocked in serverless/Fargate environments.
  * *Config:* Requires deploying and securing a Velociraptor server (or offline collector packaging) and custom VQL artifacts for automated CRIU/OverlayFS triage.
* **APIs & Extension Points:** **gRPC / Go / Python APIs** (`pyvelociraptor`) for programmatic hunt creation, collection retrieval, and server management; extensible VQL plugins and Artifact Exchange.
* **Overlap with Arch 01 & Research Gaps:** Directly serves as a core engine in Arch 01's **Automated Triage Sandbox** and node-level collector, but needs external triggers (e.g., Falco/EventBridge/lifecycle hooks) to fire within <30s ephemeral windows.

### 2.7 Volatility 3 & `dwarf2json`
* **Classification:** Complementary / Integration Partner (Open-Source Memory Forensics).
* **Capabilities & Technical Architecture:**
  * **Framework:** Python-based physical/kernel memory analysis framework (`linux.pslist`, `linux.psaux`, `linux.netstat`, `linux.lsof`) [Volatility 3 GitHub](https://github.com/volatilityfoundation/volatility3).
  * **Symbol Generation:** Uses **`dwarf2json`** (Go utility) to build Intermediate Symbol Format (ISF `.json.xz`) tables from unstripped `vmlinux` + `System.map` [dwarf2json GitHub](https://github.com/volatilityfoundation/dwarf2json). Because containers share the host kernel, a host-kernel ISF allows Volatility 3 to inspect container processes inside a node RAM dump by traversing `task_struct`, `nsproxy`, and cgroup structures.
* **Documented Limitations:**
  * *Architectural:* Designed for full-OS physical memory images (`.raw`/`.lime`/`avml`), **not** userspace CRIU protobuf/page dumps or OverlayFS `upperdir` tarballs. Core plugins do not natively output container IDs without custom cgroup/namespace parsing. Swapped-out container memory is missing from physical RAM dumps.
  * *Operational:* Production/managed K8s kernels (EKS/AKS/GKE) ship stripped; sourcing exact matching `vmlinux` debuginfo packages for `dwarf2json` frequently fails or lags behind minor cloud kernel patches.
* **APIs & Extension Points:** Python library API (`volatility3.framework`) for automated headless triage pipelines and custom plugins (e.g., cgroup-to-pod mapper).
* **Overlap with Arch 01 & Research Gaps:** Core analyzer in Arch 01's **Automated Triage Sandbox** for node-level RAM dumps; requires a separate parser (`checkpointctl`) for CRIU container checkpoints and automated ISF pre-caching in the IaC Enclave.

### 2.8 Kubernetes KEP-2008 / CRIU & `checkpointctl`
* **Classification:** Research Project / Infrastructure Primitive.
* **Capabilities & Technical Architecture:**
  * **KEP-2008 (Kubelet Checkpoint API):** Alpha in K8s v1.25; exposes `POST /checkpoint/{namespace}/{pod}/{container}` on Kubelet to invoke **CRIU** via `containerd` or `CRI-O` [KEP-2008 GitHub](https://github.com/kubernetes/enhancements/tree/master/keps/sig-node/2008-forensic-container-checkpointing); [K8s Forensic Checkpointing Blog](https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/). Packages process memory, CPU state, and OverlayFS `upperdir` into a `.tar` archive under `/var/lib/kubelet/checkpoints/` without stopping the container.
  * **`checkpointctl`:** CLI tool (`checkpoint-restore/checkpointctl`) for offline inspection (`checkpointctl show`) of checkpoint metadata, process trees, memory mappings, and rootfs diffs [checkpointctl GitHub](https://github.com/checkpoint-restore/checkpointctl).
* **Documented Limitations:**
  * *Architectural:* Operates **per-container** (no atomic multi-container/sidecar pod snapshot); cannot serialize GPU/device driver state; suffers TCP socket desynchronization and open-unlinked-file edge cases [CRIU Docs](https://criu.org/Main_Page); live restore of untrusted checkpoints poses `seccomp`/capability bypass risks (restricting use to offline analysis) [K8s Forensic Analysis Blog](https://kubernetes.io/blog/2023/03/10/forensic-container-analysis/). Concurrent pod eviction/deletion races OverlayFS `upperdir` archiving.
  * *Config:* Requires node-level Kubelet API access (typically restricted to node admins) and custom automation to trigger and exfiltrate tarballs before node/pod teardown.
* **APIs & Extension Points:** Kubelet HTTPS API (`/checkpoint/{namespace}/{pod}/{container}`); CRI `CheckpointContainer` RPC; `checkpointctl` CLI/Go libraries.
* **Overlap with Arch 01 & Research Gaps:** Core capture primitive for Arch 01's **Agentless/CoW Memory & Disk Dumper**, but its latency on >16 GB containers relative to 30s termination windows (`OQ-01.1`) remains unbenchmarked.

### 2.9 Open-Source eBPF, Network & Node Memory IR Tools
* **Aqua Tracee** (`aquasecurity/tracee`, Complementary): eBPF runtime security and syscall forensics tool tracing kernel events, fileless execution, and behavioral signatures [Tracee GitHub](https://github.com/aquasecurity/tracee). *Limitation:* Continuous telemetry/detection engine—does not snapshot full RAM or OverlayFS `upperdir` on termination. *Integration:* Outputs JSON/OCSF-compatible event streams and webhooks.
* **CNCF Falco & Falco Talon** (`falcosecurity/falco`, `falcosecurity/falco-talon`, Complementary / Integration Partner): Falco provides CNCF-graduated eBPF/kernel syscall + K8s audit alerting [Falco Docs](https://falco.org/); **Falco Talon** is a millisecond, no-code Kubernetes response engine that applies `NetworkPolicy` isolation, pod labeling, or termination on Falco alerts [Falco Talon GitHub](https://github.com/falcosecurity/falco-talon). *Limitation:* No native CRIU/AVML memory acquisition action out-of-the-box (extensible via custom Talon actioners).
* **Kubeshark** (`kubeshark/kubeshark`, Complementary): eBPF-powered Kubernetes L4–L7 traffic analyzer with TLS decryption (no sidecars) and PCAP/traffic snapshot export [Kubeshark GitHub](https://github.com/kubeshark/kubeshark). *Limitation:* Network/API traffic only; no process memory or disk `upperdir` capture.
* **`kdigger`** (`quarkslab/kdigger`, Complementary): Extensible Go CLI ("buckets") run inside a compromised pod to discover K8s context, mounted tokens, and RBAC reachability [kdigger GitHub](https://github.com/quarkslab/kdigger). *Limitation:* Post-compromise enumeration/assessment tool; not a forensic acquisition or lifecycle-interception system.
* **`AVML` & `LiME`** (`microsoft/avml`, `504ensicsLabs/LiME`, Complementary / Integration Partner): `AVML` is a static Rust binary that dumps Linux physical RAM in LiME format without kernel-module compilation and supports direct upload to Azure Blob / AWS S3 [AVML GitHub](https://github.com/microsoft/avml). `LiME` is a loadable kernel module (LKM) requiring exact kernel-header compilation [LiME GitHub](https://github.com/504ensicsLabs/LiME). *Limitation:* Both capture full *node* physical RAM (requiring `root`/node access, unsuitable for Fargate, and slow to exfiltrate >16 GB within 30s Spot windows).

---

## 3. Competitive Comparison Matrix

| Existing solution | Provider | Capabilities | Technical approach | Overlap | Limitations | Integration | Research opportunity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CrowdStrike Falcon** | CrowdStrike | Container runtime drift/alerts, host `memdump` via RTR, Falcon Forensics | eBPF/kernel `DaemonSet` + user-space Fargate sensor; OAuth2 RTR | Medium (Runtime alerts + host memory scripts) | No native container CRIU/RAM dump; no 30s lifecycle hold; paid enterprise modules | OAuth2 REST API, `falconpy` SDK, `falcon-operator` | Combine open eBPF triggers with automated CRIU + pre-termination holds |
| **Wiz (Defend / Runtime)** | Wiz | Targeted runtime forensic package capture + EBS/cloud disk snapshots | eBPF Runtime Sensor + agentless cloud disk snapshot cloning | High (Alert-triggered ephemeral capture + isolated account) | Targeted packages only (no full CRIU/RAM dump); no lifecycle hold; enterprise license | Wiz API, SOAR/SIEM webhooks, Cado integration | Replicate alert-triggered CoW capture with open CRIU/AVML + lifecycle hold |
| **Prisma Cloud & Cortex XSIAM** | Palo Alto Networks | Container runtime profiles, K8s cluster enrichment, automated XSOAR playbooks | Node/app Defenders + XSIAM K8s Connector + playbooks | Medium (SOAR-driven container triage) | Pulls behavioral profiles/audits, not raw RAM/CRIU/OverlayFS; dual-product license | Prisma Compute REST API, Cortex XSIAM REST/XQL | Bridge SOAR playbooks directly to Kubelet `/checkpoint` and EBS Direct APIs |
| **Microsoft Defender for Cloud / MDE** | Microsoft | Pod isolation/termination, KQL hunting, VM Live Response | K8s sensor DaemonSet + MDE endpoint agent | Medium (Pod isolation + node script execution) | No container RAM API; MDE Live Response 3 GB download cap; no Spot hold | Defender REST API, MDE Live Response API, KQL | Offload >3 GB node/CRIU dumps directly to object storage (bypassing 3 GB cap) |
| **AWS Native IR Stack** | AWS | EKS/ECS/Fargate runtime alerts, SSM runbooks, EBS block reads, ASG holds | GuardDuty agent + EventBridge + SSM + EBS Direct APIs | High (Control-plane & block-snapshot primitives) | ASG hooks exclude Spot/Fargate/K8s pods; no native RAM or CRIU capture | EventBridge, SSM Automation, `ebs:GetSnapshotBlock` | Build unified interceptor + CRIU/AVML + EBS Direct pipeline for EKS/ECS |
| **Velociraptor** | Velocidex | VQL live triage, host/container artifact collection, orchestration | Single Go static binary + VQL + `DaemonSet` | High (Automated Triage Sandbox & collector) | No lifecycle interception; needs privileged `DaemonSet` (no Fargate); custom VQL needed | gRPC / Go / `pyvelociraptor` API, VQL Artifact Exchange | Author open-source VQL artifacts for KEP-2008 CRIU + `checkpointctl` + `avml` |
| **Volatility 3 & `dwarf2json`** | Volatility Foundation | Full-OS Linux kernel/process/network memory analysis | Python framework + Go `dwarf2json` ISF symbol tables | High (Automated Triage Sandbox core) | Cannot parse CRIU tarballs; stripped cloud kernels lack `vmlinux`; no native pod IDs | Python `volatility3` library API, custom plugins | Pre-build cloud-node ISF cache in IaC Enclave + add cgroup-to-pod plugin |
| **KEP-2008 / CRIU & `checkpointctl`** | K8s SIG-Node / CRIU | Live stealth container memory + OverlayFS `upperdir` tarball | Kubelet `/checkpoint` API -> CRI -> CRIU + `checkpointctl` | Very High (Core Arch 01 capture primitive) | Per-container only; no GPU/socket state; `upperdir` race on delete; >16 GB latency unknown | Kubelet HTTPS API, CRI RPC, `checkpointctl` CLI | Benchmark CRIU + `upperdir` latency (`OQ-01.1`) & build Falco/EventBridge trigger |
| **Tracee / Falco / Talon / Kubeshark / `kdigger` / `AVML`** | OSS Community | eBPF syscall/network capture, millisecond pod isolation, node RAM dump | Kernel eBPF probes, `NetworkPolicy` automation, static Rust RAM dumper | Medium–High (Detection, isolation, node RAM) | Fragmented point tools; no unified lifecycle hold or CRIU + Volatility pipeline | Falco Talon custom actioners, Tracee OCSF/JSON, `avml` S3 upload | Unify Falco Talon + KEP-2008 + `avml` + Volatility 3 into one single-dev fabric |

---

## 4. Real Opportunities for Architecture 01

Mapping Stage 1 findings (`OPEN_QUESTIONS.md`, `RISK_REGISTER.md` `RSK-01`) against the competitive landscape reveals clear engineering whitespace for a **single-developer, open-source-first** architecture:

1. **What Is Already Solved:**
   * **Kernel/Syscall Detection & Millisecond Pod Network Isolation:** CNCF Falco + Falco Talon, Aqua Tracee, and commercial CNAPPs (Wiz, CrowdStrike) reliably detect anomalous container behavior via eBPF and apply `NetworkPolicy` isolation in milliseconds.
   * **Out-of-Band Block Disk Inspection:** AWS EBS Direct APIs (`GetSnapshotBlock`) and cloud snapshot cloning solve agentless disk acquisition without attaching volumes to live hosts.
   * **Kernel-Module-Free Node RAM Dumping:** Microsoft `AVML` solves `LiME`'s kernel-header compilation bottleneck on standard Linux nodes and supports direct cloud object-storage streaming.
2. **What Is Partially Solved (High-Value Integration Gaps):**
   * **Ephemeral Capture Before Termination:** Wiz Defend captures targeted runtime packages at alert time, and KEP-2008/CRIU captures container RAM + `upperdir`, **but** neither solves the **control-plane race** when Spot (30s–120s), Fargate (30s–120s), or K8s `terminationGracePeriodSeconds` (30s) expire before human triage or multi-GB transfer completes (`RSK-01`, `OQ-01.1`).
   * **Triage Sandbox Automation:** Velociraptor and Volatility 3 are mature, but disconnected from KEP-2008 CRIU checkpoints and stripped managed-K8s kernel symbols (`dwarf2json` ISF gaps).
3. **What Is Expensive, Complex, or Unobservable:**
   * **Commercial CNAPP/XSIAM Licensing:** Full runtime + forensic + SOAR stacks (CrowdStrike + Forensics, Wiz Defend, Prisma + Cortex XSIAM) carry high enterprise licensing costs and lock forensic workflows into proprietary consoles.
   * **Serverless Container Blindness (AWS Fargate / Spot Hibernation):** Privileged eBPF `DaemonSet`s, `AVML`, and Kubelet `/checkpoint` are unavailable on Fargate, and Spot Hibernation provides 0s notice (`OQ-01.2`).
4. **Actionable Opportunities Improvable via Independent Extension:**
   * **Falco Talon -> KEP-2008 / `AVML` Bridge:** Extending Falco Talon with a custom actioner that immediately triggers Kubelet `POST /checkpoint` (for container RAM + `upperdir`) or `avml` (for node RAM) on high-severity eBPF alerts—eliminating human-in-the-loop delay.
   * **Pre-Built `dwarf2json` ISF Cache in Drift-Checked IaC Enclave:** Generating and caching ISF symbol tables for exact EKS/AKS/GKE AMI kernel versions *before* an incident so Volatility 3 runs deterministically in the Automated Triage Sandbox.
   * **Empirical CRIU Latency Benchmarking (`OQ-01.1`):** Measuring actual CRIU pause + OverlayFS `upperdir` archive + S3 upload times across memory sizes (1 GB–16 GB+) to define exact graceful-degradation thresholds for 30s termination windows.

---

## 5. Technical Integration Analysis

Architecture 01 can integrate with existing infrastructure and open-source ecosystems using documented, stable interfaces:

| Integration Target | Official Interface / Protocol | Authentication & Key Endpoints / Primitives | Documentation URL (Accessed 2026-12-07) |
| :--- | :--- | :--- | :--- |
| **Kubernetes Kubelet (KEP-2008)** | HTTPS REST API / CRI | Client cert / RBAC Bearer; `POST /checkpoint/{namespace}/{pod}/{container}` -> `/var/lib/kubelet/checkpoints/*.tar` | [K8s Forensic Checkpointing](https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/) |
| **AWS EBS Direct APIs** | AWS SDK / SigV4 REST | IAM `ebs:ListSnapshotBlocks`, `ebs:GetSnapshotBlock` for out-of-band block extraction | [AWS EBS Direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-apis.html) |
| **AWS EventBridge & SSM** | EventBridge Rules -> SSM Automation | IAM Role; GuardDuty findings -> `ssm:StartAutomationExecution` | [AWS SSM Automation Reference](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-runbook-reference.html) |
| **Falco & Falco Talon** | HTTP Webhook / K8s Controller | Falco JSON alert output -> Talon HTTP server -> K8s `NetworkPolicy` / custom actioner | [Falco Talon GitHub](https://github.com/falcosecurity/falco-talon) |
| **Velociraptor** | gRPC / `pyvelociraptor` / VQL | mTLS client/server certs + API key; `Hunt` / `CollectArtifact` RPCs | [Velociraptor Docs](https://docs.velociraptor.velocidex.com/) |
| **Volatility 3** | Python Library API | `volatility3.framework.contexts` + local/S3 ISF `.json.xz` symbol store | [Volatility 3 GitHub](https://github.com/volatilityfoundation/volatility3) |
| **CrowdStrike Falcon (Optional Partner)** | OAuth2 REST / `falconpy` | `client_id` + `client_secret`; `ContainerSecurity`, `RealTimeResponse` | [CrowdStrike Developer Center](https://developer.crowdstrike.com/) |
| **Microsoft Defender (Optional Partner)** | OAuth2 REST (Entra ID) | `POST /api/machines/{id}/liveresponse` (3 GB download limit applies) | [MDE Live Response API](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/mde-live-response-api) |

---

## 6. References & Primary Sources

1. **CrowdStrike Developer Center & FalconPy SDK** — CrowdStrike (Accessed 2026-12-07). [https://developer.crowdstrike.com/](https://developer.crowdstrike.com/) | [https://github.com/CrowdStrike/falconpy](https://github.com/CrowdStrike/falconpy)
2. **CrowdStrike Falcon Operator & Helm** — CrowdStrike / ArtifactHub (Accessed 2026-12-07). [https://github.com/CrowdStrike/falcon-operator](https://github.com/CrowdStrike/falcon-operator) | [https://artifacthub.io/packages/helm/crowdstrike/falcon-helm](https://artifacthub.io/packages/helm/crowdstrike/falcon-helm)
3. **Wiz Cloud Security Platform (Wiz Defend & Runtime Sensor)** — Wiz (Accessed 2026-12-07). [https://www.wiz.io/](https://www.wiz.io/)
4. **Prisma Cloud & Cortex XSIAM Developer Docs** — Palo Alto Networks (Accessed 2026-12-07). [https://docs.prismacloud.io/](https://docs.prismacloud.io/) | [https://pan.dev/](https://pan.dev/)
5. **Microsoft Defender for Containers & Defender for Cloud REST API** — Microsoft Learn (Accessed 2026-12-07). [https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-containers-introduction](https://learn.microsoft.com/en-us/azure/defender-for-cloud/defender-for-containers-introduction) | [https://learn.microsoft.com/en-us/rest/api/defenderforcloud/](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/)
6. **Microsoft Defender for Endpoint Live Response API** — Microsoft Learn (Accessed 2026-12-07). [https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/mde-live-response-api](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/mde-live-response-api)
7. **Amazon GuardDuty Runtime Monitoring** — AWS Documentation (Accessed 2026-12-07). [https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html](https://docs.aws.amazon.com/guardduty/latest/ug/runtime-monitoring.html)
8. **Amazon EBS Direct APIs & SSM Automation Runbook Reference** — AWS Documentation (Accessed 2026-12-07). [https://docs.aws.amazon.com/ebs/latest/userguide/ebs-apis.html](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-apis.html) | [https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-runbook-reference.html](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-runbook-reference.html)
9. **Velociraptor DFIR Documentation & Source** — Velocidex (Accessed 2026-12-07). [https://docs.velociraptor.velocidex.com/](https://docs.velociraptor.velocidex.com/) | [https://github.com/Velocidex/velociraptor](https://github.com/Velocidex/velociraptor)
10. **Volatility 3 & `dwarf2json`** — Volatility Foundation (Accessed 2026-12-07). [https://github.com/volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) | [https://github.com/volatilityfoundation/dwarf2json](https://github.com/volatilityfoundation/dwarf2json)
11. **Kubernetes KEP-2008, Forensic Container Checkpointing & Analysis Blogs** — Kubernetes SIG-Node (Dec 5, 2022; Mar 10, 2023; Accessed 2026-12-07). [https://github.com/kubernetes/enhancements/tree/master/keps/sig-node/2008-forensic-container-checkpointing](https://github.com/kubernetes/enhancements/tree/master/keps/sig-node/2008-forensic-container-checkpointing) | [https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/](https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/) | [https://kubernetes.io/blog/2023/03/10/forensic-container-analysis/](https://kubernetes.io/blog/2023/03/10/forensic-container-analysis/)
12. **CRIU & `checkpointctl`** — CRIU / Checkpoint-Restore (Accessed 2026-12-07). [https://criu.org/Main_Page](https://criu.org/Main_Page) | [https://github.com/checkpoint-restore/checkpointctl](https://github.com/checkpoint-restore/checkpointctl)
13. **Aqua Tracee, CNCF Falco, Falco Talon, Kubeshark, `kdigger`, `AVML`, `LiME`** — GitHub / CNCF (Accessed 2026-12-07). [https://github.com/aquasecurity/tracee](https://github.com/aquasecurity/tracee) | [https://falco.org/](https://falco.org/) | [https://github.com/falcosecurity/falco-talon](https://github.com/falcosecurity/falco-talon) | [https://github.com/kubeshark/kubeshark](https://github.com/kubeshark/kubeshark) | [https://github.com/quarkslab/kdigger](https://github.com/quarkslab/kdigger) | [https://github.com/microsoft/avml](https://github.com/microsoft/avml) | [https://github.com/504ensicsLabs/LiME](https://github.com/504ensicsLabs/LiME)
