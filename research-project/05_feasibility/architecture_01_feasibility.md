# Stage 5 Single-Developer Feasibility Audit: Architecture 01 (Ephemeral Cloud & Container Triage)

> **Audit Scope:** Challenges the Stage 4 Architecture 01 blueprint ([`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/README.md), [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/architecture_overview.md), [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/component_design.md), [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/limitations.md), [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_01/testing_strategy.md)) against the actual developer workstation recorded in [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md), [`technology_decision_records.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/technology_decision_records.md), [`OPEN_QUESTIONS.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md), and [`RISK_REGISTER.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md).

---

## 1. Executive Feasibility Verdict

| Dimension | Verdict | Summary |
| :--- | :--- | :--- |
| **Overall Solo-Dev Feasibility (Local Workstation)** | **Conditionally Feasible (Supported Path Only)** | The **Supported (Category A/B/C)** pipeline (KEP-2008 `/checkpoint`, Falco/Talon sequencing, MinIO WORM staging, `checkpointctl` + `OverlayFS` whiteout reconstruction, Volatility 3 + `dwarf2json`, Velociraptor) can be built and demonstrated locally on `kind`/`k3d` in WSL2—**provided** the WSL2 kernel passes `criu check --ms` (or is rebuilt with `CONFIG_CHECKPOINT_RESTORE=y`), `criu` is injected into the node image, and memory is tightly capped. |
| **`OQ-01.1` (`<30 s` Capture at 16–32 GB)** | **Infeasible Locally / Requires Ephemeral Cloud** | **Cannot** be executed at 16 GB or 32 GB on a **15.71 GiB RAM** machine (`3.07 GiB` free at inspection). Local testing is capped at **1–4 GB** functional validation; true 16–32 GB `OQ-01.1` benchmarking requires ephemeral AWS EKS nodes (`c6i.4xlarge` / `r6i.2xlarge`). |
| **Credible Demo Without Production Cloud** | **Yes (for Supported Flow)** | A credible end-to-end research demonstration is achievable 100% locally at `$0` cloud cost using `kind`/`k3d` + `MinIO` + Docker Compose, explicitly scoped to `<= 2–4 GB` containers and omitting AWS-only primitives (`EBS Direct APIs`, `ASG Terminating:Wait`). |
| **Portfolio Priority Alignment (`TD-005` / `RSK-07`)** | **Confirmed Priority 3** | Higher setup friction (WSL2 kernel/CRIU, missing `kind`/`k3d`/`helm`/`go`/`tofu`) and RAM ceiling justify keeping Arch 01 behind Arch 03 and Arch 02. |

---

## 2. Stage 4 Design vs. Actual Hardware & Toolchain Audit

### 2.1 Workstation Baseline Gaps
From [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md):
* **CPU:** 13th Gen Intel Core i7-13700HX (16 cores / 24 logical processors) — **Sufficient** for local Kubernetes, eBPF, and triage containers.
* **RAM:** **15.71 GiB installed / 3.07 GiB free at inspection** — **Critical Bottleneck**. Stage 4 (`architecture_overview.md` Section E, `TDR-08`) assumes a `16–32 GB` workstation. At `15.71 GiB` total, Windows 11 + IDE + Docker Desktop WSL2 VM + `kind` + `Falco` + `MinIO` + `Volatility 3` + `Velociraptor` will exceed physical RAM unless run in **phased/staggered profiles** (acquisition stack active, then stopped before launching the offline Triage Sandbox) and capped via `.wslconfig` (`memory=10GB`).
* **OS & Virtualization:** Windows 11 Home Build `26200`, PowerShell `Restricted` policy (blocks `.ps1` shims), WSL2 `2.6.3.0` (Kernel `6.6.87.2-1`), `docker-desktop` distro **Stopped**, no general-purpose Linux distro (e.g., Ubuntu) installed.
* **Missing Required CLIs:** `kind`, `k3d`, `helm`, `terraform`/`tofu`, `go`, `opa` are all **Not installed**. Only `kubectl v1.36.1`, `docker 29.7.2`, `python 3.14.3`, `uv 0.10.11`, and `git 2.54.0` are present.

### 2.2 Component-by-Component Feasibility Assessment

#### A. Kubernetes Testbed (`kind` / `k3d` in WSL2) & `containerd` Compatibility
* **Stage 4 Assumption:** 1-control-plane + 1-worker `kind` (or `k3d`) cluster running Kubernetes `v1.30+` (KEP-2008 Beta enabled by default) and `containerd` `2.x` (`README.md` Section A.2, `architecture_overview.md` Section E).
* **Reality Check:**
  * `kind` (`v0.2x+`) and `k3d` (`v5.x+`) run Kubernetes nodes *inside* Docker containers on Docker Desktop's WSL2 backend.
  * **Trap 1 (`containerd` 2.x vs. Node Images):** Standard `k3d` (K3s) and older `kindest/node` images frequently bundle `containerd 1.7.x` rather than `2.x`. While KEP-2008 Beta (`ContainerCheckpoint`, enabled by default in K8s `v1.30+`) works with both `containerd 1.7.x` and `2.0+` via CRI `CheckpointContainer`, **neither `kindest/node` nor `rancher/k3s` ships the `criu` binary inside the node container by default**.
  * **Trap 2 (Privileged Capabilities):** Inside Docker-in-Docker (`kind`/`k3d`), Kubelet `POST /checkpoint` requires the node container to have `criu` in `$PATH` and sufficient kernel capabilities (`SYS_ADMIN`, `SYS_PTRACE`, `seccomp:unconfined`).
  * **Mitigation:** Build a thin custom `kindest/node` derivative `Dockerfile` (`FROM kindest/node:v1.31.x` + `apt-get install -y criu`), or use a lightweight Ubuntu-in-WSL2 single-node `k3s` / `kubeadm` setup if `kind` container nesting blocks CRIU namespace operations.

#### B. CRIU (`KEP-2008` Beta) & `checkpointctl` on Windows/WSL2 Kernel `6.6.87.2-1`
* **Stage 4 Assumption:** KEP-2008 `POST /checkpoint` and offline `checkpointctl` work seamlessly in local `kind`/`k3d`.
* **Reality Check:**
  * CRIU requires specific Linux kernel compile flags (`CONFIG_CHECKPOINT_RESTORE=y`, `CONFIG_NAMESPACES=y`, `CONFIG_FHANDLE=y`, `CONFIG_EVENTFD=y`, `CONFIG_EPOLL=y`, `CONFIG_UNIX_DIAG=y`, `CONFIG_INET_DIAG=y`, `CONFIG_INET_UDP_DIAG=y`, `CONFIG_PACKET_DIAG=y`, `CONFIG_NETLINK_DIAG=y`, `CONFIG_MEMCG=y`).
  * Microsoft's stock WSL2 kernel (`6.6.87.2-1`) is stripped down and **must be verified** with `zgrep CONFIG_CHECKPOINT_RESTORE /proc/config.gz` and `criu check --ms` inside WSL2. If `CONFIG_CHECKPOINT_RESTORE` or `*_DIAG` socket diagnostics are disabled, **the single developer must compile a custom WSL2 kernel `bzImage` and mount it via `%USERPROFILE%\.wslconfig`**—a non-trivial prerequisite not budgeted in Stage 4.
  * `checkpointctl` (`checkpoint-restore/checkpointctl`) is a standalone Go binary that parses CRIU `.tar` archives offline (`checkpointctl show` / `inspect --all`). It has **no kernel dependency** and runs cleanly in a Linux/Triage container once the `.tar` is produced.

#### C. `OverlayFS` `upperdir` Capture
* **Stage 4 Assumption:** KEP-2008 checkpoints capture `OverlayFS` `upperdir` rootfs deltas, and the `OQ-01.1` adapter snapshots `upperdir` directly during fallback.
* **Reality Check:**
  * Docker Desktop's WSL2 backend uses `overlay2` / `overlayfs` inside the `docker-desktop` Linux VM, and `kind` nodes mount `/var/lib/containerd` using `overlayfs` (or `fuse-overlayfs` if nested). Nested `overlayfs`-on-`overlayfs` inside `kind` can fail or fall back to `vfs`/`native` snapshotters unless `/var/lib/containerd` is backed by a Docker volume (`kind` does this automatically for `/var`).
  * Direct host-level `upperdir` path scraping (`/run/containerd/io.containerd.runtime.v2.task/k8s.io/...`) works inside the `kind` node container via a privileged `DaemonSet`, provided `containerd` uses the `overlayfs` snapshotter.

#### D. Falco & Falco Talon
* **Stage 4 Assumption:** Helm-installed `Falco` + `Falco Talon` enforce defender-triggered sequencing (`NetworkPolicy` -> Capture -> Delete).
* **Reality Check:**
  * Falco's `modern_ebpf` driver requires Linux kernel `>= 5.8` with `CONFIG_DEBUG_INFO_BTF=y` (CO-RE). WSL2 kernel `6.6.87.2-1` meets the version floor, but BTF availability (`ls /sys/kernel/btf/vmlinux`) must be confirmed; otherwise Falco fails to load `modern_ebpf` and requires a custom WSL2 kernel with `CONFIG_DEBUG_INFO_BTF=y`.
  * **Memory footprint:** Falco (`150–512 MB` RAM) + Falco Talon (`~100–200 MB` RAM) + `Capture Controller` (`~100–200 MB` RAM) fits comfortably alongside a 1-node `kind` cluster (`~1.5–2.5 GB` RAM), provided `helm` is installed.
  * **Language Alignment:** `Go` is **not installed** on the workstation (`developer_environment_inventory.md` Section 3). Writing the `Capture Controller` (~400 LOC) in **Python (`FastAPI`, `TDR-10`)** rather than Go avoids installing and maintaining a Go toolchain, unless a statically compiled Go `DaemonSet` binary is built inside a multi-stage `Dockerfile`.

#### E. Volatility 3 + `dwarf2json` ISF Cache & Velociraptor
* **Stage 4 Assumption:** Pre-built `dwarf2json` `.json.xz` ISF cache eliminates reactive `vmlinux` failures; `Volatility 3` runs on `Python 3.11/3.12` (`TDR-10`), and `Velociraptor` runs headless VQL hunts.
* **Reality Check:**
  * **Python `3.14.3` Compatibility Risk:** The workstation has `Python 3.14.3`, whereas `TDR-10` specifies `Python 3.11/3.12`. While `volatility3` specifies `requires-python >= 3.8.0`, optional native/C-extension dependencies (e.g., `yara-python`, `capstone`, `cryptography`) may lack prebuilt wheels for `cp314` on Windows. **Fix:** Use `uv python install 3.12` (since `uv 0.10.11` is already installed) or run Volatility 3 strictly inside the Linux Docker Compose Triage Sandbox.
  * **WSL2 `dwarf2json` Trap:** Generating an ISF for the *local* WSL2 kernel (`6.6.87.2-1`) requires the exact `vmlinux` with DWARF debuginfo for Microsoft's WSL2 kernel (or building it from `microsoft/WSL2-Linux-Kernel`). Standard Ubuntu/Amazon Linux debuginfo packages will **not** match the WSL2 kernel banner. For a local demo, the developer must either compile the WSL2 kernel once (yielding both `CONFIG_CHECKPOINT_RESTORE=y` and the exact DWARF `vmlinux` for `dwarf2json`!) or test Volatility 3 against a reference Ubuntu `.lime` + ISF fixture.
  * **Velociraptor:** Runs cleanly as a single container (`~300–512 MB` RAM) in headless/CLI VQL mode (`velociraptor query`), avoiding heavy GUI/datastore overhead.

#### F. Synthetic Container Workloads
* **Feasibility:** **High.** Small C/Python synthetic workloads (`memfd_create` fileless payload, heap canary string, `upperdir` file write + `rm` whiteout `.wh.*` deletion) require negligible disk/CPU and can be built locally with `docker build`.

---

## 3. Focused Investigation: `OQ-01.1` on Local `kind`/`k3d` in WSL2

> **Question (`OPEN_QUESTIONS.md`):** *"Across 16–32 GB containers under active dirty-page churn and 30 s eviction budgets, does prioritized dirty-page + `upperdir` fallback yield forensically useful triage artifacts without >5% tarball corruption?"*

**Verdict: NO — the `16–32 GB` `OQ-01.1` experiment CANNOT run on the local `kind`/`k3d` WSL2 workstation.**

1. **Physical RAM Ceiling (Hard Physics Block):**
   * The machine has **15.71 GiB total RAM** (`3.07 GiB` free at inspection). Even with all Windows background apps closed and `.wslconfig` raised to `12 GiB`, allocating a **16 GB** or **32 GB** RSS synthetic container will trigger immediate WSL2 OOM-kill (`oom-killer`) or heavy Windows pagefile thrashing—invalidating both latency (`<30 s`) and dirty-page churn measurements.
2. **Network & Storage Contention Mismatch:**
   * In WSL2, streaming from a `kind` `DaemonSet` to a local `MinIO` container traverses virtualized loopback (`lo`/bridge) and local NVMe (`C:`), not a 10–12.5 Gbps AWS ENI + S3 Multipart Upload path (`c6i.4xlarge` / `r6i.2xlarge`). Local loopback speeds will artificially flatter `T_stream` and mask S3 backpressure.
3. **What *Can* Run Locally for `OQ-01.1`:**
   * **1 GB, 2 GB, and 4 GB** tiers can run in `kind`/`k3d` to validate the **algorithmic correctness** of the `TimeBudgetPolicy` state machine, `process_vm_readv` (`[heap]`/`[anon]`/`memfd:`) partial extractor, `OverlayFS` `upperdir` tar race behavior under synthetic `kubectl delete pod --grace-period=30`, and `truncated=true` manifest tagging.
   * **16–32 GB empirical falsification** ($N = 20$ trials/tier per `testing_strategy.md` Section Q) must be deferred to ephemeral AWS EKS nodes.

---

## 4. Realistic Resource & Cost Model

### 4.1 Hardware Requirements (Local Single-Developer Lab)

| Tier | CPU | RAM | Disk Headroom | Supported Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Minimum (Current Machine — Staggered)** | 8+ logical cores (16C/24T available) | **16 GiB** (`10–12 GiB` `.wslconfig` cap; close host apps) | **40+ GB free** (277 GB available) | Supported Category A/B/C flow + `1–4 GB` `OQ-01.1` functional tests. Must stop `kind`/Falco before running Triage Sandbox if RAM nears ceiling. |
| **Recommended (Local Full-Stack)** | 8–16 cores | **32 GiB** | **80+ GB free NVMe** | Concurrent `kind` + `Falco` + `MinIO` + `Triage Sandbox` + up to `8 GB` container tests without swap. |
| **Cloud Benchmark (`OQ-01.1` 16–32 GB)** | AWS `c6i.4xlarge` (16 vCPU) or `r6i.2xlarge` (8 vCPU) | **32 GiB** (`c6i.4xlarge`) / **64 GiB** (`r6i.2xlarge`) | 100 GB gp3 EBS | Full `16–32 GB` dirty-page churn & 12.5 Gbps ENI-to-S3 benchmarks. |

### 4.2 AWS Cloud Cost Model (US East `us-east-1` On-Demand Reference)

| Resource | Unit Rate (On-Demand) | Ephemeral Benchmark Usage (4 hrs/run, 2 runs) | Idle Monthly Cost (If Left Running 24/7) | Official Pricing URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **EKS Control Plane (Standard Support)** | `$0.10 / cluster / hour` | `$0.80` | `$73.00 / mo` | [aws.amazon.com/eks/pricing](https://aws.amazon.com/eks/pricing/) |
| **EC2 `c6i.4xlarge` (32 GiB, 12.5 Gbps)** | `~$0.680 / hour` | `$5.44` (2 nodes × 4 hrs) | `$496.40 / mo` (per node) | [aws.amazon.com/ec2/pricing/on-demand](https://aws.amazon.com/ec2/pricing/on-demand/) |
| **EC2 `r6i.2xlarge` (64 GiB, 12.5 Gbps)** | `~$0.504 / hour` | `$4.03` (1 node × 8 hrs) | `$367.92 / mo` (per node) | [aws.amazon.com/ec2/pricing/on-demand](https://aws.amazon.com/ec2/pricing/on-demand/) |
| **S3 Standard + Object Lock** | `$0.023 / GB-month` + `$0.005 / 1k PUT` | `~$1.50` (50 GB test corpus) | `$1.15 / mo` (50 GB) | [aws.amazon.com/s3/pricing](https://aws.amazon.com/s3/pricing/) |
| **AWS KMS CMK** | `$1.00 / key / month` + `$0.03 / 10k req` | `$1.00` | `$1.00 / mo` | [aws.amazon.com/kms/pricing](https://aws.amazon.com/kms/pricing/) |
| **EBS Direct APIs (`List`/`GetSnapshotBlock`)** | `$0.0006 / 1k req` + `$0.05 / GB-mo` snap | `<$0.50` | `~$2.50 / mo` (50 GB snap) | [aws.amazon.com/ebs/pricing](https://aws.amazon.com/ebs/pricing/) |
| **Total (Ephemeral OpenTofu Tear-Down)** | — | **`~$13–$18` total** | **`~$575+ / mo` (Do NOT leave idle)** | — |

### 4.3 Free Local Alternatives & Setup / Maintenance Burden
* **Free Local Stack (`$0`):** `kind` / `k3d` + `MinIO` (Object Lock enabled) + `OpenTofu` + `Falco` + `Falco Talon` + `checkpointctl` + `Volatility 3` + `dwarf2json` + `Velociraptor`.
* **Setup & Maintenance Burden (High for Solo Dev):**
  1. **WSL2 Kernel Verification / Custom Build:** Checking `CONFIG_CHECKPOINT_RESTORE` and `CONFIG_DEBUG_INFO_BTF`; if missing, compiling `microsoft/WSL2-Linux-Kernel` (~30–60 min build + `.wslconfig` maintenance across Windows updates).
  2. **Custom `kind` Node Image:** Maintaining a `Dockerfile` that injects `criu` into `kindest/node` and configures `containerd` for checkpointing.
  3. **Toolchain Installs:** Installing `kind`, `helm`, `tofu`, `uv python 3.12`, and resolving Windows PowerShell `Restricted` policy (`.cmd`/WSL2 bash execution).

---

## 5. Working-Day Timeline (Single Developer)

Assumes **1 focused developer** (6–7 productive hours/day) starting from the current workstation state (`developer_environment_inventory.md`):

| Phase | Optimistic (Days) | Realistic (Days) | Conservative (Days) | Key Activities & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment & Kernel Setup** | 1.5 | 3.0 | 5.0 | Enable Docker Desktop, install `kind`/`helm`/`tofu`, verify/compile WSL2 kernel (`CONFIG_CHECKPOINT_RESTORE`, `BTF`), build `criu`-enabled `kind` node image. |
| **2. Core Acquisition & Enclave** | 2.0 | 3.5 | 5.0 | `MinIO` Object Lock + `OpenTofu` local modules, Python `Capture Controller` (`FastAPI`), `DaemonSet` KEP-2008 `/checkpoint` + `partial_bounded` adapter. |
| **3. Detection & Triage Integration** | 2.0 | 3.0 | 4.5 | Helm `Falco` + `Falco Talon` sequencing, `dwarf2json` ISF generation, `checkpointctl` + `OverlayFS` whiteout parser, `Volatility 3` cgroup mapper, `Velociraptor` VQL. |
| **4. Synthetic Dataset & Workloads** | 1.0 | 1.5 | 2.5 | Build malicious-pattern test pods (`memfd_create`, heap canary, `upperdir` dropped binary + `.wh.*` whiteouts) + `AVML` `.lime` fixture. |
| **5. Local Experiments (`1–4 GB`)** | 1.0 | 2.0 | 3.0 | Defender-sequencing test, `422` serverless rejection test, `1–4 GB` eviction budget trials ($N=10$–$20$ local runs). |
| **6. Cloud Benchmark (`OQ-01.1`, Optional)** | 1.5 | 2.5 | 4.0 | Ephemeral EKS `OpenTofu` deploy (`c6i.4xlarge`), `16–32 GB` $N=20$ trials, S3 throughput & `upperdir` corruption measurement, tear-down. |
| **7. Documentation & Evidence Packaging** | 1.0 | 1.5 | 2.0 | Reproducibility scripts, architecture-to-code traceability, benchmark tables, limitation notes. |
| **8. Debugging & Contingency** | 1.5 | 3.0 | 5.0 | WSL2 CRIU socket/cgroup edge cases, `kind` nested `overlayfs` issues, Python 3.14 vs. 3.12 wheel fixes, RAM OOM tuning. |
| **Total (Local MVRD Only, excl. Phase 6)** | **10.0 days** | **17.5 days** | **27.0 days** | **~2–5.5 weeks** (aligns with `RSK-07` Priority 3). |
| **Total (Including Cloud `OQ-01.1` Phase 6)** | **11.5 days** | **20.0 days** | **31.0 days** | **~2.5–6 weeks**. |

---

## 6. Minimum Viable Research Demonstration (MVRD)

To produce a credible, falsifiable research artifact on the existing **15.71 GiB RAM** workstation with **$0 cloud spend**:

* **Research Question:** Can defender-triggered sequencing (`Falco` -> `Falco Talon` -> `NetworkPolicy` + deferred delete) combined with KEP-2008 `/checkpoint` and offline `checkpointctl`/`OverlayFS` whiteout reconstruction recover fileless (`memfd_create`) payloads and deleted `upperdir` artifacts before `kubelet` `SIGKILL` (`30 s` grace) on a local `kind` cluster?
* **Working System:**
  1. Single-node `kind` cluster (`v1.31+`, `criu` installed in node container) in WSL2 (`memory=10GB` cap in `.wslconfig`).
  2. `Falco` (`modern_ebpf`) + `Falco Talon` calling a lightweight Python (`FastAPI`) `Capture Controller`.
  3. Privileged `Acquisition DaemonSet` invoking `POST /checkpoint`, hashing `.tar` with `SHA-256`, and streaming to local `MinIO` (Object Lock enabled).
  4. Offline Docker Compose Triage Sandbox (`checkpointctl` + `OverlayFS` whiteout parser + `Volatility 3` in Python 3.12 container + headless `Velociraptor` VQL).
* **Test Scenario:** Deploy a synthetic target pod (`512 MB–2 GB` RSS) that allocates a `memfd_create` payload, writes a canary secret to heap, drops a binary into `/tmp`, and deletes it (`rm` creating a `.wh.` whiteout). Trigger `Falco` detection and compare **(a) Unsequenced Baseline** (`Falco Talon` immediate `kubectl delete pod`) vs. **(b) Sequenced Arch 01** (`NetworkPolicy` quarantine -> `POST /checkpoint` -> `MinIO` upload -> `kubectl delete pod`).
* **Measured Metrics:**
  1. End-to-end capture latency ($T_{\text{freeze}} + T_{\text{stream}}$) vs. `30 s` budget.
  2. Artifact Recovery Rate (% of `memfd`, heap canary, and `.wh.*` deleted files recovered).
  3. `SHA-256` `EvidenceManifest` integrity match rate (`MinIO` WORM vs. Triage Sandbox).
* **Baseline:** Unsequenced `Falco Talon` pod deletion (expected `0%` volatile memory/whiteout recovery post-`SIGKILL`).
* **Expected Evidence:** Signed `EvidenceManifest` JSON, `checkpointctl inspect` output showing `memfd` and `.wh.*` recovery, `Volatility 3` `linux.pslist` output with `isf_resolution_status: "cached_hit"`, and latency distribution boxplots across $N = 10$–$20$ local trials.
* **Explicit Limitations:** Does **not** validate `16–32 GB` `OQ-01.1` scaling, 10 Gbps AWS ENI-to-S3 contention, `EBS Direct APIs`, or `ASG Terminating:Wait` (all deferred to optional Phase 6 ephemeral EKS runs).

---

## 7. References (`Accessed 2026-12-07`)

1. Kubernetes Documentation — *Kubelet Checkpoint API (`ContainerCheckpoint` Beta in v1.30+)*: [https://kubernetes.io/docs/reference/node/kubelet-checkpoint-api/](https://kubernetes.io/docs/reference/node/kubelet-checkpoint-api/)
2. Kubernetes Blog / KEP-2008 — *Forensic Container Checkpointing*: [https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/](https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/)
3. `checkpoint-restore/checkpointctl` GitHub Repository: [https://github.com/checkpoint-restore/checkpointctl](https://github.com/checkpoint-restore/checkpointctl)
4. CRIU Official Documentation — *Kernel Configuration & `criu check`*: [https://criu.org/Installation](https://criu.org/Installation)
5. `containerd` 2.0 Release & CRI Sandbox Documentation: [https://github.com/containerd/containerd](https://github.com/containerd/containerd)
6. Falco Official Documentation — *`modern_ebpf` Driver & Resource Usage*: [https://falco.org/docs/concepts/event-sources/kernel/](https://falco.org/docs/concepts/event-sources/kernel/)
7. `falcosecurity/falco-talon` GitHub Repository: [https://github.com/falcosecurity/falco-talon](https://github.com/falcosecurity/falco-talon)
8. `volatilityfoundation/volatility3` GitHub & Docs (`requires-python >= 3.8.0`): [https://github.com/volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) | [https://volatility3.readthedocs.io/](https://volatility3.readthedocs.io/)
9. `volatilityfoundation/dwarf2json` GitHub Repository: [https://github.com/volatilityfoundation/dwarf2json](https://github.com/volatilityfoundation/dwarf2json)
10. `microsoft/avml` GitHub Repository: [https://github.com/microsoft/avml](https://github.com/microsoft/avml)
11. `Velocidex/velociraptor` GitHub & Official Docs: [https://github.com/Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | [https://docs.velociraptor.app/](https://docs.velociraptor.app/)
12. AWS Official Pricing Pages:
    * Amazon EKS Pricing: [https://aws.amazon.com/eks/pricing/](https://aws.amazon.com/eks/pricing/)
    * Amazon EC2 On-Demand Pricing (`c6i.4xlarge`, `r6i.2xlarge`): [https://aws.amazon.com/ec2/pricing/on-demand/](https://aws.amazon.com/ec2/pricing/on-demand/)
    * Amazon S3 Pricing: [https://aws.amazon.com/s3/pricing/](https://aws.amazon.com/s3/pricing/)
    * Amazon EBS & EBS Direct APIs Pricing: [https://aws.amazon.com/ebs/pricing/](https://aws.amazon.com/ebs/pricing/)
    * AWS KMS Pricing: [https://aws.amazon.com/kms/pricing/](https://aws.amazon.com/kms/pricing/)
