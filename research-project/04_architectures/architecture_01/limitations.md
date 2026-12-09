# Limitations, Category E Exclusions & Risk Mitigations (Sections N, O)

## Section N: Explicit Category E Exclusions & Architectural Boundaries

Per Stage 3 falsification ([`novelty_arch01.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch01.md), [`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md)), the following mechanisms are **excluded** from Architecture 01 because they violate cloud-provider or Kubernetes control-plane physics:

1. **Pausing `kubelet` `SIGKILL` via Kubernetes Finalizers (Excluded — Category E):**
   * *Why:* Kubernetes finalizers (`metadata.finalizers`) block only the removal of the `Pod` object from `etcd`. Once `terminationGracePeriodSeconds` (default `30 s`) expires, `kubelet` sends `SIGKILL` directly to container PID 1 regardless of any finalizer.
   * *Design Response:* Architecture 01 sequences **defender-initiated** `kubectl delete` behind capture via Falco Talon, and uses `TimeBudgetPolicy` for external `kubelet` evictions rather than attempting to freeze `SIGKILL`.
2. **Pausing Spot Reclaims or Fargate `stopTimeout` via ASG Lifecycle Hooks (Excluded — Category E):**
   * *Why:* AWS Auto Scaling `Terminating:Wait` hooks apply **only** to EC2 On-Demand/ASG scale-in events. They cannot delay EC2 Spot 2-minute reclaims, **0-second Spot Instance Hibernation**, Azure Spot **30-second** evictions, or AWS Fargate `stopTimeout` (`30 s` default / `120 s` max).
   * *Design Response:* `ASG Terminating:Wait` is wired strictly to On-Demand EC2 scale-in; Spot reclaims route to the bounded-budget (`<30 s`) `OQ-01.1` path.
3. **Serverless Container RAM / CRIU Capture on AWS Fargate or Restricted GKE Autopilot (`OQ-01.2`, Excluded — Category E):**
   * *Why:* Serverless container runtimes abstract away the underlying VM and block privileged `DaemonSet`s, `AVML`, and Kubelet `/checkpoint` APIs. Per NISTIR 8006, multi-tenancy bars tenants from hypervisor-level physical RAM pulls.
   * *Design Response:* `Capture Controller` rejects `runtime_class: "fargate" | "autopilot_serverless"` with `422 UNSUPPORTED_SERVERLESS_RUNTIME`.
4. **Live CRIU Restore (`criu restore`) of Compromised Containers (Excluded — Security Boundary):**
   * *Why:* Restoring untrusted CRIU images risks `seccomp` and capability bypasses. All analysis is strictly `offline_only: true` via `checkpointctl` and `OverlayFS` parsers.

---

## Section O: Known Technical Limitations & Risk Mitigations

| Limitation / Risk | Technical Root Cause | Impact | Mitigation in Architecture 01 |
| :--- | :--- | :--- | :--- |
| **Per-Container CRIU Scope (No Multi-Container Pod Atomicity)** | KEP-2008 `POST /checkpoint` checkpoints one container at a time. | Sidecar containers (e.g., Envoy proxy) are not frozen atomically with the app container. | Capture Controller loops over all pod containers in priority order (app container first, sidecars second) and records per-container timestamps. |
| **CRIU Failure on GPU/Device Drivers & TCP Desync** | Userspace CRIU cannot serialize proprietary GPU/device driver state, and remote C2 TCP peers do not pause. | Checkpoint may fail or drop external socket state on specialized GPU pods. | Apply `NetworkPolicy` quarantine before capture; fall back to `OverlayFS` `upperdir` + `AVML` (if node is quarantined) on CRIU error. |
| **`OQ-01.1` >16 GB Memory vs. 30 s Eviction Window (`RSK-01`)** | Full CRIU + `upperdir` tar + S3 upload on 16–32 GB containers may exceed `30 s` K8s/Azure Spot windows, or race `upperdir` unmount. | Truncated or missing full memory dumps under heavy churn. | **Experimental `OQ-01.1`:** `TimeBudgetPolicy` switches to prioritized partial capture (`[heap]`/`[anon]`/`memfd:` + `upperdir` diff) and tags `truncated=true` if cut short. |
| **`AVML` Node RAM Exfiltration Latency** | Full node RAM (`16–64+ GB`) cannot stream over standard VPC links in `<30 s` (and MDE Live Response caps at `3 GB`). | `AVML` is unusable during 30 s Spot evictions. | `allow_avml_node_dump` is enabled **only** for quarantined nodes or `ASG Terminating:Wait`-held On-Demand nodes, streaming directly to S3. |
| **Volatility 3 Physical RAM Blind Spots** | Volatility 3 parses `.lime`/`.raw` physical RAM only; swapped-out pages are absent, and core plugins lack native K8s pod IDs. | Incomplete memory view if host swap is enabled; manual cgroup correlation. | Disable swap on managed K8s worker nodes (standard K8s requirement) and include a custom Volatility 3 cgroup-to-pod mapping plugin. |
| **Single-Developer Prototyping Priority (`RSK-07`)** | Validating `OQ-01.1` at 16–32 GB scale requires multi-node EKS/Spot churn infrastructure. | Higher infra overhead than Arch 03 (`OQ-03.3`) or Arch 02. | Build and verify all supported paths locally on `kind`/`k3d` first; defer cloud EKS Spot benchmarking behind Arch 03 and Arch 02 (`TD-005`). |
