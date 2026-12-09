# Testing Strategy & `OQ-01.1` Experimental Protocol (Sections P, Q)

## Section P: Verification & Validation Strategy (Supported Components)

All **supported (Category A/B/C)** components are verified locally on a single-developer workstation (`kind` or `k3d` with `containerd` `2.x`, KEP-2008 `ContainerCheckpoint` enabled, local `MinIO`, and Docker Compose Triage Sandbox) before any cloud deployment:

1. **IaC & Drift Guard Tests:**
   * `tofu validate` and `tofu plan -detailed-exitcode` on Clean-Room Enclave modules.
   * Automated IAM policy simulation verifying the Node Acquisition Role **cannot** call `s3:GetObject`, `s3:DeleteObject`, or `kms:Decrypt`.
2. **Pre-Built `dwarf2json` ISF Cache Tests:**
   * Verify `dwarf2json` generates a valid `.json.xz` ISF for the `kind` node kernel banner and that `Volatility 3` resolves `linux.pslist` and custom cgroup-to-pod attribution against a synthetic `AVML` `.lime` dump with `isf_resolution_status: "cached_hit"`.
3. **Defender-Sequencing Integration Test (CUSTOS Pattern):**
   * Deploy a benign test pod running a synthetic `memfd_create` script.
   * Verify `Falco` -> `Falco Talon` applies the quarantine `NetworkPolicy`, defers pod deletion, completes `POST /checkpoint` + S3/MinIO upload with matching `SHA-256` `EvidenceManifest`, and **only then** deletes the pod.
4. **Offline Triage & Security Boundary Tests:**
   * Verify `TriageJobRequest` rejects `offline_only: false` and never invokes `criu restore`.
   * Verify `Capture Controller` rejects `runtime_class: "fargate"` with `422 UNSUPPORTED_SERVERLESS_RUNTIME`.
   * Verify `checkpointctl` + `OverlayFS` whiteout parser recovers planted `.wh.*` deletions and `upperdir` dropped binaries.

---

## Section Q: Experimental Benchmarking Protocol (`OQ-01.1`) & Falsification Criteria

The sole **Category D** research contribution in Architecture 01 is **bounded-budget (`<30 s`) adaptive CRIU + `OverlayFS` `upperdir` capture and streaming under active eviction** (`OQ-01.1`).

### Q.1 Controlled Benchmark Design
* **Environment:** AWS EKS Managed Node Group (Kubernetes `v1.30+`, `containerd` `2.x`, `OverlayFS`, `c6i.4xlarge` or `r6i.2xlarge` nodes with 10 Gbps+ ENI) or local high-memory testbed.
* **Workload Matrix:** Synthetic target containers allocated across **1 GB, 4 GB, 8 GB, 16 GB, and 32 GB** RSS footprints under:
  1. Active dirty-page churn (periodic `mmap`/heap writes).
  2. Active `OverlayFS` `upperdir` writes + whiteout deletions.
  3. Planted forensic artifacts: `memfd_create` fileless payload, in-memory decrypted canary string, and dropped binary in `upperdir`.
* **Trigger Conditions:**
  * Synthetic `kubectl delete pod` (`terminationGracePeriodSeconds: 30`).
  * Synthetic Spot-eviction countdown (`30 s` Azure-equivalent and `120 s` AWS-equivalent timers).
* **Trials:** Minimum $N = 20$ trials per memory tier comparing **(a)** Baseline Full KEP-2008 CRIU vs. **(b)** Bounded-Budget Adaptive Partial Capture (`OQ-01.1`).

### Q.2 Measured Metrics
1. **CRIU Freeze Duration ($T_{\text{freeze}}$):** Time from `POST /checkpoint` to container unfreeze/checkpoint tarball creation.
2. **Archive & Stream Time ($T_{\text{stream}}$):** Time to package `OverlayFS` `upperdir` + memory pages and complete S3 Multipart Upload.
3. **Total End-to-End Capture Latency ($T_{\text{total}} = T_{\text{freeze}} + T_{\text{stream}}$)** vs. `30 s` hard deadline.
4. **Payload Recovery Rate:** Percentage of planted fileless payloads (`memfd`), heap canary secrets, and `upperdir` artifacts recovered by `checkpointctl`/Volatility 3 before `SIGKILL`.
5. **`upperdir` Tarball Corruption Rate:** Percentage of trials where concurrent `kubelet` pod teardown truncates or corrupts the `OverlayFS` `upperdir` archive.

### Q.3 Explicit Falsification Criteria
Per [`novelty_arch01.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch01.md) and [`RSK-01`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md), the `OQ-01.1` hypothesis is **falsified** if any of the following occur:
* **Latency Failure:** Full CRIU + `upperdir` + S3 upload consistently exceeds **30 seconds** at **8–16 GB** under moderate I/O and network contention, *and* the adaptive partial fallback fails to complete within **30 seconds**.
* **Corruption Failure:** Concurrent `kubelet` pod teardown corrupts `OverlayFS` `upperdir` tarballs in **>5%** of eviction trials.
* **Completeness Failure:** Prioritized partial capture (`[heap]`/`[anon]`/`memfd:`) omits the memory regions holding planted fileless payloads or decrypted canary credentials in **>10%** of trials.
