# Section 7: Feasibility Scoring Matrix (All 5 Architectures)

> **Scoring Basis:** Evaluates all 5 architectures on a **1–10 scale** strictly against the observed single-developer workstation ([`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md): `15.71 GiB` RAM, `8 GB` RTX 5050 Laptop GPU, Windows 11 + WSL2, `$0` local budget) and the five Stage 5 feasibility audits. High industry relevance is **not** allowed to mask poor local feasibility or hardware bottlenecks.

---

## 7.1 Weighted Scoring Formula & Scale Conventions

$$\text{Weighted Score} = 0.25(\text{Feasibility}) + 0.25(\text{Research Value}) + 0.20(\text{Reproducibility}) + 0.20(\text{Industry Relevance}) + 0.10(\text{Affordability})$$

* **Positive-Direction Criteria (`1–10`, higher = better):** *Single-Developer Feasibility*, *Hardware Affordability*, *Software Maturity*, *Experiment Reproducibility*, *Research Value*, *Industry Relevance*, and *Demonstration Quality*.
* **Diagnostic Risk Criterion (`1–10`, higher = harder):** *Implementation Complexity* (`1` = trivial, `10` = extreme engineering complexity). Reported for transparency; not summed into the positive weighted score.

---

## 7.2 Summary Scoring Matrix

| Criterion | Weight | Arch 01 *(Ephemeral K8s)* | Arch 02 *(OCSF Lakehouse)* | Arch 03 *(Token Revocation)* | Arch 04 *(Custody Sidecar)* | Arch 05 *(AI Flight Recorder)* |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Single-developer feasibility** | **25%** | 5 | 8 | **8** | 7 | 6 |
| **2. Hardware affordability** | **10%** | 5 | 8 | **9** | 8 | 6 |
| **3. Software maturity** | *Diag.* | 7 | **8** | 7 | **8** | 6 |
| **4. Implementation complexity** *(10=hardest)* | *Diag.* | 8 | **6** | **6** | 7 | 8 |
| **5. Experiment reproducibility** | **20%** | 6 | **9** | **9** | 8 | 7 |
| **6. Research value** | **25%** | 7 | 8 | **9** | 8 | **9** |
| **7. Industry relevance** | **20%** | 9 | 9 | 9 | 8 | 9 |
| **8. Demonstration quality** | *Diag.* | 7 | 8 | **9** | 8 | 8 |
| **Overall Weighted Score** | **100%** | **6.50** | **8.40** | **8.75** | **7.75** | **7.55** |
| **Feasibility Rank** | — | **5th** | **2nd** | **1st** | **3rd** | **4th** |

### Exact Weighted Calculations
* **Arch 03:** $0.25(8) + 0.25(9) + 0.20(9) + 0.20(9) + 0.10(9) = 2.00 + 2.25 + 1.80 + 1.80 + 0.90 = \mathbf{8.75}$
* **Arch 02:** $0.25(8) + 0.25(8) + 0.20(9) + 0.20(9) + 0.10(8) = 2.00 + 2.00 + 1.80 + 1.80 + 0.80 = \mathbf{8.40}$
* **Arch 04:** $0.25(7) + 0.25(8) + 0.20(8) + 0.20(8) + 0.10(8) = 1.75 + 2.00 + 1.60 + 1.60 + 0.80 = \mathbf{7.75}$
* **Arch 05:** $0.25(6) + 0.25(9) + 0.20(7) + 0.20(9) + 0.10(6) = 1.50 + 2.25 + 1.40 + 1.80 + 0.60 = \mathbf{7.55}$
* **Arch 01:** $0.25(5) + 0.25(7) + 0.20(6) + 0.20(9) + 0.10(5) = 1.25 + 1.75 + 1.20 + 1.80 + 0.50 = \mathbf{6.50}$

---

## 7.3 Score-by-Score Justifications

### Architecture 01: Ephemeral Cloud & Container Triage (Weighted: `6.50 / 10` — Rank 5)
* **Single-developer feasibility (`5`):** Highest environment friction on Windows 11/WSL2: missing `kind`/`k3d`/`helm`/`tofu`/`go`, potential custom WSL2 kernel build (`CONFIG_CHECKPOINT_RESTORE`, `CONFIG_DEBUG_INFO_BTF`, matching DWARF `vmlinux` for `dwarf2json`), custom `criu`-injected `kindest/node`, and mandatory staggered RAM execution.
* **Hardware affordability (`5`):** Local `1–4 GB` MVRD is `$0`, but the flagship `16–32 GB` `OQ-01.1` churn benchmark is **physically impossible** on `15.71 GiB` RAM and requires ephemeral AWS EKS (`c6i.4xlarge`/`r6i.2xlarge`, `~$13–$18` ephemeral, `~$575+/mo` if left idle).
* **Software maturity (`7`):** `Falco`, `Falco Talon`, `Volatility 3`, `Velociraptor`, `MinIO`, and `checkpointctl` are mature; KEP-2008 `ContainerCheckpoint` is Beta (v1.30+) and `criu` inside Docker-in-Docker (`kind`) is fragile.
* **Implementation complexity (`8`):** Complex systems plumbing across eBPF/Talon sequencing, `DaemonSet` `process_vm_readv` + `upperdir` race capture, `.wh.*` whiteout reconstruction, and kernel ISF matching.
* **Experiment reproducibility (`6`):** Local `1–4 GB` functional tests are reproducible once kernel/CRIU are built, but `16–32 GB` `OQ-01.1` cannot be reproduced locally and WSL2 loopback flatters `T_stream` vs. 12.5 Gbps AWS ENI-to-S3.
* **Research value (`7`):** Strong defender-triggered sequencing and volatile/whiteout recovery contribution, weakened locally by inability to falsify `OQ-01.1` at `16–32 GB`.
* **Industry relevance (`9`):** High enterprise demand for Kubernetes runtime DFIR and ephemeral container capture—but high relevance does **not** offset its `5/10` local feasibility.
* **Demonstration quality (`7`):** Convincing `memfd_create` + `.wh.*` recovery on `1–2 GB` pods, but omits `16–32 GB` scale, `EBS Direct APIs`, and `ASG Terminating:Wait`.

### Architecture 02: Edge-Pruned OCSF Lakehouse & Causality Stitcher (Weighted: `8.40 / 10` — Rank 2)
* **Single-developer feasibility (`8`):** All three open questions (`OQ-02.1`, `OQ-02.2`, `OQ-02.3`) execute 100% locally at `$0` via staged 2-profile Docker Compose (`ingest-stitch` `~3.75 GB` vs. `workbench` `~4.85 GB`) and `uv` Python 3.12.
* **Hardware affordability (`8`):** `$0` cloud spend and no GPU required; docked 2 points only because `Timesketch + OpenSearch` (8 GB min / 16 GB rec) forces staged Compose profiles and `vm.max_map_count=262144` tuning on `15.71 GiB` RAM.
* **Software maturity (`8`):** `Tenzir` (v6.9.0+), `Apache Iceberg`/`PyIceberg`, `DuckDB`, `OPA`, `MinIO`, and `Timesketch`/`OpenSearch` are mature open-source tools.
* **Implementation complexity (`6`):** Moderate-high effort across TQL `ocsf_cast` mappings, sliding-window entropy pruning with `F_core` protection, `NetworkX` Pass 1/Pass 2 stitcher, and 2-profile orchestration.
* **Experiment reproducibility (`9`):** 100% deterministic local synthetic corpus (100k–1M events, `100%/50%/25%/0%` anchor ablation), deterministic `opa test` gates, and reproducible DuckDB metric tables.
* **Research value (`8`):** Strong empirical contributions on entropy-guided pruning vs. `RADAR` (14.4% drop rate), `0.0%` causal-pivot loss, `raw_sha256` cold rehydration, and hybrid causality stitching.
* **Industry relevance (`9`):** Directly addresses cloud/SaaS SIEM cost explosion (`~$296/mo` vs. `$8,880–$12,900/mo` Sentinel at 100 GB/day) and OCSF schema drift.
* **Demonstration quality (`8`):** Clear Pareto frontier, `opa eval` drift logs, verified cold rehydration, and Timesketch Sketch (`<= 25` timelines).

### Architecture 03: Federated Token-Lineage & Cascading Revocation (Weighted: `8.75 / 10` — Rank 1)
* **Single-developer feasibility (`8`):** Most self-contained local stack (`~3.5–4.5 GiB` RAM, single Compose profile, `$0` cloud, no GPU, no WSL2 kernel rebuilds, `12–15 d` MVRD). Requires multi-stage Maven build for ~150 LOC Keycloak Event SPI and DPoP + RFC 8693 `azp` choreography.
* **Hardware affordability (`9`):** Lowest RAM (`~3.5–4.5 GiB`) and disk (`6–8 GB`) footprint of all 5 architectures; runs 100% locally at `$0` with zero cloud GPU or EKS dependency.
* **Software maturity (`7`):** `Keycloak 26.2+`, `PostgreSQL 16`, `FastAPI`, `DuckDB`, and SSF/CAEP 1.0 are mature, but `draft-nandakumar-oauth-delegation-revocation-01` and `draft-liu-oauth-chain-delegation` are early IETF drafts requiring custom Broker code.
* **Implementation complexity (`6`):** Moderate-high protocol engineering (DPoP `cnf.jkt` + `azp`, Java Event SPI, BFS subtree pruner, SSE `/snapshot` resync, 3-plane instrumentation), with clean modular boundaries.
* **Experiment reproducibility (`9`):** 100% deterministic local Compose stack, zero NTP clock skew (`time.monotonic_ns()`), scripted `kcadm.sh` provisioning, synthetic `50–250 ms` SSE jitter, and 100 concurrent race trials.
* **Research value (`9`):** High-impact contribution to multi-agent OAuth delegation revocation, cleanly separating Notification vs. Token Invalidation vs. Resource Access Enforcement (`OQ-03.3`).
* **Industry relevance (`9`):** Directly addresses MCP and multi-agent identity governance—one of the highest-urgency enterprise AI security gaps.
* **Demonstration quality (`9`):** Unambiguous time-series proof (`Agent C` dropping `200 -> 401` in `<1 s`, `0` post-sync MCP calls, `0.0%` sibling `Agent D` disruption, `<2 ms` vs. `>10–25 ms` RFC 7662 p99).

### Architecture 04: Sovereign Evidence Custody & Dual-Track Sidecar (Weighted: `7.75 / 10` — Rank 3)
* **Single-developer feasibility (`7`):** Feasible locally at `$0` in ~20 days *because* the audit replaces `Rekor v2` + `omniwitness` with `immudb`, `SoftHSM2` with local Tink, `en_core_web_lg` with `en_core_web_sm`, and isolates 6-container `DFIR-IRIS` into a second Compose profile.
* **Hardware affordability (`8`):** `$0` local, no GPU, `20+ GB` disk; docked 2 points because simultaneous execution (`5.5–8.5+ GB` WSL2) falsifies Stage 4's `<4 GB` claim and requires staged Compose profiles.
* **Software maturity (`8`):** `OPA`, `Presidio`/`spaCy`, `immudb`, `MinIO`, `pyhanko`/`asn1crypto`, and `DFIR-IRIS` are mature open-source components.
* **Implementation complexity (`7`):** Broad integration surface across 8 phases (Rego masking, NFKC/RFC 5952 canonicalization, DKIM/JWT proofs, `AES-256-GCM` crypto-shredding, `immudb`, ASN.1 `/DSS` LTV rotations, `DFIR-IRIS` `/api/v2`).
* **Experiment reproducibility (`8`):** Reproducible local OTRF + synthetic fixtures, compressed 60s-TTL TSA rotations with OCSP shutdown, and verifiable `InvalidTag` / `VerifiableGet` checks.
* **Research value (`8`):** Strong technical synthesis of cross-log entity resolution, LTV `/DSS` survival, and crypto-shredding vs. Merkle consistency, bounded by unresolved legal/DPA questions (`OQ-04.1`, Category E).
* **Industry relevance (`8`):** High relevance for EU/cross-border DFIR, GDPR Art. 17 accountability, and counsel-directed privilege separation.
* **Demonstration quality (`8`):** Clear F1 uplift over uncanonicalized Presidio, `VALID` vs. `INDETERMINATE` LTV survival, and `DFIR-IRIS` Track A/B RBAC isolation.

### Architecture 05: AI Execution Flight Recorder (Weighted: `7.55 / 10` — Rank 4)
* **Single-developer feasibility (`6`):** Locally feasible *only* with major downsizing (`Ollama`/`llama.cpp` 3B–8B `Q4_K_M`, local NVMe escrow, `Jaeger`/JSONL instead of `Langfuse`), plus `sm_120` Blackwell CUDA/WSL2 friction and custom `CAR`/`RAGOrigin` replay glue (24 days realistic).
* **Hardware affordability (`6`):** Uses existing 8 GB RTX 5050 locally (`$0`), but 8 GB VRAM is a hard ceiling (no 14B FP16 or 70B models; `OQ-05.3` uses synthetic sparse shards), and final `vLLM` (`VLLM_BATCH_INVARIANT=1`) verification requires renting a 24 GB cloud GPU (`~$7–$20`).
* **Software maturity (`6`):** `Qdrant`, `OTel`, and `safetensors` are mature, but `VLLM_BATCH_INVARIANT=1` targets datacenter GPUs, `LLM-42` runs on SGLang (not vLLM), `sm_120` needs `cu128` builds, and `CAR`/`RAGOrigin` lack drop-in `LangGraph`+`MCP` libraries.
* **Implementation complexity (`8`):** High complexity across OTel `SpanProcessor`, JCS + `AES-256-GCM` escrow, Qdrant `Snapshots API`, `model-signing`/`fickling`, `MCP` hooks, determinism controls, and counterfactual `do_context` replay.
* **Experiment reproducibility (`7`):** Single-slot `llama.cpp`/`Ollama` + `Qdrant` snapshots are reproducible locally, though GPU reduction determinism across drivers/hardware and prompt sensitivity add variance.
* **Research value (`9`):** Exceptional research novelty in counterfactual `do_context` attribution of deleted RAG poisoning chunks (`>=95%` top-1) at `<15 ms` inline overhead.
* **Industry relevance (`9`):** Extremely high relevance for agentic AI / RAG security (*PoisonedRAG*, *EchoLeak*)—yet high relevance cannot override its `6/10` feasibility and `6/10` affordability.
* **Demonstration quality (`8`):** Compelling post-deletion RAG attribution demo, constrained locally to 3B–8B quantized models and 10k–25k chunks.
