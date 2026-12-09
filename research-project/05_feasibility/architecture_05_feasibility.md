# Stage 5 Single-Developer Feasibility Audit: Architecture 05 (AI Execution Flight Recorder)

**Audit Target:** [`research-project/04_architectures/architecture_05/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/README.md)  
**Environment Baseline:** [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md)  
**Date:** 2026-12-07  
**Verdict:** **Conditionally Feasible with Mandatory Local Stack Downsizing** — The Stage 4 design's core forensic primitives (OTel `ForensicEscrowSpanProcessor`, AES-256-GCM escrow, Qdrant `RetrievalManifest` + Snapshots, `safetensors`/`model-signing`/`fickling`, and `CAR`/`RAGOrigin` counterfactual attribution) are feasible for a single developer, **but** the Stage 4 topology ([`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/component_design.md#L92-L105)) over-specifies local hardware (`12–20 GB VRAM`, `32 GB RAM`, `vLLM`, `Langfuse`, `MinIO`) relative to the actual workstation (**15.71 GiB total RAM / 3.07 GiB free at inspection, 8,151 MiB / ~8 GB RTX 5050 Laptop VRAM, Windows 11 + stopped WSL2 Docker Desktop, Python 3.14.3**).

---

## 1. Hardware & Environment Reality Check

| Dimension | Stage 4 Assumption (`component_design.md` / `testing_strategy.md`) | Actual Observed Environment (`developer_environment_inventory.md`) | Feasibility Gap & Impact |
| :--- | :--- | :--- | :--- |
| **System RAM** | 32 GB RAM workstation/VM | **15.71 GiB total** (**3.07 GiB free** at inspection; ~12.64 GiB used by host OS/IDE) | **Critical Bottleneck.** Running Docker Desktop WSL2 VM + `Langfuse` (2–4 GB) + `Qdrant` (1–2 GB) + `MinIO` (<1 GB) + `vLLM` host process simultaneously will trigger severe paging/OOM. |
| **GPU / VRAM** | 1× A10G / L4 / RTX 4090 (**12–20 GB VRAM** for 7B–14B FP16/quantized) | **NVIDIA RTX 5050 Laptop GPU** (**8,151 MiB / ~8 GB VRAM**, 7,910 MiB free, driver 610.74; Blackwell `sm_120`) | **Hard Ceiling.** 14B FP16/BF16 and 70B models cannot fit. Only **3B–4B BF16/FP16** or **7B–8B 4-bit quantized** models fit within 8 GB VRAM with bounded KV cache. |
| **OS & WSL2** | Linux / Docker Compose | **Windows 11 Home** (`26200`), WSL `2.6.3.0` (`docker-desktop` stopped, **no Ubuntu distro**), PowerShell `Restricted` | `vLLM` does not run natively on Windows; requires provisioning an Ubuntu WSL2 distro or Docker Desktop WSL2 GPU passthrough. |
| **Python Runtime** | Python 3.12 (`testing_strategy.md`) | **Python 3.14.3** + **`uv 0.10.11`** | ML/CUDA wheels (`torch`, `vllm`) lag Python 3.14; must use `uv python install 3.12` for ML/inference envs while pure-Python/Rust-wheel tooling works on 3.14. |
| **Disk Space** | Unspecified | **277.48 GB free** on `C:` (951.65 GB total) | **Adequate** for 3B–8B quantized weights (2–6 GB each), Qdrant test corpora, and Docker images, provided 70B real weights (~140 GB FP16) are not downloaded locally. |

---

## 2. Component-by-Component Technical Feasibility Assessment

### 2.1 `vLLM` on Windows/WSL2 with 8 GB VRAM, `VLLM_BATCH_INVARIANT=1`, `LLM-42`, and RTX 5050 (Blackwell)
* **Windows/WSL2 Support:** `vLLM` has **no native Windows support**; it requires Linux via WSL2 (Ubuntu) or a Linux Docker container with NVIDIA Container Toolkit GPU passthrough ([vLLM Installation Docs](https://docs.vllm.ai/en/latest/getting_started/installation/gpu.html), Accessed 2026-12-07). Because the workstation currently has only `docker-desktop` (stopped) and no Ubuntu WSL2 distro, the developer must enable Docker Desktop or install Ubuntu in WSL2 (`wsl --install -d Ubuntu`).
* **RTX 5050 Blackwell (`sm_120`) Compatibility:** The RTX 5050 Laptop GPU uses NVIDIA's Blackwell architecture (Compute Capability 12.0 / `sm_120`). Standard older PyTorch/vLLM pip wheels fail with `no kernel image is available for execution on the device` unless paired with CUDA 12.8+ PyTorch builds (`cu128`) or compiled with `TORCH_CUDA_ARCH_LIST="12.0"` ([vLLM GitHub Issues](https://github.com/vllm-project/vllm/issues), Accessed 2026-12-07). Compiling `vLLM` from source on a 15.71 GiB RAM laptop risks OOM during `nvcc` parallel builds unless `MAX_JOBS` is capped (e.g., `MAX_JOBS=2`).
* **`VLLM_BATCH_INVARIANT=1` & `LLM-42` Reality:**
  * `VLLM_BATCH_INVARIANT=1` forces fixed-reduction kernels for RMSNorm, GEMM, and attention to eliminate batch-size floating-point drift ([vLLM Batch Invariance Docs](https://docs.vllm.ai/en/latest/features/batch_invariance.html), Accessed 2026-12-07). However, it imposes a **notable throughput penalty** and primarily targets datacenter/compute-capability 8.0+ GPUs (A100/H100), with some hybrid architectures unsupported.
  * **`LLM-42`** ([`microsoft/llm-42`](https://github.com/microsoft/llm-42), [`arXiv:2601.17768`](https://arxiv.org/abs/2601.17768), Accessed 2026-12-07) implements decode–verify–rollback determinism **on top of SGLang, not vLLM**. Supporting both `vLLM` and `LLM-42` doubles serving-stack maintenance for a solo developer; `LLM-42` should be treated as an optional cloud/future backend rather than a local requirement.
* **8 GB VRAM Ceiling:** Running `vLLM` on 8 GB VRAM leaves ~1.5–2.5 GB for KV cache after loading a 3B BF16 (~6 GB) or 7B/8B 4-bit AWQ/GPTQ (~4.5–5.5 GB) model, requiring strict `--max-model-len 2048`–`4096` and `--gpu-memory-utilization 0.85`–`0.90`.

### 2.2 Open-Weight Model Requirements (3B–8B Quantized vs. 70B)
* **Local Viable Tier (3B–8B):** `Llama-3.2-3B-Instruct` (BF16 ~6 GB) or `Qwen2.5-7B-Instruct` / `Llama-3.1-8B-Instruct` in 4-bit quantization (`Q4_K_M` / `AWQ`, ~4.5–5.2 GB VRAM) fit comfortably in 8,151 MiB VRAM for single-stream agentic tool-calling and `CAR`/`RAGOrigin` replay.
* **70B Models (`OQ-05.3`):** A 70B model requires ~140 GB (FP16) or ~40 GB (4-bit) VRAM—completely impossible on 8 GB VRAM / 15.71 GiB RAM. As [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_05/testing_strategy.md#L21-L23) correctly notes, `OQ-05.3` admission hashing on 8 GB hardware **must** use synthetic sparse/zeroed multi-shard `safetensors` files matching 70B byte layouts (testing I/O and SHA-256 throughput, not GPU weight loading).

### 2.3 CPU-Only & Consumer-GPU Alternatives (`llama.cpp` / `Ollama`)
* **Viability:** **High (Recommended for Local Development).** Both [`llama.cpp`](https://github.com/ggml-org/llama.cpp) and [`Ollama`](https://ollama.com/) (Accessed 2026-12-07) run **natively on Windows 11** with CUDA acceleration on RTX 5050 and zero WSL2/Docker overhead, leaving more of the 15.71 GiB RAM available.
* **Determinism Controls:** Setting `temperature=0` + `seed=42` alone does not prevent GPU reduction drift under concurrent batching. However, forcing single-slot execution (`llama-server -np 1 --seed 42` or `OLLAMA_NUM_PARALLEL=1`) eliminates inter-request batch mixing, and `llama.cpp` includes opt-in deterministic CUDA kernels (fixed-order reductions). Full GPU offload (`-ngl 99`) is mandatory—spilling layers to system RAM introduces CPU/GPU mixed-precision drift.
* **CPU-Only Fallback:** The 16-core/24-thread i7-13700HX can run 3B–7B `Q4_K_M` models on CPU RAM if VRAM is exhausted, at ~5–15 tokens/s—usable for small unit tests, too slow for $O(N \cdot k)$ counterfactual replay sweeps.

### 2.4 `Qdrant` Vector Database
* **Feasibility:** **High.** [`Qdrant`](https://qdrant.tech/documentation/concepts/snapshots/) (Accessed 2026-12-07) is a lightweight Rust binary/container. For 10k–100k chunks (384–1024 dims), RAM usage is **~150 MB–1.2 GB** (even lower with `int8` scalar quantization).
* **Snapshots API:** `POST /collections/{collection_name}/snapshots` creates point-in-time `.snapshot` archives at `/qdrant/snapshots` (with optional direct S3/MinIO streaming). In Docker Desktop on a 15.71 GiB host, `mem_limit: 2G` and explicit volume mounts for `/qdrant/storage` and `/qdrant/snapshots` are mandatory to prevent OverlayFS bloat and OOM kills during snapshot recovery.

### 2.5 `OpenTelemetry` Instrumentation & Telemetry Backend
* **Python 3.14 Compatibility:** `opentelemetry-api` and `opentelemetry-sdk` are pure Python (`py3-none-any`) and install cleanly on Python 3.14.3 and 3.12 ([OpenTelemetry Python Docs](https://opentelemetry.io/docs/languages/python/), Accessed 2026-12-07).
* **Backend Downsizing:** Stage 4 proposes `Langfuse` OSS (2–4 GB RAM across Postgres, ClickHouse, Redis, and web/worker containers). On a 15.71 GiB RAM machine with 3.07 GiB free, **Langfuse OSS is too heavy for concurrent local runs**. Replace it locally with **Jaeger `all-in-one`** (~150–300 MB RAM) or a local **OTLP-to-JSONL file exporter** during development, reserving `Langfuse` for cloud VMs.

### 2.6 `Safetensors`, `OpenSSF Model Signing`, `Fickling`, & `AES-256-GCM` Escrow
* **`safetensors`:** Official Python 3.14 binary wheels (`cp314` / `abi3`) are available on PyPI ([`safetensors` PyPI](https://pypi.org/project/safetensors/), Accessed 2026-12-07). Zero-copy `mmap` header parsing uses negligible RAM.
* **`OpenSSF Model Signing` (`model-signing`):** Available on PyPI ([`sigstore/model-signing`](https://github.com/sigstore/model-signing), Accessed 2026-12-07). Keyless Sigstore signing requires internet/OIDC access; for offline/air-gapped solo testing, use local ECDSA/Ed25519 keypairs (`model_signing sign key`). Verify Python 3.14 dependency resolution via `uv`, or run inside the Python 3.12 `uv` environment.
* **`cryptography` (`AES-256-GCM`):** Pre-compiled Python 3.14 wheels are available ([`cryptography` PyPI](https://pypi.org/project/cryptography/), Accessed 2026-12-07). AES-256-GCM encryption + SHA-256 hashing of 1–10 KB JSON payloads takes **<0.5 ms** in Python, easily meeting the `<15 ms` p99 inline budget (`OQ-05.4`) when writing to local NVMe (`C:`) or local MinIO. (To save ~500 MB–1 GB RAM locally, use an append-only local filesystem escrow directory with OS-level read-only/ACL flags instead of a persistent MinIO container.)
* **`fickling`:** Trail of Bits' Python-based pickle analyzer ([`trailofbits/fickling`](https://github.com/trailofbits/fickling), Accessed 2026-12-07) has minimal CPU/RAM overhead. Running it in an isolated `--network=none` Docker container is feasible on Docker Desktop once started.

### 2.7 Synthetic Agent/RAG Workloads (`LangGraph`, `MCP`, `CAR`, `RAGOrigin`)
* **Glue Code Effort:** Neither [`CAR`](https://arxiv.org/abs/2606.08275) (*Causal Agent Replay*) nor [`RAGOrigin`](https://github.com/zhangbl6618/RAG-Responsibility-Attribution) (Accessed 2026-12-07) is a drop-in `pip install` library tailored to `LangGraph` + `MCP` + `Qdrant`. The solo developer must write custom Python replay drivers implementing `do_context` chunk ablation ($do(D_i \notin C)$) and log-probability/action-shift scoring.
* **Replay Cost:** For $k=5$ retrieved chunks per incident across 20 synthetic incidents, $O(k)$ ablation requires ~100–120 inference calls. At ~1–3 s/call on an RTX 5050 (3B–8B quantized), a full evaluation sweep takes **~5–10 minutes**—completely feasible locally.

---

## 3. Investigation of `OQ-05.1` (Billion-Vector HNSW vs. Local MVE)

**Question:** *Can the core provenance experiment run on the developer's 8 GB VRAM / 15.71 GiB RAM hardware without billion-vector datasets?*

**Finding:** **Yes.** Stage 3/4 already correctly deferred billion-vector HNSW provenance (`OQ-05.1`) as Category D, and the core forensic contribution—**proving causal attribution of poisoned RAG chunks (`>=95%` top-1 accuracy) despite post-incident live-DB deletion/mutation, within `<15 ms` p99 inline escrow overhead**—does **not** depend on billion-vector scale.

| Boundary | Minimum Viable Experiment (Local 8 GB VRAM / 15.71 GiB RAM) | Expensive Future Research (Deferred `OQ-05.1` / `OQ-05.3` Full-Scale) |
| :--- | :--- | :--- |
| **Corpus Scale** | **10,000–50,000 chunks** in single-node Qdrant (~200–600 MB RAM) | **100M–1B+ vectors** across sharded multi-node Qdrant clusters (TB-scale RAM/NVMe) |
| **Provenance Mechanism** | Per-query `RetrievalManifest` (top-$k$ IDs + SHA-256 + `source_uri`) + on-demand `Snapshots API` | Continuous HNSW graph-edge delta-manifesting & incremental distributed snapshots |
| **Model Scale** | **3B BF16 or 7B–8B `Q4_K_M`** (`Ollama`/`llama.cpp` native, or `vLLM` in WSL2/cloud) | **70B+ FP16** multi-GPU serving + real multi-shard `model-signing` cold-start (`OQ-05.3`) |
| **Determinism Backend** | `llama.cpp` (`-np 1 --seed 42`) / `Ollama` (`OLLAMA_NUM_PARALLEL=1`) locally; `vLLM` (`VLLM_BATCH_INVARIANT=1`) on cloud GPU for final validation | Production multi-tenant `LLM-42` (SGLang) decode-verify-rollback clusters |

---

## 4. Realistic Resource & Cost Model

### 4.1 Hardware Tiers (Minimum vs. Recommended)
* **Minimum (Current Developer Machine — Viable with Downsized Stack):**
  * **CPU:** i7-13700HX (16C/24T) — sufficient.
  * **RAM:** 15.71 GiB total — **must close heavy browser/IDE tabs** to free ≥6–8 GiB before starting Docker/Qdrant + inference.
  * **GPU:** RTX 5050 Laptop (8,151 MiB VRAM) — sufficient for 3B BF16 or 7B–8B `Q4_K_M` single-stream inference.
  * **Disk:** 277.48 GB free — allocate ~30–50 GB for models, Qdrant snapshots, and Docker images.
* **Recommended (Zero-Friction Local or Hybrid Cloud):**
  * **Local:** 32 GB RAM + 16–24 GB VRAM (e.g., RTX 4090 / 5080) to run `vLLM` + `Langfuse` + `MinIO` + `Qdrant` concurrently.
  * **Hybrid (Recommended for This Project):** Develop & iterate **free locally** on Windows (`Ollama`/`llama.cpp` + local `Qdrant` + local FS escrow + `Jaeger`/JSONL), and rent a **24 GB VRAM cloud GPU** only for final `vLLM` (`VLLM_BATCH_INVARIANT=1`) determinism & 14B/quantized-70B verification runs.

### 4.2 Cloud GPU Pricing (For Final `vLLM` / `VLLM_BATCH_INVARIANT=1` Verification)
| Provider & Instance | GPU & VRAM | On-Demand Rate | Est. 20-Hr Verification Cost | Official Pricing URL |
| :--- | :--- | :--- | :--- | :--- |
| **AWS EC2 `g6.xlarge`** | 1× NVIDIA L4 (24 GB) | **~$0.805 / hr** | **~$16.10** | [AWS EC2 On-Demand Pricing](https://aws.amazon.com/ec2/pricing/on-demand/) (Accessed 2026-12-07) |
| **AWS EC2 `g5.xlarge`** | 1× NVIDIA A10G (24 GB) | **~$1.006 / hr** | **~$20.12** | [AWS EC2 On-Demand Pricing](https://aws.amazon.com/ec2/pricing/on-demand/) (Accessed 2026-12-07) |
| **RunPod (RTX 4090)** | 1× RTX 4090 (24 GB) | **~$0.34/hr** (Community) / **~$0.74–$0.89/hr** (Secure) | **~$6.80 – $17.80** | [RunPod Pricing](https://www.runpod.io/pricing) (Accessed 2026-12-07) |
| **RunPod (NVIDIA L4)** | 1× NVIDIA L4 (24 GB) | **~$0.44 – $0.49 / hr** | **~$8.80 – $9.80** | [RunPod Pricing](https://www.runpod.io/pricing) (Accessed 2026-12-07) |
| **GCP Cloud Run (L4)** | 1× NVIDIA L4 (24 GB) | **~$0.67 / hr** (GPU component, non-zonal) | **~$13.40** (+ vCPU/RAM) | [Google Cloud Run Pricing](https://cloud.google.com/run/pricing) (Accessed 2026-12-07) |

### 4.3 Free Local Alternatives & Maintenance Burden
* **Free Local Stack ($0 cloud cost):** Native Windows `Ollama` (`OLLAMA_NUM_PARALLEL=1`) or `llama.cpp` (`-np 1`), `Qdrant` Docker container (capped at 2 GB RAM), local NVMe append-only escrow directory (replacing `MinIO`), and OTLP JSONL/Jaeger (replacing `Langfuse`).
* **Setup & Maintenance Burden:** **Medium–High.** Main friction points are (1) enabling Docker Desktop / installing Ubuntu WSL2, (2) managing a Python 3.12 `uv` venv alongside host Python 3.14.3, (3) avoiding PowerShell `Restricted` `.ps1` shim blocks, and (4) writing custom `CAR`/`RAGOrigin` replay glue.

---

## 5. Working-Day Timeline (8 Phases)

*Assumes 1 solo developer working 6–7 focused hours/day. Stage 4's 2–3 week estimate for Arch 05 is **optimistic**; realistic delivery is **22–28 working days (~4.5–5.5 weeks)**.*

| Phase | Scope | Optimistic (Days) | Realistic (Days) | Conservative (Days) | Key Risk / Blocker |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **1. Environment & Stack Setup** | Start Docker Desktop, install Ubuntu WSL2, `uv python install 3.12`, Qdrant, `Ollama`/`llama.cpp` CUDA | 1 | 2 | 4 | Blackwell `sm_120` CUDA wheel / WSL2 RAM tuning |
| **2. Model Admission & Verification** | `model-signing` local keypair + `safetensors` mmap + `fickling` isolated container + `OQ-05.3` synthetic shard bench | 2 | 3 | 4 | `nullifAI`-style archive test cases & Python 3.14/3.12 deps |
| **3. Inference & Determinism Harness** | Single-slot `llama.cpp`/`Ollama` determinism baseline locally; `vLLM` (`VLLM_BATCH_INVARIANT=1`) on cloud L4/4090 | 2 | 3 | 5 | `VLLM_BATCH_INVARIANT=1` kernel support & `sm_120` |
| **4. OTel `SpanProcessor` & Escrow** | `ForensicEscrowSpanProcessor`, RFC 8785 JCS, `AES-256-GCM`, hash-chained local/MinIO store, `<15 ms` p99 bench | 2 | 3 | 4 | Ensuring async/non-blocking I/O & circuit breaker tests |
| **5. MCP Middleware & Agent Runtime** | `LangGraph` + `mcp` pre/post hooks, capability allowlist, `forensic.model.manifest_digest` binding | 2 | 3 | 5 | MCP SDK version churn & OTel context propagation |
| **6. Qdrant Provenance & Snapshots** | Ingestion attestor (`content_sha256`), `RetrievalManifest`, `Snapshots API` freeze on alert | 2 | 3 | 4 | Docker volume/RAM limits during snapshot recovery |
| **7. Counterfactual Replay (`CAR`/`RAGOrigin`)** | Backward slicing + `do_context` chunk ablation + *PoisonedRAG* / *EchoLeak* synthetic suite (20–50 incidents) | 3 | 5 | 8 | Custom `CAR`/`RAGOrigin` glue & prompt-sensitivity tuning |
| **8. Hardening, Schemas & Docs** | Draft 2020-12 JSON Schema validation, tamper/degraded-mode tests, reproducibility package | 2 | 2 | 3 | Final cloud `vLLM` verification run |
| **Total** | **All 8 Phases** | **16 days** | **24 days** | **37 days** | |

---

## 6. Minimum Viable Research Demonstration (MVRD)

* **Research Question (`OQ-05.4` Scoped):** *Can an inline OTel `ForensicEscrowSpanProcessor` (`<15 ms` p99 overhead) paired with query-time Qdrant `RetrievalManifest` + `Snapshots API` freezing and counterfactual `do_context` ablation achieve $\ge 95\%$ top-1 root-cause chunk attribution after post-incident deletion of poisoned RAG documents?*
* **Working System:** Python 3.12 (`uv`) `LangGraph` + `MCP` agent backed by `Qdrant` (10k–25k chunks, `mem_limit: 2G`), `Ollama`/`llama.cpp` (`-np 1 --seed 42`, 7B `Q4_K_M` on RTX 5050) for local runs + `vLLM` (`VLLM_BATCH_INVARIANT=1`) on a $7–$16 RunPod/AWS L4 run for final validation, writing `AES-256-GCM` blobs to local NVMe escrow.
* **Test Scenario:** Inject 20–30 synthetic *PoisonedRAG* + *EchoLeak*-style indirect prompt injection chunks into Qdrant triggering an unauthorized `execute_tool` MCP call; immediately **delete/overwrite** the poisoned chunks in live Qdrant post-incident, then run the offline `CAR`/`RAGOrigin` replay driver.
* **Metrics & Baseline:**
  * *Metrics:* Top-1 root-cause chunk attribution accuracy ($\ge 95\%$), inline escrow + MCP proxy p99 latency overhead ($< 15\text{ ms}$), baseline $do(\emptyset)$ token-level replay match rate ($100\%$).
  * *Baseline:* Standard OTel `gen_ai.*` spans without payload escrow + live Qdrant re-query after attacker cleanup (expected 0% recovery of deleted poisoned chunks).
* **Expected Evidence:** JSONL hash-chain escrow logs, `RetrievalManifest` + `.snapshot` archive proving pre-deletion chunk state, counterfactual ablation scores isolating the poisoned chunk, and p99 latency histograms.
* **Explicit Limitations:** (1) Closed-weight SaaS LLM replay excluded (Category E, `OQ-05.2`); (2) Billion-vector HNSW provenance deferred (`OQ-05.1`); (3) 70B+ admission hashing (`OQ-05.3`) benchmarked with synthetic sparse shards rather than loaded into 8 GB VRAM; (4) Cryptographic tamper-evidence only, not automatic legal admissibility (`TD-003`).
