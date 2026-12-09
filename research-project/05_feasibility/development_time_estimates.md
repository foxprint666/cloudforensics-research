# Section 5: Development Time Estimates (Working-Day Timeline)

> **Scope & Grounding:** Synthesizes the working-day estimates from [`architecture_01_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_01_feasibility.md) through [`architecture_05_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_05_feasibility.md), normalized into the 8 standardized Stage 5 engineering activity categories.

---

## 5.1 Explicit Estimation Assumptions

1. **Single-Developer Capacity:** 1 focused full-time equivalent (FTE) developer working **6–7 productive engineering hours per working day** (5 working days/week).
2. **Starting Baseline:** Begins from the exact workstation state in [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md) (Windows 11 Home, Docker Desktop stopped, PowerShell `Restricted`, Python `3.14.3` with `uv 0.10.11`, missing `kind`/`helm`/`tofu`/`opa`/`go`/`jdk`).
3. **Containerized Standardization:** All Python services pin **Python 3.12** via `uv` or `python:3.12-slim` Docker images (`TDR-10`), and missing host compilers (`go`, `jdk`/`mvn`, `opa`) run inside Docker rather than bare-metal Windows installs.
4. **Sequential Execution:** Because one developer cannot parallelize multi-component builds across a team, phases are summed sequentially.
5. **MVRD vs. Full Prototype:** Full prototype totals below match the 5 feasibility audits; where an audit defines a faster **Minimum Viable Research Demonstration (MVRD)** subset (e.g., Arch 03 MVRD at `~12–15 d`, Arch 01 Local MVRD excluding Cloud Phase 6), both are explicitly noted.

---

## 5.2 Cross-Architecture Working-Day Summary

| Architecture | Optimistic (Days) | Realistic (Days) | Conservative (Days) | Realistic Weeks (`5 d/wk`) | MVRD Subset Realistic (Days) | Primary Schedule Risk Driver |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Arch 01: Ephemeral Cloud & Container Triage** *(Local MVRD)* | 10.0 d | **17.5 d** | 27.0 d | ~3.5 wks | **17.5 d** *(excl. Cloud Phase 6)* | WSL2 kernel `CONFIG_CHECKPOINT_RESTORE`/`BTF` rebuild & `kind` CRIU nesting |
| **Arch 01** *(Incl. Optional Cloud `OQ-01.1`)* | 11.5 d | **20.0 d** | 31.0 d | ~4.0 wks | — | Ephemeral AWS EKS OpenTofu setup + `16–32 GB` $N=20$ churn trials |
| **Arch 02: Edge-Pruned OCSF Lakehouse & Stitcher** | 15.0 d | **23.0 d** | 34.0 d | ~4.6 wks | **~14–17 d** *(3-source MVRD)* | Pass 1/Pass 2 `NetworkX` stitcher, TQL connectors, & staged `Timesketch` RAM |
| **Arch 03: Federated Token-Lineage & Revocation** | 14.0 d | **22.0 d** | 33.5 d | ~4.4 wks | **~12–15 d** *(excl. DuckDB Correlator)* | Keycloak 26.2+ DPoP + RFC 8693 `azp` choreography & Java Event SPI build |
| **Arch 04: Sovereign Evidence Custody Sidecar** | 11.5 d | **20.0 d** | 31.5 d | ~4.0 wks | **~15–18 d** *(staged `en_core_web_sm`)* | ASN.1 `/DSS` LTV rotation edge cases, DKIM/MIME canonicalization, `DFIR-IRIS` RAM |
| **Arch 05: AI Execution Flight Recorder** | 16.0 d | **24.0 d** | 37.0 d | ~4.8 wks | **~16–19 d** *(local `Ollama`/`llama.cpp`)* | Custom `CAR`/`RAGOrigin` replay glue, Blackwell `sm_120` CUDA/WSL2 setup |

---

## 5.3 Standardized 8-Category Breakdown (Working Days)

> **Mapping Note:** Each architecture's 8-phase audit breakdown is mapped into the 8 standardized Stage 5 activity categories below; exact audit totals are preserved.

### Architecture 01 (Ephemeral Cloud & Container Triage — Local MVRD)
| Activity Category | Optimistic | Realistic | Conservative | Key Tasks & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment setup** | 1.5 d | 3.0 d | 5.0 d | Enable Docker Desktop, install `kind`/`helm`/`tofu`, verify/compile WSL2 kernel (`CONFIG_CHECKPOINT_RESTORE`, `BTF`), build `criu`-enabled `kind` node image. |
| **2. Core implementation** | 2.0 d | 3.5 d | 5.0 d | `MinIO` Object Lock + `OpenTofu` local modules, Python `Capture Controller` (`FastAPI`), `DaemonSet` KEP-2008 `/checkpoint` + `partial_bounded` adapter. |
| **3. Integration** | 2.0 d | 3.0 d | 4.5 d | Helm `Falco` + `Falco Talon` sequencing, `dwarf2json` ISF generation, `checkpointctl` + `OverlayFS` whiteout parser, `Volatility 3` cgroup mapper, `Velociraptor` VQL. |
| **4. Test dataset generation** | 1.0 d | 1.5 d | 2.5 d | Build malicious-pattern test pods (`memfd_create`, heap canary, `upperdir` dropped binary + `.wh.*` whiteouts) + `AVML` `.lime` fixture. |
| **5. Experiment execution** | 0.5 d | 1.0 d | 1.5 d | Defender-sequencing test, `422` serverless rejection test, `1–4 GB` eviction budget trials ($N=10$–$20$ local runs). |
| **6. Benchmarking** | 0.5 d | 1.0 d | 1.5 d | Measure $T_{\text{freeze}} + T_{\text{stream}}$ vs. `30 s` budget, artifact recovery %, `SHA-256` manifest integrity. *(Optional Cloud `OQ-01.1` adds `+1.5 / +2.5 / +4.0 d`.)* |
| **7. Documentation** | 1.0 d | 1.5 d | 2.0 d | Reproducibility scripts, architecture-to-code traceability, benchmark tables, limitation notes. |
| **8. Debugging & refinement** | 1.5 d | 3.0 d | 5.0 d | WSL2 CRIU socket/cgroup edge cases, `kind` nested `overlayfs` issues, Python 3.14 vs. 3.12 wheel fixes, RAM OOM tuning. |
| **Total (Local MVRD / +Cloud)** | **10.0 d** *(11.5 d)* | **17.5 d** *(20.0 d)* | **27.0 d** *(31.0 d)* | Aligns with `RSK-07` Priority 3. |

### Architecture 02 (Edge-Pruned OCSF Lakehouse & Causality Stitcher)
| Activity Category | Optimistic | Realistic | Conservative | Key Tasks & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment setup** | 1.0 d | 1.5 d | 2.5 d | Start Docker Desktop, tune `.wslconfig` + `vm.max_map_count=262144`, `uv` Python 3.12 env, install `opa`, verify staged Compose profiles. |
| **2. Core implementation** | 6.5 d | 10.0 d | 14.5 d | `ocsf-schema-compiler` + TQL `ocsf_cast` + `ocsf_drift.rego`; `raw_sha256` linker + `F_core` allowlist + sliding-window entropy pruner; `PyIceberg`/`DuckDB`/`NetworkX` Pass 1/Pass 2 stitcher. |
| **3. Integration** | 2.5 d | 4.0 d | 6.0 d | `tabulario/iceberg-rest` + `MinIO` (`ocsf_hot_events` Zstd L3 & `ocsf_cold_raw` Zstd L9), `timesketch-api-client` POI exporter (`<=25` timelines/Sketch), staged `workbench` E2E. |
| **4. Test dataset generation** | 2.0 d | 3.0 d | 4.5 d | Deterministic generator for 6 cloud/SaaS sources, 10 multi-hop scenarios, NAT noise, and `100%/50%/25%/0%` anchor ablation. |
| **5. Experiment execution** | 0.75 d | 1.0 d | 1.5 d | Execute Experiments 1–3 (`OQ-02.1` drift gate, `OQ-02.2` anchor ablation, `OQ-02.3` entropy pruning + cold rehydration). |
| **6. Benchmarking** | 0.75 d | 1.0 d | 1.5 d | Measure Pareto frontier ($R_{\text{bytes}}$ vs. causal-pivot drops), Precision/Recall, and `opa eval` / query latency. |
| **7. Documentation** | 0.5 d | 1.0 d | 1.5 d | Reproducibility scripts, DuckDB metric tables, and falsification audit report. |
| **8. Debugging & refinement** | 1.0 d | 1.5 d | 2.0 d | TQL mapping edge cases, NAT penalty tuning ($\theta_{\min}=0.45$), staged Compose memory tuning. |
| **Total (Full 6-Source Prototype)** | **15.0 d** | **23.0 d** | **34.0 d** | Matches `RSK-07` 3–4 week allocation; 3-source MVRD reduces to `~14–17 d`. |

### Architecture 03 (Federated Token-Lineage & Cascading Delegation Revocation)
| Activity Category | Optimistic | Realistic | Conservative | Key Tasks & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment setup** | 1.5 d | 2.5 d | 4.0 d | `.wslconfig` tuning, Docker Compose (`keycloak:26.2` + `postgres:16`), automated `kcadm.sh` realm provisioning, **verify DPoP + RFC 8693 `azp` flow**. |
| **2. Core implementation** | 6.5 d | 9.5 d | 14.0 d | Multi-stage Maven Event SPI JAR (~150 LOC Java) + `delegation_chain` mapper; `FastAPI` Broker DAG (`sqlite3` WAL, BFS pruner, tombstone); `ES256` CAEP/SSF SET + SSE delta stream; Inline MCP Gateway + DPoP guard. |
| **3. Integration** | 2.0 d | 3.5 d | 5.5 d | 2 Mock MCP servers (`modelcontextprotocol/python-sdk`) + Cross-plane `DuckDB` OCSF Correlator (Event SPI + Gateway + synthetic CloudTrail/`JA4` fixtures). |
| **4. Test dataset generation** | 1.0 d | 1.5 d | 2.5 d | `Agent A -> B -> C` + sibling `D` `asyncio` simulator (`httpx` + `jwcrypto`, 20 RPS/agent) + synthetic CloudTrail/`JA4` fixtures. |
| **5. Experiment execution** | 0.75 d | 1.0 d | 1.5 d | Run Baselines A/B/C vs. Proposed across Tests 1–4 (mint-vs-revoke race, DPoP downgrade, SSE socket drop, partial-coverage crossover). |
| **6. Benchmarking** | 0.75 d | 1.0 d | 1.5 d | Measure 3-plane timestamps ($T_{\text{set}}, T_{\text{sync}}, T_{401}$), sibling error rate (`Agent D`), gateway p99 overhead (`<2 ms`), and synthetic 50–250 ms SSE jitter. |
| **7. Documentation** | 0.5 d | 1.0 d | 1.5 d | Plots, 3-plane evidence tables, traceability, and final report. |
| **8. Debugging & refinement** | 1.0 d | 2.0 d | 3.0 d | Keycloak DPoP `azp` choreography, Event SPI webhook timing, SSE `/snapshot` resync edge cases. |
| **Total (Full Prototype / MVRD)** | **14.0 d** | **22.0 d** | **33.5 d** | MVRD (deferring DuckDB Correlator) completes in **`~12–15 d`**. |

### Architecture 04 (Sovereign Evidence Custody & Dual-Track Sidecar)
| Activity Category | Optimistic | Realistic | Conservative | Key Tasks & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment setup** | 0.5 d | 1.0 d | 2.0 d | Start Docker Desktop, tune `.wslconfig`, pin Python `3.12` via `uv`, scaffold staged 2-profile `docker-compose.yml`. |
| **2. Core implementation** | 6.5 d | 11.5 d | 17.5 d | OPA Residency Rego + `system.log.mask`; Presidio + NFKC/RFC 5952 canonicalizer + `HMAC-SHA-256` + `SHA-384`/DKIM/JWT proofs; MinIO Object Lock + `DEK_subject` crypto-shredding; `immudb` + Tink `SignerInterface`; `sigstore/timestamp-authority`/OpenSSL 60s-TTL CA + `pyhanko` `/DSS` LTV daemon. |
| **3. Integration** | 1.5 d | 2.5 d | 4.0 d | Staged `DFIR-IRIS` Compose profile, `/api/v2` Track A vs. Track B exporter, statutory clock engine. |
| **4. Test dataset generation** | 0.75 d | 1.25 d | 2.0 d | OTRF CloudTrail JSON slices + deterministic Python generator for Okta/Nginx/DKIM-`.eml` with JWTs & format variance. |
| **5. Experiment execution** | 0.75 d | 1.0 d | 1.5 d | Run Experiments 1–3 (cross-log F1, 3× 60s TSA rotations + OCSP shutdown, GDPR Art. 17 crypto-shredding, `DFIR-IRIS` RBAC). |
| **6. Benchmarking** | 0.5 d | 0.75 d | 1.0 d | Measure entity-resolution F1 ($\ge 85\%$), OPA p99 (`<10 ms`), LTV `VALID` vs. `INDETERMINATE`, `InvalidTag` & `VerifiableGet` checks. |
| **7. Documentation** | 0.5 d | 0.75 d | 1.0 d | Draft FRE 902(13)/(14) appendix, explicit Category E legal-admissibility exclusions, final report. |
| **8. Debugging & refinement** | 0.5 d | 1.25 d | 2.5 d | DKIM/MIME canonicalization quirks, ASN.1 `/DSS` + `/VRI` + `/DocTimeStamp` edge cases, `DFIR-IRIS` RBAC tuning. |
| **Total** | **11.5 d** | **20.0 d** | **31.5 d** | ~4.0 weeks realistic; ~6.3 weeks conservative. |

### Architecture 05 (AI Execution Flight Recorder)
| Activity Category | Optimistic | Realistic | Conservative | Key Tasks & Bottlenecks |
| :--- | :---: | :---: | :---: | :--- |
| **1. Environment setup** | 1.0 d | 2.0 d | 4.0 d | Start Docker Desktop, install Ubuntu WSL2, `uv python install 3.12`, Qdrant container, `Ollama`/`llama.cpp` CUDA on RTX 5050. |
| **2. Core implementation** | 9.0 d | 13.0 d | 19.0 d | `model-signing` + `safetensors` + `fickling` container; single-slot `llama.cpp`/`Ollama` determinism harness; `ForensicEscrowSpanProcessor` + JCS + `AES-256-GCM` hash-chained escrow; Qdrant `RetrievalManifest` + `Snapshots API`; `CAR`/`RAGOrigin` `do_context` replay driver. |
| **3. Integration** | 2.0 d | 3.0 d | 5.0 d | `LangGraph` + `mcp` pre/post hooks, capability allowlist, `forensic.model.manifest_digest` & OTel context propagation. |
| **4. Test dataset generation** | 1.0 d | 1.5 d | 2.5 d | *PoisonedRAG* / *EchoLeak* synthetic suite (20–50 incidents) + sparse 70B `safetensors` shard layout + `nullifAI` pickle fixtures. |
| **5. Experiment execution** | 0.75 d | 1.25 d | 2.0 d | Run 20–50 counterfactual replay sweeps, live-DB deletion tests, tamper/degraded-mode tests, optional cloud `vLLM` run. |
| **6. Benchmarking** | 0.75 d | 1.0 d | 1.5 d | Measure `<15 ms` p99 inline escrow overhead, $\ge 95\%$ top-1 attribution accuracy, $100\%$ `do(∅)` replay match, `OQ-05.3` I/O hash throughput. |
| **7. Documentation** | 0.75 d | 1.0 d | 1.5 d | Draft 2020-12 JSON Schema validation, reproducibility package, Category E boundary notes. |
| **8. Debugging & refinement** | 0.75 d | 1.25 d | 1.5 d | Blackwell `sm_120` CUDA/WSL2 tuning, prompt-sensitivity tuning, custom `CAR`/`RAGOrigin` glue fixes. |
| **Total** | **16.0 d** | **24.0 d** | **37.0 d** | ~4.8 weeks realistic; ~7.4 weeks conservative. |
