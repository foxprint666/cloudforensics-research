# Stage 5 Single-Developer Feasibility Audit: Architecture 02 (Multi-Cloud & SaaS Telemetry)

**Target Architecture:** Architecture 02 — *Edge-Pruned OCSF Lakehouse & Causality Stitcher* ([`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/README.md))  
**Stage 4 Priority:** Priority 1 Runner-Up (Retained; 30/35)  
**Audit Date:** 2026-12-07  
**Verdict:** **FEASIBLE LOCALLY WITH STAGED MEMORY MANAGEMENT** (All core proving experiments for `OQ-02.1`, `OQ-02.2`, and `OQ-02.3` can run 100% locally at `$0` cloud cost, provided the **Timesketch + OpenSearch** stack is memory-capped and run in a staged profile rather than concurrently with heavy host applications on the 15.71 GiB workstation.)

---

## 1. Executive Summary & Hardware-vs-Design Gap Analysis

Stage 4 ([`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/architecture_overview.md#L64) and [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/testing_strategy.md#L34)) sizes the Architecture 02 single-developer Docker Compose testbed at **8 vCPU, 32 GB RAM, and 200 GB NVMe SSD**. Comparing that assumption against the actual workstation in [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md#L7-L61) reveals one primary hardware constraint and several tooling gaps:

| Dimension | Stage 4 Assumption | Actual Local Environment | Feasibility Impact |
| :--- | :--- | :--- | :--- |
| **CPU** | 8 vCPU | 13th Gen Intel Core i7-13700HX (16 cores / 24 logical) | **Exceeds requirement** — ample headroom for parallel DuckDB/Tenzir/Python execution. |
| **RAM** | 32 GB RAM | **15.71 GiB installed** (~3.07 GiB free at inspection; ~12.64 GiB used by host OS/IDE) | **Primary Bottleneck** — running all 5 containers (`tenzir-node`, `iceberg-rest`, `minio`, `stitcher-api`, `timesketch` + OpenSearch) concurrently with Windows 11 + IDE will trigger WSL2 swap thrashing or Linux OOM kills. |
| **Disk** | 200 GB NVMe SSD | **277.48 GB free** on `C:` (951.65 GB total) | **Sufficient** for source code, containers, and 100k–10M synthetic Zstd Parquet events (~10–40 GB), with periodic Docker/cache pruning. |
| **OS / Containers** | Linux / Docker Compose | Windows 11 Home (`26200`), WSL2 `2.6.3.0`, Docker `29.7.2` + Compose `v5.4.0` (**stopped**) | **Action Required** — Docker Desktop must be started; WSL2 `.wslconfig` memory limits and `vm.max_map_count=262144` (for OpenSearch) must be configured; PowerShell `Restricted` policy blocks `.ps1` shims. |
| **Python & Tools** | Python 3.12, `opa`, `duckdb` | **Python 3.14.3**, `uv 0.10.11`; `opa`, `duckdb` CLI, `aws/az/gcloud`, `kind/k3d` **not installed** | **Action Required** — Pin Python 3.12 via `uv` for full ecosystem stability; install `opa` binary (or run via container) and `duckdb` Python package via `uv`. |

---

## 2. Component-by-Component Technical Feasibility Assessment

### 2.1 `Tenzir` Deployment (`tenzir-node`, TQL)
* **Stage 4 Design:** Runs `ghcr.io/tenzir/tenzir:latest` (~512 MB–1.5 GB RAM) to ingest multi-cloud/SaaS JSON, execute `ocsf_cast` normalization, score field entropy, and dual-write via `to_iceberg` ([`TDR-01`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/technology_decision_records.md#L8-L16)).
* **Assessment:** **Feasible.** Tenzir's C++/Arrow engine avoids JVM overhead, and Tenzir v6.9.0+ reduced `ocsf::cast` CPU/memory overhead and introduced a shared `buffer_size` budget for `to_iceberg` partition writes ([Tenzir Docs — `to_iceberg`](https://docs.tenzir.com/operators/to_iceberg), Accessed 2026-12-07). However, Tenzir's default `tenzir.index.sketch-cache-bytes` is **1 GiB**; on a 15.71 GiB host, the container should be explicitly capped (`mem_limit: 2g`, `tenzir.index.lazy-sketches: true`) ([Tenzir Sizing](https://docs.tenzir.com/guides/deployment/sizing), Accessed 2026-12-07).
* **Risk / Friction:** Custom TQL mappings for niche SaaS fields (e.g., Salesforce `EventLogFile`) must be authored and maintained manually (~300–500 LOC per connector).

### 2.2 OCSF Normalization & `ocsf-schema-compiler`
* **Stage 4 Design:** Normalizes CloudTrail, Entra ID, GCP Audit, Okta, Google Workspace, and Salesforce logs into OCSF v1.x (`3002`, `6003`, `3001`, `4001`) using `ocsf/ocsf-schema-compiler` definitions.
* **Assessment:** **Feasible.** The official [`ocsf/ocsf-schema`](https://github.com/ocsf/ocsf-schema) (Accessed 2026-12-07) and [`ocsf/ocsf-schema-compiler`](https://github.com/ocsf/ocsf-schema-compiler) (Accessed 2026-12-07) compile OCSF definitions into a single deterministic `schema.json` locally via Python with negligible RAM (<256 MB).

### 2.3 `OTel Weaver` Pattern & `OPA/Rego` Schema Drift Validation (`OQ-02.1`)
* **Stage 4 Design:** Adapts [`open-telemetry/weaver`](https://github.com/open-telemetry/weaver) (`weaver registry live-check` + Regorus `live_check_advice` Rego policies) to gate OCSF `unmapped` key inflation (`unmapped_key_ratio > 0.15`) in CI/CD and runtime probes.
* **Assessment:** **Feasible, with architectural clarification.** `OTel Weaver` natively validates OTLP telemetry against OTel semantic conventions rather than arbitrary OCSF JSON files ([Weaver Usage Docs](https://github.com/open-telemetry/weaver/blob/main/docs/usage.md), Accessed 2026-12-07; [`opentelemetry-weaver-examples`](https://github.com/open-telemetry/opentelemetry-weaver-examples), Accessed 2026-12-07). Therefore, Architecture 02 correctly adopts the *pattern* (schema-driven validation + Rego policy evaluation) rather than piping raw OCSF JSON into an OTLP gRPC listener.
* **Local Gap:** `opa` CLI is **not installed** on the workstation. A single-developer setup can install the standalone `opa` Windows/WSL2 binary (`<100 MB` RAM) or run `openpolicyagent/opa:latest` in Docker to execute `opa test` and `opa eval -d policies/ocsf_drift.rego`.

### 2.4 `Apache Iceberg`, `PyIceberg`, `DuckDB` & `Parquet/Zstd` (Python 3.14 vs. `uv` 3.11/3.12)
* **Stage 4 Design:** `tabulario/iceberg-rest` (or SQLite-backed Iceberg REST catalog) + `MinIO` S3 storage, queried via Python 3.12 (`TDR-10`) using `PyIceberg`, `DuckDB`, and `NetworkX` on Parquet v2 + Zstd (level 3 hot, level 9 cold).
* **Python 3.14 Compatibility Check:**
  * **`PyIceberg`:** Officially supports Python 3.14 (`requires-python >=3.10,<4.0.0`, with `Programming Language :: Python :: 3.14` classifier on [PyPI `pyiceberg`](https://pypi.org/project/pyiceberg/), Accessed 2026-12-07).
  * **`DuckDB`:** Provides official pre-compiled Python 3.14 binary wheels starting in v1.4.2+ / v1.5.3+ ([DuckDB PyPI / GitHub](https://github.com/duckdb/duckdb), Accessed 2026-12-07).
  * **Transitive Ecosystem Risk (`timesketch-api-client`):** Older forensic/API packages such as [`timesketch-api-client`](https://pypi.org/project/timesketch-api-client/) (Accessed 2026-12-07) and their transitive dependencies (`pandas`, `numpy`, `requests-toolbelt`) may lack pre-built Python 3.14 wheels or trigger C-extension compilation failures on Windows.
  * **Recommendation:** Use `uv 0.10.11` (already installed) to provision a pinned **Python 3.12** virtual environment (`uv python install 3.12 && uv venv --python 3.12`), matching [`TDR-10`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/technology_decision_records.md#L98-L106). This eliminates any Windows C-compiler (`MSVC`) build friction while keeping host Python 3.14.3 untouched.
* **Catalog & Storage:** `tabulario/iceberg-rest` + `minio/minio` require ~768 MB combined RAM and run cleanly in Docker Compose. `duckdb` CLI is not installed locally, but the Python `duckdb` package runs in-process with zero external daemon.

### 2.5 `Timesketch` & `OpenSearch` Memory Footprint
* **Stage 4 Design:** Single-node Timesketch + OpenSearch (`OPENSEARCH_JAVA_OPTS="-Xms2g -Xmx2g"`), estimated at ~4–6 GB RAM, strictly fed minimal POI subgraphs (`<150` timelines/Sketch; target `<=25`).
* **Assessment (Critical Bottleneck):** Per official [Timesketch Docker documentation](https://timesketch.org/guides/admin/install/) (Accessed 2026-12-07) and [OpenSearch Docker documentation](https://opensearch.org/docs/latest/install-and-configure/install-opensearch/docker/) (Accessed 2026-12-07):
  * Timesketch explicitly requires **8 GB RAM absolute minimum** and recommends **16 GB+ RAM** for the full stack (OpenSearch, PostgreSQL, Redis, Timesketch Web, Celery workers).
  * OpenSearch requires `vm.max_map_count=262144` in the Linux kernel (inside WSL2 `docker-desktop`) and recommends >=4 GB container memory.
  * On a **15.71 GiB** Windows 11 machine where the host OS + IDE already consume ~12.64 GiB (leaving **3.07 GiB** free at inspection), launching Timesketch alongside `tenzir-node`, `minio`, `iceberg-rest`, and `stitcher-api` will **exhaust physical RAM** unless managed.
* **Mitigation (Staged Execution Profiles):**
  1. Configure `%USERPROFILE%\.wslconfig` with `memory=10GB` and `swap=4GB`, and close heavy browser/IDE tabs during container runs.
  2. Split `docker-compose.yml` into two profiles:
     * **Profile `ingest-stitch` (~3–4 GB RAM):** `tenzir-node` (2 GB cap) + `iceberg-rest` (256 MB) + `minio` (512 MB) + `stitcher-api` (1 GB). Runs comfortably alongside the IDE.
     * **Profile `workbench` (~4.5–5.5 GB RAM):** `timesketch` + `opensearch` (`-Xms1536m -Xmx1536m`, container cap 3 GB) + `postgres` + `redis`. Spin up *only* after ingestion/stitching completes to import and verify the minimal POI subgraph.

### 2.6 Synthetic Multi-Cloud Event Generation & Storage/Compute Requirements
* **Assessment:** **100% Feasible Locally.** Generating 100k–1M synthetic multi-cloud/SaaS JSON events (AWS CloudTrail, Okta, Entra ID, GCP Audit, Google Workspace, Salesforce) with 10 injected multi-hop attack scenarios and shared NAT noise requires only Python (`uv` + `faker`/`uuid7`) and takes <10 seconds and ~200 MB–2 GB uncompressed (~50–400 MB in Zstd Parquet). The 277.48 GB free disk easily accommodates the integration test (100k events) and a scaled 30-day synthetic benchmark (e.g., 5M–10M events).

---

## 3. Investigation of Open Questions (`OQ-02.1`, `OQ-02.2`, `OQ-02.3`) & Local Experiment Feasibility

| Open Question | Investigation & Technical Feasibility | Can It Run 100% Locally? |
| :--- | :--- | :--- |
| **`OQ-02.1`**<br>*(Schema Promotion & `unmapped` Drift Gate)* | `unmapped_key_ratio > 0.15` and `F_core` field presence checks can be evaluated deterministically in `OPA/Rego` (`opa eval` / `opa test`) in `<1 s` per 10k-event batch. Human PR sign-off for offline LLM-proposed TQL templates is a CI/CD workflow rule (`RSK-02`), requiring zero runtime infrastructure. | **Yes — 100% Local (`$0`).** Needs only `opa` binary + synthetic drift fixtures. |
| **`OQ-02.2`**<br>*(Hybrid Deterministic/Probabilistic Stitching)* | Pass 1 (`sts:SourceIdentity`, SAML `SessionIndex`, OIDC `sid`, `conf=1.0`) and Pass 2 ($\Delta t \in [0, 300\text{ s}]$, IP/ASN/UA similarity capped at `0.85`, $0.25\times$ NAT penalty, $\theta_{\min}=0.45$) run in-memory via `DuckDB` + `PyIceberg` + `NetworkX`. Ablation across `100% / 50% / 25% / 0%` anchor availability is pure Python/DuckDB computation. Export to Timesketch (`<=25` timelines/Sketch) can be verified in the staged `workbench` profile. | **Yes — 100% Local (`$0`).** Core ablation runs in `ingest-stitch` profile (~3–4 GB RAM); Timesketch compactness verified in staged `workbench` profile. |
| **`OQ-02.3`**<br>*(Forensic-Safe Entropy Pruning & Cold Rehydration)* | Computing sliding-window $H_{\text{norm}}(f_i)$, $\Delta I_{\text{rel}}(S)$, enforcing the `F_core` Causal-Pivot Allowlist, and verifying `SHA256(raw_data) == raw_sha256` across `ocsf_hot_events` and `ocsf_cold_raw` runs cleanly in `Tenzir` + `PyIceberg`/`DuckDB`. Note `limitations.md` Section N.4: identity-heavy SaaS tenants will naturally yield $<75\%$ hot-byte reduction due to `F_core` protection, so the benchmark must test realistic mixed control/data-plane blends. | **Yes — 100% Local (`$0`).** Runs entirely in `ingest-stitch` profile. |

**Conclusion:** All three core proving experiments in [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_02/testing_strategy.md) can execute **entirely locally** with zero cloud spend.

---

## 4. Realistic Resource & Cost Model

### 4.1 Hardware Sizing (Minimum vs. Recommended)
* **Minimum (Local Staged Execution — Current Machine):** 8+ logical CPUs, **16 GB RAM** (with `.wslconfig` `memory=10GB` and staged `ingest-stitch` vs. `workbench` profiles), 50 GB free SSD.
* **Recommended (Concurrent Full-Stack Execution):** 8 vCPU, **32 GB RAM** (e.g., local workstation upgrade or AWS `r6i.xlarge`), 200 GB NVMe SSD.

### 4.2 Local Container Resource Budget (Staged vs. Concurrent)
* **Staged Profile A (`ingest-stitch`):** `tenzir-node` (2.0 GB) + `iceberg-rest` (0.25 GB) + `minio` (0.5 GB) + `stitcher-api` (1.0 GB) = **~3.75 GB RAM**. Fits comfortably on the 15.71 GiB host.
* **Staged Profile B (`workbench`):** `opensearch` (`-Xms1536m -Xmx1536m`, 3.0 GB cap) + `timesketch-web/worker` (1.5 GB) + `postgres` (0.25 GB) + `redis` (0.1 GB) = **~4.85 GB RAM**. Fits on the 15.71 GiB host if Profile A and heavy IDE/browser tabs are paused.

### 4.3 Cloud Cost Model vs. Commercial SIEM Baseline (US East `us-east-1` / `East US`)

| Deployment Option | Compute / Ingestion | Storage (180-Day CISA CSRB) | Monthly Cost (100 GB/day Example) | Official Pricing Source (Accessed 2026-12-07) |
| :--- | :--- | :--- | :--- | :--- |
| **Local Workstation (Free Alternative)** | `$0` (Existing i7-13700HX / 15.71 GiB RAM) | `$0` (277.48 GB local SSD via MinIO) | **$0/month** | N/A (Local OSS stack) |
| **Arch 02 Cloud Single-VM (`r6i.xlarge`)** | `r6i.xlarge` (4 vCPU, 32 GiB RAM): `~$0.252/hr` (`~$183.96/mo` 24/7; or `~$45/mo` on-demand 6 hr/day) | S3 Standard-IA (`$0.0125/GB-mo`) + Object Lock (`$0.00` feature fee); 75% pruned hot + Zstd L9 cold | **~$184/mo compute + ~$112/mo S3** (at ~9 TB compressed/180-day steady state) | [AWS EC2 Pricing](https://aws.amazon.com/ec2/pricing/) & [AWS S3 Pricing](https://aws.amazon.com/s3/pricing/) |
| **Commercial Hot SIEM (Microsoft Sentinel)** | Analytics Tier PAYG: **$4.30/GB** (90 days included); 100 GB/day Commitment Tier: `~$2.96/GB` | Additional archive retention beyond 90 days to meet 180-day CSRB | **$12,900/mo (PAYG)** or **~$8,880/mo (100 GB/day Commitment)** | [Microsoft Sentinel Pricing](https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-sentinel-pricing) |

### 4.4 Single-Developer Setup & Maintenance Burden
* **Initial Setup:** Medium (~1.5–2 days) — start Docker Desktop, configure `.wslconfig` and `vm.max_map_count=262144`, install `uv` Python 3.12 venv and `opa` binary, stand up Timesketch Docker Compose.
* **Ongoing Maintenance:** Low — periodic `docker system prune` to protect the 277.48 GB disk, TQL mapping updates when synthetic/real SaaS schemas evolve, and 6-hour Iceberg compaction job in long-running tests.

---

## 5. Working-Day Timeline (8 Phases)

*Assumes 1 full-time equivalent solo developer (6–7 productive hours/working day).*

| Phase | Scope & Key Deliverables | Optimistic | Realistic | Conservative |
| :--- | :--- | :---: | :---: | :---: |
| **1. Environment & Tooling Setup** | Start Docker Desktop, tune `.wslconfig` + `vm.max_map_count`, `uv` Python 3.12 env, install `opa`, verify staged Compose profiles | 1.0 d | 1.5 d | 2.5 d |
| **2. Synthetic Corpus & Attack Generator** | Deterministic generator for 6 cloud/SaaS sources, 10 multi-hop scenarios, NAT noise, and `100%/50%/25%/0%` anchor ablation | 2.0 d | 3.0 d | 4.5 d |
| **3. Component 1: OCSF & Drift Gate (`OQ-02.1`)** | `ocsf-schema-compiler` integration, TQL `ocsf_cast` mappings, `policies/ocsf_drift.rego` + `opa test` fixtures | 2.0 d | 3.0 d | 4.5 d |
| **4. Component 2: Entropy Pruner (`OQ-02.3`)** | Canonical `raw_sha256` linker, `F_core` allowlist gate, sliding-window $H_{\text{norm}}(f)$ & $\Delta I_{\text{rel}}$, dual-router | 2.5 d | 4.0 d | 5.5 d |
| **5. Component 3: Iceberg Lakehouse** | `tabulario/iceberg-rest` + `MinIO`, `ocsf_hot_events` (Zstd L3) & `ocsf_cold_raw` (Zstd L9), compaction & NVMe spool | 1.5 d | 2.5 d | 3.5 d |
| **6. Component 4: Causality Stitcher (`OQ-02.2`)** | `PyIceberg` + `DuckDB` + `NetworkX` Pass 1/Pass 2 stitcher, NAT penalty, `POST /v1/rehydrate` hash verifier | 3.0 d | 4.5 d | 6.5 d |
| **7. Timesketch Integration & Staged E2E** | `timesketch-api-client` POI exporter (`<=25` timelines/Sketch), staged `workbench` verification on 100k events | 1.5 d | 2.5 d | 4.0 d |
| **8. Benchmarking & Falsification Audit** | Run Experiments 1–3, measure Pareto frontier, Precision/Recall, latency, and document results | 1.5 d | 2.0 d | 3.0 d |
| **Total Working Days** | **End-to-End Architecture 02 Research Prototype** | **15.0 d** | **23.0 d** | **34.0 d** |

*(Note: The Realistic 23-working-day / ~4.5-week estimate aligns closely with the 3–4 week allocation in [`RSK-07`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md#L13).)*

---

## 6. Minimum Viable Research Demonstration (MVRD)

To de-risk `RSK-07` and validate Architecture 02's core research claims rapidly before full 6-source scale-out, the **Minimum Viable Research Demonstration** is scoped as follows:

* **Research Question:** Can a local, JVM-free lakehouse (`Tenzir` + `Apache Iceberg` + `DuckDB`) achieve $\ge 70\%$ hot-tier byte reduction with `0.0%` causal-pivot drops (`OQ-02.3`), `100%` drift detection (`OQ-02.1`), and $\ge 0.95$ Precision / $\ge 0.98$ Recall at 100% anchors with graceful degradation at 0% anchors (`OQ-02.2`), while exporting `<= 25` timelines/Sketch to Timesketch?
* **Working System:** Staged 2-profile Docker Compose stack on the local workstation (`ingest-stitch` profile: `tenzir-node`, `iceberg-rest`, `minio`, `stitcher-api` with Python 3.12/`uv` + `opa`; `workbench` profile: `timesketch` + `opensearch`).
* **Test Scenario:** 100,000 synthetic events spanning **3 core sources** (Okta System Log, AWS CloudTrail Management + S3 Data Events, Salesforce `EventLogFile`) containing **3 multi-hop identity-chaining attack scenarios** (including low-entropy `S3:GetObject` exfiltration), 1 injected Salesforce `unmapped` schema drift mutation, and 1 shared corporate NAT egress noise burst across `100%` and `0%` anchor ablation tiers.
* **Metrics:**
  1. Hot-tier byte reduction ratio $R_{\text{bytes}}$ and Causal-Pivot False-Drop Rate (`0.0%` target).
  2. Cold Rehydration Integrity (`SHA256(raw_data) == raw_sha256` = `100%`).
  3. Rego drift gate detection rate (`100%` at `unmapped_key_ratio > 0.15`, `<5 s` per 10k events).
  4. Subgraph Precision/Recall and Timesketch timeline count (`<= 25` timelines/Sketch).
* **Baseline:** Unpruned OCSF Parquet/JSON ingestion (0% field pruning) and `RADAR` (`arXiv:2609.31292`) 14.4% rare-trace drop rate reported in Stage 3/4.
* **Expected Evidence:** Reproducible DuckDB/PyIceberg metric tables, `opa eval` exit code `2` drift logs, verified `hash_verified: true` cold rehydration JSONs, and a Timesketch Sketch screenshot/API export showing `<= 25` timelines.
* **Explicit Limitations:** Synthetic data only (no live enterprise SaaS tenants); staged container execution due to 15.71 GiB host RAM; 3-source MVRD scope defers Google Workspace, Entra ID, and GCP Audit connectors to post-MVRD expansion; cryptographic hashes establish tamper-evidence only, not automatic legal admissibility (`TD-003`).

---

## 7. References (Accessed 2026-12-07)

1. **Tenzir Documentation (`to_iceberg` & Sizing):** [https://docs.tenzir.com/operators/to_iceberg](https://docs.tenzir.com/operators/to_iceberg), [https://docs.tenzir.com/guides/deployment/sizing](https://docs.tenzir.com/guides/deployment/sizing) (Accessed 2026-12-07)
2. **OCSF Schema & Compiler:** [https://github.com/ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema), [https://github.com/ocsf/ocsf-schema-compiler](https://github.com/ocsf/ocsf-schema-compiler), [https://schema.ocsf.io](https://schema.ocsf.io) (Accessed 2026-12-07)
3. **OpenTelemetry Weaver & Rego Live-Check:** [https://github.com/open-telemetry/weaver](https://github.com/open-telemetry/weaver), [https://github.com/open-telemetry/weaver/blob/main/docs/usage.md](https://github.com/open-telemetry/weaver/blob/main/docs/usage.md), [https://github.com/open-telemetry/opentelemetry-weaver-examples](https://github.com/open-telemetry/opentelemetry-weaver-examples) (Accessed 2026-12-07)
4. **PyIceberg & DuckDB Python 3.14 Support:** [https://pypi.org/project/pyiceberg/](https://pypi.org/project/pyiceberg/), [https://github.com/duckdb/duckdb](https://github.com/duckdb/duckdb) (Accessed 2026-12-07)
5. **Timesketch & OpenSearch Docker Requirements:** [https://timesketch.org/guides/admin/install/](https://timesketch.org/guides/admin/install/), [https://pypi.org/project/timesketch-api-client/](https://pypi.org/project/timesketch-api-client/), [https://opensearch.org/docs/latest/install-and-configure/install-opensearch/docker/](https://opensearch.org/docs/latest/install-opensearch/docker/) (Accessed 2026-12-07)
6. **Cloud & SIEM Pricing Pages:** [https://aws.amazon.com/s3/pricing/](https://aws.amazon.com/s3/pricing/), [https://aws.amazon.com/ec2/pricing/](https://aws.amazon.com/ec2/pricing/), [https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-sentinel-pricing](https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-sentinel-pricing) (Accessed 2026-12-07)
