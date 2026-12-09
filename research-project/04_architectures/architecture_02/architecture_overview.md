# Architecture Overview: Multi-Cloud & SaaS Telemetry Lakehouse

## Section B: High-Level System Architecture & Open-Source Substrate

Architecture 02 (*Edge-Pruned OCSF Lakehouse & Causality Stitcher*) ingests heterogeneous cloud control-plane/data-plane logs (AWS CloudTrail, Azure Entra ID, GCP Audit Logs) and SaaS audit streams (Okta System Log, Google Workspace, Salesforce EventLogFile/Real-Time Event Monitoring), normalizes them into **OCSF v1.x** at the edge, gates schema drift via **OTel Weaver + OPA/Rego**, splits events into a **forensic-safe entropy-pruned hot tier** and a **lossless Zstd-compressed cold raw tier** in **Apache Iceberg**, and reconstructs hybrid identity/session causal subgraphs in **DuckDB/PyIceberg** for targeted export to **Timesketch**.

### B.1 Core Open-Source Stack (`Apache-2.0` / MIT)

| Architectural Layer | Selected OSS Technology | Role in Architecture 02 | Justification vs. Alternatives |
| :--- | :--- | :--- | :--- |
| **Ingestion & Edge Pipeline** | **Tenzir** (`tenzir-node`, TQL) | Pulls/receives multi-cloud/SaaS JSON, executes `ocsf_cast` mappings, computes `raw_sha256` & `metadata.uid`, runs entropy pruner, dual-writes via `to_iceberg` | Native OCSF + Iceberg REST catalog I/O in C++/Arrow without JVM; avoids Cribl credit pricing and Splunk SPL2 AWS-only lock-in |
| **Schema Governance & Drift Gate** | **OTel Weaver** pattern + **OPA/Rego** + `ocsf-schema-compiler` | Validates TQL mapping outputs against `schema.ocsf.io` JSON schemas in CI/CD and monitors `unmapped` key inflation (`OQ-02.1`) | Adapts Weaver's proven `live-check` + Rego pattern to OCSF `unmapped` drift; avoids silent LLM type hallucinations |
| **Lakehouse Catalog & Storage** | **Apache Iceberg REST Catalog** (e.g., Apache Polaris / SQLite-backed local catalog) + **MinIO / S3** | Manages ACID table metadata, `[class_uid, day(time)]` hidden partitioning, Parquet + Zstd (`zstd` level 6–9), and immutable snapshots | Open table format interoperable with DuckDB, Polars, Spark, Athena; avoids Elastic Lucene frozen-tier lock-in and Sentinel Data Lake CMK gaps |
| **Analytics & Stitching Engine** | **Python 3.12** + **`PyIceberg`** + **`DuckDB`** + **`NetworkX`** | Queries hot pruned Iceberg tables via predicate/projection pushdown, builds hybrid deterministic/probabilistic causal graphs, rehydrates cold `raw_data` on demand | JVM-free local execution on a single VM/laptop; replaces proprietary Cortex XSIAM XQL and SecOps black-box graphs |
| **DFIR Workbench** | **Timesketch** (`timesketch-api-client` + OpenSearch) | Receives *only* minimal stitched causal POI subgraphs (<150 timelines/Sketch) for analyst pivoting, Graph view, and Stories | Solves manual CSV export friction while bypassing Timesketch's ~150-timeline/Sketch OpenSearch shard ceiling |

### B.2 Diagram 1: High-Level System Architecture

```mermaid
flowchart LR
    subgraph Sources["1. Multi-Cloud & SaaS Telemetry Sources"]
        S1["AWS CloudTrail (Mgmt + S3 Data)"]
        S2["Okta System Log & Entra ID"]
        S3["GCP Audit, Workspace & Salesforce"]
    end

    subgraph Edge["2. Edge Normalization, Drift Gate & Pruning"]
        T1["Tenzir TQL Collectors & OCSF Mapper"]
        W1["Weaver / OPA Rego Drift Guard (CI/CD + Live Monitor)"]
        P1["Forensic-Safe Entropy Pruner & Dual-Router"]
    end

    subgraph Lakehouse["3. Tiered Apache Iceberg Lakehouse (S3 / MinIO)"]
        CAT["Iceberg REST Catalog (ACID Snapshots)"]
        HOT["Hot Tier: ocsf_hot_events (Pruned Parquet + Zstd, [class_uid, day])"]
        COLD["Cold Tier: ocsf_cold_raw (Lossless Zstd raw_data, [day])"]
    end

    subgraph Investigation["4. Stitching, Rehydration & DFIR Workbench"]
        ST["Hybrid Causality Stitcher (PyIceberg + DuckDB + NetworkX)"]
        REH["Cold Rehydration Resolver (Join on metadata.uid + raw_sha256)"]
        TS["Timesketch (Minimal POI Subgraph < 150 Timelines)"]
    end

    S1 --> T1
    S2 --> T1
    S3 --> T1
    T1 -.->|"Schema & unmapped check"| W1
    T1 --> P1
    P1 -->|"Pruned OCSF + raw_sha256 + raw_uri"| HOT
    P1 -->|"Full raw_data + metadata.uid"| COLD
    HOT <--> CAT
    COLD <--> CAT
    HOT -->|"Predicate Pushdown"| ST
    ST -->|"On-Demand Pivot"| REH
    COLD -->|"Byte-Exact Raw Event"| REH
    ST -->|"timesketch-api-client (POI Subgraph)"| TS
```

---

## Section C: Single-Developer Feasibility, Resource Envelope & Cost Model

Per [`TD-001`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L5-L7) and [`research_contribution_candidates.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/research_contribution_candidates.md#L35), Architecture 02 is engineered to run end-to-end on a **single developer workstation or single cloud VM** (`8 vCPU, 32 GB RAM, 200 GB NVMe SSD`) via Docker Compose, with zero JVM/Spark/Hadoop cluster dependencies:

| Stack Component | Local Single-Dev Container | Memory Footprint | Purpose in Lab & Production |
| :--- | :--- | :--- | :--- |
| `tenzir-node` | `tenzir/tenzir:latest` | ~512 MB–1.5 GB | Streaming TQL OCSF mapping, entropy scoring, and `to_iceberg` writes |
| `iceberg-rest` | `tabulario/iceberg-rest` (SQLite/Postgres) | ~256 MB | Open Iceberg REST catalog (`/v1/config`, optimistic concurrency) |
| `minio` | `minio/minio:latest` | ~512 MB | S3-compatible object store for hot/cold Parquet + Zstd files |
| `stitcher-api` | Python 3.12 (`pyiceberg`, `duckdb`, `opa`) | ~1–2 GB | Hybrid causality stitcher, cold rehydration, Rego drift evaluator |
| `timesketch` | `timesketch` + `opensearch` (single-node) | ~4–6 GB | Collaborative timeline & graph UI (strictly fed minimal subgraphs) |

### C.1 Economic Rationale (Grounded in Stage 1–2 Documented Meters)
* **Commercial Hot SIEM Baseline:** Ingesting 100 GB/day into Microsoft Sentinel Analytics PAYG ($4.30/GB East US, 90 days included) costs **$12,900/month** ($38,700/quarter) before long-term archive surcharges; even at 50,000 GB/day commitment ($2.05/GB), hot ingestion remains **$2.05/GB**.
* **Architecture 02 Tiered Lakehouse:** By pruning ~75% of repetitive low-entropy fields from the hot analytical tier (`OQ-02.3`) and storing lossless Zstd-compressed (`raw_data`) Parquet in object storage (e.g., S3 Standard/IA or MinIO) for the **180-day CISA CSRB** baseline, compute is decoupled from storage and executed on-demand via DuckDB/PyIceberg without per-GB SIEM ingestion penalties.
