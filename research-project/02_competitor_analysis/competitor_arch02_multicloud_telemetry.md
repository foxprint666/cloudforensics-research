# Stage 2 Competitor & Existing-Solution Analysis: Architecture 02 (Multi-Cloud & SaaS Telemetry)

**Target Architecture:** Architecture 02 — *Edge-Pruned OCSF Lakehouse & Causality Stitcher*  
**Scope:** Existing commercial, cloud-native, and open-source solutions across OCSF normalization, SIEM/security lake ingestion, edge log pruning, open lakehouse storage, identity/causality correlation, and collaborative forensic timeline analysis.  
**Epistemological Standard:** Capabilities, quotas, pricing meters, and limitations are derived from primary vendor documentation, open-source specifications, and Stage 1 baseline findings ([stage1_arch01_02_ephemeral_telemetry.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/01_industry_research/stage1_arch01_02_ephemeral_telemetry.md)). Marketing claims are not treated as validated performance benchmarks, and **unavailable/architectural limitations** are explicitly distinguished from **enterprise licensing or configuration constraints**.

---

## 1. Solution Classification Overview

| Existing Solution | Provider / Maintainer | Primary Category | Relationship to Architecture 02 |
| :--- | :--- | :--- | :--- |
| **AWS Security Lake** | Amazon Web Services (AWS) | Cloud-Native Security Data Lake | **Direct Competitor & Infrastructure Provider** |
| **Microsoft Sentinel** (incl. Data Lake & Auxiliary Logs) | Microsoft | Cloud SIEM & Security Data Lake | **Direct Competitor** |
| **Google Security Operations** (Chronicle) | Google Cloud | Cloud SIEM & Analytics Platform | **Direct Competitor** |
| **Splunk** (Cloud / ES / Edge Processor / Federated Search) | Splunk (Cisco) | Enterprise SIEM & Edge Pipeline | **Direct Competitor & Integration Partner** |
| **Elastic Security** (ECS / Searchable Snapshots) | Elastic | SIEM / Search & Tiered Lakehouse | **Direct Competitor & Complementary** |
| **Palo Alto Cortex XSIAM** | Palo Alto Networks | AI-Driven SOC / SIEM Platform | **Direct Competitor** |
| **Cribl Stream & Cribl Lake** | Cribl | Telemetry Pipeline & Security Lake | **Direct Competitor (Edge/Lake) & Complementary** |
| **Tenzir** | Tenzir (Open-Source / Commercial) | Security Data Pipeline Engine | **Complementary & Integration Partner** |
| **OCSF (Open Cybersecurity Schema Framework)** | Linux Foundation / OCSF Community | Open Telemetry Schema Standard | **Infrastructure / Standard Foundation** |
| **OpenTelemetry (OTel)** (Collector & Weaver) | CNCF | Observability Pipeline & Schema Tooling | **Complementary & Integration Partner** |
| **Apache Iceberg** | Apache Software Foundation | Open Table Format | **Infrastructure Provider / Core Foundation** |
| **Timesketch** | Google / Open-Source DFIR Community | Collaborative Forensic Timeline Tool | **Complementary & Integration Partner** |

---

## 2. Detailed Solution Profiles

### 2.1 AWS Security Lake
* **Classification:** Direct Competitor & Infrastructure Provider
* **Capabilities & Technical Architecture:**
  * Managed security data lake that automatically centralizes native AWS logs (CloudTrail, VPC Flow Logs, Route 53, Security Hub, GuardDuty, EKS Audit) and third-party/custom sources into customer-owned **Amazon S3** buckets formatted as **Apache Parquet** and normalized to **OCSF v1.x** (`schema.ocsf.io`).
  * Uses **AWS Glue Data Catalog**, **AWS Glue Crawlers**, and **AWS Lake Formation** for schema discovery, partitioning, and fine-grained access control, enabling in-place SQL querying via **Amazon Athena**, **Amazon OpenSearch Service**, or external lakehouse engines.
  * Supports **Apache Iceberg** table management patterns via Glue/Lake Formation for ACID metadata and partition management.
* **Documented Limitations:**
  * *Architectural / Unavailable:* Custom sources are capped at a **maximum of 50 custom log sources per AWS account**; unlike native AWS logs, custom/SaaS sources receive **no built-in ETL/OCSF conversion**—customers must externally parse, map to a single OCSF event class per source, and write valid Parquet files to the assigned `ext/<source-name>/` S3 prefix. No native edge forensic entropy pruning (it ingests full events or relies on upstream filtering) and no built-in cross-vendor IdP-to-cloud causality stitcher (`sts:SourceIdentity` / SAML `SessionIndex` graph).
  * *Licensing / Config:* Native AWS ingestion still incurs underlying CloudTrail data-event charges ($0.10 per 100k events), Glue/Lake Formation, S3 storage, and Athena scan costs; multi-region/multi-account rollup requires explicit Delegated Administrator setup.
* **APIs, Integrations & Extension Points:**
  * Control-plane REST APIs & AWS CLI (`CreateAwsLogSource`, `CreateCustomLogSource` via `POST /v1/datalake/logsources/custom`, `GetDataLakeSources`, `CreateSubscriber` for S3/SQS subscriber notifications).
* **Overlap with Arch 02:** High overlap on S3 + Parquet + OCSF storage layer; zero overlap on zero-shot schema compilation, entropy pruning with cold raw-payload sidecars, or cross-platform causality stitching.
* **Research Gaps:** Lacks automated drift detection for SaaS/custom `unmapped` fields (`OQ-02.1`) and lacks automated identity-lineage stitching across Okta/Entra/GCP/Salesforce (`OQ-02.2`).

### 2.2 Microsoft Sentinel (incl. Auxiliary Logs & Sentinel Data Lake)
* **Classification:** Direct Competitor
* **Capabilities & Technical Architecture:**
  * Cloud-native SIEM built on Azure Monitor Log Analytics, paired with **Auxiliary Logs** (low-cost high-volume ingestion plan) and the **Microsoft Sentinel Data Lake** (long-term retention up to **12 years**).
  * Normalizes telemetry via **ASIM (Advanced Security Information Model)** query-time and ingestion-time parsers (`_Im_*` built-in functions) and supports OCSF ingestion via connectors/transformations.
  * Sentinel Data Lake retail meters list ~$0.05/GB ingestion, ~$0.10/GB Data Collection Rule (DCR) processing, ~$0.026/GB/month storage, and ~$0.005/GB analyzed (plus ~$0.15/compute-hour for Spark/Jupyter notebooks), contrasting with Analytics tier PAYG at **$4.30/GB** (East US, 90 days included).
* **Documented Limitations:**
  * *Architectural / Unavailable:* **Customer-Managed Keys (CMK) are not supported** in the Microsoft Sentinel Data Lake (Microsoft-managed keys only). Enabling the Data Lake **does not backfill historical data** ingested prior to onboarding, and initial table/tier setup incurs **90–120 minutes** latency. **ASIM query-time parsers are not supported** inside Sentinel Data Lake explorer/KQL jobs, and `ingest_time()` is unsupported in ASIM wrappers. Auxiliary/Basic logs restrict full KQL operators and real-time analytics rule compatibility; Log Analytics field values truncate above **32 KB**.
  * *Licensing / Config:* Data Lake trial/onboarding configurations cap at **20 workspaces per tenant**; ASIM queries over broad time ranges degrade severely without explicit filtering parameters.
* **APIs, Integrations & Extension Points:** Azure Monitor Ingestion API (Logs Ingestion API + DCRs), Microsoft Sentinel REST API, KQL / Spark Jupyter notebooks, Content Hub solutions.
* **Overlap with Arch 02:** Competes directly on tiered hot/cold retention economics and multi-cloud log centralization.
* **Research Gaps:** Proprietary Azure lock-in (KQL/Microsoft-managed keys, no open Apache Iceberg REST catalog), ASIM incompatibility with the Data Lake tier, and no automated OCSF `unmapped` compiler or cross-cloud causality stitcher.

### 2.3 Google Security Operations (Chronicle)
* **Classification:** Direct Competitor
* **Capabilities & Technical Architecture:**
  * High-scale cloud SIEM built on Google infrastructure (Capacitor/BigQuery-backed), normalizing all raw telemetry into Google's proprietary **Unified Data Model (UDM)** upon ingestion (`udm_events`, `entity_graph`, `rule_detections`, `ioc_matches`).
  * Retains **12 months** of hot searchable telemetry by default (extendable up to 5 years via contract). Offers **Advanced BigQuery Export** and **Self-Managed BigQuery Export (BYOBQ)** for external SQL analytics and MSSP multi-tenancy.
* **Documented Limitations:**
  * *Architectural / Unavailable:* **UDM is proprietary, not native OCSF**—interop with OCSF requires external query federation (e.g., Query Federated Search) or custom mapping. Legacy Backstory APIs and `chronicle-tla` datasets are deprecated in favor of `chronicle.googleapis.com`.
  * *Licensing / Config:* Extended retention (>12 months), BYOBQ, and Enterprise/Enterprise Plus features require enterprise licensing tiers; raw logs not covered by built-in parsers require custom CBN/parser development.
* **APIs, Integrations & Extension Points:** Native Google Cloud `chronicle.googleapis.com` REST API (`BigQueryExport`, `PATCH /v1beta/{bigQueryExport.name}`, `provisionPartnerSubscription`), Ingestion API, Bindplane / OTel forwarders, BigQuery SQL.
* **Overlap with Arch 02:** Competes on 12-month+ forensic retention, normalized entity/event graph (`entity_graph`), and BigQuery lakehouse export.
* **Research Gaps:** Closed UDM taxonomy limits portable open-lakehouse interoperability (non-Iceberg), and lacks an open-source edge entropy pruner that preserves Zstd raw payloads separately from hot UDM fields.

### 2.4 Splunk (Enterprise Security / Cloud / Edge Processor / Federated Search)
* **Classification:** Direct Competitor & Integration Partner
* **Capabilities & Technical Architecture:**
  * Traditional index-first SIEM (**Common Information Model — CIM**) augmented with **Splunk Edge Processor** (lightweight SPL2-based edge filtering, masking, and routing) and **Federated Search for Amazon S3** (zero-ingestion SPL queries over S3 Parquet/JSON/CSV backed by AWS Glue or **Apache Iceberg REST catalogs** like Nessie/Polaris).
  * Edge Processor supports `ocsf` / `to_ocsf` SPL2 commands to normalize raw logs into OCSF at the edge before routing to S3 or Splunk indexes.
* **Documented Limitations:**
  * *Architectural / Unavailable:* **Federated Search for Amazon S3 is restricted to Splunk Cloud Platform deployments hosted on AWS regions**—it is **not supported** on GCP, Azure, FedRAMP Moderate/High, or DoD IL5. Federated searches do **not return incremental results** (only after full remote execution completes), enforce subsearch limits (e.g., 10k results / 60s timeouts), disallow certain commands (`sdselect`), and require explicit restore for S3 Glacier Flexible/Deep Archive. Edge Processor `to_ocsf` commands are bound to a **fixed list of Splunk-supported source/event types** and push unrecognized fields into `unmapped`; Edge Processor requires Linux kernel 4.9+ and lacks default FIPS-validated cryptography for internal node-to-node signaling.
  * *Licensing / Config:* Enterprise licensing required for Splunk Cloud, Enterprise Security, and Federated Search scan volume; high-volume hot indexing remains expensive without aggressive Edge Processor pruning.
* **APIs, Integrations & Extension Points:** Splunk REST API, SPL2 pipelines, HTTP Event Collector (HEC), Splunk Add-ons (TAs) for OCSF-to-CIM mapping, Iceberg REST catalog connectors.
* **Overlap with Arch 02:** High conceptual overlap—Edge Processor + OCSF + S3/Iceberg Federated Search mirrors Arch 02's edge-pruned lakehouse pattern, but within a proprietary, AWS-only Splunk Cloud boundary.
* **Research Gaps:** Proprietary SPL2 ecosystem, AWS-only Federated Search constraint, fixed-list `to_ocsf` mappings (no zero-shot schema compiler), and no native cross-cloud/SaaS causality stitcher.

### 2.5 Elastic Security
* **Classification:** Direct Competitor & Complementary
* **Capabilities & Technical Architecture:**
  * Search-driven SIEM/XDR built on Elasticsearch/Lucene, standardized on **Elastic Common Schema (ECS)**.
  * Implements tiered storage (Hot, Warm, Cold, **Frozen Tier**) powered by **Searchable Snapshots** on object storage (S3, Azure Blob, GCS), allowing partially mounted indices to be searched directly without full cluster replicas or manual rehydration.
  * Integrates with **Amazon Security Lake** and OCSF sources via Elastic Integrations / Logstash (`ecs_compatibility => v8`), storing OCSF attributes under `ocsf.*` alongside ECS mappings.
* **Documented Limitations:**
  * *Architectural / Unavailable:* Native schema is **ECS, not OCSF**—ingesting OCSF requires dual-schema mapping or `ocsf.*` namespace nesting. Frozen-tier Searchable Snapshots still rely on Lucene index structures on object storage rather than open columnar Apache Iceberg/Parquet tables, limiting interoperability with external SQL/Spark/DuckDB engines.
  * *Licensing / Config:* **Searchable Snapshots and Frozen Tier require Enterprise (paid) licensing**, not available in the free/Basic tier; Index Lifecycle Management (ILM) tuning is required to control hot/warm SSD costs.
* **APIs, Integrations & Extension Points:** Elasticsearch REST API, ES|QL, Logstash pipelines, Elastic Agent / Beats, Kibana Integrations API.
* **Overlap with Arch 02:** Competes on tiered hot-to-frozen object storage economics; complementary as an optional hot-index/search layer (and shares Lucene/OpenSearch DNA with Timesketch).
* **Research Gaps:** Non-Iceberg storage format for frozen data, ECS-vs-OCSF translation overhead, and no automated entropy-based payload pruning.

### 2.6 Palo Alto Cortex XSIAM
* **Classification:** Direct Competitor
* **Capabilities & Technical Architecture:**
  * Autonomous SOC/SIEM platform built around Palo Alto's proprietary **Extended Data Model (XDM)**, XQL query engine, and automated ML/UEBA incident stitching.
  * Collects telemetry via cloud connectors, **HTTP Log Collector**, and on-premises **Broker VM** (syslog/API forwarding).
* **Documented Limitations:**
  * *Architectural / Unavailable:* **Does not natively ingest or store OCSF** as its internal model—all data must be mapped to proprietary **XDM** via content packs or custom parsers (arbitrary OCSF JSON falls into unparsed/generic buckets without custom parsing). **Broker VM does not retain logs locally** (requires minimum 4 vCPU, 8 GB RAM, 512 GB disk; Syslog Collector capped at **90,000 lps** and **100 ports**). HTTP Log Collector enforces **80,000 eps**, **400 requests/sec**, and a **10 MB hard body limit** per request (recommended 500 records / ~1 MiB batches); API tokens are **displayed only once** upon creation.
  * *Licensing / Config:* Fully proprietary SaaS platform with enterprise ingestion/endpoint licensing; schema drift in upstream SaaS logs breaks XDM parsers unless maintained via Content Hub or external pre-processors (e.g., Cribl/Axoflow).
* **APIs, Integrations & Extension Points:** HTTP Log Collector API, XQL API, Cortex XSIAM Content Hub packs, Broker VM applets.
* **Overlap with Arch 02:** Competes directly on automated incident stitching and multi-source correlation.
* **Research Gaps:** Closed XDM black-box architecture, zero open-lakehouse portability, and strict ingestion payload/rate limits.

### 2.7 Cribl Stream & Cribl Lake
* **Classification:** Direct Competitor (Edge/Lake) & Complementary
* **Capabilities & Technical Architecture:**
  * Vendor-agnostic telemetry pipeline (**Cribl Stream**) paired with turnkey object-storage lake (**Cribl Lake**) and **Cribl Search**.
  * Stream performs edge/in-flight filtering, field reduction/pruning, PII masking, and **OCSF normalization** via reusable **Cribl Packs**, outputting **Parquet** (with **Zstd** compression) to S3, Amazon Security Lake, or Cribl Lake.
  * Cribl Search executes **predicate and projection pushdowns** on Parquet files in S3/Cribl Lake to prune row groups/columns at query time.
* **Documented Limitations:**
  * *Architectural / Unavailable:* Cribl Lake stores gzip-JSON or Parquet in S3, **not native Apache Iceberg tables with open REST catalog time-travel** (though Stream can route to external Iceberg/S3 targets). OCSF mapping relies on manually authored or Marketplace Packs rather than zero-shot schema inference with automated drift regression guards. No built-in cross-vendor identity/causality graph stitcher.
  * *Licensing / Config:* Free self-hosted Stream tier allows up to **1 TB/day** (requires anonymized telemetry reporting back to Cribl); Cribl.Cloud Free tier caps Cribl Lake at **50 GB**. Commercial usage bills in **Cribl Credits** ($1/credit: e.g., ~0.27–0.32 Credits/GB for Cloud Workers, ~0.05 Credits/GB managed Lake, ~0.02 Credits/GB BYOS).
* **APIs, Integrations & Extension Points:** Cribl REST API, JavaScript/custom pipeline functions, Cribl Packs (GitHub/Marketplace), Amazon Security Lake & S3/Parquet destinations.
* **Overlap with Arch 02:** Strongest commercial overlap on edge pruning, OCSF transformation, and dual-routing (pruned hot SIEM + full-fidelity cold S3/Parquet).
* **Research Gaps:** Commercial credit cost at scale, lack of zero-shot OCSF schema compiler/drift guard, and lack of forensic causality stitching.

### 2.8 Tenzir
* **Classification:** Complementary & Integration Partner
* **Capabilities & Technical Architecture:**
  * Open-source, columnar security data pipeline engine powered by **Tenzir Query Language (TQL)** (`Apache-2.0` core engine and package library).
  * Native **OCSF** support (`ocsf_cast`, package mappings, Sigma/YARA execution on OCSF streams) and **native Apache Iceberg** integration via `to_iceberg` and `from_iceberg` operators against **Iceberg REST catalogs** (automatic table creation, hidden partitioning e.g. `[class_uid, day(time)]`, metadata-only schema evolution, and predicate pushdown).
  * Includes a **Tenzir MCP server** enabling AI agents to generate TQL-to-OCSF mapping pipelines.
* **Documented Limitations:**
  * *Architectural / Unavailable:* Focused on streaming ETL and lakehouse I/O—does **not** include a built-in collaborative DFIR timeline UI (like Timesketch) or a dedicated cross-cloud federated IdP causality stitcher (`sts:SourceIdentity` / SAML `SessionIndex` graph).
  * *Licensing / Config:* Core engine built from source and public package library are **Apache 2.0**, while prebuilt packages, the **Tenzir Platform** fleet-management UI, and Sovereign editions require commercial licensing.
* **APIs, Integrations & Extension Points:** TQL pipelines, Iceberg REST catalog I/O, Python/CLI, MCP server, Arrow/Parquet native execution.
* **Overlap with Arch 02:** Very high architectural alignment—Tenzir is a prime candidate building block for Arch 02's OCSF-to-Iceberg pipeline and edge pruning layer.
* **Research Gaps:** Needs empirical benchmarking for forensic entropy pruning (~75% hot index reduction hypothesis, `RSK-07`), drift regression testing, and integration with a causality stitcher.

### 2.9 Open Cybersecurity Schema Framework (OCSF)
* **Classification:** Infrastructure / Standard Foundation
* **Capabilities & Technical Architecture:**
  * Linux Foundation-hosted, vendor-agnostic open security schema (`schema.ocsf.io`), defining hierarchical Categories, Event Classes (e.g., `Authentication`, `API Activity`, `Network Activity`), Objects (`actor`, `device`, `cloud`), **Profiles** (optional mix-ins like `cloud`, `container`, `security_control`), and **Extensions** (registered `class_uid` namespaces for vendor/org extensions).
  * Includes `raw_data` (unparsed original event) and `unmapped` (dictionary for source attributes lacking a core OCSF mapping). Storage-agnostic; commonly serialized to JSON or **Apache Parquet** nested structs.
* **Documented Limitations:**
  * *Architectural / Unavailable:* **`unmapped` has no guaranteed schema stability**—OCSF explicitly warns consumers not to rely on stable structures inside `unmapped`, creating blind spots for typed detections and SQL queries (`OQ-02.1`). Rapid minor-version evolution (1.3 -> 1.4 -> 1.5+) and divergent vendor extensions create dialect drift across producers. Verbose nested JSON increases pre-compression byte size compared to terse native logs.
  * *Licensing / Config:* Open-source (Apache 2.0); governance requires manual schema proposals or custom extension registration.
* **APIs, Integrations & Extension Points:** OCSF Schema Server (`schema.ocsf.io`), JSON Schema definitions, `ocsf-lib` / community compilers.
* **Overlap with Arch 02:** Foundational schema standard for Arch 02.
* **Research Gaps:** Directly motivates Arch 02's **Adaptive OCSF Schema Compiler** (zero-shot inference + drift regression guard) and empirical measurement of SaaS `unmapped` leakage (`OQ-02.1`).

### 2.10 OpenTelemetry (OTel Collector & Weaver)
* **Classification:** Complementary & Integration Partner
* **Capabilities & Technical Architecture:**
  * CNCF observability standard providing the **OpenTelemetry Collector** (receivers, processors, exporters), **Semantic Conventions** (`user.id`, `server.address`, `http.request.method`), and **OTel Weaver** (`otel/weaver` CLI).
  * Collector **Filter Processor** uses **OTTL (OpenTelemetry Transformation Language)** to drop/redact telemetry in-flight. **Weaver** treats telemetry schemas as versioned APIs in YAML, enforcing **OPA/Rego** policies in CI/CD, generating type-safe SDKs/docs, and running `live-check` validation against emitted telemetry.
* **Documented Limitations:**
  * *Architectural / Unavailable:* OTel Semantic Conventions are **APM/observability-first, not DFIR/security-first**—they lack OCSF's rich security event taxonomy (findings, IAM role chains, SAML assertions, threat dispositions) and require explicit OTel-to-OCSF translation. Collector does not natively write Apache Iceberg tables or compute forensic entropy scores for hot/cold payload splitting.
  * *Licensing / Config:* Fully open-source (Apache 2.0); requires custom OTTL/Rego authoring for security use cases.
* **APIs, Integrations & Extension Points:** OTLP (gRPC/HTTP), OTTL expressions, Weaver CLI (YAML + Jinja + Rego/JQ), Collector Go plugin ecosystem.
* **Overlap with Arch 02:** Weaver's schema-first CI/CD validation (`OPA/Rego` + `live-check`) is directly adaptable as the **drift regression guard** pattern for Arch 02's OCSF Schema Compiler.
* **Research Gaps:** Bridging OTel `trace_id`/`span_id` and Weaver schema governance with OCSF security classes and cloud IAM causality.

### 2.11 Apache Iceberg
* **Classification:** Infrastructure Provider / Core Foundation
* **Capabilities & Technical Architecture:**
  * Open table format for petabyte-scale analytic datasets on object storage (S3, GCS, Azure Blob, MinIO).
  * Provides an open **Iceberg REST Catalog** HTTP specification (`GET /v1/config`, server-side optimistic concurrency, credential vending), **Apache Parquet + Zstd** columnar storage (`write.parquet.compression-codec = 'zstd'`), **hidden partitioning** (`year`, `month`, `day`, `hour`, `bucket`, `truncate`) with **partition evolution** (no historical rewrite), **schema evolution**, and **immutable snapshot time travel / rollback / tags & branches**.
  * **PyIceberg** provides a lightweight, JVM-free Python client integrating directly with **DuckDB, Polars, Pandas, and Apache Arrow**—ideal for single-developer feasibility (`Project Charter §3`).
* **Documented Limitations:**
  * *Architectural / Unavailable:* **Not a streaming ingestion engine, parser, or SIEM UI**—requires an upstream writer (e.g., Tenzir, Vector/Flink, PyIceberg) and downstream query engine (DuckDB, Trino, Spark). High-frequency small-file writes create metadata/manifest bloat requiring periodic **compaction** and snapshot expiration jobs. Does not natively perform cross-table graph causality stitching.
  * *Licensing / Config:* Fully open-source (Apache 2.0); requires deploying a lightweight REST catalog (e.g., Apache Polaris, Project Nessie, or SQLite/Postgres-backed catalog for local labs).
* **APIs, Integrations & Extension Points:** Iceberg REST Catalog OpenAPI spec, PyIceberg Python API, DuckDB/Trino/Spark/Athena connectors.
* **Overlap with Arch 02:** Core storage layer of Arch 02's **Tiered Apache Iceberg / Parquet Lakehouse**.
* **Research Gaps:** Optimal compaction cadence, partition layout (`class_uid` + `day(time)`), and Zstd cold-archive pointer linking from hot pruned Iceberg tables.

### 2.12 Timesketch
* **Classification:** Complementary & Integration Partner
* **Capabilities & Technical Architecture:**
  * Open-source, collaborative DFIR timeline analysis platform (created by Google, backed by **OpenSearch**).
  * Organizes investigations into isolated **Sketches** containing multiple timelines (ingested from `.plaso` via Plaso storage reader API, CSV, JSONL, or Pandas DataFrames via **`timesketch-api-client`**).
  * Provides automated **Analyzers**, **Graph** relationship views (entity pivoting across users/IPs/hashes), and **Stories** (structured narrative forensic reports).
* **Documented Limitations:**
  * *Architectural / Unavailable:* **OpenSearch shard & index scaling limits**—historically 1 index per timeline, where exceeding **~150 timelines in a single Sketch** or cluster shard limits (~1,500 shards) causes query/HTTP payload failures. **Immutable OpenSearch field mappings** (`ignore_above: 32766` Lucene DocValues limit; `256` for standard keywords) require deleting/re-importing or reindexing to change field types. Strict Plaso storage reader version coupling (e.g., `20260720`+) and worker memory caps (`PLASO_UPPER_MEMORY_LIMIT`). **Does not natively ingest OCSF Parquet/Iceberg** or perform automated federated cloud identity stitching (`sts:SourceIdentity` / `SessionIndex`).
  * *Licensing / Config:* Open-source (Apache 2.0); single-node Docker Compose deployment is feasible for a single developer, though OpenSearch tuning is required at scale.
* **APIs, Integrations & Extension Points:** Timesketch REST API, `timesketch-api-client` (Python SDK), custom Python Analyzers, Sketch/Story export.
* **Overlap with Arch 02:** Complements Arch 02 as the **human-facing forensic timeline & narrative workbench** fed by Arch 02's Causality Stitcher and Iceberg/DuckDB query results.
* **Research Gaps:** Building an OCSF/Iceberg-to-Timesketch bridge that projects stitched causal subgraphs into Sketches without blowing OpenSearch shard/mapping limits.

---

## 3. Competitive Comparison Matrix

| Existing solution | Provider | Capabilities | Technical approach | Overlap | Limitations | Integration | Research opportunity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AWS Security Lake** | AWS | Managed OCSF v1.x data lake on S3; native AWS log ingestion; Glue/Lake Formation catalog | S3 + Parquet + OCSF + Glue/Iceberg + Athena/OpenSearch | High on OCSF/Parquet storage; none on pruning or causality | Max 50 custom sources/account; no ETL for custom/SaaS; no entropy pruning or IdP stitcher | `CreateCustomLogSource` REST/CLI, S3/SQS subscribers, Athena | Zero-shot SaaS-to-OCSF compiler + cold raw-payload sidecar + causality stitcher |
| **Microsoft Sentinel** | Microsoft | Cloud SIEM + Auxiliary Logs + 12-yr Data Lake; ASIM normalization; KQL/Spark | Azure Monitor Log Analytics + DCRs + managed Data Lake | Medium-High on tiered retention economics | No CMK in Data Lake; no backfill; ASIM unsupported in Data Lake; 32 KB field cap; proprietary lock-in | Logs Ingestion API, DCRs, Sentinel REST API, KQL/Jupyter | Open Iceberg alternative avoiding CMK/ASIM gaps and $4.30/GB Analytics tier |
| **Google SecOps (Chronicle)** | Google Cloud | High-scale cloud SIEM; 12-mo default retention; UDM normalization; BigQuery export | Proprietary UDM + Capacitor/BigQuery + `entity_graph` | Medium on retention & entity graph | Proprietary UDM (not native OCSF); closed storage; BYOBQ/extended retention licensed | `chronicle.googleapis.com` REST API, BYOBQ, Bindplane | Open-source OCSF + Iceberg equivalent with portable causality graph |
| **Splunk** | Splunk (Cisco) | Enterprise SIEM (CIM); Edge Processor (`to_ocsf`); Federated Search for S3/Iceberg | SPL2 Edge Processor + S3 Parquet/Iceberg REST + Federated Search | High on edge-to-Iceberg OCSF pattern | Federated Search AWS-only; no incremental results; fixed `to_ocsf` list; FIPS/kernel limits | HEC, SPL2, Splunk REST API, Iceberg REST catalog | Open, cloud-agnostic edge compiler + non-fixed zero-shot OCSF mapping |
| **Elastic Security** | Elastic | SIEM/XDR; ECS normalization; Hot-Warm-Cold-Frozen Searchable Snapshots | Elasticsearch/Lucene + ECS + S3 Searchable Snapshots | Medium on tiered object-storage economics | Native ECS (not OCSF); Frozen tier is Lucene (non-Iceberg); Searchable Snapshots paid Enterprise | Elasticsearch REST API, ES|QL, Logstash, Security Lake integration | Open Iceberg/Parquet frozen tier queryable by DuckDB/Polars without paid Elastic license |
| **Cortex XSIAM** | Palo Alto Networks | AI-driven SOC/SIEM; XDM normalization; automated incident stitching | Proprietary XDM + Broker VM + HTTP Log Collector + XQL | Medium on automated incident stitching | No native OCSF (XDM only); HTTP 80k eps / 400 rps / 10 MB cap; Broker 90k lps / no local retention | HTTP Log Collector API, XQL API, Content Hub | Transparent, reproducible causality stitcher over open OCSF/Iceberg |
| **Cribl Stream / Lake** | Cribl | Vendor-agnostic telemetry routing, edge reduction, OCSF Packs, Cribl Lake/Search | Stream workers + Parquet/Zstd + S3 pushdowns | Very High on edge pruning & OCSF routing | Credit-based commercial pricing (50 GB free Lake); manual Packs (no zero-shot/drift guard); no Iceberg REST | Cribl REST API, Packs, Amazon Security Lake / S3 Parquet | Open-source forensic entropy pruner + automated schema drift guard |
| **Tenzir** | Tenzir | Open-source TQL streaming pipeline; native OCSF & Iceberg REST I/O; MCP AI mapping | Columnar Arrow/Parquet engine + `to_iceberg`/`from_iceberg` | Very High on OCSF-to-Iceberg pipeline | Platform/prebuilt pkgs commercial; no DFIR timeline UI or IdP causality stitcher | TQL, Iceberg REST catalog, Python/CLI, MCP server | Core pipeline engine for Arch 02; add entropy pruner & causality stitcher |
| **OCSF** | Linux Foundation | Vendor-agnostic security event taxonomy, profiles, extensions | JSON Schema + nested objects (`unmapped`, `raw_data`) | Foundational schema | `unmapped` lacks schema stability; version/extension drift; JSON payload bloat | `schema.ocsf.io`, JSON Schema, Parquet structs | Measure `unmapped` % & bloat (`OQ-02.1`); build Adaptive Schema Compiler |
| **OpenTelemetry** | CNCF | Collector (`filter` OTTL), Semantic Conventions, Weaver schema CLI | OTLP + OTTL + YAML/Rego/Jinja (Weaver) | Complementary on edge filtering & schema CI/CD | APM-focused (lacks security taxonomy); no native Iceberg writer or entropy pruner | OTLP gRPC/HTTP, OTTL, Weaver CLI | Adapt Weaver Rego/live-check pattern for OCSF drift regression guard |
| **Apache Iceberg** | Apache | Open lakehouse table format; ACID, hidden partitioning, time travel | REST Catalog + Parquet/Zstd + Metadata Manifests | Foundational storage layer | Requires external writer/query engine; small-file compaction overhead; no graph stitcher | Iceberg REST spec, PyIceberg, DuckDB/Polars/Spark | Benchmark OCSF `class_uid`+`day(time)` partitioning & Zstd cold sidecar linking |
| **Timesketch** | Google / OSS | Collaborative DFIR timeline analysis, Graph pivoting, Stories | OpenSearch + Plaso + `timesketch-api-client` | Complementary DFIR workbench | ~150 timelines/Sketch & shard limits; immutable Lucene mappings; no native OCSF/Iceberg | REST API, `timesketch-api-client` (Python), Analyzers | Bridge stitched Iceberg causal subgraphs into Timesketch Sketches |

---

## 4. Real Opportunities Categorization

1. **Solved:**
   * *Open columnar lakehouse primitives:* Apache Iceberg + Parquet + Zstd + PyIceberg/DuckDB reliably solve ACID metadata, hidden partitioning, time travel, and low-cost S3 storage without vendor lock-in.
   * *Streaming OCSF-to-Iceberg I/O:* Tenzir (`ocsf_cast` + `to_iceberg`) and Cribl Stream (OCSF Packs + S3 Parquet) demonstrate that in-flight OCSF normalization and columnar routing are technically solved for known, static schemas.
2. **Partially Solved:**
   * *Edge log reduction & tiered retention:* Cribl Stream, Splunk Edge Processor, Sentinel Auxiliary/Data Lake, and Elastic Searchable Snapshots reduce hot SIEM costs, but either require proprietary/paid platforms or drop fields irreversibly without linking pruned hot records to Zstd-compressed cold raw payloads by event UUID.
   * *Schema governance:* OTel Weaver solves schema-first CI/CD validation for APM conventions, but has not been systematically applied to OCSF `unmapped` drift regression across SaaS APIs.
3. **Difficult:**
   * *Cross-platform federated identity causality stitching:* Deterministically linking Okta/Entra sessions -> SAML `SessionIndex` / OIDC `sid` -> AWS `sts:SourceIdentity` (across role chains) -> GCP/Azure/Salesforce actions when `SourceIdentity` is optional and many SaaS apps omit upstream `SessionIndex` (`OQ-02.2`, `RSK-02`).
4. **Expensive / Complex:**
   * *Full-fidelity hot SIEM ingestion:* Ingesting verbose multi-cloud/SaaS JSON and data-plane events (CloudTrail data events at $0.10/100k, Sentinel Analytics at $4.30/GB PAYG, Splunk/XSIAM per-GB/credit tiers) remains financially prohibitive for mid-market enterprises and fixed-margin MSSPs.
5. **Poorly Integrated:**
   * *Lakehouse-to-DFIR workbench handoff:* Security lakes (AWS Security Lake, Iceberg, Sentinel Data Lake) and investigative timeline tools (Timesketch) operate in silos; analysts manually export CSV/JSON slices to load into Timesketch, risking OpenSearch shard/mapping limits.
6. **Unobservable (Blind Spots):**
   * *OCSF `unmapped` & native retention caps:* Forensic-critical SaaS attributes trapped in OCSF's untyped `unmapped` bucket (`OQ-02.1`), combined with short default retention (24h Salesforce EventLogFile, 7d/30d Entra ID) and un-logged data-plane events (`RSK-02`).
7. **Improvable via Independent Extension (Arch 02 Sweet Spot):**
   * A lightweight, **single-developer, open-source** (`Apache-2.0`) stack combining **Tenzir / OTel** (ingestion & pruning) + **Adaptive OCSF Schema Compiler** (Weaver-inspired Rego drift guard + LLM/heuristic zero-shot mapper) + **Apache Iceberg / PyIceberg / DuckDB** (hot pruned + Zstd cold raw-payload lakehouse) + **Cross-Vendor Causality Stitcher** exporting minimal causal subgraphs into **Timesketch**.

---

## 5. Technical Integration Analysis

* **OCSF Ingestion & Normalization Interfaces:**
  * *AWS Security Lake:* Requires OCSF v1.x Apache Parquet files partitioned under `ext/<source-name>/` registered via `CreateCustomLogSource` (`POST /v1/datalake/logsources/custom`).
  * *Tenzir & Cribl:* Tenzir consumes raw JSON/syslog via TQL and emits OCSF directly to Iceberg REST catalogs (`to_iceberg`); Cribl Stream maps via Packs to S3/Security Lake Parquet.
  * *Arch 02 Integration:* Arch 02's **Adaptive OCSF Schema Compiler** can emit TQL/OTTL mapping rules validated against `schema.ocsf.io` JSON schemas using an OTel Weaver-style Rego policy gate, flagging any surge in `unmapped` keys before pipeline deployment.
* **SIEM & Lakehouse APIs / SDKs:**
  * *Apache Iceberg REST Catalog & `PyIceberg`:* Standard HTTP `/v1/config` and table commit endpoints allow Python-native (`pyiceberg` + `duckdb` + `polars`) querying and Zstd Parquet compaction without JVM/Spark overhead.
  * *SIEM Forwarding (Optional Hot Tier):* Pruned, high-entropy OCSF summaries can be forwarded via Azure Monitor Logs Ingestion API (DCR), Splunk HEC, or Cortex XSIAM HTTP Log Collector (respecting XSIAM's 10 MB / 400 rps caps), while full Zstd-compressed `raw_data` resides in Iceberg/S3 keyed by `metadata.uid`.
* **DFIR Timeline Integration (`Timesketch`):**
  * *`timesketch-api-client` (Python SDK):* Arch 02's **Cross-Vendor Causality Stitcher** can query Iceberg via PyIceberg/DuckDB to reconstruct identity/session chains (Okta -> STS `SourceIdentity` -> S3/SaaS) and push *only* the stitched causal subgraph (as a Pandas DataFrame or JSONL) into a Timesketch Sketch via `timesketch_api_client`, avoiding Timesketch's ~150-timeline/Sketch OpenSearch bottleneck.

---

## 6. References & Primary Sources

1. **AWS Security Lake User Guide & Custom Sources** — AWS Documentation (Accessed 2026-12-07). [https://docs.aws.amazon.com/security-lake/latest/userguide/what-is-security-lake.html](https://docs.aws.amazon.com/security-lake/latest/userguide/what-is-security-lake.html) | [https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html)
2. **AWS Security Lake API Reference (`CreateCustomLogSource`)** — AWS Documentation (Accessed 2026-12-07). [https://docs.aws.amazon.com/security-lake/latest/APIReference/API_CreateCustomLogSource.html](https://docs.aws.amazon.com/security-lake/latest/APIReference/API_CreateCustomLogSource.html)
3. **Microsoft Sentinel Data Tiers, Data Lake & ASIM Documentation** — Microsoft Learn (Accessed 2026-12-07). [https://learn.microsoft.com/en-us/azure/sentinel/data-tiers-overview](https://learn.microsoft.com/en-us/azure/sentinel/data-tiers-overview) | [https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-data-lake-overview](https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-data-lake-overview) | [https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-asim](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-asim)
4. **Microsoft Sentinel Pricing** — Microsoft Azure (Accessed 2026-12-07). [https://azure.microsoft.com/en-us/pricing/details/microsoft-sentinel/](https://azure.microsoft.com/en-us/pricing/details/microsoft-sentinel/)
5. **Google Security Operations (Chronicle) UDM, Retention & BigQuery Export** — Google Cloud Documentation (Accessed 2026-12-07). [https://cloud.google.com/chronicle/docs/unified-data-model/udm-overview](https://cloud.google.com/chronicle/docs/unified-data-model/udm-overview) | [https://cloud.google.com/chronicle/docs/administration/data-retention](https://cloud.google.com/chronicle/docs/administration/data-retention) | [https://cloud.google.com/chronicle/docs/reports/bigquery-export](https://cloud.google.com/chronicle/docs/reports/bigquery-export)
6. **Splunk Edge Processor, SPL2 `ocsf` & Federated Search for Amazon S3** — Splunk Documentation (Accessed 2026-12-07). [https://docs.splunk.com/Documentation/SplunkCloud/latest/EdgeProcessor/AboutEdgeProcessor](https://docs.splunk.com/Documentation/SplunkCloud/latest/EdgeProcessor/AboutEdgeProcessor) | [https://docs.splunk.com/Documentation/SplunkCloud/latest/Search/AboutFederatedSearchS3](https://docs.splunk.com/Documentation/SplunkCloud/latest/Search/AboutFederatedSearchS3)
7. **Elastic Common Schema (ECS), Searchable Snapshots & Amazon Security Lake Integration** — Elastic Documentation (Accessed 2026-12-07). [https://www.elastic.co/guide/en/ecs/current/ecs-reference.html](https://www.elastic.co/guide/en/ecs/current/ecs-reference.html) | [https://www.elastic.co/guide/en/elasticsearch/reference/current/searchable-snapshots.html](https://www.elastic.co/guide/en/elasticsearch/reference/current/searchable-snapshots.html) | [https://docs.elastic.co/en/integrations/aws_security_lake](https://docs.elastic.co/en/integrations/aws_security_lake)
8. **Palo Alto Networks Cortex XSIAM Documentation (HTTP Log Collector & Broker VM)** — Palo Alto Networks (Accessed 2026-12-07). [https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-Documentation](https://docs-cortex.paloaltonetworks.com/r/Cortex-XSIAM/Cortex-XSIAM-Documentation)
9. **Cribl Stream, Cribl Lake & Pricing Documentation** — Cribl Docs (Accessed 2026-12-07). [https://docs.cribl.io/stream/](https://docs.cribl.io/stream/) | [https://docs.cribl.io/lake/](https://docs.cribl.io/lake/) | [https://docs.cribl.io/cribl-as-a-service/pricing/](https://docs.cribl.io/cribl-as-a-service/pricing/)
10. **Tenzir Documentation (`to_iceberg`, `from_iceberg`, OCSF & Licensing)** — Tenzir Docs (Accessed 2026-12-07). [https://docs.tenzir.com/](https://docs.tenzir.com/) | [https://docs.tenzir.com/operators/to_iceberg](https://docs.tenzir.com/operators/to_iceberg) | [https://github.com/tenzir/tenzir](https://github.com/tenzir/tenzir)
11. **Open Cybersecurity Schema Framework (OCSF)** — Linux Foundation / OCSF (Accessed 2026-12-07). [https://schema.ocsf.io/](https://schema.ocsf.io/) | [https://github.com/ocsf/ocsf-schema](https://github.com/ocsf/ocsf-schema)
12. **OpenTelemetry Collector, Semantic Conventions & Weaver** — CNCF / OpenTelemetry (Accessed 2026-12-07). [https://opentelemetry.io/docs/collector/](https://opentelemetry.io/docs/collector/) | [https://opentelemetry.io/docs/specs/semconv/](https://opentelemetry.io/docs/specs/semconv/) | [https://github.com/open-telemetry/weaver](https://github.com/open-telemetry/weaver)
13. **Apache Iceberg Specification & PyIceberg** — Apache Software Foundation (Accessed 2026-12-07). [https://iceberg.apache.org/docs/latest/](https://iceberg.apache.org/docs/latest/) | [https://iceberg.apache.org/spec/](https://iceberg.apache.org/spec/) | [https://py.iceberg.apache.org/](https://py.iceberg.apache.org/)
14. **Timesketch Documentation & Python API Client** — Timesketch / Google (Accessed 2026-12-07). [https://timesketch.org/](https://timesketch.org/) | [https://timesketch.org/guides/user/api-client/](https://timesketch.org/guides/user/api-client/) | [https://github.com/google/timesketch](https://github.com/google/timesketch)
