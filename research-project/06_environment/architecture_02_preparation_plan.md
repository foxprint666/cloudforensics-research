# Architecture 02 Preparation Plan (Stage 6)

**Target Architecture:** Architecture 02 — *Edge-Pruned OCSF Lakehouse & Causality Stitcher* (Priority 1 Runner-Up)  
**Source Feasibility Audit:** [`architecture_02_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_02_feasibility.md), [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md)  
**Stage 6 Boundary:** Preparation and planning **only**. Architecture 02 is **NOT** deployed in Stage 6, and no Arch 02 Compose files or application code are created yet (only `architecture_02/preparation/.gitkeep` exists as a placeholder).

---

## 1. Dependency Inventory

| Layer | Component / Package | Version / Image Target | Host Status & Stage 7+ Action |
| :--- | :--- | :--- | :--- |
| **Ingestion & Pruning** | `tenzir-node` | `ghcr.io/tenzir/tenzir:latest` (v6.9.0+) | Containerized; configure `tenzir.index.lazy-sketches: true` |
| **Catalog & Object Store** | `iceberg-rest` + `MinIO` | `tabulario/iceberg-rest`, `minio/minio` | Containerized; S3-compatible local Parquet v2 + Zstd lakehouse |
| **Schema & Policy Gate** | `ocsf-schema-compiler` + `OPA` | `ocsf/ocsf-schema-compiler`, `openpolicyagent/opa:latest` | `opa` not installed on host; run via Docker or standalone binary |
| **Python Analytics** | `pyiceberg`, `duckdb`, `networkx`, `timesketch-api-client` | Pinned **Python 3.12** via `uv` (`0.10.11` installed) | Host has Python `3.14.3`; must use `uv venv --python 3.12` |
| **Investigation Workbench** | `timesketch` + `opensearch` + `postgres` + `redis` | Official Timesketch Docker stack | Containerized in separate staged Compose profile |

---

## 2. Docker Resource Estimates (Staged Two-Profile Budget)

Because the workstation has **15.71 GiB RAM** (~3.07 GiB free at inspection), running all Arch 02 services simultaneously with Windows 11 + IDE would exhaust physical RAM and trigger OOM kills. Arch 02 MUST be split into two mutually exclusive Compose profiles:

| Profile | Services Included | Memory Caps | Total Profile RAM |
| :--- | :--- | :--- | :---: |
| **`ingest-stitch`** | `tenzir-node` (`2.0 GB`), `iceberg-rest` (`0.25 GB`), `minio` (`0.50 GB`), `stitcher-api` (`1.0 GB`) | Explicit `deploy.resources.limits.memory` | **~3.75 GB** |
| **`workbench`** | `opensearch` (`-Xms1536m -Xmx1536m`, `3.0 GB` cap), `timesketch-web/worker` (`1.5 GB`), `postgres` (`0.25 GB`), `redis` (`0.10 GB`) | Explicit `deploy.resources.limits.memory` | **~4.85 GB** |

---

## 3. Integration Prerequisites

1. **WSL2 Memory & Swap:** Before running Arch 02 (especially `workbench`), `.wslconfig` must allow `memory=10GB` and `swap=4GB` (while closing heavy host browser/IDE tabs), or `6GB` if running `ingest-stitch` alone.
2. **Kernel `vm.max_map_count`:** OpenSearch requires `vm.max_map_count=262144` inside the WSL2 `docker-desktop` Linux kernel (`sysctl -w vm.max_map_count=262144`).
3. **Python 3.12 Isolation:** Provision a dedicated `.venv` using `uv python install 3.12 && uv venv --python 3.12` rather than host Python `3.14.3`.
4. **Disk Allocation:** Reserve ~10–40 GB of the 277.48 GB free `C:` space for Zstd Parquet datasets (100k–10M synthetic events) and OpenSearch indices.

---

## 4. Compatibility Constraints

1. **Python 3.14 Wheel Lag (`timesketch-api-client`):** While `pyiceberg` and `duckdb` (v1.4.2+) support Python 3.14, `timesketch-api-client` and transitive packages (`pandas`, `numpy`, `requests-toolbelt`) risk Windows `MSVC` build failures on `3.14.3`. Pinning Python 3.12 via `uv` eliminates this risk.
2. **Tenzir Sketch Cache Default:** Tenzir defaults `tenzir.index.sketch-cache-bytes` to **1 GiB**, which can push `tenzir-node` past safe limits on a 16 GiB host; `lazy-sketches: true` and `mem_limit: 2g` are mandatory.
3. **OTel Weaver Pattern vs. OTLP:** `open-telemetry/weaver` validates OTLP telemetry rather than raw OCSF JSON files. Arch 02 adapts the *pattern* (schema-driven validation + `OPA/Rego` `ocsf_drift.rego`) rather than piping OCSF JSON into an OTLP gRPC listener.
4. **Timesketch RAM Floor:** Official Timesketch docs list 8 GB RAM minimum / 16 GB recommended. Running `workbench` with OpenSearch capped at `-Xms1536m -Xmx1536m` is viable **only** for minimal POI subgraphs (`<= 25` timelines/Sketch) and **never** concurrently with `ingest-stitch` or Arch 03.

---

## 5. Future Compose Profile Design (`architecture_02` Deferred)

When Arch 02 is implemented in a future stage, `infrastructure/compose/arch02.compose.yaml` will:
1. Define `profiles: ["ingest-stitch"]` for `tenzir-node`, `iceberg-rest`, `minio`, and `stitcher-api` on `arch02_net`.
2. Define `profiles: ["workbench"]` for `opensearch`, `timesketch-web`, `timesketch-worker`, `postgres`, and `redis`, sharing a read-only export volume (`arch02_poi_export`) populated by `stitcher-api`.
3. Enforce a strict operational sequence: `up --profile ingest-stitch` $\rightarrow$ generate/prune/stitch $\rightarrow$ export minimal POI subgraph $\rightarrow$ `down` $\rightarrow$ `up --profile workbench` $\rightarrow$ verify `<= 25` timelines/Sketch.
