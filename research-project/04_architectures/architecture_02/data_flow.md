# Data Flow & Iceberg Lakehouse Storage Lifecycle

## Section F: End-to-End Dual-Path Data Flow & Cold Rehydration

Architecture 02 separates **fast analytical/stitching queries** from **lossless evidentiary preservation** using a dual-path pipeline inside Tenzir, joined deterministically on `(metadata.uid, raw_sha256)`.

### F.1 Ingestion, Normalization & Dual-Routing Stages
1. **Collection & Lag-Tolerant Watermarking:** Tenzir collectors poll/receive SaaS APIs (Okta System Log, Google Workspace Reports, Salesforce EventLogFile) and cloud buckets (CloudTrail S3, Entra ID Event Hub, GCP Pub/Sub). To handle variable provider delivery lags (e.g., AWS 15-min SLA, Google Workspace multi-hour lag, Okta `429` throttling), collectors checkpoint high-watermarks with a **4-hour lookback overlap** and deduplicate on `(source_vendor, native_event_id)` before OCSF mapping.
2. **Pre-Normalization Cryptographic Anchoring:** Immediately upon receipt, the raw JSON event is serialized to canonical UTF-8 bytes, hashed (`raw_sha256`), and assigned a UUIDv7 `metadata.uid` plus `raw_uri`.
3. **OCSF Mapping & Drift Probe:** Tenzir applies the version-pinned TQL `ocsf_cast` pipeline. Non-standard fields land in `unmapped`; a lightweight streaming side-tap samples `unmapped` key ratios and emits metrics to the Weaver/Rego drift monitor (`OQ-02.1`).
4. **Forensic-Safe Entropy Pruning & Split:**
   * **Path A (Hot Tier -> `ocsf_hot_events`):** Events matching the **Causal-Pivot Allowlist** (`Authentication [3002]`, `Account Change [3001]`, `Authorize Session`, `AssumeRole*`, `API Activity [6003]` control-plane mutations) retain full typed OCSF attributes. High-volume non-pivot events (e.g., routine `S3:GetObject`, repetitive read-only Graph API calls) have low-entropy non-core fields ($H_{\text{norm}}(f) < \tau_H$) stripped from the hot struct, while preserving $\mathcal{F}_{\text{core}}$, `pruning_manifest`, `raw_sha256`, and `raw_uri`.
   * **Path B (Cold Tier -> `ocsf_cold_raw`):** 100% of events are routed intact as `(metadata.uid, time, source_vendor, raw_sha256, raw_data)` to Parquet files compressed with **Zstd level 9**.
5. **On-Demand Cold Rehydration:** When the Causality Stitcher or a DFIR analyst in Timesketch pivots on a pruned hot event, the **Cold Rehydration Resolver** issues a partition-pruned DuckDB/PyIceberg lookup (`WHERE day = ... AND metadata.uid IN (...)`), verifies `SHA256(raw_data) == raw_sha256`, and returns the byte-exact original JSON payload.

### F.2 Diagram 3: End-to-End Data-Flow & Dual-Tier Routing

```mermaid
flowchart LR
    RAW["Raw Cloud / SaaS JSON"] -->|"4h Overlap Watermark + Dedup"| HASH["Canonicalize + Compute raw_sha256 + UUIDv7"]
    HASH --> MAP["Tenzir TQL OCSF v1.x Mapper"]
    MAP -->|"Sample unmapped keys"| DRIFT["Rego Drift Monitor (OQ-02.1)"]
    MAP --> GATE{"Causal-Pivot Allowlist?"}

    GATE -->|"Yes: Identity / Control-Plane"| HOT_FULL["Hot Event (Full Typed OCSF + Cold URI)"]
    GATE -->|"No: High-Volume Data-Plane"| PRUNE["Entropy Scorer: Drop Low-H Non-Core Fields"]
    PRUNE --> HOT_PRUNED["Hot Event (F_core + pruning_manifest + Cold URI)"]

    HASH -->|"100% Untouched Original"| COLD_BUF["Cold Buffer (Zstd Level 9)"]

    HOT_FULL --> ICE_HOT["Iceberg: ocsf_hot_events [class_uid, day]"]
    HOT_PRUNED --> ICE_HOT
    COLD_BUF --> ICE_COLD["Iceberg: ocsf_cold_raw [day, source_vendor]"]

    ICE_HOT -->|"DuckDB Predicate Pushdown"| STITCH["Hybrid Causality Stitcher"]
    STITCH -->|"Pivot metadata.uid + raw_sha256"| REHYD["Cold Rehydration Resolver"]
    ICE_COLD -->|"Partition-Pruned Lookup"| REHYD
    REHYD -->|"Verified Byte-Exact JSON"| STITCH
    STITCH -->|"Minimal POI Subgraph"| TS["Timesketch Sketch"]
```

---

## Section G: Iceberg Table Layout, Compaction & 180-Day Retention Lifecycle

### G.1 Table Schemas & Hidden Partitioning

| Table Name | Partition Spec (Hidden) | Sort Order | Compression | Target File Size | Retention Policy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `forensics.ocsf_hot_events` | `[class_uid, day(time)]` | `(time ASC, actor_user_uid ASC)` | Parquet + Zstd (Level 3) | 128 MB | 90–180 days hot (configurable) |
| `forensics.ocsf_cold_raw` | `[day(time), source_vendor]` | `(time ASC, metadata_uid ASC)` | Parquet + Zstd (Level 9) | 256 MB | >= 180 days (CISA CSRB baseline) |
| `forensics.causality_edges` | `[day(edge_time)]` | `(sketch_id ASC, confidence DESC)` | Parquet + Zstd (Level 3) | 64 MB | >= 180 days (auditability of stitched graphs) |

### G.2 Compaction & Snapshot Management
* **Small-File Mitigation:** Streaming micro-batches from Tenzir (flushed every 60 seconds or 50,000 events) generate small Parquet files. A scheduled Python/PyIceberg + DuckDB maintenance job runs every **6 hours** to bin-pack data files within closed hourly/daily partitions to 128 MB (hot) / 256 MB (cold).
* **Immutable Time-Travel:** Iceberg snapshots are retained for **180 days** (`history.expire.max-snapshot-age-ms = 15552000000`) to ensure investigators can reproduce exact query states as of any historical incident timestamp.
