# Limitations, Category E Exclusions & Failure/Recovery Architecture

## Section N: Explicit Category E Exclusions & Architectural Boundaries

Per Stage 3 prior-art findings ([`novelty_arch02.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch02.md), [`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md)) and [`TD-004`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L17-L25), Architecture 02 explicitly enforces the following hard boundaries:

1. **Category E Exclusion — No Universal Deterministic Cross-Cloud Lineage:**
   * Architecture 02 **cannot** deterministically reconstruct cross-cloud/SaaS identity lineage when upstream IdPs, IAM trust policies, or SaaS audit APIs omit `sts:SourceIdentity`, SAML `SessionIndex`, or OIDC `sid` (for example, `AssumeRoleWithWebIdentity` does not auto-map OIDC `sub` into `sts:SourceIdentity`, legacy AWS IAM roles omit `sts:SetSourceIdentity`, and Salesforce/Google Workspace audit logs routinely omit upstream `SessionIndex`).
   * Where deterministic anchors are absent, the stitcher falls back to bounded probabilistic heuristics (`confidence <= 0.85`). Under shared corporate NATs, VPNs, or attacker Tor/proxy rotation, probabilistic precision degrades and edges are explicitly flagged (`nat_ambiguity_flag: true`) rather than presented as ground-truth causality.
2. **No Autonomous LLM Schema Promotion (`OQ-02.1`):**
   * Zero-shot LLM/MCP OCSF mapping is restricted to offline template proposal. Automated runtime promotion of `unmapped` fields into typed OCSF columns without human-in-the-loop CI/CD review is excluded to prevent hallucinated type casts that silently break Sigma/SQL detections.
3. **No Retroactive Recovery of Un-Logged Provider Events:**
   * Architecture 02 cannot recover events that expired prior to collector onboarding (e.g., 24-hour Salesforce `EventLogFile` without Shield, 7-day Entra ID Free) or data-plane events never enabled at the cloud provider (e.g., S3 `GetObject` without CloudTrail Data Events).
4. **Entropy Pruning Trade-Off on Identity-Heavy SaaS Logs (`OQ-02.3`):**
   * Because the Causal-Pivot Allowlist protects all identity, authentication, and control-plane events in full hot fidelity, tenants dominated by authentication/IAM chatter (rather than verbose S3/VPC data-plane logs) will achieve less than the ~75% hot-byte reduction target. Full cold fidelity is always preserved in `ocsf_cold_raw`.

---

## Section O: Failure Modes, Degradation & Recovery Architecture

| Failure Mode | Detection Mechanism | Graceful Degradation & Recovery |
| :--- | :--- | :--- |
| **1. Upstream SaaS API Rate-Limiting (`429`) or Delivery Lag** | Collector HTTP status monitor & watermark lag metric | Exponential backoff with jitter; 4-hour overlap lookback window + `(source_vendor, native_event_id)` deduplication prevents missed late-arriving events (e.g., Google Workspace multi-hour lag). |
| **2. Iceberg REST Catalog / MinIO Transient Outage** | `to_iceberg` commit retry failure | Tenzir spools micro-batches to local NVMe write-ahead disk buffer; replays commits idempotently upon catalog recovery without data loss. |
| **3. Small-File Compaction Backlog** | Iceberg partition file-count metric (`> 500` files/partition) | Compaction daemon prioritizes hot partitions queried by DuckDB first, bin-packing to 128 MB Parquet files while preserving snapshot history. |
| **4. Cold Rehydration Hash Mismatch** | `SHA256(raw_data) != raw_sha256` | Resolver sets `hash_verified: false`, raises integrity alert, and queries prior immutable Iceberg snapshots to isolate whether corruption occurred post-commit. |
| **5. Timesketch OpenSearch Shard Ceiling (`~150` timelines)** | Pre-export `timeline_count` guard in `stitcher-api` | Stitcher automatically consolidates events into <= 25 phase-grouped DataFrames or splits overflow into a linked secondary Sketch, never exceeding 149 timelines/Sketch. |

### O.1 Diagram 6: Failure & Recovery Architecture

```mermaid
flowchart TD
    ING["Tenzir Ingestion Stream"] --> API_CHK{"Upstream API 429 or Lag?"}
    API_CHK -->|"Yes"| BACKOFF["Exponential Backoff + 4h Overlap Watermark"]
    BACKOFF --> DEDUP["Dedup on (source_vendor, native_event_id)"]
    API_CHK -->|"No"| DEDUP

    DEDUP --> ICE_CHK{"Iceberg / MinIO Available?"}
    ICE_CHK -->|"No"| SPOOL["Local NVMe Write-Ahead Spool"]
    SPOOL -->|"Retry on Recovery"| COMMIT["Atomic Iceberg Snapshot Commit"]
    ICE_CHK -->|"Yes"| COMMIT

    COMMIT --> COMP_CHK{"Partition Files > 500?"}
    COMP_CHK -->|"Yes"| COMPACT["6h Compaction Daemon (128MB Hot / 256MB Cold)"]
    COMP_CHK -->|"No"| READY["Ready for DuckDB / Stitcher"]
    COMPACT --> READY

    READY --> TS_CHK{"Timesketch Timelines < 150?"}
    TS_CHK -->|"No"| CONSOLIDATE["Collapse to <= 25 Phase Timelines or New Sketch"]
    TS_CHK -->|"Yes"| EXPORT["Export Minimal POI Subgraph"]
    CONSOLIDATE --> EXPORT

    READY --> REHYD["Cold Rehydration Request"]
    REHYD --> HASH_CHK{"SHA256(raw_data) == raw_sha256?"}
    HASH_CHK -->|"Yes"| OK["Return Verified Byte-Exact JSON"]
    HASH_CHK -->|"No"| ALERT["Flag hash_verified=false + Inspect Iceberg Snapshots"]
```
