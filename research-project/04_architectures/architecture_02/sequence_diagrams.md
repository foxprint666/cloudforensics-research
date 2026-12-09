# Sequence Diagrams & Hybrid Causality Walkthrough

## Section L: End-to-End Operational & Incident-Response Sequences

### L.1 Sequence Overview
1. **Ingestion, Drift Probe & Dual-Tier Commit:** Tenzir pulls raw telemetry, computes `raw_sha256` and `metadata.uid`, normalizes to OCSF v1.x, checks `unmapped` ratios against OPA/Rego, retains full fields for identity/control-plane pivots while entropy-pruning verbose non-core fields, and commits atomically to `ocsf_hot_events` and `ocsf_cold_raw` via the Iceberg REST Catalog.
2. **Incident Investigation, Hybrid Stitching & Cold Rehydration:** An analyst submits seed IOCs/principals to `stitcher-api`. DuckDB/PyIceberg scans `ocsf_hot_events` with `[class_uid, day(time)]` partition pruning, executes Pass 1 (deterministic anchors) and Pass 2 (bounded probabilistic fallback), exports *only* the minimal POI subgraph (<150 timelines) to Timesketch, and rehydrates byte-exact `raw_data` from `ocsf_cold_raw` on demand with SHA-256 verification.

### L.2 Diagram 4: End-to-End Ingestion, Stitching & Rehydration Sequence

```mermaid
sequenceDiagram
    autonumber
    participant SRC as Cloud / SaaS Logs
    participant TNZ as Tenzir Edge Pipeline
    participant REGO as Weaver / Rego Gate
    participant ICE as Iceberg REST + MinIO
    participant ST as Hybrid Stitcher (DuckDB)
    participant TS as Timesketch

    rect rgb(235, 245, 255)
        Note over SRC,ICE: Phase 1: Edge Ingestion, Drift Check & Dual-Tier Commit
        SRC->>TNZ: Raw JSON events (Okta, CloudTrail, Entra, Salesforce)
        TNZ->>TNZ: Canonicalize UTF-8 + compute raw_sha256 + UUIDv7 metadata.uid
        TNZ->>TNZ: TQL ocsf_cast normalization (OCSF v1.x)
        TNZ-->>REGO: Sample unmapped_key_ratio (OQ-02.1)
        REGO-->>TNZ: DriftReport (pass / warn / DriftAlert)
        TNZ->>TNZ: Pivot Allowlist + Shannon Entropy Pruner (OQ-02.3)
        par Dual-Write Commit
            TNZ->>ICE: Commit pruned OCSF + raw_sha256 + raw_uri -> ocsf_hot_events
        and
            TNZ->>ICE: Commit lossless Zstd L9 raw_data -> ocsf_cold_raw
        end
    end

    rect rgb(240, 250, 240)
        Note over ICE,TS: Phase 2: Hybrid Causality Stitching & Subgraph Export (OQ-02.2)
        ST->>ICE: DuckDB/PyIceberg scan ocsf_hot_events [class_uid, day(time)]
        ICE-->>ST: Pruned pivot & data-plane rows
        ST->>ST: Pass 1: Link SAML SessionIndex / OIDC sid / sts:SourceIdentity (conf=1.0)
        ST->>ST: Pass 2: Bounded fallback (dt<=300s, IP/ASN/UA, conf<=0.85)
        ST->>TS: timesketch-api-client: Export minimal POI subgraph (<150 timelines)
    end

    rect rgb(255, 245, 235)
        Note over ICE,TS: Phase 3: On-Demand Cold Rehydration
        TS->>ST: Analyst requests full payload for metadata.uid
        ST->>ICE: Query ocsf_cold_raw WHERE day=... AND metadata.uid=...
        ICE-->>ST: Zstd-compressed raw_data + raw_sha256
        ST->>ST: Verify SHA256(raw_data) == expected raw_sha256
        ST-->>TS: Return verified byte-exact original JSON
    end
```

---

## Section M: Deterministic-First vs. Probabilistic-Fallback Stitching Walkthrough (`OQ-02.2`)

Consider a 4-hop intrusion: **Okta Login $\rightarrow$ AWS `AssumeRoleWithSAML` (Role A) $\rightarrow$ AWS `AssumeRole` (Role B) $\rightarrow$ Salesforce Report Export**:
1. **Hop 1 (Okta $\rightarrow$ AWS Role A):** Okta logs `session_id` / SAML `SessionIndex = "id-991a"`. AWS CloudTrail logs `AssumeRoleWithSAML` with `SamlProviderArn` and `SourceIdentity = "alice@corp.com"` (if configured). Stitcher emits a **`deterministic`** edge (`confidence = 1.0`, `anchor_mechanism = "saml_session_index"`).
2. **Hop 2 (AWS Role A $\rightarrow$ AWS Role B):** Role A chains to Role B via `sts:AssumeRole`. If `sts:SourceIdentity` is enforced in IAM trust policies, CloudTrail propagates `SourceIdentity = "alice@corp.com"` (`deterministic`, `confidence = 1.0`). If `sts:SourceIdentity` was *not* configured (legacy IAM), Pass 1 cannot link the hop; Pass 2 evaluates `AccessKeyId` / `invokedBy` / temporal proximity ($\Delta t = 4\text{ s}$) + identical source IP/UA and emits a **`probabilistic`** edge (`confidence = 0.78`, `anchor_mechanism = "temporal_ip_asn_ua_heuristic"`).
3. **Hop 3 (Okta/Entra $\rightarrow$ Salesforce Report Export):** Salesforce `EventLogFile` omits upstream SAML `SessionIndex`. Pass 2 scores `alice@corp.com` username match + $\Delta t = 42\text{ s}$ + matching corporate ASN/UA, emitting a **`probabilistic`** edge (`confidence = 0.68`). If `src_endpoint.ip` is a shared corporate VPN egress, `nat_ambiguity_flag = true` is set and IP weight is attenuated $0.25\times$.
