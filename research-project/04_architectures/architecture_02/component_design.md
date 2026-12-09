# Component Design & Forensic Entropy Reduction Model

## Section D: Detailed Component Specifications

### D.1 Component 1: Adaptive OCSF Schema Compiler & Weaver/Rego Drift Guard (`Category C`)
* **Responsibility:** Translates heterogeneous cloud/SaaS JSON payloads into typed **OCSF v1.x** events (`Authentication [3002]`, `API Activity [6003]`, `Account Change [3001]`, `Network Activity [4001]`) while preventing silent semantic loss into OCSF's untyped `unmapped` dictionary (`OQ-02.1`).
* **Internal Submodules:**
  1. **Mapping Generator (Offline / Human-in-the-Loop):** Uses `ocsf/ocsf-schema-compiler` JSON definitions + optional LLM/Tenzir MCP assistance to propose TQL `ocsf_cast` mapping templates for new SaaS connectors (e.g., Salesforce `EventLogFile`, Okta `SystemLog`). **Strict Guardrail:** LLM-generated mappings *never* auto-deploy to production; they must pass CI/CD Rego validation and human sign-off to prevent hallucinated type casts that break SQL/Sigma rules.
  2. **Weaver-Adapted Rego Drift Gate (CI/CD + Streaming Probe):** Adapts OpenTelemetry Weaver's `live-check` + OPA/Rego pattern to OCSF. Evaluates a sliding window of mapped events against `policies/ocsf_drift.rego` to measure:
     * `unmapped_key_ratio`: fraction of non-null leaf attributes landing in `unmapped`.
     * `unmapped_spike_delta`: percentage increase in distinct `unmapped` keys relative to the pinned connector baseline.
     * `critical_field_presence`: mandatory presence of `metadata.uid`, `time`, `class_uid`, `actor.user.uid` (or `actor.session.uid`), and `src_endpoint.ip`.
  * **Action on Drift:** CI/CD **blocks** mapping promotion if `unmapped_key_ratio > 0.15` or mandatory fields are missing; runtime probe emits a `DriftAlert` event (`class_uid: 2004` / internal metric) without dropping raw ingestion.

### D.2 Component 2: Forensic-Safe Edge Entropy Pruner & Dual-Router (`Category D`, `OQ-02.3`)
* **Responsibility:** Reduces hot-tier Iceberg/Parquet byte footprint (~75% target) in-flight while guaranteeing **zero loss of causal DFIR pivots** and **100% lossless cold recovery**.
* **Internal Submodules:**
  1. **Canonicalizer & Cryptographic Linker:** Before any pruning, computes `raw_sha256 = SHA256(canonical_utf8_raw_bytes)` and assigns a deterministic/UUIDv7 `metadata.uid` plus `raw_uri = "iceberg://ocsf_cold_raw#<day_partition>/<metadata.uid>"`.
  2. **Mandatory Pivot Preservation Gate (Deterministic Allowlist):** Evaluates OCSF `class_uid`, `activity_id`, and identity/boundary predicates *before* entropy scoring. Any event matching the **Causal-Pivot Invariant** (Section E.2) bypasses field dropping and is routed at full hot-column fidelity.
  3. **Streaming Field-Entropy Scorer:** Maintains a sliding Count-Min / frequency sketch per `(source_vendor, class_uid, field_path)` over a configurable window $W$ (default $W = 10,000$ events or $1\text{ hour}$). Computes normalized Shannon entropy $H_{\text{norm}}(f)$ and conditional information loss $\Delta I(f)$ (defined in Section E.1). Low-entropy, non-pivot verbose fields (e.g., repetitive `http_request.headers.user_agent` boilerplate, redundant nested `cloud.organization` metadata, verbose `resources[].data` blobs) are pruned from the hot OCSF struct, while a compact `pruning_manifest` array records which field paths were stripped.
  4. **Dual-Router:** Emits the pruned record to `ocsf_hot_events` and the untouched original payload (with `metadata.uid`, `time`, `raw_sha256`) to `ocsf_cold_raw`.

### D.3 Component 3: Tiered Apache Iceberg / Parquet Lakehouse (`Category A`)
* **Responsibility:** Durable, ACID-compliant, vendor-neutral storage for both pruned hot analytics and lossless cold raw evidence.
* **Configuration:**
  * **Catalog:** Iceberg REST Catalog (`PyIceberg` compatible, SQLite/Postgres backend for single-dev; Polaris/Nessie for multi-node).
  * **Hot Table (`forensics.ocsf_hot_events`):** Hidden partitioning `[class_uid, day(time)]`, Parquet v2 with `Zstd` (level 3 for fast write/scan), sorted by `(time, actor.user.uid)`.
  * **Cold Table (`forensics.ocsf_cold_raw`):** Hidden partitioning `[day(time), source_vendor]`, Parquet v2 with `Zstd` (level 9 for maximum compression of JSON `raw_data` blobs).
  * **Lifecycle:** Compaction daemon merges small Parquet files every 6 hours (`target-file-size-bytes = 134217728` / 128 MB); snapshot retention >= 180 days (CISA CSRB baseline).

### D.4 Component 4: Hybrid Cross-Vendor Causality Stitcher & Timesketch Exporter (`Category D`, `OQ-02.2`)
* **Responsibility:** Reconstructs multi-cloud identity and execution lineage across `IdP (Okta / Entra ID) -> Cloud STS (AWS / GCP / Azure) -> SaaS (Workspace / Salesforce)` over Iceberg via DuckDB/PyIceberg, and projects minimal POI subgraphs into Timesketch.
* **Two-Tier Stitching Algorithm:**
  1. **Pass 1 — Deterministic Anchor Stitching (`edge_type = "deterministic"`, `confidence = 1.0`):**
     * Links Okta/Entra authentication events to AWS `AssumeRoleWithSAML` via exact match on SAML `SessionIndex` or OIDC `sid`.
     * Links AWS `AssumeRole` chains across accounts/roles via `sts:SourceIdentity` (which AWS persists across role chains when configured in IAM trust policies).
     * Links downstream API calls (`GetObject`, `CreateAccessKey`) to STS sessions via `session.credential_uid` (`AccessKeyId`) + `session.uid`.
  2. **Pass 2 — Bounded Probabilistic Fallback (`edge_type = "probabilistic"`, `confidence ∈ [0.15, 0.85]`):**
     * Invoked *only* when deterministic anchors (`SourceIdentity`, `SessionIndex`, `sid`) are absent (e.g., `AssumeRoleWithWebIdentity`, legacy IAM, or SaaS logs omitting session IDs).
     * Evaluates bounded candidate pairs within $\Delta t \in [0, 300\text{ s}]$ using weighted feature similarity:
       $$C_{\text{prob}}(u, v) = w_t \cdot \exp\left(-\frac{\Delta t}{\tau}\right) + w_{\text{ip}} \cdot \mathbb{I}(\text{ip}_u = \text{ip}_v) + w_{\text{asn}} \cdot \mathbb{I}(\text{asn}_u = \text{asn}_v) + w_{\text{ua}} \cdot \text{Sim}(\text{UA}_u, \text{UA}_v)$$
       where $w_t + w_{\text{ip}} + w_{\text{asn}} + w_{\text{ua}} = 0.85$ (capped strictly below $1.0$ to prevent conflation with deterministic anchors), and edges below $\theta_{\min} = 0.45$ are pruned.
     * **NAT/VPN Penalty:** If `ip_u` matches a known corporate NAT/VPN egress or Tor exit ASN, $w_{\text{ip}}$ is automatically attenuated by $0.25\times$ and `nat_ambiguity_flag = true` is attached to the edge.
  3. **Minimal Subgraph Projection (`ProvX`-inspired) & Timesketch Export:**
     * Extracts the $k$-hop causal neighborhood ($k \le 4$) around seed IOCs/principals, collapses redundant leaf nodes, and exports at most **10–25 grouped timelines** per Sketch via `timesketch-api-client` (well below OpenSearch's ~150-timeline/Sketch ceiling).

### D.5 Diagram 2: Detailed Component Architecture

```mermaid
flowchart TB
    subgraph C1["Component 1: Adaptive OCSF Schema Compiler & Drift Guard"]
        OCC["ocsf-schema-compiler (v1.x JSON)"]
        TQL["TQL Mapping Templates"]
        REGO["OPA / Rego Drift Gate (unmapped_key_ratio)"]
        OCC --> TQL
        TQL --> REGO
    end

    subgraph C2["Component 2: Forensic-Safe Edge Entropy Pruner"]
        CAN["Canonicalizer & SHA-256 Linker"]
        PIV["Causal-Pivot Allowlist Gate"]
        ENT["Streaming Shannon Entropy Scorer"]
        DROUT["Dual-Router"]
        CAN --> PIV
        PIV -->|"Pivot Event (Full Hot)"| DROUT
        PIV -->|"Non-Pivot Event"| ENT
        ENT -->|"Pruned OCSF + pruning_manifest"| DROUT
    end

    subgraph C3["Component 3: Tiered Iceberg Lakehouse"]
        REST["Iceberg REST Catalog"]
        HOT_T["ocsf_hot_events (Parquet/Zstd L3)"]
        COLD_T["ocsf_cold_raw (Parquet/Zstd L9)"]
        COMP["Compaction & Snapshot Manager"]
        REST --- HOT_T
        REST --- COLD_T
        COMP --> HOT_T
        COMP --> COLD_T
    end

    subgraph C4["Component 4: Hybrid Causality Stitcher & Timesketch Bridge"]
        DUCK["DuckDB + PyIceberg Query Engine"]
        DET["Pass 1: Deterministic Anchor Linker (conf = 1.0)"]
        PROB["Pass 2: Probabilistic Fallback Scorer (conf <= 0.85)"]
        SUB["Minimal POI Subgraph Extractor"]
        TSAPI["timesketch-api-client Exporter"]
        DUCK --> DET
        DET -->|"Missing SourceIdentity / sid"| PROB
        DET --> SUB
        PROB --> SUB
        SUB --> TSAPI
    end

    TQL --> CAN
    DROUT -->|"Hot Stream"| HOT_T
    DROUT -->|"Cold Stream"| COLD_T
    HOT_T --> DUCK
    COLD_T -.->|"On-Demand Rehydration (metadata.uid)"| DUCK
```

---

## Section E: Exact Information-Loss Measurement & Forensic-Safe Entropy Model (`OQ-02.3`)

To resolve `OQ-02.3` without falling into `RADAR`'s 14.4% rare-trace drop failure mode, Architecture 02 defines **three formal, measurable invariants** governing edge field reduction:

### E.1 Mathematical Formulation of Field-Level Information Loss
Let an incoming OCSF-normalized event $e$ be a set of leaf `(path, value)` pairs $\{(f_i, v_i)\}_{i=1}^m$. Over a sliding window $W$ of events sharing `(source_vendor, class_uid)`:

1. **Empirical Field-Value Shannon Entropy:**
   $$H(f_i) = -\sum_{v \in \mathcal{V}_i} p(v) \log_2 p(v), \qquad H_{\text{norm}}(f_i) = \frac{H(f_i)}{\log_2 |\mathcal{V}_i|} \in [0, 1]$$
   where $|\mathcal{V}_i|$ is the observed cardinality of field $f_i$ in window $W$ ($H_{\text{norm}} = 0$ if $|\mathcal{V}_i| \le 1$, i.e., constant boilerplate).
2. **Causal-Class Mutual Information & Relative Information Loss ($\Delta I_{\text{rel}}$):**
   Let $Y \in \{0, 1\}$ denote whether an event belongs to a security-relevant state transition (e.g., privilege change, failed auth, cross-account STS, external share). The mutual information $I(f_i; Y)$ measures how much knowing field $f_i$ reduces uncertainty about $Y$. When a subset of fields $S \subset F$ is pruned from the hot tier, the **exact hot-tier information loss** is:
   $$\Delta I_{\text{hot}}(S) = I(F; Y) - I(F \setminus S; Y) \ge 0, \qquad \Delta I_{\text{rel}}(S) = \frac{\Delta I_{\text{hot}}(S)}{I(F; Y)} \in [0, 1]$$
   And the **per-event Byte Reduction Ratio** is:
   $$R_{\text{bytes}}(e) = 1 - \frac{\text{bytes}(\text{hot}(e))}{\text{bytes}(\text{full\_ocsf}(e))}$$

### E.2 The Forensic-Safe Pruning Contract (Zero-Pivot-Drop Invariant)
A pruning policy $\pi$ is **forensic-safe** if and only if all three conditions hold simultaneously:
1. **Zero Causal-Pivot Field Drop:** Any field $f_i$ in the **Protected Forensic Core Set** $\mathcal{F}_{\text{core}}$ is *never* pruned from the hot tier, regardless of $H_{\text{norm}}(f_i)$:
   $$\mathcal{F}_{\text{core}} = \{ \texttt{metadata.uid}, \texttt{time}, \texttt{class\_uid}, \texttt{activity\_id}, \texttt{status\_id}, \texttt{actor.*}, \texttt{src\_endpoint.ip}, \texttt{dst\_endpoint.*}, \texttt{session.*}, \texttt{cloud.*}, \texttt{resources[].uid}, \texttt{unmapped.\_critical} \}$$
2. **Zero Event-Level Dropping:** Unlike `RADAR` (which drops entire rare traces), Architecture 02 **never drops entire events** at the edge pruner. Repetitive events may have non-core verbose fields stripped from `ocsf_hot_events`, but 100% of events are retained in `ocsf_hot_events` (as minimal pivot-preserving rows) and 100% of original payloads are retained in `ocsf_cold_raw`.
3. **Cryptographic & URI Cold-Traceability Guarantee:** Every row in `ocsf_hot_events` satisfies:
   $$\text{Verify}(e_{\text{hot}}) \iff \exists\, e_{\text{cold}} \in \texttt{ocsf\_cold\_raw} \text{ s.t. } e_{\text{cold}}.\texttt{metadata.uid} = e_{\text{hot}}.\texttt{metadata.uid} \;\land\; \text{SHA256}(e_{\text{cold}}.\texttt{raw\_data}) = e_{\text{hot}}.\texttt{raw\_sha256}$$
   Consequently, **total system information loss across Hot + Cold tiers is strictly $0.0\%$** ($\Delta I_{\text{total}} = 0$), while hot-tier relative information loss $\Delta I_{\text{rel}}(S)$ is bounded and measured empirically in `testing_strategy.md` against the ~75% hot-byte reduction target.
