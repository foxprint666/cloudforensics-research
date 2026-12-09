# Unified Framework Architecture (Section 4)

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4 Cross-Architecture Synthesis)  
**Scope:** Shared infrastructure evaluation and modular common platform architecture across **Architectures 01–05**.  
**Governing Decisions:** `TD-001` (OSS & Single-Developer Scope), `TD-002` (Modular 5-Architecture Decomposition), `TD-003` (Integrity $\neq$ Admissibility), `TD-004` (Stage 3 Narrowing/Redesign), `TD-005` (Priority 1–3 Ordering).

---

## 4.1 Shared Infrastructure Evaluation Across Architectures 01–05

To avoid both redundant reinvention and premature monolithic coupling (`TD-002`), the eleven candidate shared infrastructure capabilities are evaluated below for **cross-architecture commonality**, **recommended abstraction boundary**, and **coupling risk**.

| # | Infrastructure Capability | Arch 01 (Container Triage) | Arch 02 (OCSF Lakehouse) | Arch 03 (Token Lineage) | Arch 04 (Sovereign Custody) | Arch 05 (AI Flight Recorder) | Shared Platform Disposition |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **Case Management** | Incident ID (`incident_id`) linking capture & triage | Sketch/case grouping for stitched POI subgraphs | Incident/revocation correlation ID | **Core:** `DFIR-IRIS` dual-track case spine (Track A Factual/Statutory vs. Track B Counsel-Privileged) | Trace/incident grouping for replay reports | **Shared Optional Spine (`DFIR-IRIS`):** Arch 04 owns the dual-track case spine; Arch 01/02/03/05 emit standalone JSON artifacts that can be attached to `DFIR-IRIS` via `/api/v2/cases/{cid}/evidences` without requiring `DFIR-IRIS` at capture time. |
| 2 | **Evidence Acquisition Interfaces** | KEP-2008 `/checkpoint`, `AVML`, EBS Direct APIs | Tenzir collectors (CloudTrail, Entra, Okta, GCP, Salesforce) | Keycloak Event SPI, Gateway edge headers (`CF-JA4`) | Velociraptor VQL / offline log forwarders | OTel `SpanProcessor`, MCP middleware, `Qdrant` Snapshots | **Federated (Domain-Specific Producers -> Common Envelope):** Acquisition mechanisms are inherently domain-specific and **must not** be forced into a single collector binary. All producers emit into a common `EvidenceMetadata` envelope. |
| 3 | **Object Storage** | S3 Object Lock / MinIO (CRIU `.tar`, `AVML` `.lime`) | S3 / MinIO (`ocsf_hot_events` + `ocsf_cold_raw` Parquet) | SQLite / DuckDB local state (minimal blob need) | S3 Object Lock / MinIO (off-chain encrypted PII Vault) | S3 / MinIO or POSIX FS (`blobs/sha256/*.enc`, Qdrant snapshots) | **Shared Substrate (`S3-Compatible + Object Lock / MinIO`):** Single object-storage contract (`s3://` + Object Lock Compliance/Governance mode locally via MinIO). Bucket/prefix isolation per architecture. |
| 4 | **Cryptographic Integrity** | SHA-256 manifests + WORM Object Lock | `raw_sha256` per event + Iceberg immutable snapshots | Signed CAEP/SSF SETs (JWS) + `jti` DAG | **Core:** `SHA-384`, KMS/SoftHSM2 `ECDSA_SHA_384`, Rekor v2/`immudb`, C2SP witness, ETSI EN 319 142 LTV | `OpenSSF Model Signing` DSSE, `AES-256-GCM` escrow + SHA-256 hash chains | **Two-Tier Shared Library (`IntegrityCore`):** Tier 1 (lightweight SHA-256/384 manifest + hash-chain library used by all 5); Tier 2 (optional Arch 04 Sovereign Custody Sidecar for KMS, Merkle log, and RFC 3161 LTV). Per `TD-003`, all tiers establish tamper-evidence only, not automatic admissibility. |
| 5 | **Event Normalization** | OCSF / JSON triage bundle (`TriageReport`) | **Core:** Tenzir TQL `ocsf_cast` (OCSF v1.x) + Weaver/OPA drift gate | OCSF-aligned cross-plane correlation (`AssumeRoleWithWebIdentity`, MCP logs) | Schema-canonicalized PII tokenization (`EMAIL_NFKC_LOWER`, `IPV6_RFC5952`) | OTel `gen_ai.*` Semantic Conventions + `forensic.*` extensions | **Shared Schema Contract (`OCSF v1.x` + `OTel GenAI`):** Arch 02's Tenzir/OCSF schema and Arch 05's OTel `gen_ai.*` attributes remain decoupled at runtime, linked via `metadata.uid` / `trace_id` and validated in CI/CD by OPA/Rego. |
| 6 | **Identity Graph** | Cgroup-to-pod attribution (`pod_uid`, `container_id`) | **Core:** Hybrid Deterministic/Probabilistic Causality Stitcher (`NetworkX` + `DuckDB`) | **Core:** Live `jti` Delegation DAG (`root_jti -> parent_jti -> child_jti`) + Cross-Plane Correlator | Case-scoped HMAC-SHA-256 tokenized entity resolution | Agent-to-tool causal DAG (`trace_id`, `span_id`, `forensic.parent_step.sha256`) | **Shared Graph Schema, Decoupled Engines:** Arch 03's sub-second revocation DAG *must* stay in-memory/SQLite for `<1 s` SLA; Arch 02's post-hoc `DuckDB`/`NetworkX` stitcher consumes Arch 03/05 outputs offline via shared `IdentityNode` / `CausalityEdge` schemas. |
| 7 | **Correlation Engine** | `Velociraptor` VQL + `Volatility 3` + `checkpointctl` | `DuckDB` + `PyIceberg` SQL/graph queries | `DuckDB` Correlator (DPoP downgrade, ASN, API n-gram) | Cross-log tokenized entity linking | `CAR` / `RAGOrigin` counterfactual ablation on `vLLM` | **Shared Analytical Query Engine (`DuckDB` + `Parquet/Iceberg`) for Post-Hoc; Domain-Specific for Inline:** Inline engines (Arch 03 gateway, Arch 05 `CAR`) stay independent; post-hoc correlation across Arch 02/03/05 shares `DuckDB`. |
| 8 | **Timeline** | Structured triage timeline (`TriageReport`) | **Core:** `Timesketch` (`<150` timelines/Sketch POI export) | Exportable auth/delegation timeline | Statutory & custody timeline in `DFIR-IRIS` | Causal step timeline (`chains/<trace_id>.jsonl`) | **Shared DFIR Timeline Sink (`Timesketch`):** Arch 02, 03, and 05 can export minimal POI subgraphs/timelines to `Timesketch` via a thin adapter enforcing the `<150` timelines/Sketch OpenSearch guard. |
| 9 | **Audit History** | Capture & triage job audit logs | Iceberg ACID snapshot history + `pruning_manifest` | Keycloak Event SPI + `RevocationCommandResponse` seq log | **Core:** OPA Masked Decision Logs + Merkle log + `shred_receipt` | Hash-chained escrow manifests (`chains/<trace_id>.jsonl`) | **Append-Only JSONL + Optional Merkle Anchor:** Every module emits structured JSONL audit records; Arch 04 can optionally anchor any module's audit digests into Rekor v2/`immudb`. |
| 10 | **Reporting** | `TriageReport` (JSON / OCSF) | `CausalitySubgraph` & `OCSFDriftReport` | `DelegationRevocationSET` & correlation alerts | **Core:** `DualTrackDossier` (Track A/B + FRE 902 draft appendix) | `AttributionReport` (Shapley / `RAGOrigin` scores) | **Standardized JSON Schemas + Optional Arch 04 Packager:** Each architecture produces its own domain-specific JSON report; Arch 04's dossier compiler ingests them as `custody_receipt_ids` attachments. |
| 11 | **Plugin Architecture** | Volatility 3 plugins, VQL artifacts, ISF cache | Tenzir TQL connectors, OPA Rego drift policies | Keycloak Event SPI, SSF streams, MCP Gateway middleware | OPA Rego residency packs, `SignerInterface` (KMS/SoftHSM2), Presidio recognizers | OTel `SpanProcessor`, MCP middleware, `CAR`/`RAGOrigin` scorers | **Process/Contract-Level Plugins (No Monolithic Plugin Bus):** Plugins are native to their host runtimes (Rego policies, Python entry points/interfaces, TQL files) and communicate over HTTP/JSON or S3/Iceberg rather than a shared dynamic-loading framework. |

---

## 4.2 Modular Common Platform Architecture (Anti-Coupling Design)

To uphold `TD-001` (single-developer feasibility) and `TD-002` (independent architecture evolution), the common platform follows a **Composable Sidecar & Shared-Contract** pattern rather than a monolithic enterprise SOAR/SIEM bus:

1. **Zero Forced Runtime Coupling:** Each of Architectures 01–05 can run **completely standalone** on a single developer workstation (`docker compose` or `kind`) without deploying the other four.
2. **Contract-First Integration:** Cross-architecture composition occurs strictly through:
   - **Shared Data Schemas** (`shared_data_model.md` — Draft 2020-12 JSON Schemas).
   - **Shared Storage & Catalog Primitives** (S3/MinIO Object Lock + Apache Iceberg REST Catalog).
   - **Optional Sidecar Attachment** (any architecture can POST an artifact manifest to Arch 04's `/v1/evidence/ingest` for sovereign custody, or export POI subgraphs to `Timesketch` / `DFIR-IRIS`).
3. **Strict Latency Isolation:**
   - **Hot Inline Paths** (Arch 03 `<1 s` SSE revocation filter; Arch 05 `<15 ms` p99 OTel/MCP escrow; Arch 01 `<30 s` bounded CRIU capture) **never** make synchronous blocking calls to Arch 04's Merkle/TSA sidecar, `Timesketch`, or `DuckDB`. Custody anchoring and analytical stitching happen asynchronously or out-of-band.

### Diagram: Modular Common Platform Architecture

```mermaid
flowchart TB
    subgraph Producers["Domain-Specific Acquisition & Inline Enforcement Planes (Independent Runtimes)"]
        A1["Arch 01: Managed-Node Triage<br/>(KEP-2008 CRIU / AVML / EBS Direct)"]
        A2["Arch 02: Edge Telemetry Pipeline<br/>(Tenzir TQL + Weaver/OPA Drift Gate)"]
        A3["Arch 03: Inline Identity & Revocation<br/>(Keycloak 26.2+ + Revocation Broker + MCP GW)"]
        A5["Arch 05: AI Execution Flight Recorder<br/>(vLLM + OTel SpanProcessor + MCP + Qdrant)"]
    end

    subgraph SharedCore["Shared Platform Substrate (Contracts, Storage & Policy Primitives)"]
        S3[("Object Store (S3 Object Lock / MinIO)<br/>WORM Blobs, CRIU/AVML, PII Vault, Escrow")]
        ICE[("Apache Iceberg REST Catalog<br/>OCSF Hot/Cold Parquet + Zstd")]
        OPA["Policy & Schema Engine<br/>(OPA / Rego + Draft 2020-12 Contracts)"]
        CRYPTO["IntegrityCore Library<br/>(SHA-256/384 Manifests + Hash Chains)"]
    end

    subgraph AsyncPlane["Asynchronous Custody, Correlation & Workbench Plane (Optional Attachment)"]
        A4["Arch 04: Sovereign Custody Sidecar<br/>(Presidio Tokenizer + KMS + Rekor/immudb + ETSI LTV)"]
        DUCK["Post-Hoc Analytical & Stitching Engine<br/>(PyIceberg + DuckDB + NetworkX + CAR/RAGOrigin)"]
        TS["Timesketch<br/>(POI Subgraphs < 150 Timelines/Sketch)"]
        IRIS["DFIR-IRIS<br/>(Track A Statutory / Track B Counsel-Privileged)"]
    end

    A1 -->|"WORM Artifacts + Manifests"| S3
    A2 -->|"Hot Pruned + Cold Raw Parquet"| ICE
    ICE <--> S3
    A5 -->|"AES-GCM Escrow + Snapshots"| S3
    A2 & A4 -.->|"Schema & Residency Rules"| OPA
    A1 & A2 & A3 & A5 -.->|"Hash / Envelope Primitives"| CRYPTO

    A1 & A2 & A3 & A5 -.->|"Async Custody Ingest (Optional)"| A4
    A4 -->|"Encrypted PII Vault"| S3
    ICE -->|"Predicate Pushdown"| DUCK
    A3 -->|"Keycloak / Gateway Audit"| DUCK
    A5 -->|"Escrow + Qdrant Snapshots"| DUCK
    DUCK -->|"Minimal POI Subgraphs"| TS
    A4 -->|"Custody Receipts + Dual-Track Dossiers"| IRIS
    DUCK -.->|"Findings Attachment"| IRIS
```

### Key Architectural Invariants
1. **No Shared Database Lock-In:** Arch 03's live `jti` DAG uses its own in-memory/SQLite store; Arch 02 uses Iceberg/DuckDB; Arch 04 uses its regional Vault + Rekor/`immudb`. There is no shared monolithic SQL database.
2. **Explicit Provenance & Integrity Separation (`TD-003`):** Every cross-architecture handoff preserves whether an edge is `deterministic` vs. `probabilistic` (Arch 02/03), whether an artifact is `truncated` (Arch 01), whether replay was `DETERMINISTIC_BATCH_INVARIANT` vs. `PROBABILISTIC_BOUNDED` (Arch 05), and whether custody proofs are tamper-evidence only (Arch 04).
3. **Category E Boundary Enforcement:** None of the shared interfaces accept or propagate excluded claims (no serverless Fargate RAM capture, no origin-only `JA4` under ECH, no universal deterministic lineage without upstream anchors, no closed-weight LLM bitwise replay, no automated FRE 901/902 admissibility).
