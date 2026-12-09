# Security Model, Trust Boundaries & Cryptographic Integrity

## Section J: Trust Boundaries & Threat Model

Architecture 02 operates across four distinct trust boundaries spanning untrusted external SaaS/cloud log producers, the edge normalization plane, the immutable lakehouse storage plane, and the analyst DFIR workbench.

### J.1 Threat Model & Mitigations

| Threat Vector | Target Boundary | Impact | Architectural Mitigation |
| :--- | :--- | :--- | :--- |
| **1. Adversarial Low-Entropy Mimicry (`RSK-02`)** | Edge Entropy Pruner (Zone 2) | Attacker blends exfiltration into high-frequency benign API patterns to trigger field pruning. | **Causal-Pivot Allowlist** + **Protected Core Set $\mathcal{F}_{\text{core}}$** prevents dropping any event or any identity/IP/resource key; 100% full `raw_data` is always preserved in `ocsf_cold_raw`. |
| **2. LLM / Schema Poisoning (`OQ-02.1`)** | Schema Compiler (Zone 2) | Malicious or malformed SaaS `unmapped` attributes trick an automated mapper into corrupting typed OCSF columns. | **No autonomous LLM schema promotion.** Mappings are static TQL files gated by OPA/Rego (`ocsf_drift.rego`) + human review in CI/CD. |
| **3. Shared NAT / Proxy Attribution Spoofing (`OQ-02.2`)** | Causality Stitcher (Zone 4) | Attacker routes through corporate VPN/Tor, causing probabilistic IP matching to link innocent users ("dependency explosion"). | Probabilistic edges are strictly capped at `confidence <= 0.85`, flagged `nat_ambiguity_flag: true` with $0.25\times$ IP weight attenuation when matching known NAT/VPN/Tor ASNs, and never labeled `deterministic`. |
| **4. Post-Ingestion Evidence Tampering** | Lakehouse Storage (Zone 3) | Insider or compromised host modifies historical Parquet files to hide activity. | `raw_sha256` computed at edge ingestion before pruning; S3 Object Lock (WORM) + Iceberg immutable snapshots + cross-tier hash verification on rehydration. |
| **5. Collector Credential Over-Privilege** | Ingestion Collectors (Zone 2) | Compromised Tenzir node uses collector tokens to modify/delete source SaaS logs. | Least-privilege read-only API scopes (`okta.logs.read`, CloudTrail read-only S3 policy); Iceberg REST Catalog **credential vending** issues short-lived, table-scoped S3 STS tokens. |

### J.2 Diagram 5: Trust-Boundary Architecture

```mermaid
flowchart TB
    subgraph Z1["Zone 1: Untrusted External Telemetry Producers"]
        EXT["Cloud APIs & SaaS Logs (CloudTrail, Okta, Entra, Workspace, Salesforce)"]
    end

    subgraph Z2["Zone 2: Edge Ingestion & Normalization Plane (Read-Only Source Creds)"]
        COL["Tenzir Collectors + Canonicalizer (Computes raw_sha256)"]
        REGO["OPA / Rego Drift Gate"]
        PRUNE["Entropy Pruner (F_core Protected)"]
        COL --> REGO
        COL --> PRUNE
    end

    subgraph Z3["Zone 3: Immutable Lakehouse Plane (WORM / Vended Scoped Creds)"]
        CAT["Iceberg REST Catalog (Optimistic Concurrency + AuthZ)"]
        S3["S3 / MinIO Object Store (Object Lock / Immutable Snapshots)"]
        CAT --- S3
    end

    subgraph Z4["Zone 4: Investigation & DFIR Workbench Plane (Read-Only Lakehouse)"]
        STITCH["Causality Stitcher & Rehydration Verifier (SHA-256 Check)"]
        TS["Timesketch (Analyst RBAC, Sketch Isolation)"]
        STITCH --> TS
    end

    EXT -->|"TLS 1.3 + Read-Only API Tokens"| COL
    PRUNE -->|"Vended Write-Only Table Creds"| S3
    S3 -->|"Read-Only Vended Creds"| STITCH
```

---

## Section K: Cryptographic Integrity, Tamper-Evidence & Access Control

### K.1 Strict Separation of Integrity and Legal Admissibility (`TD-003`)
Per [`TD-003`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md#L13-L15), Architecture 02 treats `raw_sha256` digests, Iceberg snapshot manifests, and S3 Object Lock exclusively as **cryptographic tamper-evidence and chain-of-custody integrity controls**—*never* as automatic guarantees of legal admissibility (which require human qualified-person certification and counsel-directed workflows outside Arch 02's scope, addressed in Arch 04).

### K.2 Integrity & Access Controls
1. **End-to-End Payload Digest (`raw_sha256`):** Computed over canonical UTF-8 raw bytes at edge ingestion, stored in both `ocsf_hot_events` and `ocsf_cold_raw`, and re-verified by the Cold Rehydration Resolver (`hash_verified: true`) before surfacing raw JSON to an analyst.
2. **Iceberg Catalog Credential Vending:** Collectors receive short-lived, append-only S3/MinIO credentials scoped to `ocsf_hot_events` and `ocsf_cold_raw` prefixes; `stitcher-api` receives strictly read-only credentials.
3. **Least-Privilege Collector Tokens:** All upstream SaaS/cloud connectors use read-only audit scopes; no write or administrative IAM permissions are granted to Tenzir nodes.
