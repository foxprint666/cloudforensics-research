# Architecture 04: Architecture Overview

---

## Section B: Problem Framing & Stage 3 Constraints

Architecture 04 addresses five operational, cryptographic, and legal-forensic problems identified in Stage 1 ([`stage1_arch03_04_identity_governance.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/01_industry_research/stage1_arch03_04_identity_governance.md)) and constrained by Stage 3 ([`novelty_arch04.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch04.md), [`RISK_REGISTER.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md)):

| Problem / Risk ID | Core Failure Mode | Stage 4 Redesign Response |
| :--- | :--- | :--- |
| **Problem 4.1 & `RSK-04`** | RFC 3161 TSA certificates expire in 1–5 years and OCSP/CRL responders go offline; raw PII in append-only Merkle logs conflicts with GDPR Article 17 erasure (`OQ-04.1`). | Automated **ETSI EN 319 142 LTV** daemon embeds `/DSS` revocation data and chains fresh RFC 3161 timestamps over Merkle STHs; raw PII is isolated in a metadata-free off-chain vault encrypted with per-subject AEAD keys. |
| **Problem 4.2** | Organizations equate SHA-256/HSM/TSA integrity with legal admissibility, omitting pre-acquisition context, NTP/clock sync records, and FRE 902(13)/(14) qualified-person foundation. | Sidecar acts strictly as **human-in-the-loop decision support**, capturing clock-sync, tool-version, and custody-transition metadata into a draft FRE 902(13)/(14) appendix for human counsel and qualified-person review. |
| **Problem 4.3** | Cross-border forensic pulls violate GDPR Chapter V (Art. 49(1)(e) limits), India DPDP Act Section 16 negative lists, and HIPAA BAA boundaries. | **OPA** residency gate evaluates collection/egress requests inside the sovereign region *before* external transfer, emitting PII-masked, Merkle-anchored Decision Logs. |
| **Problem 4.4** | Naive PII redaction (e.g., default Presidio) breaks pre-existing **DKIM, JWT, and SHA-256** signatures and severs cross-log entity correlation when field formats vary. | **Schema-canonicalized deterministic tokenization** normalizes entities (e.g., lowercased emails, RFC 5952 IPv6) before keyed HMAC-SHA-256 tokenization, while storing **detached KMS/Rekor-signed original-payload proofs** in the sovereign vault. |
| **Problem 4.5 & `OQ-04.2`** | 4-day SEC 8-K Item 1.05, 72h GDPR, 6h CERT-In, and 24–72h insurer SLAs pressure teams into shared ITSM tickets that waive privilege under *Capital One* / *Rutter's*. | **Dual-Track DFIR-IRIS Exporter** enforces technical RBAC separation between a *Factual/Statutory Track* and a *Counsel-Privileged Root-Cause Track*, while warning that legal SOW structure remains a human counsel responsibility. |

---

## Section C: High-Level System Architecture & Component Topology

The system is deployed as a **regional sovereign sidecar** co-located inside each jurisdictional cloud enclave (e.g., `eu-central-1`, `ap-south-1`, `us-east-1`). Raw unredacted artifacts never leave the regional boundary unless an explicit, OPA-logged legal-claim exception is attested.

### Diagram 1: High-Level System Architecture

```mermaid
flowchart TB
    subgraph SRC["Regional Cloud & Endpoint Sources (Inside Sovereign Region)"]
        VEL["Velociraptor VQL / Offline Collectors"]
        CLD["Cloud Logs (CloudTrail, IdP, Email/DKIM, JWT)"]
    end

    subgraph ENCLAVE["Sovereign Custody Sidecar (Regional Enclave)"]
        OPA["1. OPA Residency Gate & Masked Decision Logger"]
        TOK["2. Zero-Egress Triage: Presidio + Canonical Tokenizer + Detached Proof Engine"]
        VAULT["5. Metadata-Free Off-Chain PII Vault (Per-Subject AEAD + WORM)"]
        MERKLE["3. Private Merkle Custody Log (Rekor v2 Tessera / immudb) + KMS Signer"]
        LTV["4. ETSI EN 319 142 LTV Daemon (RFC 3161 TSA + /DSS Archival)"]
        IRIS["6. Dual-Track DFIR-IRIS Exporter & FRE 902(13)/(14) Packager"]
    end

    subgraph EXT["External / Cross-Border Consumers & Trust Anchors"]
        WIT["C2SP tlog-witness / OmniWitness"]
        TSA["RFC 3161 TSA (sigstore/tsa or DigiCert)"]
        SOC["Global MSSP / Analyst (Redacted Tokenized View Only)"]
        COUNSEL["Outside Breach Counsel (Privileged Track)"]
        REG["Regulators & Cyber Insurers (Factual/Statutory Track)"]
    end

    VEL -->|"Artifacts + SHA-256 Manifests"| OPA
    CLD -->|"Raw Telemetry + DKIM/JWT/SHA-256"| OPA
    OPA -->|"Allow / Deny + Masked Decision Log"| TOK
    OPA -->|"Decision Hash"| MERKLE

    TOK -->|"Unredacted Original + KMS/Rekor Proof"| VAULT
    TOK -->|"Original & Redacted Digests + Token Manifest"| MERKLE
    TOK -->|"Redacted Canonicalized Telemetry"| SOC

    MERKLE <-->|"STH Consistency Cosignature"| WIT
    MERKLE -->|"STH / Leaf Digests"| LTV
    LTV <-->|"RFC 3161 .tsr + OCSP/CRL (/DSS)"| TSA

    MERKLE -->|"Inclusion/Consistency Proofs + LTV Bundles"| IRIS
    IRIS -->|"Track A: Factual/Statutory + FRE 902 Appendix"| REG
    IRIS -->|"Track B: Counsel-Privileged Root Cause"| COUNSEL
```

---

## Section D: Single-Developer Feasibility & Open-Source Stack

Per `TD-001` and `RSK-07`, every component is selected for **zero proprietary licensing** and **single-developer local/cloud reproducibility** (running via `docker compose` on a single 8 GB–16 GB RAM VM or developer laptop):

| Architectural Layer | Primary OSS Stack (Single-Dev Local / Cloud) | Production Cloud Equivalent | Why Feasible for 1 Developer |
| :--- | :--- | :--- | :--- |
| **Upstream Acquisition** | Velociraptor (AGPL-3.0) + synthetic log generator | Velociraptor Server + CloudTrail/Okta | Single binary + gRPC/JSON API; synthetic JSONL replays replace live enterprise SaaS. |
| **Policy-as-Code Gate** | Open Policy Agent (Apache-2.0) | OPA Daemon / Envoy `ext_authz` | Single Go binary (`opa run --server`); Rego policies are plain-text unit-testable (`opa test`). |
| **PII Redaction & Tokenizer** | Python 3.11+ FastAPI + Microsoft Presidio (MIT) + `cryptography` | Same (regional container) | Presidio runs locally via `presidio-analyzer` / `presidio-anonymizer`; canonicalizer is ~300 LOC Python. |
| **WORM & PII Vault** | MinIO with Object Lock (AGPL-3.0) + SQLite/PostgreSQL metadata | AWS S3 Object Lock (Compliance) / GCS Bucket Lock | MinIO supports S3 Object Lock Compliance Mode locally in Docker. |
| **KMS / HSM Signing** | SoftHSM2 / Local Tink or LocalStack KMS | AWS KMS (`Sign`), GCP Cloud KMS, Azure ACL | Abstracted behind a 3-method `SignerInterface` (`sign_digest`, `get_pubkey`, `shred_key`). |
| **Merkle Transparency** | `immudb` (Apache-2.0) or self-hosted Rekor v2 (`tessera`) + C2SP witness | Private Rekor v2 (Tessera on S3) + OmniWitness | `immudb` runs as a single container with `VerifiableSet`/`VerifiableGet`; witness is a lightweight Go/Python verifier. |
| **RFC 3161 & LTV Daemon** | `sigstore/timestamp-authority` (Apache-2.0) or OpenSSL test TSA + Python LTV scheduler | `sigstore/timestamp-authority` backed by KMS / DigiCert TSA | `pyhanko` / `asn1crypto` / `openssl ts` handle ASN.1 `.tsr` and `/DSS` OCSP/CRL bundling locally. |
| **Case & Dossier Spine** | DFIR-IRIS (LGPL-3.0) + Jinja2/WeasyPrint exporter | DFIR-IRIS + ServiceNow/OneTrust webhooks | Official Docker Compose stack; exporter is a standalone Python module calling `/api/v2`. |

**Estimated Prototype Footprint:** ~1,500–2,200 lines of Python/Rego glue code across 6 modular services, runnable in <4 GB RAM locally for Experiments 1–3.
