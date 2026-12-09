# Architecture 04: Security Model & Trust Boundaries

---

## Section K: Trust Boundaries, Threat Model & Split-View Defenses

### K.1 Threat Model & Adversary Capabilities
1. **Malicious / Compromised Cloud Administrator or Insider:** Attempts to alter or delete collected evidence in S3/database, backdate timestamps, or serve a forked Merkle history (**split-view / equivocation attack**).
   - *Mitigation:* S3 Object Lock (`COMPLIANCE` mode) blocks root/admin deletion; KMS private keys never leave HSM boundaries; C2SP `tlog-witness` / OmniWitness cosigns STHs and detects split-view forks; `immudb` clients enforce `VerifiableGet` with locally persisted root state.
2. **Cross-Border Telemetry Egress / Unauthorized PII Leakage:** Attempts to exfiltrate raw EEA/Indian/HIPAA PII outside regional boundaries via collection scripts, OPA Decision Logs, or Merkle leaf metadata.
   - *Mitigation:* OPA fail-closed residency gate; `system.log.mask` strips PII from Decision Logs; Merkle log stores *zero* raw PII or linkable quasi-identifiers; case-scoped `HMAC-SHA-256` keys prevent cross-incident rainbow correlation.
3. **Opposing Litigation Discovery / Privilege Waiver (*Capital One* / *Rutter's*):** Plaintiffs seek production of candid root-cause forensic reports routed through shared IT/insurer channels.
   - *Mitigation (Technical Only):* Strict RBAC/ACL isolation between Track A (`ROLE_COMPLIANCE_REPORTER`) and Track B (`ROLE_OUTSIDE_COUNSEL`) in `DFIR-IRIS`, with separate S3 prefixes and KMS key policies. *(Human SOW/accounting controls remain mandatory; see Section O.)*

### Diagram 5: Trust-Boundary & Privilege-Isolation Diagram

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: Untrusted / Compromised Host"]
        HOST["Compromised VM / Endpoint / SaaS<br/>(Pre-Acquisition State Unverified)"]
    end

    subgraph TB2["Trust Boundary 2: Sovereign Regional Enclave (Zero-Egress)"]
        OPA["OPA Gate (Fail-Closed)"]
        TOK["Presidio + Canonical Tokenizer"]
        KMS["Regional HSM / KMS (KEK + Signer)"]
        VAULT["WORM PII Vault (Per-Subject AEAD)"]
    end

    subgraph TB3["Trust Boundary 3: Tamper-Evident Custody Plane"]
        MERKLE["Private Rekor v2 / immudb"]
        WIT["External C2SP Witness"]
        TSA["External RFC 3161 TSA"]
    end

    subgraph TB4["Trust Boundary 4: Dual-Track Consumer Plane"]
        MSSP["Global MSSP<br/>(Redacted Tokens Only)"]
        TRACKA["Track A: Regulators/Insurers<br/>(Factual + FRE 902 Draft)"]
        TRACKB["Track B: Outside Counsel<br/>(Privileged Root Cause + Vault Access)"]
    end

    TB1 -->|"Unverified Pre-Collection Logs"| OPA
    OPA -->|"Enclave Boundary"| TOK
    TOK -->|"Per-Subject DEK Wrap"| KMS
    TOK -->|"Encrypted Raw PII"| VAULT
    TOK -->|"Zero-PII Commitments"| MERKLE
    MERKLE <-->|"Split-View Check"| WIT
    MERKLE -->|"LTV Anchor"| TSA

    TOK -->|"No Raw PII"| MSSP
    MERKLE -->|"Factual Proofs Only"| TRACKA
    VAULT -->|"Counsel-Only ACL + Art.17(3) Hold"| TRACKB
    MERKLE -->|"Full Custody Chain"| TRACKB
```

---

## Section L: Cryptographic Key Lifecycle & Dual-Track RBAC Enforcement

### L.1 Key Hierarchy & Lifecycle
- **`KEK_region` (Regional KMS Master Key):** Asymmetric/symmetric HSM-backed key locked to a single sovereign region (`eu-central-1`, `ap-south-1`). Cannot be exported.
- **`K_sign_custody` (HSM Asymmetric Signing Key, `ECDSA_SHA_384`):** Signs Detached Proof Tuples and Custody Receipts. Public keys are archived in the Merkle log and LTV `/DSS` bundles so key rotation does **not** invalidate historical signatures (`Problem 4.1`).
- **`K_case_tok` (Case-Scoped Tokenization Key, 256-bit):** Used exclusively for deterministic `HMAC-SHA-256` entity tokenization within one `case_id`. Destroyed upon case closure unless retained under legal hold.
- **`DEK_subject` (Per-Subject AEAD Key, `AES-256-GCM`):** Encrypts raw PII records for a single data subject in the off-chain Vault. Destroyed on validated GDPR Article 17 erasure (when no Art. 17(3) hold exists).

### L.2 Dual-Track RBAC Matrix (`DFIR-IRIS` & Sidecar API)

| Role | Redacted Telemetry | Track A (Factual/Statutory) | Track B (Counsel-Privileged) | PII Vault (`DEK_subject`) | Crypto-Shredding |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`ROLE_MSSP_ANALYST`** | Read | No | No | No | No |
| **`ROLE_COMPLIANCE_REPORTER`** | Read | Read / Export | **Deny** | No | No |
| **`ROLE_OUTSIDE_COUNSEL`** | Read | Read | **Read / Write** | Read (with Audit) | Approve / Hold |
| **`ROLE_PRIVACY_OFFICER`** | No | Read | **Deny** | No | Execute (with Counsel Ack) |
| **`ROLE_INFRA_ADMIN`** | No | No | **Deny** | WORM Locked (No Delete) | No |
