# Architecture 04: Sequence Diagrams & Failure Recovery

---

## Section M: Primary Operational Sequences

### Diagram 4: Sequence Diagram — Geofenced Ingestion, Canonicalized Redaction, Merkle/TSA Anchoring & Dual-Track Export

```mermaid
sequenceDiagram
    autonumber
    participant COL as Velociraptor / Log Source
    participant OPA as OPA Residency Gate
    participant TOK as Tokenizer & Sig Verifier
    participant VLT as WORM PII Vault
    participant KMS as Regional KMS / HSM
    participant LOG as Private Rekor v2 / immudb
    participant WIT as C2SP Witness
    participant LTV as ETSI LTV & TSA Daemon
    participant IRIS as Dual-Track DFIR-IRIS

    COL->>OPA: POST /v1/evidence/ingest (payload + clock_sync_offset_ms)
    OPA->>OPA: Evaluate Rego (GDPR Ch.V / DPDP Sec.16 / HIPAA)
    OPA-->>LOG: Anchor PII-masked Decision Log SHA-384

    alt Residency Check Passes (In-Region)
        OPA->>TOK: Forward raw payload
        TOK->>TOK: Verify pre-redaction DKIM/JWT/SAML sigs + compute original_sha384
        TOK->>VLT: Store AES-256-GCM(raw, DEK_subject) in WORM Compliance Mode
        TOK->>TOK: Detect language -> Presidio + Canonicalizer + HMAC-SHA-256
        TOK->>KMS: Sign(original_sha384 || redacted_sha384 || sig_status)
        KMS-->>TOK: ECDSA-P384 signature
        TOK->>LOG: Append Custody Receipt + Detached Proof (Zero Raw PII)
        LOG-->>WIT: Publish STH Checkpoint
        WIT-->>LOG: Return Consistency Cosignature
        LOG->>LTV: Trigger STH Timestamping
        LTV->>LTV: Request RFC 3161 .tsr + archive OCSP/CRL (/DSS)
        TOK-->>COL: Return redacted telemetry (safe for MSSP)
        IRIS->>LOG: Pull verified Custody Receipt + LTV Bundle
        IRIS-->>IRIS: Compile Track A (Factual + FRE 902 Draft) & Track B (Counsel-Only)
    else Residency Check Fails (No Art.49(1)(e) Attestation)
        OPA-->>COL: 403 EGRESS_DENIED (Quarantine in-region)
    end
```

---

## Section N: Failure Modes, Split-View Detection & Recovery Sequences

### Diagram 6: Failure & Recovery Diagram — TSA Decay, Split-View Fork, OPA Fail-Closed & Crypto-Shredding

```mermaid
sequenceDiagram
    autonumber
    participant MON as Expiry Scanner / Witness
    participant LTV as ETSI LTV Daemon
    participant TSA1 as Primary TSA (Expiring)
    participant TSA2 as Backup TSA (Fresh CA)
    participant LOG as Private Merkle Log
    participant VLT as WORM PII Vault
    participant ADM as Privacy Officer + Counsel

    Note over MON,TSA2: Scenario 1: TSA Certificate Expiry (<90 days) or Revocation
    MON->>LTV: Alert: TSA1 cert notAfter < 90d
    LTV->>LTV: Hash (STH + prev .tsr + /DSS OCSP/CRL)
    LTV->>TSA2: POST /api/v1/timestamp (Archive DocTimeStamp)
    TSA2-->>LTV: Fresh .tsr + TSA2 cert chain
    LTV->>VLT: Store chained LTV Renewal Bundle in WORM

    Note over MON,LOG: Scenario 2: Split-View / Equivocation Attack Detected
    MON->>LOG: Compare STH_local vs STH_witness
    MON-->>ADM: CRITICAL: Consistency Proof Mismatch -> Freeze Track A/B Exports

    Note over VLT,ADM: Scenario 3: GDPR Article 17 Erasure (Crypto-Shredding)
    ADM->>VLT: POST /v1/privacy/crypto-shred (subject_id, counsel_hold=false)
    VLT->>VLT: Verify no Art.17(3)(e) litigation hold
    VLT->>VLT: Destroy DEK_subject (WORM ciphertext unreadable)
    VLT->>LOG: Append opaque shred_receipt_sha384 (Merkle root intact)
```

### N.1 Explicit Failure-Mode Table

| Failure Mode | Detection Mechanism | Automated Recovery / Fail-Safe Action |
| :--- | :--- | :--- |
| **OPA Daemon Unreachable** | HTTP health-check timeout / gRPC error | **Fail-closed:** Block all cross-border egress; buffer raw telemetry in local encrypted regional staging. |
| **TSA Endpoint Offline / Timeout** | HTTP 5xx / timeout on `POST /api/v1/timestamp` | Queue STH digest in persistent retry queue; fall back to secondary TSA (`TSA2`) and alert operator if >1h lag. |
| **TSA Cert Approaching Expiry (`RSK-04`)** | Daily LTV Expiry Scanner (`notAfter - now < 90d`) | Archive current `/DSS` (OCSP/CRL) and chain fresh RFC 3161 `DocTimeStamp` from active TSA. |
| **Merkle Split-View / Rollback** | C2SP witness consistency failure or `immudb` `VerifiableGet` mismatch | Halt dossier compilation, emit critical tamper alert, preserve local `ImmutableState` snapshot. |
| **Presidio Language Mismatch** | Confidence score < 0.5 or unknown ISO-639-1 code | Route payload to human-in-the-loop quarantine; do **not** export externally unredacted. |
