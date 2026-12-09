# Architecture 04: Component Design

---

## Section E: Detailed Component Specifications

The Sovereign Custody & Dual-Track Decision-Support Sidecar is decomposed into six loosely coupled modules communicating over authenticated local gRPC/REST interfaces.

### Diagram 2: Detailed Component & Sub-Module Architecture

```mermaid
flowchart LR
    subgraph M1["1. OPA Residency Gate"]
        M1A["Rego Policy Packs<br/>(GDPR Ch.V / DPDP Sec.16 / HIPAA)"]
        M1B["Decision Log PII Masker"]
    end

    subgraph M2["2. Zero-Egress Triage & Tokenizer"]
        M2A["Language Detector +<br/>Presidio Analyzer/Anonymizer"]
        M2B["Schema Canonicalizer<br/>(Email/IPv6/UUID/DN)"]
        M2C["Keyed HMAC-SHA-256<br/>Deterministic Tokenizer"]
        M2D["Detached Proof Generator<br/>(Original SHA-384 + Sig Check)"]
    end

    subgraph M3["3. Merkle Custody & KMS"]
        M3A["SignerInterface<br/>(AWS/GCP KMS or SoftHSM)"]
        M3B["Private Rekor v2 / immudb<br/>Append-Only Log"]
        M3C["C2SP Witness Verifier<br/>(STH Consistency Check)"]
    end

    subgraph M4["4. ETSI EN 319 142 LTV Daemon"]
        M4A["TSA Client<br/>(sigstore/tsa / RFC 3161)"]
        M4B["/DSS Collector<br/>(OCSP + CRL Archiver)"]
        M4C["Expiry Scanner &<br/>Recursive Re-Timestamper"]
    end

    subgraph M5["5. Off-Chain PII Vault"]
        M5A["Per-Subject DEK Manager<br/>(AES-256-GCM AEAD)"]
        M5B["WORM Object Store<br/>(S3 Object Lock / MinIO)"]
        M5C["Crypto-Shredding Controller<br/>(GDPR Art. 17 Workflow)"]
    end

    subgraph M6["6. Dual-Track Dossier Compiler"]
        M6A["Clock-Sync & Tool-Validation<br/>Metadata Collector"]
        M6B["Statutory Clock Engine<br/>(SEC 8-K / GDPR / CERT-In / HIPAA)"]
        M6C["DFIR-IRIS Track-Isolated Exporter<br/>(Track A Factual vs. Track B Counsel)"]
    end

    M1 --> M2
    M2A --> M2B --> M2C
    M2D --> M3A
    M2D --> M5A
    M3A --> M3B --> M3C
    M3B --> M4C
    M4A --> M4B --> M4C
    M5A --> M5B
    M5C --> M5A
    M3C --> M6C
    M4C --> M6C
    M6A --> M6C
    M6B --> M6C
```

---

### E.1 Component 1: Policy-as-Code Geofenced Collector & OPA Decision-Log Anchorer
- **Classification:** Category C (integration of OPA + residency Rego packs + Merkle-anchored masked Decision Logs).
- **Responsibilities:**
  - Intercepts inbound Velociraptor collection manifests and cloud log batches prior to any cross-region egress.
  - Evaluates declarative Rego policies (`forensics.residency.allow`) against `source_region`, `target_region`, `data_classification` (`pii`, `phi`, `none`), `jurisdiction` (`EEA`, `IN`, `US-HIPAA`), and `legal_claim_attestation` (boolean + counsel approval ID for GDPR Art. 49(1)(e)).
  - **Decision Log Masking:** Strips raw PII fields from OPA's `input` payload using OPA's built-in `mask` rule (`system.log.mask`) before emitting structured Decision Logs, hashing the masked Decision Log into Component 3 so residency decisions are tamper-evident without leaking PII into the Merkle log.
- **Fail-Closed Behavior:** If OPA is unreachable or returns `undefined`, the collector defaults to `deny_egress` and quarantines the payload locally inside the sovereign region.

### E.2 Component 2: Zero-Egress Triage, Schema-Canonicalized Tokenizer & Detached Proof Engine
- **Classification:** Category B (Presidio + detached original-payload proof) & Category D (schema-canonicalized cross-log deterministic tokenization).
- **Responsibilities:**
  1. **Explicit Language Detection:** Because Microsoft Presidio is English-centric and lacks automatic language detection, a lightweight pre-filter (`langdetect` / `fasttext` lid) tags each unstructured text block with an explicit ISO-639-1 `language` parameter before calling `POST /analyze`.
  2. **Schema-Canonicalized Entity Normalization:** Structured fields (`email`, `ip`, `user_principal`, `domain`) are normalized *before* tokenization using deterministic canonicalization rules:
     - Emails: Unicode NFKC normalization, strip display names, lowercase local-part and domain (`User@Corp.com` $\rightarrow$ `user@corp.com`).
     - IPv6: RFC 5952 canonical compressed lowercase representation (`2001:0db8:0000:0000:0000:ff00:0042:8329` $\rightarrow$ `2001:db8::ff00:42:8329`); IPv4 dotted-quad stripped of leading zeros.
     - Cloud ARNs / UUIDs: Lowercased hex without braces.
  3. **Keyed Deterministic Tokenization:** Canonicalized entities are mapped to pseudonymous tokens via case-scoped `HMAC-SHA-256(K_case_tok, entity_type || ":" || canonical_value)` truncated/formatted as `TOK_<TYPE>_<16hex>`. This preserves cross-log kill-chain graph edges across IdP, CloudTrail, and Nginx logs without exposing raw PII to external analysts.
  4. **Detached Original-Payload Proof:** Prior to any mutation, Component 2 computes `SHA-384(raw_payload)`, verifies any embedded **DKIM, JWT, or SAML** signature *in-enclave* (recording `pre_redaction_sig_status`: `VALID` / `INVALID` / `ABSENT`), encrypts the unredacted original into Component 5 (PII Vault), and anchors the `(original_sha384, redacted_sha384, pre_redaction_sig_status, tokenization_manifest_sha384)` tuple into Component 3.

### E.3 Component 3: Hardware-Backed WORM/KMS, Private Merkle Custody Log & C2SP Witnessing
- **Classification:** Category A (substrate) / Category C (private integration).
- **Responsibilities:**
  - Signs custody manifests using `SignerInterface` (AWS KMS `Sign`, GCP Cloud KMS `asymmetricSign`, or SoftHSM2 in local dev) with `ECDSA_SHA_384` (P-384).
  - Appends custody records to a **private self-hosted Rekor v2 (Trillian-Tessera)** or **`immudb`** instance. Unlike public `rekor.sigstore.dev`, private hosting prevents global metadata leakage.
  - Enforces **mandatory verification**: for `immudb`, all reads/writes use `VerifiableSet` / `VerifiableGet` with client-side `ImmutableState` persistence; for Rekor v2, an independent **C2SP `tlog-witness` / OmniWitness** process verifies Signed Tree Head (STH) consistency proofs to detect split-view/equivocation attacks.

### E.4 Component 4: Automated ETSI EN 319 142 LTV RFC 3161 Re-Timestamping Daemon
- **Classification:** Category B (automated recursive LTV archival over Merkle checkpoints).
- **Responsibilities:**
  - Requests initial RFC 3161 `.tsr` tokens (`application/timestamp-query` with `SHA-384` and `certReq=true`) from `sigstore/timestamp-authority` or DigiCert TSA for every Merkle STH checkpoint (e.g., every 15 minutes or per case seal).
  - Queries and archives the full TSA X.509 certificate chain, **OCSP responses**, and **CRLs** into an ETSI EN 319 142 `/DSS` (Document Security Store) validation bundle stored in WORM.
  - Runs a periodic **Expiry Scanner** (daily cron): whenever any embedded TSA or intermediate CA certificate is within **90 days** of `notAfter` (or an algorithm deprecation policy triggers), the daemon hashes the existing `(STH + previous .tsr + /DSS)` bundle and requests a fresh **Archive Timestamp** (`DocTimeStamp` chain), ensuring offline verifiability across 1–5+ year litigation timelines (`RSK-04`).

### E.5 Component 5: Metadata-Free Off-Chain PII Vault & Per-Subject AEAD Crypto-Shredding
- **Classification:** Category D (research contribution / socio-technical evaluation under `OQ-04.1`).
- **Responsibilities:**
  - Stores unredacted original payloads (containing raw PII/PHI) **strictly off-chain** from the Merkle transparency log, inside regional WORM object storage (`S3 Object Lock` / `MinIO`).
  - Encrypts each subject's PII records using **AES-256-GCM** with a dedicated **per-subject Data Encryption Key (`DEK_subject`)** wrapped by a regional KMS Key Encryption Key (`KEK_region`).
  - Stores **zero plaintext PII or linkable subject metadata** in the Merkle log—only opaque `vault_object_uuid` and `SHA-384` commitments.
  - On a validated **GDPR Article 17** erasure request (when no Art. 17(3) legal-claim hold applies), the Crypto-Shredding Controller destroys `DEK_subject` and rotates/purges the KMS key version, rendering the off-chain ciphertext computationally unrecoverable while leaving Merkle consistency proofs intact. *(Explicitly flagged as subject to EU DPA interpretation under `OQ-04.1`.)*

### E.6 Component 6: Human-in-the-Loop Dual-Track DFIR-IRIS Dossier Compiler
- **Classification:** Category C (integration with DFIR-IRIS + statutory clock tracking + FRE 902 metadata packaging).
- **Responsibilities:**
  - **System-Accuracy & Clock-Sync Metadata Collector:** Captures `chronyd`/`ntpd` offset metrics, collector binary/VQL artifact SHA-256 digests, and custody transition timestamps at collection time.
  - **Statutory Clock Engine:** Computes countdown alerts for **SEC Form 8-K Item 1.05** (4 business days from materiality determination), **GDPR** (72 hours), **India CERT-In** (6 hours), **HIPAA** (60 calendar days), and **cyber-insurance SLAs** (24–72 hours).
  - **Dual-Track DFIR-IRIS Exporter:** Enforces strict RBAC/ACL separation in `DFIR-IRIS` (`/api/v2`):
    - **Track A (Factual / Statutory Track):** Contains sanitized timelines, factual impact metrics, Merkle/LTV verification bundles, and a **draft FRE 902(13)/(14) System-Accuracy & Hash-Manifest Appendix** (explicitly watermarked: *Requires Human Qualified-Person Review & Certification*).
    - **Track B (Counsel-Privileged Root-Cause Track):** Isolated under counsel-only ACLs (`ROLE_OUTSIDE_COUNSEL`), containing candid root-cause hypotheses, unredacted vault references, and litigation work product.
