# Architecture 04: API Specification & Canonical JSON Schemas

---

## Section I: Internal & External API Contracts

All sidecar endpoints enforce mutual TLS (mTLS) locally and OAuth 2.0 / Bearer token RBAC for operator/counsel actions.

### I.1 Sidecar Core Endpoints

| Endpoint | Method | Caller | Purpose |
| :--- | :--- | :--- | :--- |
| `/v1/evidence/ingest` | `POST` | Velociraptor Collector / Log Forwarder | Submits raw artifact + clock-sync metadata; triggers OPA gate $\rightarrow$ pre-redaction sig check $\rightarrow$ Vault + Tokenizer + KMS/Merkle anchoring. |
| `/v1/evidence/{custody_id}/verify` | `GET` | Auditor / Counsel / DFIR-IRIS | Verifies KMS signature, Merkle inclusion/consistency proof, C2SP witness cosignature, and latest ETSI LTV `.tsr` + `/DSS` chain. |
| `/v1/ltv/renew` | `POST` | LTV Scheduler Daemon (or manual trigger) | Scans for TSA/CA certs expiring within 90 days; fetches fresh OCSP/CRL `/DSS` and chains new RFC 3161 `DocTimeStamp`. |
| `/v1/privacy/crypto-shred` | `POST` | Privacy Officer (requires Dual-Approval) | Checks Art. 17(3) legal-hold flag; if clear, destroys `DEK_subject` and records opaque `shred_receipt` in Merkle log. |
| `/v1/dossier/compile` | `POST` | DFIR-IRIS Webhook / Counsel | Compiles Track A (Factual/Statutory + FRE 902 draft appendix) or Track B (Counsel-Privileged) dossier based on caller RBAC role. |

### I.2 Upstream Open-Source Integration Surfaces
1. **OPA Data API:** `POST http://opa:8181/v1/data/forensics/residency/allow` — Evaluates `input` JSON (`source_region`, `target_region`, `contains_pii`, `jurisdiction`, `legal_claim_attestation`). Decision Logs sink to `POST /v1/internal/opa-decision-log` with `system.log.mask` stripping raw PII.
2. **Microsoft Presidio:**
   - `POST http://presidio-analyzer:5001/analyze` — Must pass explicit `"language": "<iso-639-1>"` detected by the pre-filter.
   - `POST http://presidio-anonymizer:5002/anonymize` — Uses custom `hmac_canonical_token` operator for deterministic cross-log tokens.
3. **KMS / HSM (`SignerInterface`):**
   - AWS KMS: `Sign(KeyId, Message=sha384_digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_384")`.
   - GCP Cloud KMS: `asymmetricSign` with `digest.sha384`.
   - Local Dev: SoftHSM2 PKCS#11 `CKM_ECDSA_SHA384`.
4. **Merkle Transparency Log & RFC 3161 TSA:**
   - Rekor v2: `POST /api/v1/log/entries` (hashedrekord) + C2SP witness `GET /checkpoint`.
   - `immudb`: gRPC `VerifiableSet(key, value)` / `VerifiableGet(key)` with persisted local `ImmutableState`.
   - `sigstore/timestamp-authority`: `POST /api/v1/timestamp` (`artifactHash`, `hashAlgorithm: "sha384"`, `certificates: true`) & `GET /api/v1/timestamp/certchain`.
5. **DFIR-IRIS (`/api/v2`):**
   - `POST /api/v2/cases/{cid}/evidences` (`Authorization: Bearer <API_KEY>`) to attach custody receipts and Track A/B dossier artifacts under role-restricted case IDs.

---

## Section J: Canonical JSON Schemas

### J.1 Evidence Custody Receipt Schema (`custody_receipt.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch04.sovereign-custody.local/schemas/custody_receipt.schema.json",
  "title": "EvidenceCustodyReceipt",
  "type": "object",
  "required": [
    "custody_id",
    "case_id",
    "region",
    "acquired_at_utc",
    "clock_sync_offset_ms",
    "original_sha384",
    "redacted_sha384",
    "vault_object_uuid",
    "opa_decision_hash",
    "kms_signature_b64",
    "merkle_proof"
  ],
  "properties": {
    "custody_id": { "type": "string", "format": "uuid" },
    "case_id": { "type": "string", "minLength": 1 },
    "region": { "type": "string", "pattern": "^[a-z]{2}-[a-z]+-[0-9]+$" },
    "acquired_at_utc": { "type": "string", "format": "date-time" },
    "clock_sync_offset_ms": { "type": "number" },
    "original_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
    "redacted_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
    "vault_object_uuid": { "type": "string", "format": "uuid" },
    "opa_decision_hash": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
    "kms_key_id": { "type": "string" },
    "kms_signature_b64": { "type": "string" },
    "merkle_proof": {
      "type": "object",
      "required": ["log_backend", "leaf_index", "root_hash", "inclusion_hashes"],
      "properties": {
        "log_backend": { "type": "string", "enum": ["rekor_v2", "immudb"] },
        "leaf_index": { "type": "integer", "minimum": 0 },
        "root_hash": { "type": "string" },
        "inclusion_hashes": { "type": "array", "items": { "type": "string" } },
        "witness_cosignature": { "type": ["string", "null"] }
      }
    }
  },
  "additionalProperties": false
}
```

### J.2 Detached Original-Payload Proof Schema (`detached_proof.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch04.sovereign-custody.local/schemas/detached_proof.schema.json",
  "title": "DetachedOriginalPayloadProof",
  "type": "object",
  "required": [
    "proof_id",
    "custody_id",
    "original_sha384",
    "redacted_sha384",
    "pre_redaction_signatures",
    "tokenization_manifest_sha384"
  ],
  "properties": {
    "proof_id": { "type": "string", "format": "uuid" },
    "custody_id": { "type": "string", "format": "uuid" },
    "original_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
    "redacted_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
    "pre_redaction_signatures": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["scheme", "status", "verified_at_utc"],
        "properties": {
          "scheme": { "type": "string", "enum": ["DKIM", "JWT_JWS", "SAML_XMLDSIG", "SHA256_MANIFEST", "NONE"] },
          "status": { "type": "string", "enum": ["VALID", "INVALID", "EXPIRED_KEY", "ABSENT"] },
          "issuer_or_selector": { "type": ["string", "null"] },
          "verified_at_utc": { "type": "string", "format": "date-time" }
        }
      }
    },
    "tokenization_manifest_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" }
  },
  "additionalProperties": false
}
```

### J.3 Canonicalized Tokenization Manifest Schema (`tokenization_manifest.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch04.sovereign-custody.local/schemas/tokenization_manifest.schema.json",
  "title": "TokenizationManifest",
  "type": "object",
  "required": ["manifest_version", "case_id", "language_detected", "canonicalization_rules", "entity_counts"],
  "properties": {
    "manifest_version": { "type": "string", "const": "1.0" },
    "case_id": { "type": "string" },
    "language_detected": { "type": "string", "pattern": "^[a-z]{2}$" },
    "canonicalization_rules": {
      "type": "array",
      "items": { "type": "string", "enum": ["EMAIL_NFKC_LOWER", "IPV6_RFC5952", "IPV4_CANON", "UUID_LOWER", "PRESIDIO_NER"] }
    },
    "hmac_key_id": { "type": "string" },
    "entity_counts": {
      "type": "object",
      "additionalProperties": { "type": "integer", "minimum": 0 }
    }
  },
  "additionalProperties": false
}
```

### J.4 ETSI EN 319 142 LTV Renewal Bundle Schema (`ltv_bundle.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch04.sovereign-custody.local/schemas/ltv_bundle.schema.json",
  "title": "EtsiLtvRenewalBundle",
  "type": "object",
  "required": ["bundle_id", "sth_index", "sth_root_hash", "timestamp_chain"],
  "properties": {
    "bundle_id": { "type": "string", "format": "uuid" },
    "sth_index": { "type": "integer", "minimum": 0 },
    "sth_root_hash": { "type": "string" },
    "timestamp_chain": {
      "type": "array",
      "minItems": 1,
      "items": {
        "type": "object",
        "required": ["generation", "tsa_url", "tsr_der_b64", "cert_not_after_utc", "dss_ocsp_b64", "dss_crl_b64"],
        "properties": {
          "generation": { "type": "integer", "minimum": 1 },
          "tsa_url": { "type": "string", "format": "uri" },
          "tsr_der_b64": { "type": "string" },
          "cert_not_after_utc": { "type": "string", "format": "date-time" },
          "dss_ocsp_b64": { "type": "array", "items": { "type": "string" } },
          "dss_crl_b64": { "type": "array", "items": { "type": "string" } }
        }
      }
    }
  },
  "additionalProperties": false
}
```

### J.5 Dual-Track Dossier & FRE 902(13)/(14) Metadata Appendix Schema (`dual_track_dossier.schema.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch04.sovereign-custody.local/schemas/dual_track_dossier.schema.json",
  "title": "DualTrackDossier",
  "type": "object",
  "required": ["dossier_id", "case_id", "track", "human_review_required", "statutory_deadlines", "custody_receipt_ids"],
  "properties": {
    "dossier_id": { "type": "string", "format": "uuid" },
    "case_id": { "type": "string" },
    "track": { "type": "string", "enum": ["TRACK_A_FACTUAL_STATUTORY", "TRACK_B_COUNSEL_PRIVILEGED"] },
    "human_review_required": { "type": "boolean", "const": true },
    "legal_disclaimer": {
      "type": "string",
      "const": "DECISION-SUPPORT ONLY: Does not constitute FRE 901/902 admissibility certification or legal privilege."
    },
    "statutory_deadlines": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["framework", "trigger_utc", "deadline_utc", "status"],
        "properties": {
          "framework": { "type": "string", "enum": ["SEC_8K_105_4BD", "GDPR_72H", "INDIA_CERTIN_6H", "HIPAA_60D", "INSURER_SLA"] },
          "trigger_utc": { "type": "string", "format": "date-time" },
          "deadline_utc": { "type": "string", "format": "date-time" },
          "status": { "type": "string", "enum": ["OPEN", "SUBMITTED", "AT_RISK"] }
        }
      }
    },
    "fre_902_draft_appendix": {
      "type": "object",
      "required": ["qualified_person_signed", "collector_tool_sha384", "ntp_sync_source"],
      "properties": {
        "qualified_person_signed": { "type": "boolean" },
        "qualified_person_name": { "type": ["string", "null"] },
        "collector_tool_sha384": { "type": "string", "pattern": "^[a-f0-9]{96}$" },
        "ntp_sync_source": { "type": "string" }
      }
    },
    "custody_receipt_ids": { "type": "array", "items": { "type": "string", "format": "uuid" } }
  },
  "additionalProperties": false
}
```
