# Architecture 04: Data Flow & Provenance Mechanics

---

## Section F: End-to-End Evidence Ingestion, Custody & Redaction Data Flows

Evidence enters the regional Sovereign Custody Sidecar from endpoint triage (Velociraptor VQL) or cloud/SaaS telemetry (CloudTrail, Okta/Entra IdP, email/DKIM gateways, JWT-authenticated API logs). All raw data remains inside the sovereign regional enclave until evaluated by OPA and transformed by the Zero-Egress Triage pipeline.

### Diagram 3: Data-Flow Diagram — Sovereign Custody, Tokenization & Dual-Track Export

```mermaid
flowchart TD
    IN["Raw Evidence Batch<br/>(Velociraptor ZIP / JSONL / EML / JWT)"] -->|"1. SHA-384 + Clock-Sync Metadata"| GATE["OPA Residency Gate<br/>(GDPR Ch.V / DPDP Sec.16 / HIPAA)"]
    GATE -->|"2a. Masked Decision Log"| MERKLE["Private Merkle Custody Log<br/>(Rekor v2 / immudb)"]
    GATE -->|"2b. In-Region Route"| SIGCHK["Pre-Redaction Signature Verifier<br/>(DKIM / JWT / SAML / SHA-256)"]

    SIGCHK -->|"3a. Unredacted Original +<br/>Pre-Redaction Sig Status"| VAULT["Off-Chain PII Vault<br/>(Per-Subject AES-256-GCM + WORM)"]
    SIGCHK -->|"3b. Raw Payload"| CANON["Schema Canonicalizer +<br/>Presidio Analyzer/Anonymizer"]

    CANON -->|"4. Canonicalized Entity"| HMAC["Keyed HMAC-SHA-256 Tokenizer<br/>(TOK_EMAIL_a1b2...)"]
    HMAC -->|"5a. Redacted Telemetry +<br/>Detached Proof Pointer"| SOC["External MSSP / Analyst<br/>(Cross-Border Safe View)"]
    HMAC -->|"5b. Detached Proof Tuple<br/>(orig_hash, red_hash, sig_status)"| KMS["KMS / HSM Signer<br/>(ECDSA-P384)"]

    KMS -->|"6. Signed Custody Receipt"| MERKLE
    MERKLE -->|"7. STH Checkpoint"| LTV["ETSI EN 319 142 LTV Daemon<br/>(RFC 3161 .tsr + /DSS OCSP/CRL)"]
    LTV -->|"8. LTV Archival Bundle"| VAULT

    MERKLE -->|"9. Inclusion Proofs"| COMP["Dual-Track DFIR-IRIS Compiler"]
    LTV -->|"10. Timestamp Chain"| COMP
    COMP -->|"Track A (Factual/Statutory +<br/>FRE 902 Draft Appendix)"| REG["Regulators / Insurers"]
    COMP -->|"Track B (Counsel-Privileged<br/>Root Cause + Vault Refs)"| COUNSEL["Outside Breach Counsel"]
```

---

## Section G: Signature Preservation & Provenance Mechanics (`Problem 4.4`)

### G.1 How PII Redaction Breaks DKIM, JWT, SAML, and SHA-256 Signatures
Real-world cloud and enterprise logs are **not** signed using academic sanitizable or redactable signature schemes (`arXiv:2312.16322`, `arXiv:2602.20657`). Instead, they rely on standard cryptographic primitives (**RSA-SHA256**, **ECDSA P-256/P-384**, **HMAC-SHA256**) where the signature is computed over an exact byte sequence:
1. **DKIM (RFC 6376):** Signs the canonicalized email headers (`From`, `To`, `Subject`, `Date`) and body hash (`bh=`). Redacting or tokenizing an email address in `From:` or `To:`, or masking a phone number in the body, alters the SHA-256 digest and **immediately invalidates the DKIM signature**.
2. **JWT / OIDC ID Tokens (RFC 7519 / JWS RFC 7515):** The JWS signature covers `BASE64URL(Header) || "." || BASE64URL(Payload)`. Replacing a `sub`, `email`, or `ipaddr` claim inside the JSON payload with a redacted token invalidates the IdP's RSA/ECDSA signature.
3. **SHA-256 / SHA-384 File Manifests (Velociraptor / FRE 902(14)):** Replacing even a single byte of PII inside a collected log file or memory string dump changes the file's SHA-256/SHA-384 hash, breaking bit-for-bit hash matching required for FRE 902(14) self-authentication.

**Why Academic Sanitizable Signatures Are Not Assumed:** Because Microsoft 365, Google Workspace, Okta, AWS CloudTrail, and Linux `rsyslog` do not emit chameleon-hash or sanitizable signatures, claiming "redacted logs remain verifiable against the original IdP/DKIM public key" would be **Category E (technically false)**.

### G.2 Detached Original-Payload Proofs & Provenance Chain
Instead of pretending redaction preserves upstream signatures, Architecture 04 implements a **Detached Original-Payload Proof** model:
1. **In-Enclave Pre-Redaction Verification:** Inside the sovereign region *before* Presidio touches the payload, Component 2 verifies any embedded DKIM, JWT, or SAML signature against the issuer's public key/JWKS and records a structured `pre_redaction_signature_status` (`VALID`, `INVALID`, `EXPIRED_KEY`, or `ABSENT`) along with the exact `original_sha384` digest.
2. **Sovereign Vault Escrow:** The unredacted original artifact is encrypted with per-subject/per-artifact AEAD keys and written to the regional WORM PII Vault (`vault_object_uuid`).
3. **Detached Custody Binding:** Component 3 signs and anchors a **Detached Proof Tuple** into the private Merkle log:
   - `original_sha384` (proves exact original bytes)
   - `redacted_sha384` (proves exact exported bytes)
   - `tokenization_manifest_sha384` (commits to the canonicalization ruleset and entity-type counts, *not* raw PII)
   - `pre_redaction_signature_status` (attests that the sovereign enclave verified the upstream DKIM/JWT signature before redaction)
4. **Consequence for External Analysts vs. Legal Discovery:** External MSSP analysts working on the redacted view cannot independently re-verify the original DKIM/JWT signature (since they lack the raw PII). However, they *can* verify via the Merkle proof that the redacted artifact derives from a sovereignly escrowed original whose DKIM/JWT signature was validated in-enclave. If litigation later requires FRE 902(14) original-hash verification, outside counsel can authorize controlled in-region inspection of the `vault_object_uuid` (subject to court protective order / GDPR Art. 17(3) legal-claim hold).

### G.3 Schema-Canonicalized Cross-Log Deterministic Tokenization
To solve correlation loss (`Problem 4.4`) when heterogeneous logs format the same entity differently (`User@Corp.com` vs. `user@corp.com`, or expanded vs. compressed IPv6):
1. **Deterministic Normalization:** Before hashing, structured fields are normalized by entity type (`email` $\rightarrow$ NFKC lowercase; `ipv6` $\rightarrow$ RFC 5952 compressed lowercase; `uuid`/`arn` $\rightarrow$ lowercase).
2. **Case-Scoped Keyed HMAC:** The canonicalized string is passed through `HMAC-SHA-256(K_case_tok, entity_type || ":" || canonical_value)` using a **case-scoped ephemeral key** `K_case_tok` stored in the regional KMS/Vault (never reused across incidents, preventing cross-incident rainbow tables).
3. **Unstructured Text Alignment:** Presidio `analyzer` spans in free-text stack traces or syslog messages are extracted, canonicalized by detected entity type (`EMAIL_ADDRESS`, `IP_ADDRESS`), and replaced using the *exact same* `HMAC-SHA-256` function so unstructured log entities resolve to the same `TOK_<TYPE>_<16hex>` node as structured JSON fields.

---

## Section H: Storage Layout, WORM Retention & Crypto-Shredding Lifecycle

1. **Tier 1 — Sovereign WORM PII Vault (S3 Object Lock Compliance / MinIO):**
   - Path: `s3://sovereign-vault-{region}/cases/{case_id}/raw/{vault_object_uuid}.enc`
   - Encryption: Envelope AEAD (`AES-256-GCM`) with `DEK_subject` wrapped by regional `KEK_region`.
   - Retention: `COMPLIANCE` mode aligned to statutory litigation hold or local retention policy; **zero plaintext PII in object key names**.
2. **Tier 2 — Private Merkle Custody Log (Rekor v2 Tessera / `immudb`):**
   - Stores **only** cryptographic commitments (`original_sha384`, `redacted_sha384`, `vault_object_uuid`, KMS signature, masked OPA decision hash).
   - Contains **zero raw PII** and **zero linkable quasi-identifiers** (no raw IPs, emails, or subject usernames).
3. **Tier 3 — ETSI LTV Archival Store (`/DSS` + `.tsr` Chains):**
   - Path: `s3://sovereign-ltv-{region}/checkpoints/{sth_index}/ltv_bundle.json`
   - Stores Merkle STH, RFC 3161 `.tsr` chain, TSA X.509 certificate chain, and OCSP/CRL snapshots.
4. **GDPR Article 17 Crypto-Shredding Lifecycle (`OQ-04.1`):**
   - If a data subject submits a valid erasure request and Counsel confirms no **Article 17(3)(e)** legal-claim exemption applies, the Crypto-Shredding Controller deletes `DEK_subject` from the regional key store and logs a `shred_event_sha384` to the Merkle log. The WORM object in Tier 1 remains bit-locked as unreadable ciphertext, and Tier 2 Merkle proofs remain unbroken.
