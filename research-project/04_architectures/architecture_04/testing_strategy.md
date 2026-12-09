# Architecture 04: Testing Strategy & Proving Experiments

---

## Section Q: Proving Experiments, Falsification Criteria & Verification Harness

All tests are designed for **single-developer local execution** (`docker compose` with OPA, Presidio, MinIO Object Lock, SoftHSM2, `immudb`/Rekor v2, `sigstore/timestamp-authority` or OpenSSL test TSA, and DFIR-IRIS).

### Q.1 Proving Experiment 1: Cross-Log Correlation & Redaction Integrity (`OQ-04.2`)
- **Objective:** Validate that schema-canonicalized deterministic tokenization preserves kill-chain entity resolution across heterogeneous logs while detached original-payload proofs verify 100% in-enclave.
- **Dataset:** Synthetic multi-source breach dataset (1,000+ events spanning Okta/IdP JSON, AWS CloudTrail, Nginx access logs, and RFC 5322 `.eml` with valid DKIM + JWTs), intentionally injecting formatting variance (`User@Corp.com` vs. `user@corp.com`, expanded vs. compressed RFC 5952 IPv6, mixed English/non-English free-text stack traces).
- **Measurements:**
  1. PII detection Precision/Recall vs. unredacted ground truth.
  2. Kill-chain entity-resolution F1 score on redacted output vs. unredacted baseline (comparing naive Presidio salted hashing vs. canonicalized `HMAC-SHA-256`).
  3. Verification pass rate of `pre_redaction_signature_status` (DKIM/JWT) and detached KMS/Merkle proofs.
- **Pass Threshold & Falsification Criterion:**
  - **Pass:** Entity-resolution F1 $\ge 85\%$ and $100\%$ detached KMS/Merkle proof verification.
  - **Falsification:** If canonicalized tokenization drops kill-chain F1 below $85\%$ or leaks raw PII into the Merkle log / OPA Decision Log.

### Q.2 Proving Experiment 2: Accelerated TSA Expiry LTV Survival & Per-Subject Crypto-Shredding (`RSK-04`, `OQ-04.1`)
- **Objective:** Verify that the ETSI EN 319 142 LTV daemon prevents "indeterminate" validation decay across TSA key rotations, and that per-subject AEAD crypto-shredding renders targeted PII unrecoverable without breaking Merkle consistency proofs.
- **Test Harness:** Stand up an OpenSSL/test-CA chain simulating **3 consecutive 5-year TSA certificate lifecycles** compressed into 60-second `notAfter` windows, with `/DSS` OCSP/CRL responders taken offline after each rotation.
- **Measurements:**
  1. Offline validation status (`VALID` vs. `INDETERMINATE`) of historical custody bundles after 3 TSA rotations and OCSP responder shutdown.
  2. Post-shred decryption attempt failure rate (`100%` `InvalidTag` / unrecoverable) after deleting `DEK_subject`.
  3. `immudb` / Rekor v2 Merkle consistency proof verification across pre-shred and post-shred tree heads.
- **Pass Threshold & Falsification Criterion:**
  - **Pass:** $100\%$ `VALID` offline LTV verification after 3 simulated TSA expirations; $100\%$ Merkle consistency pass after crypto-shredding.
  - **Falsification:** Any `INDETERMINATE` LTV validation state after CA rotation, or any broken Merkle consistency proof post-shred.

### Q.3 Proving Experiment 3: OPA Residency-Gate Latency & Dual-Track Isolation (`OQ-04.2`)
- **Objective:** Measure OPA residency-gate overhead and verify zero cross-track privilege leakage between Track A and Track B in `DFIR-IRIS`.
- **Measurements:**
  1. p50/p99 latency overhead of OPA `POST /v1/data/forensics/residency/allow` + Decision Log masking per event batch.
  2. Automated RBAC penetration test attempting to read Track B (`ROLE_OUTSIDE_COUNSEL`) artifacts using `ROLE_COMPLIANCE_REPORTER` and `ROLE_MSSP_ANALYST` tokens, and verifying OPA fail-closed behavior when the OPA container is killed.
- **Pass Threshold & Falsification Criterion:**
  - **Pass:** $< 10\text{ ms}$ p99 OPA gate latency per event; $0\%$ unauthorized Track B read access; $100\%$ egress block on OPA outage.

### Q.4 Unit & Integration Test Matrix

| Test Suite | Scope | Target Assertions |
| :--- | :--- | :--- |
| `opa test ./policies/` | GDPR Ch.V, DPDP Sec.16, HIPAA Rego packs | Cross-border transfer denied without Art.49(1)(e) attestation; Decision Log `system.log.mask` strips raw PII. |
| `pytest tests/test_canonicalizer.py` | Email NFKC, IPv6 RFC 5952, UUID normalization | Identical `TOK_*` output across all format variants; zero collisions across distinct `case_id`s. |
| `pytest tests/test_detached_proof.py` | DKIM, JWT, SHA-384 pre-redaction verification | Mutated redacted payload fails direct DKIM check as expected, while detached proof verifies `VALID` original in-enclave. |
| `pytest tests/test_witness.py` | C2SP witness / `immudb` `VerifiableGet` | Simulated split-view/rollback attack triggers immediate `CONSISTENCY_MISMATCH` halt. |
