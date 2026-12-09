# Architecture 04: Limitations & Category E Boundaries

---

## Section O: Explicit Category E Exclusions & Legal-Technical Boundaries

Per Stage 3 `TD-003` and `TD-004`, Architecture 04 is explicitly scoped as a **human-in-the-loop decision-support sidecar**. The following claims are **Category E (Unsupported / Infeasible)** and are explicitly excluded from this design:

1. **No Automatic FRE 901 / 902(13) / 902(14) Legal Admissibility:**
   - **Pre-Acquisition Blind Spot (`Problem 4.2`):** A SHA-384 hash, KMS signature, Merkle proof, and RFC 3161 LTV timestamp prove bit-level immutability *only from the exact millisecond of ingestion onward*. They cannot prove that CloudTrail, syslog, or an endpoint disk was untampered *prior* to collection, nor can they detect pre-collection NTP clock manipulation on a compromised host.
   - **Human Certification Requirement:** FRE 902(13) and 902(14) require **written certification by a human "qualified person"** attesting to system accuracy, tool validation (NIST SP 800-86 / ISO/IEC 27037:2012), and reasonable advance written notice to opposing counsel. The sidecar generates a *draft* metadata appendix only.

2. **No Automatic GDPR / DPDP / HIPAA Compliance:**
   - **GDPR Article 17 vs. Merkle Immutability (`OQ-04.1`, `RSK-04`):** While CNIL guidance has pragmatically recognized key-destruction patterns, the **EDPB maintains that encrypted personal data remains personal data** so long as ciphertext persists and could theoretically be decrypted in the future. Even with a metadata-free Merkle log and per-subject AEAD crypto-shredding, EU Member State DPA acceptance is **not guaranteed**.
   - **India DPDP Act Section 16 & HIPAA:** Rego policy packs encode current statutory rules, but cannot automatically interpret evolving MeitY negative-list notifications or substitute for executed HIPAA Business Associate Agreements (BAAs).

3. **No Automatic Attorney-Client Privilege Immunity (*Capital One* / *Rutter's*):**
   - Under ***In re Capital One*** (E.D. Va. 2020) and ***In re Rutter's*** (M.D. Pa. 2021), privilege depends on **outside counsel retention**, the **primary motivating purpose of the SOW** (litigation anticipation vs. routine business/insurance remediation), **legal budget accounting**, and **distribution discipline**. Technical RBAC isolation between Track A and Track B in `DFIR-IRIS` prevents accidental IT/insurer cross-posting, but **cannot retroactively cure** an operational SOW or prevent discovery disputes over underlying factual artifacts.

---

## Section P: Operational, Cryptographic & Scalability Limitations

1. **External Analysts Cannot Independently Verify Upstream DKIM/JWT Signatures:**
   - Because PII redaction invalidates DKIM, JWT, SAML, and SHA-256 signatures (`Problem 4.4`), external MSSP analysts receiving redacted telemetry must trust the sovereign enclave's `pre_redaction_signature_status` attestation anchored in the Merkle log. Full independent re-verification requires controlled in-region access to the escrowed `vault_object_uuid`.
2. **Presidio Multilingual & Unstructured Recall Limits:**
   - Microsoft Presidio's default recognizers are English-centric and lack native language detection. Even with an upstream `langdetect` router, non-English NER recall depends on downloading language-specific spaCy/Stanza models and authoring custom regexes for regional IDs (e.g., Aadhaar, national IDs).
3. **Private Transparency Log Witness Diversity:**
   - Self-hosting a private Rekor v2 (`tessera`) or `immudb` instance prevents public metadata leakage, but reduces external witness diversity compared to public `rekor.sigstore.dev` unless the organization runs independent cross-account or third-party C2SP witnesses.
4. **Deterministic Tokenization Quasi-Identifier Risk:**
   - Case-scoped `HMAC-SHA-256` tokenization prevents cross-incident rainbow tables, but within a single incident, high-frequency behavioral patterns (e.g., exact login timestamps + ASN) could still act as linkable quasi-identifiers if combined with external auxiliary data.
