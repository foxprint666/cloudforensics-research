# Stage 5 Single-Developer Feasibility Audit: Architecture 04 (Sovereign Evidence Custody & Dual-Track Decision-Support Sidecar)

**Audit Date:** 2026-12-07  
**Target Architecture:** Architecture 04 (`sovereign-custody-sidecar`) — Priority 2 (Redesigned per Stage 3 `TD-004`)  
**Audited Against:** [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md), [`architecture_04/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/README.md), [`technology_decision_records.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/technology_decision_records.md), [`OPEN_QUESTIONS.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md), and [`RISK_REGISTER.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md)

---

## 1. Executive Feasibility Verdict

**Verdict: Conditionally Feasible for a Single Developer — Stage 4 RAM Assumption (`<4 GB RAM`) Is Falsified for Simultaneous Execution.**

Architecture 04's core cryptographic and policy-as-code primitives (**OPA**, **schema canonicalization + `HMAC-SHA-256`**, **detached `SHA-384` + DKIM/JWT proofs**, **per-subject `AES-256-GCM` crypto-shredding**, **`immudb`**, and **`pyhanko`/`asn1crypto` ETSI EN 319 142 LTV**) are genuinely reproducible by one developer at **$0 cloud/TSA cost**. However, auditing Stage 4 against the actual local machine (`15.71 GiB` installed RAM, `3.07 GiB` free at inspection, Windows 11 Home + WSL2 Docker Desktop currently stopped, Python `3.14.3`) exposes **four critical bottlenecks** that must be corrected before implementation:

1. **RAM Ceiling Falsifies `<4 GB` Full-Stack Claim:** Running `DFIR-IRIS` (6 containers: `app`, `worker`, `db`, `rabbitmq`, `nginx`, `frontend`; official minimum evaluation spec `8–16 GB` RAM), `MinIO` with Object Lock (`1–2 GB` min, `4 GB` recommended), `immudb` (`~1.5 GB` default), `Presidio` (`~1.0–1.5 GB` with `en_core_web_lg`), `OPA`, `sigstore/timestamp-authority`, and `WSL2` VM overhead **simultaneously** requires **~5.5–8.5+ GB inside WSL2** alone. On a `15.71 GiB` Windows 11 host where ~`12.64 GiB` was in use at inspection, simultaneous execution will trigger WSL2 OOM kills or severe swap thrashing unless the stack is **staged via Docker Compose profiles** and `en_core_web_sm` is used for constrained runs.
2. **Python `3.14.3` vs. `spaCy`/`Presidio` Wheel Risk:** While `presidio-analyzer >= 2.2.366` and `spacy` v3.8+ added Python 3.14 support, C-extension dependencies (`thinc`, `blis`, `pydantic`) frequently lag on Windows `cp314` binary wheels. The developer should **pin Python `3.11` or `3.12` via `uv`** (`uv python install 3.12`), aligning with `TDR-10`.
3. **Rekor v2 (`rekor-tiles` / `Tessera`) vs. `immudb`:** Although Rekor v2 replaces Google Trillian's heavy microservice/MySQL stack with tile-backed `Trillian-Tessera` (including `rekor-server-posix` for local use), it remains a newer Go codebase requiring custom container builds and a separate `C2SP tlog-witness` (`omniwitness`) setup, whereas `Go` is not installed on the host. **`immudb`** (single container, built-in `VerifiableSet`/`VerifiableGet`, official Python SDK) is **strictly more feasible** for a single-developer local prototype.
4. **Windows 11 + `Restricted` PowerShell & Missing Local CLIs:** `docker-desktop` WSL2 is `Stopped`, `go`, `opa`, `kind`, and `k3d` are not installed, and PowerShell's `Restricted` execution policy blocks `.ps1` shims. All non-Python tooling should run inside **Docker containers** (using `cmd.exe` or `.exe` invocations where needed) rather than bare-metal Windows binaries.

---

## 2. Component-by-Component Technical Feasibility Audit

| Component | Stage 4 Assumption (`TDR-03/04/06/07/10`) | Local Reality Check (`15.71 GiB` Win11 + `uv` + WSL2) | Feasibility Rating & Required Adjustment |
| :--- | :--- | :--- | :--- |
| **1. OPA Residency Gate** | Single Go binary (`opa run --server`); `system.log.mask` strips PII; `<10 ms` p99 (`TDR-06`). | `opa` CLI is **not installed** on Windows. Containerized `openpolicyagent/opa` uses `~50–150 MB` RAM; `system.log` masking evaluates Rego ASTs per event, adding minor CPU/RAM overhead if Decision Log buffers grow. | **High.** Run via official Docker image (`openpolicyagent/opa`); run `opa test` via `docker run --rm` rather than host install. Cap `buffer_size_limit_bytes`. |
| **2. Microsoft Presidio + `spaCy`** | Python 3.11+ FastAPI + `presidio-analyzer` + `langdetect`; `512 MB–1 GB` RAM (`TDR-06`). | Host has **Python `3.14.3`**. `presidio-analyzer 2.2.366+` & `spacy 3.8+` target `<3.15`, but `thinc`/`blis` C-extensions risk missing Windows `cp314` wheels. Memory depends on model: `en_core_web_sm` (`~12 MB` disk, `~250–400 MB` runtime RAM) vs. `en_core_web_lg` (`~560 MB` disk, `~1.0–1.5+ GB` RAM, `2 GB` Docker limit needed). | **Medium-High.** Pin **Python `3.12`** via `uv python install 3.12` (`.python-version`). Use `en_core_web_sm` for low-RAM profile tests; reserve `en_core_web_lg` for isolated Experiment 1 runs. |
| **3. Schema Canonicalization & `HMAC-SHA-256`** | `~300 LOC` Python (NFKC email, RFC 5952 IPv6, UUID/ARN normalization + case-scoped `HMAC-SHA-256`). | Pure Python stdlib (`unicodedata`, `ipaddress`, `hmac`, `hashlib`). Negligible RAM/CPU (`<50 MB`), zero external dependencies. | **High.** Fully feasible on host or container. Note: intra-case timestamps + ASN remain linkable quasi-identifiers (documented in `limitations.md`). |
| **4. Detached Original-Payload Proofs** | Compute `SHA-384(raw)`, verify DKIM/JWT/SAML in-enclave before redaction, store original in vault. | Feasible in Python (`dkimpy`, `pyjwt`, `cryptography`). External MSSP analysts cannot re-verify DKIM/JWT independently on redacted output and must trust the enclave's `pre_redaction_sig_status` attestation. | **High.** Technically straightforward; requires explicit `TAMPER_EVIDENCE_ONLY` / enclave-attestation boundary in reports. |
| **5. Merkle Log: `Rekor v2` vs. `immudb`** | `immudb` or private `Rekor v2 (Tessera)` + `C2SP tlog-witness` (`TDR-04`). | **Rekor v2 (`sigstore/rekor-tiles`)**: replaces Trillian/MySQL with tile-backed `Trillian-Tessera` (`rekor-server-posix` for local), *but* adds Go build/config complexity + separate `omniwitness` container. **`immudb`**: single container (`codenotary/immudb`), `~1.0–1.5 GB` default RAM, built-in `VerifiableSet`/`VerifiableGet`. | **High (`immudb`) / Low-Medium (`Rekor v2`).** **Select `immudb` as primary local/MVRD substrate** (`--memory=1g` cap in Compose). Defer Rekor v2 + `omniwitness` to cloud/optional phase. |
| **6. KMS / `SignerInterface`** | 3-method `SignerInterface` (`SoftHSM2` locally / AWS/GCP KMS in cloud). | `SoftHSM2` on Windows requires WSL2/Docker (`pkcs11` + `python-pkcs11`), which adds PKCS#11 C-library build friction. Local **Google Tink** (`tinkey` / Python `tink` or `cryptography` ECDSA P-384 key wrapped locally) is far simpler for local dev while preserving the 3-method interface. | **Medium-High.** Keep `SignerInterface`, but use `cryptography` / local Tink keyset in Docker/Python for MVRD instead of debugging `SoftHSM2` PKCS#11 bindings. |
| **7. RFC 3161 TSA & ETSI EN 319 142 LTV** | `sigstore/timestamp-authority` or OpenSSL test TSA + `pyhanko`/`asn1crypto` `/DSS` archival. | `sigstore/timestamp-authority` requires a cert chain with critical `timeStamping` EKU (`1.3.6.1.5.5.7.3.8`) and KMS or encrypted Tink keyset (plus `certmaker` for local CA). `pyhanko` + `asn1crypto` natively implement PAdES B-LT/LTA, `/DSS`, `/VRI`, and `/DocTimeStamp` in Python. | **Medium-High.** Use `sigstore/timestamp-authority` (with local Tink/certmaker) or OpenSSL `openssl ts` + local OCSP responder for 60s-TTL rotation tests in Experiment 2, driven by `pyhanko`/`asn1crypto`. |
| **8. WORM PII Vault (`MinIO` Object Lock)** | `MinIO` with Object Lock (`~512 MB` RAM claimed in `TDR-03`). | MinIO GitHub/docs show `1–2 GB` minimum for dev/test (`4 GB` recommended for concurrent Object Lock streams because Go retains stream buffers). Bucket must be created with `--with-lock` (`mc mb --with-lock`). | **Medium-High.** Cap `minio` container at `memory: 1.5G` in Compose for small synthetic batches (`<5,000` objects). |
| **9. `DFIR-IRIS` Dual-Track Exporter** | Official Docker Compose stack + `~200–300 LOC` Python `/api/v2` exporter (`~1–2 GB` claimed in `TDR-07`). | Official `dfir-iris/iris-web` Compose deploys **6 containers** (`app`, `worker`, `db` PostgreSQL, `rabbitmq`, `nginx`, `frontend`); official docs recommend **8–16 GB RAM** (4 cores) even for evaluation/small instances. | **Medium (RAM Bottleneck).** Do **not** run `DFIR-IRIS` simultaneously with `Presidio lg` + `MinIO` + `immudb` on `15.71 GiB` RAM. Isolate `DFIR-IRIS` in a Compose `profile: ["dossier"]` for Experiment 3 / export phase only. |
| **10. Synthetic Forensic Datasets** | 1,000+ events (Okta, CloudTrail, Nginx, `.eml` with DKIM + JWTs). | `OTRF/Security-Datasets` (Mordor) provides MITRE ATT&CK CloudTrail/Windows/Linux JSON; `elastic/integrations` has Okta/AWS test fixtures; `.eml` with valid DKIM + JWTs + format variance is best generated by a `~200 LOC` Python fixture script. | **High.** Combine OTRF CloudTrail JSON slices with a deterministic Python fixture generator for DKIM/JWT/IPv6/multilingual edge cases. |

---

## 3. Investigation of `OQ-04.1` & Local Demonstrability Boundaries

### 3.1 `OQ-04.1`: EDPB vs. CNIL Divergence on GDPR Article 17 Crypto-Shredding
* **The Legal-Technical Tension:** Under **GDPR Article 17** (Right to Erasure), immutable append-only Merkle logs cannot physically delete historical leaves without breaking cryptographic consistency proofs. Architecture 04 addresses this by storing **zero plaintext PII** in the Merkle log (only `vault_object_uuid` + `SHA-384` commitments) and encrypting off-chain PII in WORM storage under per-subject `AES-256-GCM` keys (`DEK_subject`).
* **EDPB Position:** The European Data Protection Board maintains that **encrypted personal data remains personal data** so long as the controller (or a third party) retains the ability to decrypt it; encryption alone is a *security/pseudonymization measure* (Article 32), not permanent erasure.
* **CNIL & Practical Regulatory Guidance:** France's **CNIL** (*Guide – Security of personal data*) and EU data-protection guidance recognize **encryption key destruction (crypto-shredding)** as a valid erasure mechanism *only* when: (a) state-of-the-art ciphers (`AES-256`) are used, (b) keys are strictly compartmentally isolated from ciphertext (HSM/KMS), (c) **all copies/backups/replicas of `DEK_subject`** are permanently destroyed with zero backdoors, and (d) an immutable destruction certificate is logged for **Article 5(2)** accountability.
* **Unresolved Status (`OQ-04.1`):** Because EU Member State DPAs vary in how strictly they audit backup/escrow key destruction and future cryptanalysis risk, **per-subject crypto-shredding cannot be claimed as guaranteed GDPR Article 17 compliance** across all EU jurisdictions.

### 3.2 What CAN Be Demonstrated Locally (Without Qualified TSAs or Legal Infrastructure)
1. **Cryptographic & Policy Mechanics:**
   * **OPA Fail-Closed Residency Gate & Masked Decision Logs:** Demonstrating `deny_egress` on OPA outage and verifying zero raw PII in OPA Decision Logs (`system.log.mask`).
   * **Cross-Log Canonicalized Tokenization & Detached Proofs:** Measuring entity-resolution F1 ($\ge 85\%$ target) across format variants (`User@Corp.com` vs. `user@corp.com`, compressed/expanded IPv6) and `100%` in-enclave DKIM/JWT/SHA-384 proof verification.
   * **Accelerated LTV Survival (`RSK-04`):** Using a local OpenSSL / `sigstore/timestamp-authority` test CA with compressed **60-second `notAfter` lifetimes** across 3 key rotations and offline OCSP/CRL responders to prove `pyhanko`/`asn1crypto` `/DSS` archive-timestamping prevents `INDETERMINATE` validation decay.
   * **Per-Subject Crypto-Shredding Mechanics:** Proving `100%` `InvalidTag` decryption failure post-`DEK_subject` deletion while `immudb` `VerifiableGet` consistency proofs remain `100%` valid.
   * **Technical Dual-Track RBAC Isolation:** Verifying `0%` unauthorized Track B reads by non-counsel roles in `DFIR-IRIS` `/api/v2`.

### 3.3 What CANNOT Be Demonstrated Locally (Explicit Category E Exclusions)
* **No Automatic Legal Admissibility (FRE 901 / 902(13)/(14)):** Local hashes, Merkle proofs, and `.tsr` tokens prove bit-level immutability *from ingestion onward* only; they cannot prove pre-acquisition integrity of CloudTrail/endpoint logs, nor replace written certification by a human **"qualified person."**
* **No Automatic Regulatory Compliance:** Neither local OPA Rego packs nor crypto-shredding prove legal compliance with GDPR Art. 17 (`OQ-04.1`), India DPDP Act Sec. 16, or HIPAA BAAs.
* **No Attorney-Client Privilege Immunity:** `DFIR-IRIS` RBAC isolation cannot cure an operational SOW, improper accounting, or broad distribution under ***In re Capital One*** (2020) or ***In re Rutter's*** (2021).
* **No eIDAS Legal Equivalence:** A local `sigstore/timestamp-authority` or OpenSSL test CA is **not** an accredited eIDAS Qualified Trust Service Provider (QTSP).

---

## 4. Realistic Resource & Cost Model

### 4.1 Hardware & Memory Envelope

| Tier | CPU / RAM / Disk | Execution Mode | Notes |
| :--- | :--- | :--- | :--- |
| **Minimum Local (Actual Host — Staged)** | 4+ cores / **15.71 GiB RAM** (`6–8 GB` allocated to WSL2) / `20 GB` free disk | **Staged Docker Compose Profiles** (never all 12+ containers at once) | Matches observed developer laptop (`i7-13700HX`, `15.71 GiB` RAM, `277.48 GB` free on `C:`). Requires closing host browsers/heavy apps before starting Docker Desktop, `.wslconfig` `memory=8GB`, `en_core_web_sm` for Presidio, and spinning up `DFIR-IRIS` only in Profile B. |
| **Recommended Local (Full Simultaneous Stack)** | 8+ cores / **32 GiB RAM** (`16 GB` WSL2) / `50 GB` SSD | Simultaneous Compose (`DFIR-IRIS` + `MinIO` + `immudb` + `Presidio lg` + `OPA` + `TSA`) | Eliminates OOM risk when running `DFIR-IRIS` (6 containers) alongside `Presidio` (`en_core_web_lg`, `2 GB` limit) and `MinIO` (`2–4 GB`). |
| **Single-VM Cloud Lab (Optional)** | 4 vCPU / **16 GiB RAM** (`t3.xlarge` or `m6i.xlarge`) / `50 GB` gp3 EBS | Linux native Docker (no Windows/WSL2 overhead) | Useful only if local WSL2 RAM contention blocks Experiment 3 full-stack runs. |

### 4.2 Cloud, KMS, Storage & Commercial TSA Pricing vs. $0 Local Alternatives

| Service / Capability | Commercial / Cloud Option & Observed Pricing | Free Local Alternative ($0/mo) |
| :--- | :--- | :--- |
| **KMS Signing (`ECDSA_SHA_384`)** | **AWS KMS:** `$1.00/month` per customer-managed CMK (prorated hourly; `+ $1.00/mo` for 1st & 2nd rotations, capped) + per-10k API request fees (S3 Bucket Keys cut S3 KMS calls up to 99%). | Local **Tink** encrypted keyset (`tinkey`) or Python `cryptography` P-384 key behind `SignerInterface` (**$0**). |
| **WORM Object Storage** | **AWS S3 Object Lock:** `$0.00` feature surcharge; pays standard S3 Versioning + storage class + PUT/GET request fees. | **MinIO** in Docker with `mc mb --with-lock` (**$0**, `AGPL-3.0`). |
| **RFC 3161 Qualified TSA (eIDAS)** | **DigiCert / QuoVadis & GlobalSign (QTSP):** No flat e-commerce pricing; custom enterprise quotes / volume tiers for TSA APIs. Standalone eIDAS QES/eSeal certs typically run `~€400–€600+/year`; managed PKI cloud APIs start at hundreds of $/€ per month. | **`sigstore/timestamp-authority`** (with local Tink + `certmaker`) or **OpenSSL `openssl ts`** + local OCSP responder (**$0**, `Apache-2.0`). |
| **Cloud Compute (If Offloading WSL2)** | **AWS EC2 (`us-east-1` Linux On-Demand):** `t3.medium` (2 vCPU, 4 GiB) = `$0.0416/hr` (`~$30.37/mo`); `t3.large` (2 vCPU, 8 GiB) = `$0.0832/hr` (`~$60.74/mo`). | **Local Windows 11 + WSL2 Docker Desktop** (**$0**). |

### 4.3 Single-Developer Setup & Maintenance Burden
* **Windows 11 / PowerShell Friction:** `Restricted` execution policy blocks `.ps1` wrappers; use `cmd.exe` or `.exe` directly, and configure `%UserProfile%\.wslconfig` (`memory=8GB`, `swap=4GB`) before starting Docker Desktop.
* **Container & Dependency Maintenance:** Managing `uv` Python `3.12` + `pyhanko`/`presidio-analyzer`/`immudb-py` alongside a 6-container `DFIR-IRIS` stack + `MinIO` + `immudb` + `OPA` + `TSA` is **moderate** maintenance for one developer. Using `immudb` instead of `Rekor v2` + `omniwitness` and local Tink instead of `SoftHSM2` PKCS#11 removes the two highest-friction operational dependencies.

---

## 5. Working-Day Timeline (Optimistic / Realistic / Conservative)

*Assumes 1 developer working focused 6–8 hour working days, using staged Docker Compose profiles on the existing machine.*

| Phase | Scope & Key Deliverables | Optimistic (Days) | Realistic (Days) | Conservative (Days) | Key Risk / Buffer Driver |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **1. Environment & Toolchain** | Start Docker Desktop, tune `.wslconfig`, pin Python `3.12` via `uv`, scaffold staged `docker-compose.yml` profiles. | 0.5 | 1.0 | 2.0 | WSL2 memory tuning; `spaCy` wheel/model download on Windows. |
| **2. OPA Residency Gate** | Author GDPR Ch.V / DPDP Sec.16 / HIPAA Rego packs + `system.log.mask` rules; `opa test` suite + fail-closed wrapper. | 1.0 | 2.0 | 3.0 | Rego `system.log.mask` path edge cases & fail-closed integration. |
| **3. Presidio, Canonicalizer & Detached Proofs** | `langdetect` + Presidio (`en_core_web_sm`/`lg`), NFKC/RFC 5952 canonicalizer, `HMAC-SHA-256` tokenizer, `SHA-384` + DKIM/JWT verifier. | 2.0 | 3.5 | 5.5 | DKIM/MIME canonicalization quirks in `.eml` fixtures; Presidio NER tuning. |
| **4. Off-Chain PII Vault & Crypto-Shredding** | MinIO Object Lock bucket setup (`--with-lock`), per-subject `AES-256-GCM` `DEK_subject` manager, Art. 17 shred workflow. | 1.0 | 2.0 | 3.0 | MinIO Object Lock initialization & key-wrapping isolation tests. |
| **5. Merkle Custody Log & `SignerInterface`** | `SignerInterface` (local Tink/ECDSA P-384), `immudb` integration with `VerifiableSet`/`VerifiableGet` + `ImmutableState` persistence. | 1.5 | 2.5 | 4.0 | `immudb-py` state persistence & split-view/tamper test harness. |
| **6. ETSI EN 319 142 LTV & RFC 3161 Daemon** | `sigstore/timestamp-authority` / OpenSSL 60s-TTL test CA + OCSP responder; `pyhanko`/`asn1crypto` `/DSS` archival & expiry scanner. | 2.0 | 3.5 | 5.5 | ASN.1 `/DSS` + `/VRI` + `/DocTimeStamp` validation edge cases across 3 rotations. |
| **7. Dual-Track `DFIR-IRIS` Exporter** | `DFIR-IRIS` Compose profile, `/api/v2` Track A vs. Track B exporter, statutory clock engine, draft FRE 902(13)/(14) appendix. | 1.5 | 2.5 | 4.0 | `DFIR-IRIS` 6-container RAM footprint & `/api/v2` RBAC/ACL setup. |
| **8. Synthetic Dataset, Experiments 1–3 & Report** | OTRF CloudTrail + synthetic Okta/Nginx/DKIM-`.eml` generator; run Experiments 1–3, collect metrics, document limitations. | 2.0 | 3.0 | 4.5 | Debugging end-to-end pipeline under staged Compose profiles. |
| **Total (Working Days)** | **All 8 Phases** | **11.5 days** | **20.0 days** | **31.5 days** | **~4 weeks realistic; ~6.5 weeks conservative** |

---

## 6. Minimum Viable Research Demonstration (MVRD)

To prove Architecture 04's research claims within the `15.71 GiB` single-developer envelope at **$0 cloud/TSA cost**, scope the MVRD as follows:

* **Research Question:** *Can a single-developer, zero-egress custody sidecar using schema-canonicalized `HMAC-SHA-256` tokenization, detached `SHA-384` proofs, `immudb` verifiable logs, and automated `pyhanko` ETSI EN 319 142 `/DSS` re-timestamping preserve $\ge 85\%$ cross-log kill-chain entity-resolution F1, $100\%$ LTV offline validity across 3 simulated TSA rotations, and $100\%$ Merkle consistency after per-subject crypto-shredding?* (`OQ-04.1`, `OQ-04.2`, `RSK-04`)
* **Working System (Staged 2-Profile Compose + `uv` Python 3.12):**
  * **Profile A (Custody & LTV Core — `~3.0–3.5 GB` WSL2):** `OPA`, `Presidio` (`en_core_web_sm`), `FastAPI` Canonicalizer + Detached Proof Engine, `MinIO` Object Lock (`1.5G` cap), `immudb` (`1G` cap), and local OpenSSL/`sigstore/timestamp-authority` 60s-TTL test CA + OCSP responder.
  * **Profile B (Dossier & RBAC Verification — `~2.5–3.5 GB` WSL2):** `DFIR-IRIS` (`iris-web` 6-container stack) run after Profile A exports signed custody bundles, verifying Track A/Track B RBAC isolation.
* **Test Scenario:** Ingest `1,000+` synthetic multi-source breach events (OTRF CloudTrail JSON + synthetic Okta, Nginx, and DKIM-signed `.eml` with embedded JWTs and injected format variance), execute 3 compressed 60-second TSA certificate rotations with OCSP shutdowns, trigger a simulated GDPR Art. 17 crypto-shred of one target subject's `DEK_subject`, and export dual-track dossiers to `DFIR-IRIS`.
* **Metrics & Pass Thresholds:**
  1. **Cross-Log Entity-Resolution F1:** $\ge 85\%$ vs. unredacted ground truth (and $100\%$ detached DKIM/JWT/`SHA-384` proof verification in-enclave).
  2. **LTV Survival:** $100\%$ `VALID` offline `pyhanko` validation after 3 simulated TSA expirations and OCSP shutdown.
  3. **Crypto-Shredding & Merkle Integrity:** $100\%$ `InvalidTag` decryption failure post-shred; $100\%$ `immudb` `VerifiableGet` consistency pass.
  4. **OPA & Dual-Track Isolation:** $<10\text{ ms}$ p99 OPA gate latency; $0\%$ raw PII in Decision/Merkle logs; $0\%$ unauthorized Track B reads.
* **Baselines:**
  1. *Tokenization Baseline:* Default Presidio salted hashing without schema canonicalization (`User@Corp.com` $\neq$ `user@corp.com`).
  2. *Timestamping Baseline:* Raw `openssl ts` `.tsr` without `/DSS` OCSP/CRL archival or recursive `/DocTimeStamp` renewal (expected to decay to `INDETERMINATE` after CA expiry).
  3. *Case Management Baseline:* Single-track unisolated case export.
* **Expected Evidence:** Quantitative benchmark tables (F1, p50/p99 latency, LTV `VALID` vs. `INDETERMINATE` counts), `immudb` consistency proof logs, `InvalidTag` post-shred verification logs, and `DFIR-IRIS` RBAC penetration test output.
* **Explicit MVRD Limitations:**
  * Uses `en_core_web_sm` (lower unstructured NER recall than `en_core_web_lg`) and staged Compose profiles due to `15.71 GiB` host RAM.
  * Uses `immudb` rather than `Rekor v2` + `C2SP omniwitness`, and local Tink rather than `SoftHSM2` PKCS#11 / Cloud KMS.
  * **Category E Boundaries Preserved:** Demonstrates *cryptographic tamper-evidence and technical isolation only*—does **not** establish FRE 901/902 legal admissibility, eIDAS QTSP equivalence, GDPR Art. 17 DPA acceptance (`OQ-04.1`), or *Capital One*/*Rutter's* privilege immunity.

---

## 7. Official References & Sources (Accessed 2026-12-07)

1. **Open Policy Agent (OPA) — Decision Logs & Masking (`system.log.mask`):** https://www.openpolicyagent.org/docs/latest/management-decision-logs/ (GitHub: https://github.com/open-policy-agent/opa) — *Accessed 2026-12-07*
2. **Microsoft Presidio (GitHub & Python 3.14 support in `>=2.2.366`):** https://github.com/microsoft/presidio — *Accessed 2026-12-07*
3. **spaCy Models & Resource Requirements (`en_core_web_sm` / `en_core_web_lg`):** https://spacy.io/models/en (GitHub: https://github.com/explosion/spaCy) — *Accessed 2026-12-07*
4. **Astral `uv` Python Version Management (`uv python install`):** https://docs.astral.sh/uv/guides/install-python/ — *Accessed 2026-12-07*
5. **Sigstore Rekor v2 (`rekor-tiles` / `Trillian-Tessera`):** https://github.com/sigstore/rekor-tiles and https://github.com/transparency-dev/trillian-tessera — *Accessed 2026-12-07*
6. **`immudb` (Codenotary) Documentation & Memory Footprint:** https://github.com/codenotary/immudb and https://docs.immudb.io/ — *Accessed 2026-12-07*
7. **C2SP `tlog-witness` & `transparency-dev/witness` (`OmniWitness`):** https://c2sp.org/tlog-witness and https://github.com/transparency-dev/witness — *Accessed 2026-12-07*
8. **Sigstore Timestamp Authority (`sigstore/timestamp-authority`):** https://github.com/sigstore/timestamp-authority — *Accessed 2026-12-07*
9. **ETSI EN 319 142 (PAdES) & `pyHanko` / `asn1crypto`:** https://github.com/MatthiasValvekens/pyHanko and https://pypi.org/project/pyHanko/ — *Accessed 2026-12-07*
10. **DFIR-IRIS (`dfir-iris/iris-web`) Docs & Hardware Requirements:** https://docs.dfir-iris.org/ and https://github.com/dfir-iris/iris-web — *Accessed 2026-12-07*
11. **MinIO Object Lock Documentation:** https://min.io/docs/minio/linux/administration/object-management/object-retention.html (GitHub: https://github.com/minio/minio) — *Accessed 2026-12-07*
12. **AWS KMS Pricing:** https://aws.amazon.com/kms/pricing/ — *Accessed 2026-12-07*
13. **AWS S3 Pricing (Object Lock):** https://aws.amazon.com/s3/pricing/ — *Accessed 2026-12-07*
14. **AWS EC2 On-Demand Pricing:** https://aws.amazon.com/ec2/pricing/on-demand/ — *Accessed 2026-12-07*
15. **DigiCert QuoVadis eIDAS & GlobalSign Qualified Signing / RFC 3161 TSA:** https://www.digicert.com/tls-ssl/eidas-compliance and https://www.globalsign.com/en/qualified-signing-service — *Accessed 2026-12-07*
16. **CNIL Security of Personal Data Guide & EDPB Guidance:** https://www.cnil.fr/en/security-personal-data and https://www.edpb.europa.eu/ — *Accessed 2026-12-07*
17. **OTRF Security Datasets (formerly Mordor):** https://github.com/OTRF/Security-Datasets — *Accessed 2026-12-07*
