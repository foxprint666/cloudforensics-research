# Architecture 04: Sovereign Evidence Custody & Dual-Track Decision-Support Sidecar

**Stage:** Stage 4 — Individual Architecture Redesign  
**Priority:** Priority 2 (Redesigned per Stage 3 `TD-004` / `stage3_executive_summary.md`)  
**Date:** December 7, 2026  
**Governing Decisions:** `TD-001` (OSS & Solo-Dev), `TD-003` (Integrity $\neq$ Admissibility), `TD-004` (Redesign Arch 04), `RSK-04`, `OQ-04.1`, `OQ-04.2`

---

## Section A: Executive Overview, Redesign Scope & File Map

### A.1 Stage 3 Redesign Mandate
Per Stage 3 prior-art falsification ([`novelty_arch04.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch04.md), [`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md)), the original Stage 1 concept (*Sovereign Merkle-Custody & Regulatory Dossier Engine*) risked **Category E (Unsupported / Infeasible)** overclaims around automated legal admissibility and attorney-client privilege immunity.

Architecture 04 is therefore **redesigned** as a **Human-in-the-Loop Sovereign Custody & Dual-Track Decision-Support Sidecar** (`sovereign-custody-sidecar`). It integrates mature open-source substrates—**Open Policy Agent (OPA)**, **Microsoft Presidio**, **Sigstore Rekor v2 (Tessera) / `immudb` + C2SP `tlog-witness`**, **`sigstore/timestamp-authority`**, **Cloud/Local WORM + KMS**, and **DFIR-IRIS**—while targeting three concrete, testable engineering and research gaps:
1. **Schema-Canonicalized Cross-Log Deterministic Tokenization + Detached Original-Payload Proofs** (`Category B/D`): Preserves kill-chain entity resolution across heterogeneous logs without leaking raw PII externally, while retaining KMS/Rekor-signed proofs of the unredacted original inside the sovereign regional vault (explicitly addressing DKIM/JWT/SHA-256 signature invalidation under `Problem 4.4`).
2. **Automated ETSI EN 319 142 LTV RFC 3161 Re-Timestamping Daemon** (`Category B`): Continuously archives OCSP/CRL revocation chains (`/DSS`) and chains fresh RFC 3161 timestamps over Merkle Signed Tree Heads (STHs) before 1–5 year TSA certificates expire (`RSK-04`).
3. **Dual-Track DFIR-IRIS Dossier Compiler & FRE 902(13)/(14) Metadata Packager** (`Category C`): Enforces technical RBAC/ACL separation between a **Factual/Statutory Track** (for SEC 8-K, GDPR 72h, CERT-In 6h, HIPAA 60d, and insurer SLAs, plus system-accuracy/hash-manifest appendices for human counsel) and a **Counsel-Privileged Root-Cause Track** (`OQ-04.2`).

### A.2 Explicit Category E Exclusions (What This System Does NOT Claim)
- **No Automatic Legal Admissibility:** Cryptographic hashes, KMS signatures, Merkle proofs, and RFC 3161 LTV timestamps prove *bit-level immutability from the moment of hashing onward*—they do **not** guarantee admissibility under **FRE 901** or **FRE 902(13)/(14)**, which still require pre-acquisition authenticity, validated methodology (NIST SP 800-86 / ISO/IEC 27037:2012), written certification by a human **"qualified person,"** and advance notice to the adverse party.
- **No Automatic Regulatory Compliance:** OPA Rego packs and per-subject AEAD crypto-shredding are technical decision-support and risk-reduction controls; they do **not** confer automatic compliance with GDPR (especially **Article 17 erasure**, where EDPB vs. CNIL interpretation remains unsettled under `OQ-04.1`), India DPDP Act 2023, or HIPAA.
- **No Privilege Immunity:** Technical dual-track separation in `DFIR-IRIS` cannot cure an operational SOW, improper accounting treatment, or broad distribution that waives attorney-client privilege or work-product protection under ***In re Capital One*** (2020) or ***In re Rutter's*** (2021).

### A.3 Documentation & Section Map (Sections A–Q Across 9 Files)

| File | Sections Covered | Core Contents & Diagrams |
| :--- | :--- | :--- |
| [`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/README.md) | **A** | Executive overview, Stage 3 redesign scope, Category E exclusions, A–Q file map |
| [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/architecture_overview.md) | **B, C, D** | Problem framing, **Diagram 1 (High-Level System)**, solo-developer feasibility & OSS stack |
| [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/component_design.md) | **E** | Detailed specs for all 6 sidecar modules, **Diagram 2 (Detailed Component)** |
| [`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/data_flow.md) | **F, G, H** | End-to-end data flows, **Diagram 3 (Data-Flow)**, DKIM/JWT/SHA-256 redaction mechanics, storage & crypto-shredding |
| [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/api_specification.md) | **I, J** | REST/gRPC integration contracts & 5 canonical JSON Schemas |
| [`security_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/security_model.md) | **K, L** | Threat model, **Diagram 5 (Trust-Boundary)**, key lifecycle & dual-track RBAC |
| [`sequence_diagrams.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/sequence_diagrams.md) | **M, N** | **Diagram 4 (Primary Sequence)** & **Diagram 6 (Failure & Recovery)** |
| [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/limitations.md) | **O, P** | Category E boundaries, legal-technical gaps (`OQ-04.1`), operational/crypto limits |
| [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_04/testing_strategy.md) | **Q** | Proving Experiments 1–3, falsification thresholds, adversarial test harness |
