# Stage 2 Executive Summary: Overlap, Defensible Gaps & Unresolved Risks

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Stage:** Stage 2 — Competitor & Existing-Solution Analysis Synthesis  
**Sources:** Synthesized from `competitor_arch01_ephemeral_triage.md` through `competitor_arch05_ai_forensics.md` (`Accessed 2026-12-07`).

---

## 1. Honest Assessment: Market Overlap vs. Genuine Defensible Gaps

Across all five architectures, **no single commercial or open-source product delivers an integrated, single-developer, open-standard forensic pipeline end-to-end**. However, the competitive landscape is **not** empty—substantial portions of each architecture overlap with mature commercial platforms and open-source primitives. An honest R&D posture requires adopting solved primitives and focusing exclusively on the remaining structural gaps:

### 1.1 Where Existing Products & OSS Already Overlap (Adopt, Do Not Rebuild)
* **Ephemeral Runtime Alerting & Block Disk Acquisition (Arch 01):** CNCF Falco + Falco Talon, Aqua Tracee, and commercial CNAPPs (Wiz Defend, CrowdStrike Falcon, Prisma Cloud) reliably detect container runtime anomalies via eBPF and isolate pods in milliseconds. AWS EBS Direct APIs (`GetSnapshotBlock`) solve agentless block-disk reading, and `AVML` solves kernel-module-free Linux node RAM dumping.
* **Open Columnar Lakehouse & Streaming OCSF I/O (Arch 02):** Apache Iceberg + Parquet/Zstd + `PyIceberg`/DuckDB solve ACID storage and time travel without vendor lock-in. Tenzir (`ocsf_cast` + `to_iceberg`) and Cribl Stream (OCSF Packs) solve static OCSF normalization and columnar routing.
* **Workload Identity Bootstrapping & Static CIEM (Arch 03):** SPIFFE/SPIRE and Doppler eliminate static `.env` secrets via short-lived SVIDs and scoped tokens. Wiz CIEM, AWS IAM Access Analyzer, and GCP Policy Analyzer map static cross-account role trusts and unused keys. Keycloak 26.2+ implements RFC 8693 Token Exchange and RFC 9449 DPoP.
* **WORM Storage, HSM Signing & Merkle Math (Arch 04):** AWS S3 Object Lock (Compliance Mode) + KMS, Azure Immutable Blob + Confidential Ledger, and GCS Bucket Lock + Cloud KMS provide WORM persistence and hardware-backed signing. Sigstore Rekor v2 (Tessera), `immudb`, and `sigstore/timestamp-authority` provide append-only Merkle proofs and RFC 3161 `.tsr` issuance; OPA and Microsoft Presidio provide policy evaluation and English NER/regex PII masking.
* **Safe Weight Serialization & Base Agent Tracing (Arch 05):** Hugging Face `safetensors` eliminates pickle deserialization RCE for new checkpoints; OpenSSF `model-signing` provides DSSE/`in-toto` model manifests; OpenTelemetry GenAI Semantic Conventions, Langfuse, and Arize Phoenix provide standardized agent/RAG span hierarchies.

### 1.2 Where Genuine, Defensible Gaps Remain
1. **The Pre-Termination Race & CRIU-to-Triage Disconnect (Arch 01):** Commercial CNAPPs either capture *targeted* alert-time artifacts (Wiz Defend) or host-level scripts with transfer caps (CrowdStrike RTR, MDE Live Response 3 GB cap). None pause 30s K8s/Fargate/Spot evictions (`ASG` hooks exclude Spot/Fargate), and Volatility 3 cannot parse KEP-2008 CRIU + OverlayFS `upperdir` tarballs or stripped managed-K8s kernels without pre-built `dwarf2json` ISF caches.
2. **OCSF `unmapped` Drift, Costly Hot SIEMs & Missing Cross-Cloud Causality (Arch 02):** Commercial SIEMs impose proprietary schemas/lock-in (Chronicle UDM, XSIAM XDM, Sentinel Data Lake lacking CMK/ASIM/backfill, Splunk Federated Search restricted to AWS) or cap custom sources (AWS Security Lake's 50-source limit with zero custom ETL). None combine a Weaver-style Rego drift guard for OCSF `unmapped` leakage with entropy-based hot/cold Zstd splitting and deterministic cross-vendor causality stitching (`Okta/Entra` $\rightarrow$ `sts:SourceIdentity` $\rightarrow$ `Timesketch`).
3. **Cross-Plane NHI Lineage, Deterministic Machine Baselines & Multi-Hop Agent Revocation (Arch 03):** Commercial NHI/ITDR vendors (Astrix, Oasis, CrowdStrike ITDR, XSIAM ITDR, Silverfort) are closed-source enterprise SaaS platforms using probabilistic UEBA or auth-time fencing. Cloud primitives leave critical seams: AWS `AssumeRoleWithWebIdentity` does not auto-populate `sts:SourceIdentity`, Entra Workload CAE excludes managed identities and third-party SaaS, and stateless downstream JWTs survive upstream revocation until `exp` without synchronous RFC 7662 introspection.
4. **End-to-End Sovereign Custody, Privacy-Preserving Hashing & Privilege-Safe Dossiers (Arch 04):** Cloud WORM/KMS primitives lack RFC 3161 LTV re-timestamping and Merkle transparency; Presidio breaks DKIM/JWT/SHA-256 signatures upon redaction and lacks auto language detection; enterprise DFIR/GRC suites (Magnet, Exterro, Nuix, OneTrust, ServiceNow) are cost-prohibitive and risk *Capital One*/*Rutter's* privilege waiver when root-cause narratives sit in shared tickets.
5. **Immutable AI Flight-Recorder Escrow & RAG/Weight Runtime Binding (Arch 05):** Default OTel GenAI spans omit prompts, retrieved chunks, and tool arguments (`capture_content` opt-in). Live vector DBs (HNSW/IVF) mutate retrieval neighborhoods post-query, probabilistic guardrails (Lakera, Azure Prompt Shields) remain bypassable (CVE-2025-32711), and no production tool cryptographically binds `OpenSSF model-signing` manifest digests and frozen Qdrant snapshots into OTel `gen_ai.*` causal DAGs for `CAR`/`RAGOrigin` replay.

---

## 2. Stage 2 Unresolved Questions & Risk Register Summary

The following Stage 1 open questions and risks were **confirmed as unresolved** by existing commercial or open-source solutions during Stage 2 and must be carried forward into Stages 3–8:

| ID | Architecture | Unresolved Question / Risk Carried Forward |
| :--- | :--- | :--- |
| **`OQ-01.1`** | Arch 01 | **CRIU + OverlayFS `upperdir` Latency:** Exact pause, archive, and S3 upload times across 1 GB–16 GB+ containers relative to 30s K8s/Spot/Fargate termination windows remain unbenchmarked. |
| **`OQ-01.2`** | Arch 01 | **Serverless & 0s Preemption Blindness:** Privileged eBPF `DaemonSet`s, `AVML`, and Kubelet `/checkpoint` are unavailable on AWS Fargate, and Spot Hibernation provides 0s notice. |
| **`RSK-01`** | Arch 01 | **Control-Plane Race Condition:** Pod deletion or node eviction racing against OverlayFS `upperdir` archiving and multi-GB memory exfiltration. |
| **`OQ-02.1`** | Arch 02 | **OCSF `unmapped` Leakage & Bloat:** Empirical percentage of forensic-critical SaaS attributes falling into OCSF's untyped `unmapped` dictionary and pre-compression JSON size overhead. |
| **`OQ-02.2`** | Arch 02 | **Cross-Vendor Causality Stitching Coverage:** Deterministic linking accuracy when `sts:SourceIdentity` is optional and SaaS apps omit upstream SAML `SessionIndex` / OIDC `sid`. |
| **`RSK-02`** | Arch 02 / 04 | **Retention Caps & Paid Data Events:** Short default SaaS/IdP retention (24h Salesforce, 7d/30d Entra) and opt-in CloudTrail data-event charges ($0.10/100k events). |
| **`RSK-07`** | Arch 02 / 03 | **Pruning Hypothesis & Single-Dev Scope:** Empirical validation of ~75% hot-index reduction via entropy pruning without losing forensic fidelity, while preserving single-developer feasibility. |
| **`OQ-03.1`** | Arch 03 | **DPoP vs. Bearer Fallback:** Silent bearer-token fallback or DPoP-stripping across heterogeneous SaaS/MCP resource servers and legacy token exchanges. |
| **`OQ-03.2`** | Arch 03 | **ECH / CDN `JA4` Degradation:** Quantitative fidelity loss of `JA4` under TLS 1.3 Encrypted Client Hello and CDN/ALB termination, and optimal fusion weights (`JA4T` + ASN + API n-grams). |
| **`OQ-03.3`** | Arch 03 | **Multi-Hop AI Agent Branch Revocation:** Sub-second revocation of already-minted stateless downstream JWTs in `Human -> Agent A -> Agent B -> MCP` DAGs without per-request RFC 7662 polling. |
| **`RSK-03`** | Arch 03 | **UEBA False Positives & Cost Walls:** Avoiding probabilistic UEBA alert floods on deterministic machine accounts and enterprise per-identity/data-access licensing walls. |
| **`OQ-04.1`** | Arch 04 | **GDPR Article 17 vs. Merkle Immutability:** Whether per-subject AEAD crypto-shredding satisfies EU Member State DPAs as full erasure when ciphertext/metadata persists in WORM/Merkle logs. |
| **`OQ-04.2`** | Arch 04 | **FRE 902(13)/(14) & Privilege Waiver:** Automating qualified-person admissibility metadata while enforcing technical/reporting isolation sufficient to prevent *Capital One* / *Rutter's* privilege waiver. |
| **`RSK-04`** | Arch 04 | **Custody Decay & Signature Breakage:** 1–5 year TSA certificate expiration requiring automated ETSI LTV re-timestamping, and PII redaction breaking DKIM/JWT/SHA-256 hashes. |
| **`OQ-05.1`** | Arch 05 | **Vector-DB Snapshot Overhead:** Storage amplification and query-latency costs of cryptographic chunk-to-source binding and immutable retrieval snapshots at billion-vector scale. |
| **`OQ-05.2`** | Arch 05 | **Closed-Weight LLM Replay Fidelity:** Achievable counterfactual bisection fidelity on third-party LLM APIs lacking batch-invariant GPU kernels or verbatim logit traces. |
| **`OQ-05.3`** | Arch 05 | **70B+ Model Attestation Latency:** Container admission/startup latency of hashing 70B+ parameter `safetensors` shards and verifying OpenSSF Model Signing / SPDX 3.0 bundles. |
| **`OQ-05.4`** | Arch 05 | **Escrow & Tool Proxy Overhead:** Latency overhead and false-positive rates of capability-scoped MCP/tool proxies paired with content-addressed OTel `gen_ai.*` escrow. |

---

## 3. Conclusion

Stage 2 confirms that **the highest-leverage R&D path is open-source integration and targeted extension**, not rebuilding SIEMs, eBPF sensors, IdPs, or WORM storage. The strongest candidate opportunities—**Arch 05 (AI Flight-Recorder & RAG/Model Escrow)**, **Arch 02 (OCSF-to-Iceberg Entropy Pruner & Causality Stitcher)**, and **Arch 03 (Federated Token-Lineage & CAEP/SSF Revocation)**—combine severe, unaddressed forensic blind spots with mature, free open-source integration surfaces (`OTel`, `Tenzir`, `PyIceberg`, `Keycloak`, `SPIRE`, `OpenSSF`, `Qdrant`). Final selection of the primary architecture(s) to prototype is deferred to Stage 3/4.
