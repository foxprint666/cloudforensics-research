# Stage 3 Part 6: Research Contribution Candidates & Prioritization

**Initiative:** Cloud Forensics R&D Initiative  
**Synthesis Date:** December 7, 2026  
**Source Reports:** [`novelty_arch01.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch01.md) through [`novelty_arch05.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch05.md)

---

## 1. Scoring Methodology & Uncertainty Posture

To prioritize the Category **D** (and supporting Category **B/C**) research contribution candidates across all five architectures without inflating novelty or making unsupported market-demand claims, each candidate is scored on a **1–5 anchored ordinal scale** across seven required dimensions:

| Dimension | 1 (Lowest) | 3 (Moderate) | 5 (Highest) |
| :--- | :--- | :--- | :--- |
| **1. Research Novelty** | Purely established or derivative engineering (A/C). | Bounded incremental improvement (B) or narrow empirical gap (D). | Unresolved technical/scientific problem with clear gap in prior art (D). |
| **2. Technical Feasibility** | Blocked by hard platform/cryptographic/legal limits (E). | Feasible under explicit constraints or narrow workload assumptions. | High confidence that proposed mechanism can execute within target SLAs. |
| **3. Differentiation** | Heavily crowded by commercial CNAPPs/SIEMs and OSS with no distinct edge. | Differentiated mainly by open-source licensing or transparent auditability. | Distinct technical mechanism not delivered by existing OSS or commercial tools. |
| **4. Single-Developer Feasibility** | Requires multi-GPU clusters, multi-cloud enterprise orgs, or regulatory rulings. | Buildable by one developer with moderate cloud/VM lab setup. | Buildable and testable by one developer on a local VM/single-cluster testbed. |
| **5. Experimental Reproducibility** | Cannot be falsified in code (e.g., depends on court/DPA rulings or closed APIs). | Reproducible via synthetic datasets or accelerated simulations. | Fully deterministic, scriptable benchmark with clear quantitative pass/fail metrics. |
| **6. Open-Source Integration Potential** | Standalone prototype with no standard interfaces. | Integrates with 1–2 OSS tools via custom glue. | Drops cleanly into existing OSS ecosystems (OTel, Keycloak/MCP, Iceberg, DFIR-IRIS, K8s). |
| **7. Potential Industry Relevance** | Solves a niche/academic-only problem. | Useful for specialized DFIR/compliance teams under narrow conditions. | Addresses a concrete operational bottleneck documented in Stage 1–3 (e.g., cost, SLA, containment) without proprietary lock-in. |

### Methodological Constraints & Uncertainty
- **Equal-Weight Composite (Max = 35):** All seven criteria are weighted equally (`Sum / 35`) to avoid biasing toward academic novelty over single-developer executability. A secondary **Prototype Readiness Subset** (`Feasibility + Single-Dev + Reproducibility`, Max = 15) is reported separately to highlight what one developer can validate first.
- **No Unsupported Market-Demand Claims:** Scores for *Potential Industry Relevance* reflect only concrete technical/operational facts documented in `novelty_arch01..05.md` (e.g., $2.05–$4.30/GB hot SIEM ingestion, CISA CSRB 180-day retention, statutory 4-day SEC 8-K / 72h GDPR / 6h CERT-In / 60d HIPAA deadlines, NIST AI 600-1 / EU AI Act Art. 12, and `CVE-2025-32711` EchoLeak). Quantitative market size, willingness-to-pay, and commercial demand are **unverified** in Stage 3.
- **Explicit Uncertainty:** Several Category D candidates depend on unmeasured empirical boundaries (`OQ-01.1`, `OQ-02.3`, `OQ-05.1`) or external regulatory/provider behavior (`OQ-04.1`, `OQ-03.3`). Each candidate's score carries an explicit confidence rating (**High**, **Medium-High**, **Medium**) tied to those open questions.

---

## 2. Comparative Prioritization Matrix (All 5 Architectures)

| Rank | Arch | Primary Research Candidate | Novelty | Tech Feas. | Diff. | Single-Dev | Reprod. | OSS Integ. | Industry Rel. | **Total (/35)** | **Proto Subset (/15)** | Confidence |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | **03** | **Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker** (`OQ-03.3`) | 5 | 4 | 5 | 5 | 5 | 5 | 4 | **33** | **14** | Medium-High |
| **2** | **02** | **Forensic-Safe Edge Entropy Pruner + Hybrid Iceberg/Timesketch Stitcher** (`OQ-02.3`, `OQ-02.2`) | 4 | 4 | 4 | 4 | 4 | 5 | 5 | **30** | **12** | Medium-High |
| **3** | **05** | **OTel Escrow + `CAR`/`RAGOrigin` Replay & Query-Time Vector Provenance** (`OQ-05.1`, `OQ-05.4`) | 4 | 3 | 4 | 3* | 4 | 5 | 4 | **27** | **10** | Medium |
| **4** | **04** | **Cross-Log Deterministic Tokenization, LTV Daemon & Art. 17 Crypto-Shredding** (`OQ-04.1`) | 4 | 3 | 4 | 4 | 3 | 4 | 4 | **26** | **10** | Medium |
| **5** | **01** | **Time-Bounded (<30 s) Adaptive CRIU + OverlayFS `upperdir` Dumper** (`OQ-01.1`) | 3 | 3 | 3 | 4 | 4 | 4 | 4 | **25** | **11** | Medium-High |

*\*Note on Arch 05:* Single-developer feasibility is **3** for the OTel escrow + `CAR`/`RAGOrigin` single-node `vLLM`/Qdrant experiment, but would drop to **1–2** if attempting billion-vector HNSW scale benchmarking (`OQ-05.1`) without cluster hardware.

---

## 3. Candidate-by-Candidate Technical Breakdown

### Candidate 1 (Rank 1): Arch 03 — Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker (`OQ-03.3`)
- **Gap Addressed:** Stateless downstream JWTs across `Human -> Agent A -> Agent B -> MCP` DAGs survive upstream revocation until `exp`; no production IdP or open-source MCP gateway performs sub-second, branch-level DAG pruning without per-request RFC 7662 introspection polling.
- **Smallest Meaningful Improvement:** A lightweight CAEP/SSF (`draft-nandakumar-oauth-delegation-revocation-01`) revocation broker + inline MCP/API gateway filter maintaining a compact in-memory Bloom/Cuckoo or prefix-tree `jti`-lineage filter for $<1\text{ s}$ branch pruning with $O(1)$ local verification.
- **Proving Experiment:** Deploy `Keycloak 26.2+` $\rightarrow$ `Agent A` $\rightarrow$ `Agent B` $\rightarrow$ `Agent C` $\rightarrow$ `Mock MCP Tool Servers` issuing stateless RFC 8693 JWTs (`exp = 15m`, nested `act`/`delegation_chain`). Inject compromise at `Agent B` and measure: (a) revocation propagation latency to HTTP `401`/`403` at `Agent C`'s MCP server, (b) collateral disruption rate on `Agent A`'s parallel sibling branch (`Agent D`), and (c) p99 gateway verification latency vs. per-request RFC 7662 introspection.
- **Failure Condition:** (a) Unmanaged third-party SaaS/MCP servers refuse gateway mediation and lack SSF/CAEP support; (b) filter sync lag or false-positive rate exceeds short-lived JWT TTLs (60–120 s), making ultra-short TTLs strictly superior; or (c) intermediate agents share cached `jti`s across sibling branches.
- **Uncertainty:** Medium-High — assumes downstream MCP/API servers sit behind a controllable gateway or adopt SSF/CAEP.

### Candidate 2 (Rank 2): Arch 02 — Forensic-Safe Edge Entropy Pruner + Hybrid Iceberg/Timesketch Stitcher (`OQ-02.3`, `OQ-02.2`)
- **Gap Addressed:** Existing entropy pruners (`RADAR`, `arXiv:2609.31292`) drop 14.4% of rare traces, which is unacceptable when a single event is a DFIR pivot; meanwhile, no OSS stitcher bridges `IdP -> Cloud STS -> SaaS` over OCSF Iceberg tables with explicit deterministic-vs-probabilistic edge confidence and minimal Timesketch subgraph export (<150 timelines/Sketch).
- **Smallest Meaningful Improvement:** A two-part verifiable contract: (1) an edge pruner separating structural/entropy pruning of hot OCSF columns from lossless Zstd cold `raw_data` keyed by `metadata.uid`, paired with (2) a hybrid Iceberg stitcher tagging every edge `deterministic` (`SourceIdentity`/`SessionIndex`) or `probabilistic` (bounded temporal/IP/ASN) before exporting minimal POI subgraphs to Timesketch.
- **Proving Experiment:** Replay a synthetic 30-day multi-cloud/SaaS dataset (Okta + CloudTrail + Entra ID + Google Workspace/Salesforce) with 10+ multi-hop attack scenarios (with and without `SourceIdentity`). Measure: (a) hot-index byte reduction % vs. **False-Drop Rate** of attack-path edges (testing the 75% target in `OQ-02.3`); (b) `unmapped` field capture across schema versions (`OQ-02.1`); and (c) causal subgraph Precision/Recall and Timesketch Sketch size (<150 timelines) as deterministic anchors are progressively stripped.
- **Failure Condition:** (a) Attacker low-entropy mimicry causes aggressive entropy pruning to demote causal pivots out of hot analytics, or (b) absent `SourceIdentity`/`SessionIndex` plus shared NAT/VPN/Tor proxies causes probabilistic stitching to degrade into false-positive dependency explosion.
- **Uncertainty:** Medium-High — synthetic multi-cloud replay precision may differ from noisy enterprise production tenants.

### Candidate 3 (Rank 3): Arch 05 — OTel Forensic Escrow + `CAR`/`RAGOrigin` Replay & Query-Time Vector Provenance (`OQ-05.1`, `OQ-05.4`)
- **Gap Addressed:** Cryptographic inclusion proofs (`RAGShield`) do not prove causal necessity inside LLM attention, mutable HNSW upserts erase query-time $T_0$ vector neighborhoods (`OQ-05.1`), and closed-weight APIs preclude bitwise replay (`OQ-05.2`).
- **Smallest Meaningful Improvement:** An open-source OTel `SpanProcessor` + MCP middleware writing encrypted, content-addressed forensic bundles (`forensic.escrow.sha256` containing `model_manifest_digest`, `top_k_chunk_hashes`, `tool_args`, `tool_result`) and feeding frozen state directly into `CAR` (`arXiv:2606.08275`) + `RAGOrigin` (`arXiv:2509.13772`) over batch-invariant self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1`) / `LLM-42`.
- **Proving Experiment:** Inject *PoisonedRAG* and *EchoLeak*-style indirect prompt injection into a multi-step LangGraph/MCP agent backed by Qdrant and `vLLM` (`VLLM_BATCH_INVARIANT=1`) / `LLM-42`; mutate/delete poisoned chunks in Qdrant immediately post-incident; measure whether frozen escrow + `CAR`/`RAGOrigin` achieves $\ge 95\%$ top-1 root-cause chunk/step attribution accuracy at $< 15\text{ ms}$ p99 inline proxy overhead (`OQ-05.4`).
- **Failure Condition:** (a) Escrow hashing or vector neighborhood logging degrades p99 agent latency $> 2\times$; (b) under closed-weight APIs (`OQ-05.2`), attribution degrades to near-random due to batching drift; or (c) authorized insider in-place document replacement defeats cryptographic attribution without NLI verification.
- **Uncertainty:** Medium — single-node validation is straightforward, but billion-vector HNSW overhead (`OQ-05.1`) remains unmeasured without large cluster resources.

### Candidate 4 (Rank 4): Arch 04 — Cross-Log Deterministic Tokenization, ETSI LTV Daemon & Art. 17 Crypto-Shredding (`OQ-04.1`)
- **Gap Addressed:** Presidio redaction breaks existing DKIM/JWT/SHA-256 signatures (`Problem 4.4`) and naive salted hashing severs cross-log entity resolution; RFC 3161 `.tsr` tokens decay when TSA certs expire in 1–5 years (`RSK-04`); GDPR Art. 17 erasure conflicts with immutable Merkle logs (`OQ-04.1`).
- **Smallest Meaningful Improvement:** A Sovereign Custody & Dual-Track Sidecar (OPA + Presidio + `sigstore/timestamp-authority` + Rekor v2/`immudb` + DFIR-IRIS) adding: (1) detached original-payload custody proofs + schema-canonicalized deterministic tokenization, (2) an automated ETSI EN 319 142 LTV re-timestamping daemon, and (3) a dual-track DFIR-IRIS exporter.
- **Proving Experiment:** (1) Replay synthetic mixed-case/IPv6/DKIM/JWT logs through Presidio + canonicalized tokenizer and measure PII recall/precision, entity-resolution F1 vs. unredacted baseline, and 100% detached-proof pass rate; (2) simulate 3+ short-lived TSA key rotations to verify `VALID` offline LTV verification and Merkle consistency after AEAD key destruction; (3) verify `<10 ms`/event OPA latency and zero RBAC cross-track leakage.
- **Failure Condition:** (a) Canonicalized tokenization yields $<85\%$ kill-chain edge recovery or leaks linkable quasi-identifiers; (b) EU DPAs/EDPB formally rule crypto-shredded ciphertexts/Merkle hashes non-compliant with GDPR Art. 17; or (c) courts compel factual FRE 902(13)/(14) metadata in a way that pierces privilege over the counsel track.
- **Uncertainty:** Medium — cryptographic/LTV mechanics are testable, but GDPR Art. 17 and *Capital One*/*Rutter's* privilege outcomes depend on external legal/regulatory authorities, not code.

### Candidate 5 (Rank 5): Arch 01 — Time-Bounded (<30 s) Adaptive CRIU + OverlayFS `upperdir` Dumper (`OQ-01.1`)
- **Gap Addressed:** Existing KEP-2008 / `ConPoint` / `FSC` pipelines do not benchmark or guarantee race-free CRIU + `upperdir` capture and S3 streaming for >16 GB containers within hard 30-second K8s/Azure Spot eviction windows (`OQ-01.1`).
- **Smallest Meaningful Improvement:** A Falco Talon $\rightarrow$ KEP-2008/CRIU controller that bounds pause + `upperdir` + S3 streaming latency against remaining pod/Spot TTL, falling back to prioritized partial capture (dirty/anonymous pages + `upperdir` diff) when full CRIU exceeds the 30 s budget, paired with an AMI-pinned `dwarf2json` ISF cache.
- **Proving Experiment:** Benchmark EKS (v1.30+, `containerd` 2.x) across 1–32 GB container memory footprints under active dirty-page churn and `upperdir` writes, triggering synthetic `kubectl delete` (30 s) and Spot-eviction (30 s / 120 s) timers; measure CRIU freeze time, `upperdir` archive + S3 upload time, and % of planted fileless payloads recovered before `SIGKILL`.
- **Failure Condition:** CRIU freeze + `upperdir` archive + S3 upload consistently exceeds 30 s at 8–16 GB under moderate contention, concurrent `kubelet` teardown corrupts `upperdir` tarballs in $>5\%$ of trials, or partial capture misses injected heap/stack payloads.
- **Uncertainty:** Medium-High — tightly bounded engineering benchmark, though constrained by `kubelet` and provider eviction physics.
