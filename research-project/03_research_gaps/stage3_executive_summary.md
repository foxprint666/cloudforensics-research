# Stage 3 Executive Summary & Part 8 Final Decision

**Initiative:** Cloud Forensics R&D Initiative  
**Synthesis Date:** December 7, 2026  
**Source Reports:** [`novelty_arch01.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch01.md) through [`novelty_arch05.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch05.md), [`unified_novelty_matrix.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/unified_novelty_matrix.md), [`research_contribution_candidates.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/research_contribution_candidates.md)

---

## 1. Cross-Architecture Synthesis

Applying a skeptical, prior-art-first lens across all five architectures reveals a consistent pattern: **most proposed components are Category A (Established), Category B (Incremental Engineering), or Category C (Architectural Integration)** of existing open-source tools, cloud APIs, and 2024–2026 academic prototypes. Every architecture also hits at least one **Category E (Unsupported / Infeasible)** boundary when claims outrun third-party cloud, cryptographic, or legal constraints.

However, each architecture contains **one or two genuine Category D gaps** where empirical validation or a new systems mechanism is warranted—provided the surrounding architecture is stripped of infeasible claims.

---

## 2. Part 8 Final Decision (Per-Architecture Classification)

| Architecture | Decision | Core Rationale & Required Scope Adjustments |
| :--- | :--- | :--- |
| **Arch 01:** *Lifecycle-Intercepting Clean-Room Snapshot Fabric* | **Narrow in scope** | **Two Category E boundaries** invalidate broad claims: (1) K8s finalizers and AWS ASG hooks cannot pause `kubelet` `SIGKILL` (30 s), EC2 Spot reclaims (2 min / 0 s Hibernation), or Azure Spot (30 s); (2) serverless runtimes (AWS Fargate, GKE Autopilot) block privileged `DaemonSet`s, `AVML`, and Kubelet `/checkpoint` APIs. Meanwhile, defender-triggered `SIGKILL` sequencing is already solved by **CUSTOS** (`arXiv:2608.17068`), and basic KEP-2008 checkpointing by **ConPoint** / **FSC** / AWS samples. **Keep only** managed-node EKS/GKE capture with pre-built `dwarf2json` ISF caching and bounded-budget (<30 s) adaptive CRIU + `upperdir` benchmarking (`OQ-01.1`). |
| **Arch 02:** *Edge-Pruned OCSF Lakehouse & Causality Stitcher* | **Retain** *(reframe lineage claim)* | The core open-source stack (`PyIceberg` + `DuckDB` + `Tenzir` + `Timesketch`) is technically sound, and Arch 02 houses **two high-value Category D experiments**: (1) quantifying the Pareto frontier between ~75% hot-index entropy pruning and zero missed DFIR pivots (`OQ-02.3`, extending `RADAR`), and (2) hybrid deterministic-anchor + probabilistic-fallback stitching across `IdP -> STS -> SaaS` with minimal Timesketch subgraph export (`OQ-02.2`). Must **explicitly drop** the Category E claim of *universal deterministic lineage* where upstream IdP/SaaS logs omit `sts:SourceIdentity` or `SessionIndex`. |
| **Arch 03:** *Federated Token-Lineage & Automation-Behavior Graph* | **Narrow in scope** | Three of four components are **Category B/C** (`ProvTalk`/`ProGrapher`/`draft-liu-oauth-chain-delegation`, `Beyond JA4+`, RFC 9449/9700), and passive origin-only `JA4` under TLS 1.3 ECH/CDNs is **Category E**. However, Component 4 (**Cascading Delegation Revocation** for stateless downstream JWTs across `Human -> Agent A -> Agent B -> MCP` DAGs without per-request RFC 7662 polling, `OQ-03.3`) is the **cleanest, highest-novelty Category D problem** in the portfolio, directly aligned with `draft-nandakumar-oauth-delegation-revocation-01` (Nov 2026). Narrow Arch 03 around this revocation broker + cross-plane token-transplantation correlation. |
| **Arch 04:** *Sovereign Merkle-Custody & Regulatory Dossier Engine* | **Redesign** | As framed, Arch 04 risks overclaiming automated **FRE 901/902(13)/(14) legal admissibility** and **attorney-client privilege immunity**—both **Category E** without human qualified-person certification and counsel-directed retention (*In re Capital One*, *In re Rutter's*). Furthermore, GDPR Art. 17 crypto-shredding (`OQ-04.1`) faces unresolved EDPB scrutiny. **Redesign** as a *Human-in-the-Loop Sovereign Custody & Dual-Track Decision-Support Sidecar* focused on its testable technical gaps: schema-canonicalized cross-log deterministic tokenization with detached original-payload proofs, and automated **ETSI EN 319 142 LTV** re-timestamping (`RSK-04`). |
| **Arch 05:** *AI Execution Flight-Recorder & Weight/RAG Provenance Engine* | **Narrow in scope** | Bitwise deterministic counterfactual replay of closed-weight third-party LLM APIs (`OQ-05.2`) is **Category E**, and primitives like `Safetensors`, `PickleBall`, `OpenSSF Model Signing`, `AER`, `STRACE`, `RAGShield`, `RAGOrigin`, `CAR`, and `LLM-42` already exist (**A/B/C**). **Narrow** to self-hosted open-weight agents (`vLLM` `VLLM_BATCH_INVARIANT=1` / `LLM-42` + Qdrant) using an OTel `SpanProcessor` + encrypted content-addressed escrow feeding `CAR`/`RAGOrigin`. Defer billion-vector HNSW provenance benchmarking (`OQ-05.1`) unless cluster infrastructure is available. |

---

## 3. Strongest Candidate for an Independent Research Prototype

**Selected Candidate:** **Architecture 03 — Component 4: Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker (`OQ-03.3`)**  
*(Runner-up: Architecture 02 — Forensic-Safe Edge Entropy Pruner + Hybrid Iceberg/Timesketch Stitcher, `OQ-02.3` / `OQ-02.2`)*

### Technical Reasoning for Selection
1. **Genuine, Unsolved Systems Gap (Category D):** While `draft-nandakumar-oauth-delegation-revocation-01` (Nov 28, 2026) formalizes SET-based agent delegation revocation, no production IdP or open-source MCP/API gateway currently enforces **sub-second, branch-level pruning of already-minted stateless downstream JWTs** across `Human -> Agent A -> Agent B -> MCP` DAGs without either revoking the root human session or paying per-request RFC 7662 introspection latency.
2. **Highest Single-Developer Feasibility & Reproducibility (14/15 Prototype Readiness Subset):** Unlike Arch 01 (requires EKS Spot/containerd kernel-churn infrastructure), Arch 04 (depends on external EU DPA/court privilege rulings), or Arch 05's billion-vector HNSW gap (requires large GPU/vector clusters), Arch 03's revocation broker can be built and falsified by **one developer on a single VM/laptop** using `Keycloak 26.2+` (RFC 8693 Token Exchange) + a lightweight Python/Go MCP gateway filter + synthetic multi-branch agent DAGs.
3. **Crisp, Quantitative Falsification Criteria:** The proving experiment yields unambiguous systems metrics—revocation propagation latency ($<1\text{ s}$ target), sibling-branch collateral disruption rate ($0\%$ target), and p99 gateway verification overhead vs. synchronous RFC 7662 polling—with clear failure conditions (e.g., if filter sync lag exceeds 60–120 s short-lived JWT TTLs, or if third-party SaaS endpoints bypass gateway mediation).
4. **Clean Open-Source Integration Path:** Directly complements OpenID SSF/CAEP 1.0, Keycloak, and Model Context Protocol (MCP) gateways without requiring proprietary SIEM/CIEM infrastructure or premature commercialization.

---

## 4. Next-Step Guardrails
- **Do not start coding** or make final commercialization decisions during Stage 3.
- Any follow-on prototyping of **Arch 03 (`OQ-03.3`)** or **Arch 02 (`OQ-02.3` / `OQ-02.2`)** should begin with the exact proving experiment and falsification thresholds defined in [`research_contribution_candidates.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/research_contribution_candidates.md).
