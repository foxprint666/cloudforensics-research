# Stage 3 Technical Novelty & Research Gap Analysis: Architecture 03
**Cloud Forensics R&D Initiative — Machine Accounts, OAuth & AI Agents (`Federated Token-Lineage & Automation-Behavior Graph`)**  
**Date:** December 7, 2026  
**Epistemic Posture:** Skeptical prior-art-first evaluation. Every component is evaluated against academic literature (arXiv, USENIX, NDSS, IEEE/ACM), IETF/OpenID specifications and active 2026 Internet-Drafts, open-source tooling, and commercial platforms to disprove novelty before claiming any research contribution.

---

## 1. Executive Verdict

Architecture 03 proposes a four-component open-source pipeline to reconstruct non-human identity (NHI) token lineage, detect deterministic machine-account abuse and token transplantation, and enforce cascading revocation across multi-hop AI agent workflows. **When stripped of architectural packaging, three of the four components are NOT novel research:**

1. **Cross-Tenant Token Lineage Tracker** $\rightarrow$ **C (New Integration / Engineering Combination):** Provenance graphs over cloud audit logs (`ProvTalk` NDSS 2022, `ProGrapher` USENIX 2023) and chained OAuth delegation claims (`draft-liu-oauth-chain-delegation`, June 2026) already exist; Arch 03's value is engineering a unified, low-cost OCSF/graph stitcher across Entra, AWS STS, GCP WIF, and Keycloak.
2. **Deterministic Automation Sequence & JA4 Fingerprinter** $\rightarrow$ **B (Existing with Incremental Improvement)** *(with an **E — Unsupported/Infeasible** boundary if passive origin-only JA4 is assumed under ECH/CDNs)*: API/syscall n-gram anomaly detection is decades old, and combining flow statistics with TLS fingerprinting to overcome JA4+ ECH/proxy blind spots is already published (*Beyond JA4+*, 2026). The incremental value lies solely in calibrating deterministic low-entropy n-gram + ASN + edge-JA4 weights for machine accounts.
3. **Token-Transplantation & Lateral-Movement Detector** $\rightarrow$ **C (New Integration / Engineering Combination):** Refresh-token replay (RFC 9700), DPoP sender-constraining (RFC 9449), and CloudTrail `AssumeRoleWithWebIdentity` threat rules are established; Arch 03 integrates cross-plane correlation (IdP + STS + ASN/JA4T + DPoP fallback auditing).
4. **Cascading Delegation Revocation** $\rightarrow$ **D (Potential Research Contribution):** While capability chains (Macaroons, Biscuit) and concurrent 2026 IETF drafts (`draft-nandakumar-oauth-delegation-revocation-01`, Nov 2026) formalize delegation-chain revocation, **no production IdP or open-source broker currently delivers sub-second, branch-level pruning of already-minted stateless downstream JWTs** across `Human -> Agent A -> Agent B -> MCP` DAGs without per-request RFC 7662 introspection polling (`OQ-03.3`).

---

## 2. Component-Level Prior Art Investigation & Classification

### Strict Classification Rubric
- **A. Established:** Well-studied, solved, or widely implemented.
- **B. Existing with Incremental Improvement:** Already exists; proposal adds minor optimization.
- **C. New Integration / Engineering Combination:** Existing techniques combined into a new pipeline or workflow.
- **D. Potential Research Contribution:** Addresses an unresolved technical limitation or introduces a meaningfully new capability.
- **E. Unsupported / Infeasible:** Assumption contradicts reality, law, or platform constraints.

### Component 1: Cross-Tenant Token Lineage Tracker
* **Proposed Mechanism:** Ingests Entra `WorkloadIdentitySignIns` / `AuditLogs`, AWS CloudTrail (`AssumeRoleWithWebIdentity`, `sts:SourceIdentity`), GCP STS/IAM Data Access logs (`principal://.../subject/...`), Keycloak Event SPI, and MCP tool-call logs into a directed provenance graph linking `subject`, nested `act` hops, `jti`, `SourceIdentity`, and DPoP `cnf.jkt`.
* **Prior Art Attempt to Disprove Novelty:**
  * *Cloud Provenance Graphs:* **ProvTalk** (Tabiban et al., NDSS 2022) models cloud/NFV management APIs (including AWS CloudTrail) as multi-level provenance graphs; **ProGrapher** (Yang et al., USENIX Security 2023) applies provenance graph embeddings to audit logs for APT detection.
  * *Multi-Cloud Workload Auth:* Deochake et al. (`arXiv:2510.16067`, 2025) formalize multi-cloud zero-trust workload authentication via OIDC federation.
  * *OAuth Delegation Lineage:* **RFC 8693** (Jan 2020) defines nested `act` claims; **`draft-liu-oauth-chain-delegation-00`** (Liu et al., June 6, 2026) defines a cryptographically attested `delegation_chain` JWT claim specifically for multi-hop AI agents. Commercial CIEM/NHI vendors (Wiz, Astrix, Cortex XSIAM) already build cross-cloud identity graphs.
* **Verdict — C (New Integration / Engineering Combination):** Graph-based audit provenance and OAuth `act` chaining are well-established. Arch 03 contributes a unified open-source ingestion and entity-resolution pipeline bridging platform-specific blind spots (e.g., AWS `AssumeRoleWithWebIdentity` not auto-populating `sts:SourceIdentity`, GCP opaque `principal://` strings) without enterprise SIEM/CIEM licensing.

### Component 2: Deterministic Automation Sequence & JA4 Fingerprinter
* **Proposed Mechanism:** Replaces probabilistic human-centric UEBA with deterministic API n-gram cadence modeling fused with ASN and FoxIO `JA4`/`JA4T`/`JA4H` network fingerprints to detect compromised service accounts and living-off-the-land mimicry.
* **Prior Art Attempt to Disprove Novelty:**
  * *API/Syscall N-Gram Anomaly Detection:* Sequence/n-gram modeling of deterministic program execution traces dates back to Forrest et al. (1996) HIDS syscall n-grams and has been repeatedly adapted to cloud APIs (CloudTrail HMM/sequence classifiers, LSTM/Transformer API-sequence detectors).
  * *JA4+ & ECH/CDN Limits:* FoxIO `JA4` (Sept 26, 2023) and `JA4T` (Apr 23, 2024) are open-core/OEM tools. Crucially, **Lipcsey-Magyar et al. (2026)** (*"Beyond JA4+: Flow Statistics vs. TLS Fingerprinting for Encrypted Malware Detection"*, *Infocommunication Journal*, Vol. 18, No. 1) already demonstrated that **TLS 1.3 ECH and proxies cap JA4 uniqueness** and proposed combining flow-level statistics (timing, packet counts) with TLS fingerprints.
  * *Infeasibility Boundary:* Passive origin sensors behind CDNs (Cloudflare, CloudFront), ALBs, or corporate SSL-inspecting proxies **cannot** observe the client's true `JA4` or `JA4T` unless edge headers (`CF-JA4`, `CloudFront-Viewer-JA4-Fingerprint`) are explicitly forwarded. Any claim that passive origin `JA4` attributes clients behind ECH/CDNs is **E (Unsupported / Infeasible)**.
* **Verdict — B (Existing with Incremental Improvement):** N-gram sequence modeling and TLS+flow fusion already exist. Arch 03's incremental contribution is calibrating deterministic n-gram cadence + ASN + edge-forwarded `JA4`/`JA4T` fusion weights specifically for low-entropy machine accounts (`OQ-03.2`).

### Component 3: Token-Transplantation & Lateral-Movement Detector
* **Proposed Mechanism:** Detects OAuth refresh-token replay, external-ASN replay of stolen OIDC JWTs in AWS `sts:AssumeRoleWithWebIdentity` / GCP WIF, DPoP-to-bearer downgrade/fallback across SaaS/MCP servers (`OQ-03.1`), and `act`-chain scope widening.
* **Prior Art Attempt to Disprove Novelty:**
  * *OAuth Replay & Sender-Constraining:* **RFC 9449** (DPoP, Sept 2023) and **RFC 9700** (OAuth 2.0 Security BCP, Jan 2025) standardize DPoP `cnf.jkt` binding and refresh-token rotation with replay detection.
  * *DPoP Downgrade & Fallback Auditing:* GitHub Security Advisories (e.g., .NET/Node OIDC providers) and `modelcontextprotocol/conformance` already test bearer fallback and missing `iat`/`htm`/`htu` checks.
  * *CloudTrail WIF Replay:* AWS GuardDuty, Sigma, and Datadog already publish detection rules for anomalous `AssumeRoleWithWebIdentity` calls from unexpected ASNs/user-agents.
* **Verdict — C (New Integration / Engineering Combination):** Individual detectors exist; Arch 03 combines IdP token-minting telemetry, cloud STS exchange logs, ASN/JA4T origin checks, and DPoP `cnf.jkt` enforcement auditing into a single cross-plane correlation engine.

### Component 4: Cascading Delegation Revocation
* **Proposed Mechanism:** Uses OpenID SSF 1.0 / CAEP 1.0 Security Event Tokens (SETs) paired with a lightweight gateway/MCP revocation broker to perform **sub-second, branch-level pruning** of already-minted stateless downstream JWTs in `Human -> Agent A -> Agent B -> MCP` DAGs without per-request RFC 7662 introspection polling (`OQ-03.3`).
* **Prior Art Attempt to Disprove Novelty:**
  * *Capability Chains:* **Macaroons** (Birgisson et al., NDSS 2014) and **Biscuit** provide cryptographic caveat attenuation, but Macaroons suffer from "zombie" discharge chains without short TTLs or central checks, and neither is natively supported by AWS/GCP/Entra/OAuth2 IdPs.
  * *Standardized Event Buses:* **OpenID SSF 1.0 / CAEP 1.0** and **Microsoft Entra Workload CAE (`cp1`)** propagate session revocation asynchronously, but Entra CAE excludes managed identities and third-party SaaS/MCP servers, while Keycloak 26.2+ stateless downstream JWTs survive upstream RFC 7009 revocation until `exp`.
  * *Concurrent 2026 IETF Drafts:* **`draft-nandakumar-oauth-delegation-revocation-01`** (*Security Events for Revocation of Agent Delegations*, Nandakumar & Jennings, Nov 28, 2026) proposes SET-based cascading revocation for AI agents—confirming both the timeliness of the problem and that no finalized standard or production IdP implementation exists yet.
* **Verdict — D (Potential Research Contribution):** Bridging the gap between theoretical SET-based agent revocation (`draft-nandakumar-oauth-delegation-revocation-01`) and heterogeneous non-SSF MCP/SaaS resource servers—achieving sub-second branch pruning of stateless JWTs *without* per-request RFC 7662 polling—addresses an unsolved operational and architectural limitation.

---

## 3. Research Gap Matrix

| Proposed component | Closest prior work | Existing capability | Remaining limitation | Proposed contribution | Novelty classification | Evidence confidence |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Cross-Tenant Token Lineage Tracker** | `ProvTalk` (NDSS 2022), `ProGrapher` (USENIX 2023), `draft-liu-oauth-chain-delegation-00` (June 2026), Wiz / Astrix | CloudTrail provenance graphs; `act` claim nesting; static multi-cloud CIEM graphs | AWS `AssumeRoleWithWebIdentity` omits OIDC `sub` in `SourceIdentity`; GCP `principal://` requires manual decoding; commercial tools are closed/expensive | Open-source OCSF/graph stitcher correlating Entra, AWS STS, GCP WIF, Keycloak `act`, and MCP logs | **C** (New Integration / Engineering Combination) | **High** |
| **Deterministic Automation Sequence & JA4 Fingerprinter** | Forrest et al. n-grams; FoxIO `JA4+` (2023–2024); *Beyond JA4+* (Lipcsey-Magyar et al., 2026) | API/syscall n-gram anomaly detection; `JA4`/`JA4T`; flow-statistics + TLS fusion | Probabilistic UEBA fails on deterministic NHIs; TLS 1.3 ECH & CDNs blind passive origin `JA4` unless edge headers are forwarded | Calibrated deterministic API n-gram cadence + ASN + edge-forwarded `JA4`/`JA4T` weights for machine accounts *(origin-only `JA4` under ECH/CDN = **E**)* | **B** (Existing w/ Incremental Improvement) | **High** |
| **Token-Transplantation & Lateral-Movement Detector** | RFC 9449 DPoP (Sept 2023); RFC 9700 (Jan 2025); GuardDuty/Sigma `AssumeRoleWithWebIdentity` rules; `modelcontextprotocol/conformance` | Sender-constrained DPoP; refresh-token rotation; single-cloud WIF anomaly rules | OIDC JWTs remain bearer tokens at AWS/GCP STS; heterogeneous SaaS/MCP servers silently fall back to bearer tokens (`OQ-03.1`) | Cross-plane correlation engine linking IdP mints, external-ASN STS replays, and DPoP-downgrade auditing | **C** (New Integration / Engineering Combination) | **High** |
| **Cascading Delegation Revocation** | Macaroons (NDSS 2014); Biscuit; OpenID SSF/CAEP 1.0; Entra Workload CAE; `draft-nandakumar-oauth-delegation-revocation-01` (Nov 2026) | Single-tenant Entra CAE (`cp1`); async SSF/CAEP SETs; Keycloak RFC 8693/7009/7662 | Stateless downstream JWTs survive upstream revocation until `exp`; no production IdP/MCP server implements branch-level DAG pruning without per-request RFC 7662 polling (`OQ-03.3`) | Lightweight CAEP/SSF + MCP-gateway revocation broker enforcing sub-second branch-level pruning of stateless JWTs via compact lineage-revocation filters | **D** (Potential Research Contribution) | **Medium-High** |

### Supporting Sources (Verified URLs & Dates)
- IETF, *RFC 8693: OAuth 2.0 Token Exchange* (Jan 2020): `https://www.rfc-editor.org/rfc/rfc8693`
- IETF, *RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)* (Sept 2023): `https://www.rfc-editor.org/rfc/rfc9449`
- IETF, *RFC 9700: Best Current Practice for OAuth 2.0 Security* (Jan 2025): `https://www.rfc-editor.org/rfc/rfc9700`
- Liu et al., *draft-liu-oauth-chain-delegation-00: Delegation Chain for OAuth 2.0* (June 6–7, 2026): `https://datatracker.ietf.org/doc/draft-liu-oauth-chain-delegation/`
- Nandakumar & Jennings, *draft-nandakumar-oauth-delegation-revocation-01: Security Events for Revocation of Agent Delegations* (Nov 28, 2026): `https://datatracker.ietf.org/doc/draft-nandakumar-oauth-delegation-revocation/`
- OpenID Foundation, *SSF 1.0 / CAEP 1.0 / RISC 1.0 Final* (Accessed Dec 7, 2026): `https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html`
- Birgisson et al., *Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud* (NDSS 2014): `https://www.ndss-symposium.org/ndss2014/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/`
- Tabiban et al., *ProvTalk: Towards Interpretable Multi-level Provenance Analysis in NFV* (NDSS 2022): `https://www.ndss-symposium.org/wp-content/uploads/2022-103-paper.pdf`
- Yang et al., *PROGRAPHER: An Anomaly Detection System based on Provenance Graph Embedding* (USENIX Security 2023): `https://www.usenix.org/conference/usenixsecurity23/presentation/yang-fan`
- Deochake et al., *A Multi-Cloud Framework for Zero-Trust Workload Authentication* (`arXiv:2510.16067`, Oct 2025): `https://arxiv.org/abs/2510.16067`
- Lipcsey-Magyar et al., *Beyond JA4+: Flow Statistics vs. TLS Fingerprinting for Encrypted Malware Detection* (*Infocommunication Journal*, Vol. 18, No. 1, 2026): `https://www.researchgate.net/publication/381119561_Beyond_JA4_Flow_Statistics_vs_TLS_Fingerprinting_for_Encrypted_Malware_Detection`
- FoxIO, *JA4+ Network Fingerprinting* (Sept 26, 2023; JA4T Apr 23, 2024): `https://blog.foxio.io/ja4` & `https://github.com/FoxIO-LLC/ja4`

---

## 4. Explicit Challenge to Architecture 03's Strongest Claims

1. **Claim: "Multi-hop machine identity lineage can be deterministically reconstructed across cloud and SaaS boundaries."**
   * **Challenge:** Reconstruction is **only** deterministic when every hop emits a joinable correlation key. In practice, AWS `sts:AssumeRoleWithWebIdentity` does **not** automatically populate `sts:SourceIdentity` from OIDC `sub` claims, GCP WIF logs subsequent calls under the impersonated service account rather than the external `principal://` subject, and RFC 8693 Section 4.1 treats nested `act` claims as informational unless cryptographically attested (`draft-liu-oauth-chain-delegation`). Without upstream instrumentation (e.g., forcing `sts:SetSourceIdentity` or Keycloak Event SPI), cross-tenant lineage degrades to probabilistic time-window/IP heuristics.
2. **Claim: "Cross-provider token revocation can terminate compromised machine/agent chains in near-real time."**
   * **Challenge:** False for unmanaged third-party resource servers. Microsoft Entra Workload CAE (`cp1`) excludes managed identities and multi-tenant/third-party SaaS apps; GCP WIF STS tokens cannot be individually revoked prior to expiry; OpenID SSF/CAEP Push requires public webhook endpoints and suffers silent stream failures without periodic Verification Events. Cross-provider revocation works **only** when downstream resource servers or an inline MCP/API gateway actively subscribe to the revocation bus.
3. **Claim: "JA4 fingerprinting detects token transplantation and rogue automation."**
   * **Challenge:** Structurally false at passive origin sensors whenever traffic traverses TLS 1.3 **ECH**, CDNs (Cloudflare, CloudFront), ALBs, or corporate SSL-inspecting proxies—all of which mask or overwrite the client's `ClientHello` (*Beyond JA4+*, 2026). Furthermore, `uTLS`/`curl-impersonate` trivially spoof static `JA4` hashes. `JA4` is usable **only** when edge-forwarded (`CF-JA4`) and fused with `JA4T`, ASN, and deterministic API n-gram cadence.
4. **Claim: "Identity attribution across delegated AI workloads isolates confused-deputy compromises."**
   * **Challenge:** When an autonomous agent is hijacked via prompt injection, it uses **valid** cryptographic credentials (`subject_token` + `actor_token`) from its legitimate host/container. Identity attribution alone cannot distinguish an authorized tool call from a prompt-injected tool call unless paired with monotonic scope attenuation (`scope`/`resource`) and behavioral/semantic intent checks (Arch 05).

---

## 5. Seven Actual Research Contribution Questions

1. **What existing capabilities already solve part of the problem?**  
   SPIFFE/SPIRE solves zero-secret workload bootstrapping; RFC 9449 (DPoP) and RFC 9700 solve single-hop bearer-token replay; Entra Workload CAE (`cp1`) and OpenID SSF/CAEP 1.0 solve single-ecosystem async revocation; Keycloak 26.2+ implements RFC 8693 Token Exchange; `ProvTalk`/`ProGrapher` solve single-plane audit provenance graphing; and `Beyond JA4+` (2026) addresses ECH/proxy TLS degradation via flow-statistic fusion.
2. **What real technical gap remains after accounting for those capabilities?**  
   **Branch-level cascading revocation of already-minted stateless downstream JWTs** across `Human -> Agent A -> Agent B -> MCP` DAGs (`OQ-03.3`): when Agent B is compromised, existing OAuth/CAE/SSF stacks cannot prune Agent B's subtree in sub-second time without either revoking the human's entire root session or forcing every downstream MCP/API server to synchronously poll RFC 7662 on every request.
3. **What is the smallest meaningful improvement over prior work?**  
   A **Lineage-Indexed CAEP/SSF Revocation Broker + Gateway Filter** (implementing `draft-nandakumar-oauth-delegation-revocation-01` semantics over a compact, in-memory Bloom/Cuckoo or prefix-tree `jti`-lineage filter pushed to MCP/API gateways) that prunes compromised sub-branches of stateless JWTs in $<1\text{ s}$ with $O(1)$ local gateway verification and zero per-request RFC 7662 introspection calls.
4. **What experiment would prove this improvement works?**  
   Deploy a multi-hop testbed (`Keycloak 26.2+` $\rightarrow$ `Agent A` $\rightarrow$ `Agent B` $\rightarrow$ `Agent C` $\rightarrow$ `Mock MCP Tool Servers`) issuing stateless RFC 8693 JWTs with `exp = 15m` and nested `act` / `delegation_chain` claims. Inject a simulated compromise at `Agent B` and measure: (a) **revocation propagation latency** (time from `/revoke` or CAEP SET emission to HTTP `401`/`403` at `Agent C`'s MCP server), (b) **collateral disruption rate** on `Agent A`'s parallel sibling branch (`Agent D`), and (c) **p99 gateway verification latency** vs. baseline per-request RFC 7662 introspection.
5. **What failure condition would invalidate it?**  
   The contribution is invalidated if: (a) **stateless third-party SaaS/MCP servers refuse gateway mediation** and lack native SSF/CAEP support, leaving direct-to-SaaS tokens unrevoked until `exp`; (b) **revocation-filter sync lag or false-positive rate** exceeds short-lived JWT TTLs (e.g., 60s–120s), making ultra-short TTLs strictly superior; or (c) **branch pruning breaks sibling workflows** when intermediate agents share cached `jti`s rather than minting per-branch exchanged tokens.
6. **Why does it matter academically?**  
   It provides the first empirical systems evaluation of **selective, branch-scoped DAG revocation** for stateless capability/OAuth JWTs under realistic multi-agent concurrency—quantifying the latency–consistency–collateral-damage trade-off left open by Macaroons (NDSS 2014) and `draft-nandakumar-oauth-delegation-revocation-01` (Nov 2026).
7. **Why is it useful practically in industry?**  
   Enterprises deploying multi-agent AI and MCP tool-calling gateways cannot afford to kill an entire human/orchestrator session (or incur synchronous RFC 7662 introspection latency on every tool call) whenever a single sub-agent is prompt-injected. A lightweight, open-source CAEP-to-gateway branch-pruning broker enables immediate containment of rogue sub-agents without proprietary ITDR/SIEM lock-in.
