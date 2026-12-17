# Related Work Comparison Matrix (`05_related_work_matrix.md`)

**Stage:** 10.2 Phase 1 — Citation Verification & Related Work Matrix  
**Target Architecture:** Architecture 03 (Lineage-Indexed CAEP/SSF Revocation Broker & DPoP-Enforcing MCP Gateway)  
**Date:** December 17, 2026  

---

## 1. Architecture 03 Baseline & Honest Scope

Architecture 03 implements a **Lineage-Indexed Revocation Broker** (`revocation-broker`, PostgreSQL `FOR UPDATE` root-row serialization) paired with a **DPoP-Enforcing MCP Gateway** (`mcp-gateway`) that consumes authenticated, ES256 JWS-signed Security Event Tokens (`application/secevent+jwt`, RFC 8417 / CAEP 1.0 semantics) over authenticated SSE (`Last-Event-ID` + monotonic sequence anti-rollback) and shares a Redis-backed `DPoPReplayCache` across L7 load-balanced replicas.

**Verified Boundaries (Stage 10.1):**
- **In-scope:** Mediated MCP tool-call gateways within a single-host Docker Compose topology; sub-second (`18.674 ms` median cross-GW convergence) selective branch pruning of stateless JWTs without per-request RFC 7662 polling; `0` stale accepts across `18,000` multi-token requests (`K in {1, 50, 500}`); `0.5873 ms` gateway p50 overhead under DPoP + signed SETs; fail-closed `503` after `MAX_STALENESS_MS = 5000 ms`.
- **Out-of-scope / Honest Limitations:** Unmediated external SaaS/MCP servers without gateway mediation or native SSF/CAEP support; in-flight asynchronous tool-call closure beyond admission fencing; live Keycloak 26.2 `realm-arch03` DPoP issuance (B1/B3 used gateway-integrated/synthetic JWKS RS256 `cnf.jkt` tokens); single-host Docker Compose evaluation (`N_eff <= 6,400`, Clopper-Pearson upper bound `0.0468%` post-sync).

---

## 2. Comparison Against Published IETF RFCs

| Standard | Core Capability | Overlap with Arch 03 | Key Limitation Addressed by Arch 03 | Honest Differentiation / What Arch 03 Does *Not* Replace |
| :--- | :--- | :--- | :--- | :--- |
| **RFC 6749** (OAuth 2.0) | Base authorization framework & grant types | Foundational token & client/RS roles | Bearer tokens lack sender-constraining and multi-hop revocation | Arch 03 builds on OAuth 2.0; does not replace IdP grant issuance |
| **RFC 7009** (Token Revocation) | Client-initiated token/grant revocation at AS | Upstream revocation trigger | Does not invalidate already-minted stateless downstream JWTs or prune DAG subtrees | Arch 03 extends RFC 7009 semantics into downstream mediated gateways via lineage-indexed SETs |
| **RFC 7662** (Token Introspection) | Synchronous AS query for token `active` state & claims | Evaluates token revocation status | Per-request network round-trip; TTL caching (`1000 ms` / `5000 ms`) suffers hit-ratio collapse (`97.00% -> 3.33%`) and stale accepts (`7.7–62.7`) under multi-token churn (Stage 10.1 B4) | Arch 03's `sse_local` trades `~13–14 MiB` extra GW RAM for `0` stale accepts and `0.18–0.20 ms` p50 |
| **RFC 8693** (Token Exchange) | STS token exchange & nested `act` delegation claims | Models `Human -> Agent A -> Agent B` delegation hops | `act` claims are informational; no built-in branch-level revocation or mint-vs-revoke serialization | Arch 03 indexes exchange lineages in PostgreSQL with root-row `FOR UPDATE` serialization |
| **RFC 8417** (SET) & **RFC 8935/8936** (Push/Poll) | Signed JSON security event format & HTTP push/poll delivery | Arch 03 uses ES256 JWS-signed `application/secevent+jwt` SETs | Poll adds latency; Push requires public webhook endpoints and lacks monotonic sequence/snapshot recovery | Arch 03 uses authenticated SSE + signed snapshot fallback with `_advance_last_event_id` anti-rollback |
| **RFC 9449** (DPoP) & **RFC 7638** (JWK Thumbprint) | Application-layer sender-constraining via `cnf.jkt` & DPoP proof | Arch 03 enforces `cnf.jkt`, `htm`/`htu`/`iat`/`ath` + Redis `DPoPReplayCache` | Prevents token transplantation, not compromised legitimate-agent misuse or delegation revocation | Arch 03 pairs DPoP with selective subtree revocation; B1/B3 used synthetic JWKS `cnf.jkt` tokens |
| **RFC 9700** (OAuth 2.0 Security BCP) | Threat model, refresh rotation, sender-constraining guidance | Arch 03 aligns with sender-constraining & short-TTL guidance | Does not specify multi-hop AI agent DAG pruning | Arch 03 operationalizes BCP guidance for mediated MCP tool gateways |

---

## 3. Comparison Against OpenID & MCP Specifications

| Specification | Status | Overlap with Arch 03 | Key Limitation Addressed by Arch 03 | Honest Differentiation |
| :--- | :--- | :--- | :--- | :--- |
| **OpenID SSF 1.0 & CAEP 1.0** (Aug 29, 2025) | OpenID Final Specification | Arch 03 adopts CAEP/SSF `application/secevent+jwt` event semantics | Defines stream/event format, not lineage-tree indexing, mint-vs-revoke `FOR UPDATE` serialization, or gateway fail-closed `503` leases | Arch 03 is a concrete, sub-second gateway enforcement architecture compatible with CAEP/SSF SETs |
| **MCP Authorization Spec** (revs. 2025-03-26 to 2025-11-25) | Protocol Specification (OAuth 2.1 + RFC 8707 + RFC 9728) | Classifies MCP servers as OAuth Resource Servers | Focuses on client discovery, PKCE, and audience binding (`RFC 8707`); does **not** specify multi-hop delegation revocation or DPoP replay caching | Arch 03 inserts a mediated `mcp-gateway` in front of MCP tool servers to enforce DPoP and branch revocation |

---

## 4. Comparison Against Active IETF Internet-Drafts

> **Note:** `draft-liu-oauth-chain-delegation-00` (Jun 2026) expired on Dec 8, 2026 and is excluded from active-standard comparisons.

| Internet-Draft | Status & Date | Overlap with Arch 03 | Key Differentiation & Positioning |
| :--- | :--- | :--- | :--- |
| **`draft-nandakumar-oauth-delegation-revocation-01`** (*Security Events for Revocation of Agent Delegations*, Nandakumar & Jennings) | Active Individual I-D (Nov 28, 2026; exp. May 23, 2027) | Directly motivates recursive SET-based revocation of multi-tier agent delegation chains | **Protocol spec vs. systems implementation:** The draft defines SET subject identifiers and propagation rules, but provides no reference implementation, mint-vs-revoke concurrency control, or empirical latency/memory evaluation. Arch 03 provides the missing systems architecture and live-stack benchmarks. |
| **`draft-watts-oauth-agent-revocation-closure-04`** (*Revocation Closure and Authority Epochs for Agent Delegation*, Watts) | Active Individual I-D (Nov 16, 2026; exp. May 20, 2027) | Recognizes that `revocation request != revocation closure` and uses admission fencing / fail-closed semantics | **Complementary boundary:** Watts formalizes end-to-end closure states (`UNKNOWN`/`PARTIAL`/`CLOSED`) across async queues and external sinks. Arch 03 enforces **gateway admission fencing** (fail-closed `503` after `5000 ms`) and explicitly acknowledges that broker ACK $\neq$ global convergence or in-flight async tool closure. |
| **`draft-reece-wimse-cross-org-delegation-02`** (*Cross-Organizational Delegation for Workload and Agent Identity*, Reece) | Active WIMSE WG I-D (Aug 31, 2026; exp. Mar 4, 2027) | Identifies cross-domain workload/agent delegation requirements | **Problem statement vs. mechanism:** Reece scopes cross-org problem statements; Arch 03 demonstrates single-organization/federated-IdP mediated gateway revocation and notes cross-org unmediated servers as out-of-scope. |

---

## 5. Comparison Against Commercial & Open-Source Systems

| System | Category | Overlap with Arch 03 | Remaining Gap / Differentiation |
| :--- | :--- | :--- | :--- |
| **Keycloak 26.2** | Open-source IdP (CNCF Incubating) | Issues OAuth 2.0 / RFC 8693 tokens; used in Arch 03 testbed | Stateless downstream JWTs survive upstream RFC 7009 revocation until `exp`; `realm-arch03` returned `Bearer` without `cnf.jkt` in B1 |
| **Microsoft Entra Workload CAE (`cp1`)** | Commercial Cloud IdP | Real-time CAE revocation for service principals | Excludes managed identities and third-party/unmanaged SaaS & MCP servers; single-ecosystem |
| **AWS IAM/STS & GCP WIF** | Commercial Cloud IAM | Federated workload token exchange (`AssumeRoleWithWebIdentity`, `sts:SourceIdentity`) | Issued STS tokens cannot be individually pruned per sub-branch prior to `exp`; OIDC `sub` not auto-populated in `SourceIdentity` |
| **SPIFFE / SPIRE** | CNCF Graduated Workload Identity | Zero-secret workload identity bootstrapping via SVIDs | Solves *who* a workload is at node/pod level, not *human-to-multi-agent* OAuth delegation DAG pruning at L7 MCP gateways |
| **Eclipse Biscuit** | Open-source Capability Token | Offline caveat attenuation + revocation IDs | Requires non-OAuth Ed25519/Datalog token format; not natively accepted by standard OAuth 2.1 / MCP / Keycloak ecosystems |
| **OPA + Envoy `ext_authz`** | CNCF Policy / Proxy | Inline L7 policy enforcement & decision logs | General-purpose policy engine; lacks built-in RFC 8693 lineage-tree `FOR UPDATE` broker, CAEP SET distribution, and Redis DPoP replay cache |

---

## 6. Comparison Against Peer-Reviewed Academic Work & Preprints

| Work | Venue / Year | Focus | Overlap with Arch 03 | Honest Differentiation |
| :--- | :--- | :--- | :--- | :--- |
| **Birgisson et al.** (*Macaroons*) | NDSS 2014 | Chained-HMAC caveats for decentralized delegation | Recursive attenuation of delegated authority | Suffers from "zombie" discharge chains without short TTLs or central checks; incompatible with standard OAuth 2.1 / JWT / MCP servers |
| **Fett, Küsters, & Schmitz** | ACM CCS 2016 | Formal security analysis of OAuth 2.0 (FKS model) | OAuth 2.0 threat model (mix-up, token injection) | Analyzes browser/web SSO flows; does not model multi-hop agent token exchange or distributed revocation caches |
| **Tabiban et al.** (*ProvTalk*) & **Yang et al.** (*PROGRAPHER*) | NDSS 2022 / USENIX Sec 2023 | Cloud/system audit provenance graphs & APT detection | Provenance graph modeling of API/system events | Post-hoc forensic/anomaly analysis over logs; does not perform inline sub-second gateway revocation |
| **Deochake et al.** | CSET @ ACSAC 2025 (`arXiv:2510.16067`) | Multi-cloud zero-trust workload auth via OIDC WIF | Secretless multi-cloud workload authentication | Focuses on initial workload bootstrapping, not cascading sub-branch revocation of delegated AI agents |
| **Lipcsey-Magyar et al.** (*Beyond JA4+*) | *Infocomm. J.* 2026 | Flow statistics + TLS fingerprinting under ECH/proxies | Network-plane client/automation attribution | Complements Arch 03's broader lineage/network correlation; highlights ECH/CDN limits on passive origin JA4 |
| **South et al.** | `arXiv:2501.09674` (2025) | Authenticated delegation for AI agents over OAuth/OIDC | Human-to-agent accountability & scoped delegation | Conceptual/protocol framework; lacks empirical gateway revocation benchmarks |
| **Goswami** (*Agentic JWT*) | `arXiv:2509.13597` (2025) | Intent-bound `A-JWT` with agent checksums & PoP | Per-agent PoP & chained delegation assertions | Focuses on prompt/config integrity (`agent_checksum`) at mint time rather than sub-second post-mint DAG revocation |
| **Srinivasan & Paramadilok** (*CUSTOS*) | `arXiv:2608.17068` (2026) | Sequencing volatile forensic capture before containment (`SIGKILL`) | Zero-trust containment boundary | Solves host/container evidence preservation; Arch 03 solves L7 token-lineage containment |
| **Zhu & Wang** | `arXiv:2609.21284` (2026) | Root-scoped authorization quiescence for async agents | Formalizes cutsets, fences, and channel-token accounting | Formalizes async provider-frontier quiescence (future work for Arch 03's in-flight async tool calls) |
| **Liu, Yu, & Zhang** | DAI '26 / `arXiv:2610.15991` (2026) | Executable `C0–C5` outcome contract for agent-tool gateways | Empirically separates receipt (`C2/C3`) from gateway enforcement (`C4/C5`) using Keycloak + MCP | Directly reinforces Arch 03's Stage 10.1 distinction between broker ACK and global gateway convergence; Arch 03 contributes `FOR UPDATE` mint-vs-revoke serialization, Redis DPoP replay prevention, and `tc netem` + multi-token `K=500` benchmarks |
