# Architecture 03 Overview & System Topology

## B. Problem Statement & Stage 3 Alignment

Non-human identities (NHIs)—service accounts, CI/CD runners, and autonomous AI agents—outnumber human identities by 82:1 to 144:1 in vendor-reported enterprise surveys, yet operate across fragmented OAuth 2.0, OIDC, cloud STS, and Model Context Protocol (MCP) boundaries. Following Stage 3 prior-art analysis ([`novelty_arch03.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch03.md), [`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md)), Architecture 03 is **narrowed in scope (`TD-004`)** to target three concrete open questions while discarding infeasible assumptions:

| Target | Classification | Scope in Redesigned Architecture 03 |
| :--- | :--- | :--- |
| **`OQ-03.3` (Primary Prototype):** Cascading Delegation Revocation | **Category D** *(Potential Research Contribution)* | **Core Focus.** Sub-second (`<1 s`), branch-level pruning of already-minted stateless downstream JWTs across `Human -> Agent A -> Agent B -> MCP` DAGs without per-request RFC 7662 polling and with `0%` sibling-branch (`Agent D`) disruption. Aligns with `draft-nandakumar-oauth-delegation-revocation-01` (Nov 2026) and OpenID SSF/CAEP 1.0. |
| **`OQ-03.1`:** DPoP Enforcement vs. Silent Bearer Fallback | **Category C** *(Integration)* | **Supporting Control.** Inline MCP gateway and cross-plane correlator detect DPoP (RFC 9449) `cnf.jkt` stripping/downgrades and anomalous `AssumeRoleWithWebIdentity` replays from unexpected ASNs. |
| **`OQ-03.2`:** Attribution under TLS 1.3 ECH / CDNs | **Category B** *(Incremental)* / **Category E** *(Origin-only `JA4`)* | **Bounded Support.** Passive origin-only `JA4` under ECH/CDNs is **explicitly excluded (Category E)**. Only **edge-forwarded** TLS fingerprints (`CF-JA4`, `CloudFront-Viewer-JA4-Fingerprint`) fused with `JA4T`, ASN, and deterministic API n-gram cadence are ingested. |

### Key Stage 3 Guardrails (`TD-001`–`TD-005`, `RSK-03`)
1. **Notification $\neq$ Enforcement:** Delivering a CAEP/SSF Security Event Token (SET) does not automatically revoke a stateless JWT at a resource server. Architecture 03 explicitly separates **SET signaling** from **inline gateway enforcement**.
2. **Short-TTL Falsification Baseline (`RSK-03`):** If revocation filter sync lag or false-positive rates exceed ultra-short JWT TTLs (60–120 s), short TTLs are strictly superior. The architecture is designed around sub-second push/SSE delta sync and exact `jti` matching (or Cuckoo/prefix-tree with zero false negatives).
3. **Open-Source & Single-Developer Reproducible (`TD-001`):** Built entirely on open standards and open-source components (`Keycloak 26.2+`, Python/Go services, SQLite/DuckDB) runnable on a single developer workstation.

---

## C. High-Level System Architecture

The redesigned system consists of two planes:
1. **Control & Enforcement Plane (Primary Prototype — `OQ-03.3`):**
   - **Identity Provider (`Keycloak 26.2+`):** Issues initial human/agent tokens and performs RFC 8693 Standard Token Exchange (`subject_token` + `actor_token`), embedding unique `jti`, `parent_jti` (or `act`/`delegation_chain` claim), `root_jti`, and optional DPoP `cnf.jkt`. Emits mint and RFC 7009 revocation events via a lightweight **Event Listener SPI** webhook.
   - **Lineage-Indexed CAEP/SSF Revocation Broker:** Maintains the live in-memory/SQLite directed acyclic graph (DAG) of active `jti` delegations. Upon receiving a revocation trigger (from Keycloak RFC 7009, an analyst API call, or the Correlator), it traverses **only the compromised subtree** (e.g., `Agent B -> Agent C`), emits signed **CAEP/SSF SETs** (`draft-nandakumar-oauth-delegation-revocation-01`) to SSF-capable subscribers, and pushes compact **Revocation Filter Deltas** over Server-Sent Events (SSE) / gRPC streams to inline MCP/API gateways.
   - **Inline MCP / API Gateway Filter:** Sits in front of MCP Tool Servers and internal APIs. Verifies JWT signature, `exp`, DPoP `cnf.jkt` (preventing bearer fallback), and performs an **$O(1)$ local lookup** against the synchronized `jti` revocation filter—rejecting pruned-branch tokens with `HTTP 401/403` without calling Keycloak's `/introspect` endpoint.
2. **Forensic Correlation & Telemetry Plane (Supporting — `OQ-03.1`, `OQ-03.2`):**
   - **Cross-Plane Lineage & Transplantation Correlator:** Normalizes Keycloak Event SPI logs, MCP gateway tool-call logs, and optional cloud STS/IdP logs (AWS CloudTrail `AssumeRoleWithWebIdentity`, GCP STS Data Access, Entra `WorkloadIdentitySignIns`) into an OCSF-aligned lineage graph, flagging ASN anomalies, DPoP downgrades, and API n-gram cadence deviations (using edge-forwarded `CF-JA4` + `JA4T` where available).

### Diagram 1: High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Multi-Hop AI Agent & Human Plane"]
        H["Human / Root Session<br/>(root_jti: jti_0)"]
        A["Agent A (Orchestrator)<br/>(jti_A, parent: jti_0)"]
        B["Agent B (Compromised Branch)<br/>(jti_B, parent: jti_A)"]
        C["Agent C (Downstream Sub-Agent)<br/>(jti_C, parent: jti_B)"]
        D["Agent D (Healthy Sibling Branch)<br/>(jti_D, parent: jti_A)"]
        H -->|RFC 8693 Exchange| A
        A -->|RFC 8693 Exchange| B
        B -->|RFC 8693 Exchange| C
        A -->|RFC 8693 Exchange| D
    end

    subgraph IdP["Identity & Token Plane"]
        KC["Keycloak 26.2+<br/>(RFC 8693 Exchange, RFC 9449 DPoP,<br/>RFC 7009 Revoke, Event SPI)"]
    end

    subgraph BrokerPlane["Revocation & Lineage Control Plane"]
        BRK["Lineage-Indexed CAEP/SSF<br/>Revocation Broker<br/>(DAG Store + Subtree Pruner)"]
        COR["Cross-Plane Correlator<br/>(OCSF Stitcher, DPoP Guard,<br/>ASN + n-gram + Edge-JA4)"]
    end

    subgraph EnforcementPlane["Inline Gateway & Resource Plane"]
        GW["Inline MCP / API Gateway<br/>(O(1) Local jti Filter + DPoP Check)"]
        MCP1["MCP Tool Server 1<br/>(File / DB Tools)"]
        MCP2["MCP Tool Server 2<br/>(SaaS / Cloud Bridge)"]
        SSF_RS["SSF-Capable Resource Server<br/>(Optional Native SET Receiver)"]
    end

    A & B & C & D <-->|"Token Exchange / Mint"| KC
    KC -->|"Event SPI Webhook<br/>(mint / revoke jti + act)"| BRK
    KC -->|"Audit Events"| COR
    BRK -->|"1. Notification Delivery:<br/>Signed CAEP/SSF SET (RFC 8417)"| SSF_RS
    BRK -->|"2. Enforcement Sync:<br/>SSE/gRPC Revocation Filter Delta"| GW
    COR -->|"Auto-Prune Trigger<br/>(Replay / DPoP Downgrade)"| BRK
    C -->|"Tool Call (jti_C) -> 401/403"| GW
    D -->|"Tool Call (jti_D) -> 200 OK"| GW
    GW --> MCP1 & MCP2
    GW -->|"Tool Audit + Edge-JA4/ASN"| COR
```
