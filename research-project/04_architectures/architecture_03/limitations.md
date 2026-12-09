# Category E Exclusions, Limitations & Single-Developer Feasibility

## L. Category E Exclusions & Scope Boundaries

Per Stage 3 decisions ([`novelty_arch03.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch03.md), [`TECHNICAL_DECISIONS.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) `TD-004`), Architecture 03 **explicitly excludes** the following infeasible claims:

1. **Passive Origin-Only `JA4` Under TLS 1.3 ECH / CDNs / Proxies (Category E):**
   - Passive sensors behind Cloudflare, CloudFront, ALBs, or corporate SSL-inspecting proxies **cannot** observe the client's true `ClientHello` (`JA4`) or TCP SYN (`JA4T`), and TLS 1.3 Encrypted Client Hello (ECH) encrypts the inner `ClientHello`.
   - *Boundary:* Architecture 03 **never** relies on passive origin-only `JA4` for attribution behind ECH/CDNs. It ingests `JA4` **only** when explicitly edge-forwarded (`CF-JA4`, `CloudFront-Viewer-JA4-Fingerprint`) and fuses it with `JA4T`, ASN, and deterministic API n-gram cadence (`OQ-03.2`).
2. **Universal Deterministic Cross-Cloud Lineage Without Upstream Instrumentation (Category E):**
   - AWS `sts:AssumeRoleWithWebIdentity` does not auto-populate `sts:SourceIdentity` from OIDC `sub` claims, and GCP WIF logs subsequent calls under the impersonated service account rather than the external `principal://` subject.
   - *Boundary:* Deterministic `jti`-to-`SourceIdentity` stitching applies **only** where upstream hops emit joinable correlation keys (Keycloak Event SPI, `sts:SetSourceIdentity`, or explicit OCSF correlation). Uninstrumented cloud boundaries degrade to explicitly tagged probabilistic time-window/ASN heuristics.
3. **Sub-Second Revocation at Unmediated, Non-SSF Third-Party SaaS Servers:**
   - If an agent sends a stateless JWT directly to an external SaaS API that bypasses the Inline MCP Gateway and lacks OpenID SSF/CAEP support, the token remains valid until `exp`.

---

## M. Known Limitations & Falsification Conditions (`RSK-03`)

The primary research contribution (`OQ-03.3`) is explicitly falsifiable under three conditions documented in Stage 3:

1. **Gateway Bypass by Unmanaged SaaS/MCP Endpoints:** If enterprise AI agents routinely call external SaaS/MCP endpoints directly without passing through an organization-controlled MCP/API gateway, inline `jti` filter enforcement cannot intercept those calls.
2. **Short-TTL Superiority Threshold:** If filter synchronization lag or Cuckoo/Bloom false-positive rates degrade reliability to the point where **60–120 s ultra-short JWT TTLs** achieve equivalent containment with lower operational complexity, the revocation broker is not justified over short TTLs. (Hence the strict `< 1 s` propagation and `0%` false-positive targets in Section P.)
3. **Shared-`jti` Caching Across Sibling Agents:** If intermediate orchestrators (`Agent A`) reuse a single cached token across parallel sub-agents (`Agent B` and `Agent D`) instead of minting per-branch RFC 8693 tokens, branch pruning will either miss `Agent B` or break `Agent D`.
4. **Authorized Confused-Deputy / Prompt-Injected Calls:** Identity lineage and DPoP prove *which* agent branch executed a tool call, not *whether* the LLM's semantic intent was hijacked by indirect prompt injection. Semantic/RAG root-cause attribution requires pairing Architecture 03 with **Architecture 05** (`CAR`/`RAGOrigin` + OTel escrow).
5. **Keycloak DPoP + Token Exchange Constraint:** As documented in Stage 2 (`competitor_arch03_identity_lineage.md` §2.12), Keycloak DPoP-bound token exchange requires `azp` alignment with the bound key's client; multi-hop DPoP requires each hop (`Agent A`, `Agent B`, `Agent C`) to present its own key pair during RFC 8693 exchange rather than forwarding a single client key.

---

## N. Single-Developer Feasibility & Resource Budget

Architecture 03 was ranked **#1 (14/15 Prototype Readiness Subset, `TD-005`)** specifically because one developer can build, run, and falsify the entire proving system on a single workstation:

| Resource / Effort Dimension | Estimate | Justification |
| :--- | :--- | :--- |
| **Hardware Footprint** | 1 VM or Laptop: 4 vCPU, 8 GB RAM (2.5 GB used by stack) | `Keycloak 26.2+` (~1 GB), Broker + Gateway + Mock MCP + Agents (~1 GB), DuckDB Correlator (~0.5 GB). Zero GPU or K8s cluster required. |
| **Codebase Scope** | ~1,800–2,500 LOC total | Keycloak Event SPI (~150 LOC Java), Revocation Broker (~600 LOC Python/Go), Inline MCP Gateway (~450 LOC Python/Go), Agent Simulator + Mock MCP (~500 LOC), DuckDB Correlator (~400 LOC). |
| **External Dependencies** | 100% Open Source (`TD-001`) | `Keycloak 26.2+`, `FastAPI`/`httpx` or Go `net/http`, `SQLite`, `DuckDB`. Zero commercial SIEM/CIEM/ITDR licenses or cloud spend required for the core `OQ-03.3` experiment. |
| **Implementation Timeline** | ~2–3 weeks (single developer) | Week 1: Keycloak 26.2+ RFC 8693 + Event SPI; Week 2: Broker DAG + SSE Gateway Filter + SSF endpoints; Week 3: Agent DAG simulator + `OQ-03.3` / `OQ-03.1` benchmarks. |
