# Architecture 03: Federated Token-Lineage & Cascading Delegation Revocation Broker

**Stage 4 Individual Architecture Redesign — Cloud Forensics R&D Initiative**  
**Priority:** Priority 1 (Strongest Independent Research Prototype Candidate — `TD-005`, 33/35 Total, 14/15 Prototype Subset)  
**Stage 3 Decision:** **Narrow in scope** (`TD-004`) — centered on **Component 4: Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker (`OQ-03.3`)** and cross-plane token-transplantation correlation, explicitly excluding Category E passive origin-only `JA4` attribution under TLS 1.3 ECH/CDNs.

---

## A. Executive Summary & Redesign Scope

Enterprise and AI-agentic cloud environments increasingly execute multi-hop delegations (`Human -> AI Agent A -> AI Agent B -> MCP Server -> Resource`) using stateless OAuth 2.0 / OIDC JWTs minted via **RFC 8693 Token Exchange**. While **Keycloak 26.2+** and cloud IdPs can revoke upstream sessions and refresh tokens (RFC 7009), **already-minted stateless downstream JWTs remain valid until `exp`** unless every resource server synchronously polls **RFC 7662 Token Introspection** on every request. Conversely, revoking the root human or orchestrator session causes collateral disruption to healthy parallel sibling agent branches (`Agent D`).

This Stage 4 redesign narrows Architecture 03 around a single-developer, open-source-first systems architecture that solves **sub-second, branch-level pruning of already-minted stateless downstream JWTs** (`OQ-03.3`) while preserving cross-plane forensic token-lineage reconstruction:

1. **Primary Research Contribution (Category D — `OQ-03.3`):** A **Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker** implementing `draft-nandakumar-oauth-delegation-revocation-01` (Nov 2026) semantics, paired with an **Inline MCP/API Gateway Enforcement Filter**. The broker maintains a directed delegation DAG (`root_jti -> parent_jti -> child_jti`) and pushes compact, delta-encoded `jti` revocation filters to gateways, enabling **$O(1)$ local JWT revocation checks in $<1\text{ s}$ propagation time** with **$0\%$ sibling-branch disruption** and **zero per-request RFC 7662 polling**.
2. **Explicit Separation of Notification vs. Enforcement:** Asynchronous **OpenID SSF 1.0 / CAEP 1.0 Security Event Token (SET)** delivery (RFC 8417 / 8935 / 8936) is strictly decoupled from synchronous inline **authorization enforcement** at the MCP/API gateway, addressing minting-vs-revocation race conditions and non-SSF third-party resource servers.
3. **Supporting Cross-Plane Lineage & Correlation (Category B/C):** Correlates Keycloak 26.2+ Event SPI, AWS CloudTrail (`AssumeRoleWithWebIdentity` / `SourceIdentity`), GCP STS/IAM Data Access logs, Entra `WorkloadIdentitySignIns`, DPoP (RFC 9449) downgrade telemetry (`OQ-03.1`), and **edge-forwarded** `CF-JA4`/`JA4T` + ASN + deterministic API n-gram cadence (`OQ-03.2`).
4. **Explicit Category E Exclusions:** Passive origin-only `JA4` attribution behind TLS 1.3 ECH/CDNs/proxies is excluded as infeasible (**Category E**). Universal deterministic cross-cloud lineage without upstream instrumentation (`sts:SetSourceIdentity` / OIDC claims) and revocation at unmediated third-party SaaS servers without SSF/CAEP support are explicitly bounded as out-of-scope.
5. **Single-Developer Local Testbed:** Fully reproducible on a single developer VM/laptop via Docker Compose using `Keycloak 26.2+` (Standard Token Exchange + DPoP), controlled Python/Go AI agent services, an inline Python/Go MCP Gateway, and mock MCP tool servers.

---

## Documentation Map (All 17 Required Sections A–Q)

| File | Sections Covered | Primary Focus |
| :--- | :--- | :--- |
| [`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/README.md) | **A** | Executive summary, Stage 3 narrowing scope, and document index |
| [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/architecture_overview.md) | **B, C** | Problem alignment (`OQ-03.1`–`03.3`), Category B/C/D/E boundaries, High-Level System Architecture (**Diagram 1**) |
| [`component_design.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/component_design.md) | **D, E** | Detailed component specs (**Diagram 2**), Notification Delivery vs. Authorization Enforcement model |
| [`data_flow.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/data_flow.md) | **F, G** | Lineage-indexed revocation mechanics (**Diagram 3**), Experimental Local Environment (`Keycloak 26.2+` + Python/Go) |
| [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/api_specification.md) | **H** | Broker/Gateway/SSF REST & SSE endpoints + 4 formal JSON Schemas |
| [`security_model.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/security_model.md) | **I** | Adversary model, DPoP downgrade defense, SET JWS verification, Trust Boundaries (**Diagram 5**) |
| [`sequence_diagrams.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/sequence_diagrams.md) | **J, K** | Multi-hop exchange & branch pruning (**Diagram 4**), Race conditions & recovery (**Diagram 6**) |
| [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/limitations.md) | **L, M, N** | Category E exclusions, falsification conditions (`RSK-03`), single-developer resource budget |
| [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/testing_strategy.md) | **O, P, Q** | Proving experiment (`OQ-03.3`), quantitative benchmarks & pass/fail thresholds, Stage 1–4 traceability matrix |
