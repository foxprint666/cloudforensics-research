# Stage 2 Competitor & Existing-Solution Analysis: Architecture 03
**Cloud Forensics R&D Initiative — Machine Accounts, OAuth & AI Agents (`Federated Token-Lineage & Automation-Behavior Graph`)**  
**Date:** December 7, 2026  
**Scope:** Evaluation of commercial, cloud-native, and open-source solutions for Non-Human Identity (NHI) security, OAuth/OIDC token lineage, workload identity federation, AWS STS role assumption, token replay detection, machine identity behavioral analytics, network fingerprinting, and multi-hop delegation-chain visibility/revocation.

---

## Executive Summary

Architecture 03 addresses a structural blind spot in enterprise and MSSP digital forensics: non-human identities (NHIs)—service principals, CI/CD runners, OAuth apps, workload identities, and autonomous AI agents—operate via bearer tokens, federated OIDC assertions, and multi-hop `act` delegations that bypass human-centric UEBA and leave fragmented audit trails across IdPs, cloud control planes, and SaaS APIs.

Analysis of **14 existing platforms, tools, and open standards** reveals a bifurcated market:

1. **Cloud & IdP Infrastructure (Entra Workload ID, AWS IAM/STS/Access Analyzer, GCP IAM/WIF/Policy Analyzer)** provides cryptographic federation primitives and native audit logs, but fragments lineage across tenant boundaries, gates critical workload protections behind per-identity premium SKUs (e.g., Entra Workload ID Premium) or opt-in paid data-event logging (GCP STS/IAM Data Access logs), and lacks native cross-platform delegation-chain revocation.
2. **Commercial ITDR, CIEM & NHI Platforms (CrowdStrike Falcon Identity Protection, Wiz, Cortex XSIAM ITDR, Astrix, Oasis, Silverfort)** excel at static posture discovery, secret/grant inventory, and human-centric AD/Entra risk scoring, yet rely on proprietary SaaS/enterprise licensing, struggle with deterministic machine-identity baselines, and rarely provide open, verifiable forensic token-lineage graphs or sub-second multi-hop AI agent branch revocation.
3. **Open-Source Building Blocks & Standards (SPIFFE/SPIRE, Keycloak, FoxIO JA4+, OpenID SSF/CAEP/RISC)** supply high-value cryptographic and telemetry primitives (workload attestation, RFC 8693 Token Exchange, RFC 9449 DPoP, JA4/JA4T/JA4H fingerprinting, standardized Security Event Tokens), but none integrates them end-to-end into a deterministic **Federated Token-Lineage & Automation-Behavior Graph** suitable for single-developer / open-source forensic deployment.

---

## 1. Solution Classification

| Solution | Provider / Maintainer | Classification | Primary Role Relative to Arch 03 |
| :--- | :--- | :--- | :--- |
| **Microsoft Entra ID Protection & Workload ID** | Microsoft | Infrastructure Provider & Integration Partner | Native IdP telemetry, workload risk signals, and CAE enforcement for Azure/M365 service principals. |
| **AWS IAM, STS, Access Analyzer & CloudTrail** | Amazon Web Services | Infrastructure Provider & Integration Partner | Workload OIDC federation (`AssumeRoleWithWebIdentity`), `SourceIdentity` propagation, and control-plane logs. |
| **Google Cloud IAM, WIF, Policy Analyzer & Audit Logs** | Google Cloud | Infrastructure Provider & Integration Partner | External OIDC/SAML workload pools, CEL attribute mapping, and STS Data Access audit logs. |
| **CrowdStrike Falcon Identity Protection** | CrowdStrike | Direct Competitor (ITDR) & Complementary | Real-time AD/Entra ITDR and behavioral analytics; lacks cross-cloud OAuth/AI delegation lineage. |
| **Wiz (CIEM / Security Graph)** | Wiz | Complementary & Partial Competitor | Graph-based cloud entitlement & static NHI posture analysis; polling-based rather than runtime token-lineage forensics. |
| **Palo Alto Cortex XSIAM ITDR** | Palo Alto Networks | Direct Competitor (SIEM/ITDR) | Enterprise XDR/ITDR correlation across IdP, cloud, and SaaS OAuth grants; heavy proprietary SOC platform. |
| **Astrix Security** | Astrix (acquired by Cisco) | Direct Competitor (NHI) | SaaS-to-SaaS OAuth app, API key, and AI agent posture & threat detection. |
| **Oasis Security** | Oasis Security | Direct Competitor (NHI) | Enterprise NHI lifecycle, ownership governance, automated rotation, and agentic access management. |
| **Silverfort** | Silverfort | Direct Competitor / Complementary | Hybrid AD/cloud service account discovery, fencing, and risk-based authentication policies. |
| **Doppler** | Doppler | Complementary & Integration Partner | SecretOps platform managing scoped service tokens and machine secret rotation; not a forensic/lineage tool. |
| **SPIFFE / SPIRE** | CNCF (Open Source) | Complementary & Integration Partner | Cryptographic workload attestation and short-lived X.509/JWT-SVID issuance; no authorization or behavioral graph. |
| **Keycloak** | CNCF / Red Hat (Open Source) | Integration Partner & Complementary | Open-source IdP implementing RFC 8693 Token Exchange, RFC 9449 DPoP, and RFC 7009/7662 revocation/introspection. |
| **FoxIO JA4+ Suite** | FoxIO | Complementary & Integration Partner | Modular TLS/TCP/HTTP fingerprinting (`JA4`, `JA4T`, `JA4H`); open core (`JA4`), OEM license for commercial `JA4+`. |
| **OpenID SSF / CAEP / RISC** | OpenID Foundation | Open Standard & Integration Backbone | Standardized async Security Event Token (SET) webhooks/polling for session and token-state propagation. |

---

## 2. Detailed Solution Analysis

### 2.1 Microsoft Entra ID Protection & Entra Workload ID
* **Classification:** Infrastructure Provider / Integration Partner.
* **Capabilities:** Discovers and manages applications, single-tenant/multi-tenant service principals, and managed identities; supports secretless Workload Identity Federation (e.g., GitHub Actions, Kubernetes OIDC); detects compromised workload identities (leaked credentials, anomalous Graph API calls, suspicious sign-in IPs); enforces risk- and location-based Conditional Access and Continuous Access Evaluation (CAE) for workload identities.
* **Technical Architecture:** Built into Microsoft Entra ID. Workload identities request CAE-capable tokens by declaring the `cp1` client capability. Supported Microsoft resource providers (e.g., Microsoft Graph) evaluate live revocation events (service principal disabled/deleted, high risk detected, Conditional Access policy change) and reject revoked tokens with HTTP `401` prior to the 24-hour token expiry.
* **Documented Limitations:**
  * *Enterprise Licensing Gate:* Basic app registration, managed identities, and Workload Identity Federation are in the **Free** tier, whereas Conditional Access for workload identities, Entra ID Protection risk detections, Access Reviews, and Workload CAE require the standalone **Microsoft Entra Workload ID Premium** SKU, licensed **per workload identity per month** (not included in Entra ID P1/P2 user licenses).
  * *Unavailable / Unsupported Features:* Workload CAE currently applies only to **single-tenant service principals** registered in the tenant; **managed identities** and **multi-tenant / third-party SaaS apps** originating outside the tenant are out of scope for Workload CAE and local Conditional Access policies.
  * *Telemetry Split:* Tracking full lifecycle requires correlating separate `AuditLogs` (`ApplicationManagement`) and `WorkloadIdentitySignIns` streams, typically exported to Microsoft Sentinel or Log Analytics.
* **APIs & Extension Points:** Microsoft Graph API (`/auditLogs/signIns`, `/auditLogs/directoryAudits`, `/identityProtection/riskyServicePrincipals`, `/policies/conditionalAccessPolicies`); Diagnostic Settings export to Event Hubs / Log Analytics.
* **Overlap with Arch 03:** High overlap on Entra-native service principal risk detection and single-tenant CAE revocation; zero coverage for AWS/GCP STS chains, non-Microsoft SaaS resource servers, or multi-hop AI agent `act` claims.
* **Research Gaps:** Cross-vendor token lineage beyond Microsoft Graph; deterministic API n-gram modeling for service principals; CAE enforcement for managed identities and third-party MCP/SaaS servers.
* **Primary Sources:**
  * Microsoft Learn, *Workload identities overview* (Living doc; Accessed 2026-12-07): `https://learn.microsoft.com/entra/identity/workload-id/workload-identities-overview`
  * Microsoft Learn, *Securing workload identities with Microsoft Entra ID Protection* (Living doc; Accessed 2026-12-07): `https://learn.microsoft.com/entra/id-protection/concept-workload-identities-security`
  * Microsoft Learn, *Continuous access evaluation for workload identities in Microsoft Entra ID* (Living doc; Accessed 2026-12-07): `https://learn.microsoft.com/azure/active-directory/conditional-access/concept-continuous-access-evaluation`
  * Microsoft Learn, *Conditional Access for workload identities* (Living doc; Accessed 2026-12-07): `https://learn.microsoft.com/entra/identity/conditional-access/workload-identities-conditional-access`

### 2.2 AWS IAM, STS (`AssumeRoleWithWebIdentity` / `SourceIdentity`), IAM Access Analyzer & CloudTrail
* **Classification:** Infrastructure Provider / Integration Partner.
* **Capabilities:** Exchanges external OIDC JWTs for temporary `ASIA...` credentials via `sts:AssumeRoleWithWebIdentity`; propagates immutable `sts:SourceIdentity` across chained `AssumeRole` sessions; logs control-plane role assumptions to AWS CloudTrail (`userIdentity.sessionContext.attributes.sourceIdentity`); evaluates resource-based policies and unused access via IAM Access Analyzer (automated reasoning + 90-day CloudTrail policy generation).
* **Technical Architecture:** AWS STS validates OIDC JWT signatures against registered OIDC provider JWKS and evaluates IAM trust policies (`aud`, `sub`). Once `SourceIdentity` is set on a session, it is immutable for the session lifetime and inherited across downstream `AssumeRole` hops.
* **Documented Limitations:**
  * *Unavailable Feature (OIDC-to-SourceIdentity Gap):* `AssumeRoleWithWebIdentity` does **not** automatically map external OIDC JWT claims (e.g., GitHub repo, Kubernetes `sub`) into CloudTrail's `SourceIdentity` field unless explicitly passed or brokered via an intermediate `AssumeRole` / `sts:SetSourceIdentity` flow.
  * *Access Analyzer Granularity Limit:* IAM Access Analyzer unused-access and policy-generation features evaluate at the **IAM role level** (using up to 90 days of CloudTrail history) and do **not** automatically author `sts:SourceIdentity` ABAC conditions or disaggregate shared federated roles by individual external `sub` claims.
  * *Configuration / Cost Gate:* CloudTrail management events are logged, but granular data events (S3/Lambda/STS abuse) require opt-in paid data-event trails, and STS validates cryptographic signature/claims rather than network origin unless `aws:SourceIp` or `aws:SourceVpce` conditions are manually authored.
* **APIs & Extension Points:** AWS STS API (`AssumeRoleWithWebIdentity`, `AssumeRole`), CloudTrail LookupEvents / S3 Lakehouse export, IAM Access Analyzer API (`GeneratePolicy`, `ListFindingsV2`), EventBridge IAM/STS events.
* **Overlap with Arch 03:** Core infrastructure source for AWS role-assumption lineage; does not perform behavioral API-sequence anomaly detection, JA4 correlation, or cross-cloud/SaaS token revocation.
* **Research Gaps:** Automated OIDC-claim-to-`SourceIdentity` correlation; distinguishing legitimate CI/CD `AssumeRoleWithWebIdentity` calls from stolen-JWT replay from external ASNs.
* **Primary Sources:**
  * AWS STS API Reference, *AssumeRoleWithWebIdentity* (Living doc; Accessed 2026-12-07): `https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html`
  * AWS IAM User Guide, *Using source identity with AssumeRoleWithWebIdentity / Monitor and control actions taken with assumed roles* (Living doc; Accessed 2026-12-07): `https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_source-identity.html`
  * AWS EKS User Guide, *IAM roles for service accounts (IRSA)* (Living doc; Accessed 2026-12-07): `https://docs.aws.amazon.com/eks/userguide/iam-roles-for-service-accounts.html`

### 2.3 Google Cloud IAM, Workload Identity Federation, Policy Analyzer & Cloud Audit Logs
* **Classification:** Infrastructure Provider / Integration Partner.
* **Capabilities:** Maps external OIDC/SAML workload credentials (AWS, Azure, GitHub, GitLab, Kubernetes) to Google Cloud IAM principals via Workload Identity Pools and Providers with CEL (Common Expression Language) attribute conditions; audits IAM allow policies via Policy Analyzer (`roles/iam.workloadIdentityUser` bindings); records STS token exchanges in Cloud Audit Logs.
* **Technical Architecture:** External workloads present an OIDC/SAML token to the Google Cloud Security Token Service (`sts.googleapis.com`), which evaluates CEL attribute mappings and returns a federated token or impersonated service account credential (`principal://iam.googleapis.com/projects/.../subject/...`).
* **Documented Limitations:**
  * *Configuration / Cost Gate (Audit Logs):* Admin Activity logs alone do **not** capture Workload Identity Federation token exchanges; organizations must explicitly enable **Data Access audit logs** (*Admin Read*) for both the **IAM API** and **Security Token Service API**, incurring Cloud Logging ingestion/storage costs.
  * *Unavailable Features:* Short-lived federated STS tokens cannot be individually revoked prior to expiration (revocation requires modifying/deleting the pool provider or revoking trust at the external IdP, with propagation delay). Once a federated workload impersonates a service account, subsequent API calls log as the service account; multi-hop impersonation requires manual correlation across log entries.
  * *Policy Analyzer Limits:* Console workflows for Policy Analyzer / Policy Simulator have documented limitations for federated identities and complex CEL attribute conditions, requiring API queries for deep inspection.
* **APIs & Extension Points:** Google Cloud STS API (`v1/token`), IAM Credentials API (`generateAccessToken`), Cloud Asset Inventory / Policy Analyzer API (`analyzeIamPolicy`), Cloud Logging Sink (Pub/Sub, BigQuery, Cloud Storage).
* **Overlap with Arch 03:** Supplies GCP federated principal-to-service-account exchange records; lacks cross-cloud behavioral graphing and deterministic automation fingerprinting.
* **Research Gaps:** Automated decoding of opaque `principal://.../subject/...` strings back to external CI/CD/agent run IDs across multi-hop service account impersonation.
* **Primary Sources:**
  * Google Cloud IAM Docs, *Identity federation: products and limitations* (Living doc; Accessed 2026-12-07): `https://cloud.google.com/iam/docs/identity-federation-limits`

### 2.4 CrowdStrike Falcon Identity Protection
* **Classification:** Direct Competitor (ITDR) & Complementary.
* **Capabilities:** Monitors hybrid identity infrastructure (on-premises Active Directory, Microsoft Entra ID, Okta) for credential abuse, lateral movement, and service account anomalies; enforces real-time conditional policies (MFA step-up, blocking) via Domain Controller connectors and cloud APIs.
* **Technical Architecture:** Combines lightweight DC sensors for on-prem Kerberos/NTLM/LDAP telemetry with cloud IdP API connectors and OAuth 2.0 client-credential APIs (`client_id` + `client_secret`) for Falcon console integration.
* **Documented Limitations:**
  * *Enterprise Licensing & Scope Gate:* Requires commercial Falcon Identity Protection licensing and DC connector deployment; API access is strictly scoped per client-credential key without user-delegated OAuth flows.
  * *Service Account Behavioral & Enforcement Friction:* Probabilistic UEBA baselines built for human identities generate false positives on deterministic machine/service accounts or mask mimicry if baselines are loose. Applying MFA step-up or aggressive conditional blocks to non-human accounts breaks automated scripts and CI/CD pipelines, forcing broad exclusions.
  * *Attribution & Sync Gaps:* Automated scripts and scanners often omit explicit source endpoint attributes in AD/DC logs, obscuring the originating host/container; hybrid AD-to-Entra sync intervals create temporary visibility gaps for cloud-only OAuth app secrets.
* **APIs & Extension Points:** CrowdStrike Falcon OAuth 2.0 REST APIs, Falcon LogScale / SIEM connectors, Identity Protection GraphQL/REST endpoints.
* **Overlap with Arch 03:** Strong overlap on AD/Entra service-account threat detection; weak overlap on cross-cloud OIDC federation, deterministic API n-gram modeling, JA4 correlation, and AI agent `act` delegation chains.
* **Research Gaps:** Deterministic (non-probabilistic) anomaly detection for service accounts; OAuth/STS multi-hop token lineage outside AD/Entra.
* **Primary Sources:**
  * CrowdStrike, *Falcon Identity Protection* product & documentation overview (Accessed 2026-12-07): `https://www.crowdstrike.com/en-us/products/identity-protection/`

### 2.5 Wiz (CIEM / Cloud Identity & Security Graph)
* **Classification:** Complementary & Partial Competitor.
* **Capabilities:** Agentless discovery of human and non-human identities (AWS IAM roles, Azure Managed Identities, GCP service accounts, Kubernetes service accounts, SaaS OAuth integrations) mapped into the Wiz Security Graph; identifies toxic permission combinations, unused service account keys, and cross-account privilege escalation paths.
* **Technical Architecture:** Polls cloud provider and SaaS control-plane APIs to build a unified graph connecting identities $\rightarrow$ permissions $\rightarrow$ resources $\rightarrow$ vulnerabilities, exposed exclusively via a GraphQL API (`https://api.<tenant>.wiz.io/graphql`) authenticated with 24-hour OAuth 2.0 client-credential Bearer tokens (`auth.app.wiz.io`).
* **Documented Limitations:**
  * *Architectural / API Constraints:* **GraphQL-only** (no REST API), cursor-based pagination (max page size typically 500), and undocumented tenant rate-limit thresholds requiring custom backoff.
  * *Unavailable Runtime Lineage:* Snapshot/polling-based posture graph suffers visibility lag for ephemeral runtime OAuth tokens, short-lived CI/CD OIDC JWTs, and serverless invocations.
  * *Remediation Friction:* Primarily detects and recommends least-privilege policies; automated destructive write-back (stripping permissions or revoking active OAuth tokens) is gated to avoid breaking production workloads.
* **APIs & Extension Points:** Wiz GraphQL API, Wiz Issues/Findings webhooks, Cortex/SIEM integrations.
* **Overlap with Arch 03:** Complements Arch 03 by providing pre-breach static NHI posture and effective-entitlement graphs; does not perform real-time token-replay detection, JA4 fingerprinting, or AI agent delegation revocation.
* **Research Gaps:** Bridging static CIEM entitlement graphs with real-time runtime token-exchange and API-cadence telemetry.
* **Primary Sources:**
  * Wiz, *Cloud Infrastructure Entitlement Management (CIEM)* documentation & overview (Accessed 2026-12-07): `https://www.wiz.io/academy/cloud-infrastructure-entitlement-management-ciem`

### 2.6 Palo Alto Cortex XSIAM ITDR & Cloud Identity Security
* **Classification:** Direct Competitor (SIEM/ITDR).
* **Capabilities:** Unifies SIEM, XDR, and ITDR to monitor human and non-human identities across AD, Entra ID, Okta, AWS/Azure/GCP, and SaaS OAuth integrations; provides Identity Risk View, AD Security Posture Management (AD-SPM), ML behavioral analytics for service accounts, and third-party OAuth app/consent monitoring.
* **Technical Architecture:** Centralized SaaS SOC platform ingesting IdP, cloud, and endpoint logs into a unified data model queried via XQL (XSIAM Query Language), with automated playbooks for conditional access or session termination.
* **Documented Limitations:**
  * *Enterprise Platform Lock-In & Cost:* Requires full Cortex XSIAM enterprise deployment and per-GB/endpoint ingestion licensing—infeasible for single-developer or lightweight open-source forensic harnesses.
  * *Behavioral Reliance:* Like other UEBA-backed ITDR suites, relies on ML behavioral baselines over ingested logs rather than deterministic API-sequence / JA4+ network-layer fusion or cryptographic per-hop AI delegation receipts.
* **APIs & Extension Points:** Cortex XSIAM REST APIs, XQL query API, marketplace integration packs (Okta, Entra, AWS, Wiz).
* **Overlap with Arch 03:** High conceptual overlap on cross-domain OAuth and service-account correlation; zero architectural fit with Arch 03's open-source, single-developer, and low-cost constraints.
* **Research Gaps:** Lightweight, open-schema (OCSF) token-lineage graphing without full XSIAM ingestion lock-in; deterministic agent delegation verification.
* **Primary Sources:**
  * Palo Alto Networks, *Cortex XSIAM Identity Threat Detection and Response (ITDR) Documentation* (Living doc; Accessed 2026-12-07): `https://docs-cortex.paloaltonetworks.com/r/Identity-Threat-Detection-and-Response-(ITDR)`
  * Palo Alto Networks, *Cortex Cloud Identity Security (CIEM & ISPM) Documentation* (Living doc; Accessed 2026-12-07): `https://docs-cortex.paloaltonetworks.com/r/Cloud-Identity-Security`

### 2.7 Astrix Security (Cisco Identity Intelligence)
* **Classification:** Direct Competitor (NHI).
* **Capabilities:** Specializes in Non-Human Identity security for SaaS-to-SaaS integrations, third-party OAuth grants, API keys, service accounts, and AI agents; maps app-to-app connectivity, detects overprivileged scopes, shadow OAuth integrations, and exposed credentials across IaaS/PaaS/SaaS (GitHub, AWS, Salesforce, M365, Google Workspace).
* **Technical Architecture:** Agentless API-first discovery connecting to SaaS, cloud, and IdP APIs to build an NHI inventory and behavioral/posture risk engine; recently integrated into the Cisco Identity Intelligence / Duo ecosystem following acquisition.
* **Documented Limitations:**
  * *Commercial / Closed-Source:* Proprietary enterprise SaaS platform; internal detection heuristics, graph schemas, and benchmark false-positive rates are not publicly auditable.
  * *Control-Plane Scope:* Relies on SaaS/IdP audit APIs rather than passive network-layer TLS/TCP fingerprinting (`JA4`/`JA4T`) or kernel-level workload attestation.
* **APIs & Extension Points:** Enterprise REST APIs, SIEM/SOAR webhooks (Splunk, Sentinel, Cortex), Cisco Identity Intelligence integrations.
* **Overlap with Arch 03:** Direct overlap on SaaS OAuth grant lineage and shadow AI agent discovery; lacks open-source reproducibility, JA4+ network correlation, and RFC 8693 / DPoP cryptographic enforcement.
* **Research Gaps:** Open, reproducible OAuth-lineage schemas and deterministic API-cadence anomaly detection that operate without proprietary SaaS connectors.
* **Primary Sources:**
  * Astrix Security, *Non-Human Identity Security Platform* (Accessed 2026-12-07): `https://astrix.security/`

### 2.8 Oasis Security
* **Classification:** Direct Competitor (NHI).
* **Capabilities:** End-to-end Non-Human Identity Management (NHIM) focusing on lifecycle governance: automated discovery across cloud vaults, CI/CD, and IdPs; automated owner attribution; TTL/purpose metadata tracking; automated secret rotation and decommissioning; and agentic AI access session governance.
* **Technical Architecture:** API-driven lifecycle engine integrating with Policy-as-Code / IaC pipelines and secret vaults to enforce ownership and rotation SLAs.
* **Documented Limitations:**
  * *Commercial / Closed-Source:* Enterprise SaaS licensing; focuses primarily on **lifecycle & posture governance** (ownership, rotation, stale credential cleanup) rather than deep post-compromise forensic reconstruction, TLS JA4 fingerprinting, or runtime JWT `act`-chain replay detection.
* **APIs & Extension Points:** Policy-as-Code / IaC integrations, cloud vault connectors, ITSM/ticketing workflows.
* **Overlap with Arch 03:** Overlaps on NHI inventory and AI agent access governance; complementary on secret rotation, minimal overlap on forensic token-transplantation and network-layer fingerprinting.
* **Research Gaps:** Runtime forensic graph correlation linking rotated/federated tokens to network origin and multi-hop agent tool calls.
* **Primary Sources:**
  * Oasis Security, *Non-Human Identity Management Platform* (Accessed 2026-12-07): `https://www.oasis.security/`

### 2.9 Silverfort
* **Classification:** Direct Competitor / Complementary.
* **Capabilities:** Discovers, monitors, and fences non-human/service accounts across hybrid Active Directory and cloud environments; applies risk-based authentication and Zero Trust segmentation policies to service accounts without requiring agents on endpoints.
* **Technical Architecture:** Integrates inline with identity providers (AD Domain Controllers, ADFS, Entra ID, Okta, Ping) to inspect authentication requests in real time and enforce allow/block/fencing policies via a management plane exposing REST APIs.
* **Documented Limitations:**
  * *Closed API Docs & Enterprise Licensing:* Full REST API specifications are gated behind customer-authenticated portals; commercial enterprise deployment required.
  * *Scope Boundary:* Strongest on **authentication-time fencing** (Kerberos/NTLM/LDAP/IdP logons); does not inspect post-authentication OAuth/MCP API call n-grams, JWT `act` delegation chains, or TLS JA4 fingerprints at origin servers.
* **APIs & Extension Points:** Authenticated REST APIs for service-account inventory, risk scoring, and fencing policy management; SIEM/SOAR alerting.
* **Overlap with Arch 03:** Overlaps on service-account discovery and preventing lateral movement from compromised machine accounts; does not cover federated OIDC/STS token-lineage graphs or AI agent delegation revocation.
* **Research Gaps:** Post-authentication API-behavior graphing and multi-hop OAuth delegation tracking.
* **Primary Sources:**
  * Silverfort, *Service Account & Non-Human Identity Protection* (Accessed 2026-12-07): `https://www.silverfort.com/`

### 2.10 Doppler
* **Classification:** Complementary & Integration Partner.
* **Capabilities:** Centralized SecretOps platform for managing, syncing, and rotating API keys, database credentials, and environment secrets across dev/CI/CD/prod using scoped Service Tokens and Service Account / Identity Tokens.
* **Technical Architecture:** SaaS secrets plane with CLI, Kubernetes operator, and cloud/CI/CD sync integrations; API authenticated via HTTPS Bearer tokens (`Authorization: Bearer <TOKEN>`).
* **Documented Limitations:**
  * *Non-Forensic Scope:* Doppler is a **preventive secrets-management** tool, not an ITDR, CIEM, or forensic lineage platform. It reduces hardcoded `.env` secret sprawl but does not detect OAuth refresh-token replay, map AWS STS `AssumeRoleWithWebIdentity` chains, or perform behavioral analytics.
* **APIs & Extension Points:** Doppler REST API (`docs.doppler.com`), audit logs, webhooks, Terraform/K8s/GitHub Actions integrations.
* **Overlap with Arch 03:** Minimal direct overlap; acts as a complementary preventive control and potential audit-log source for machine secret access.
* **Research Gaps:** Correlating Doppler service-token retrieval events with downstream cloud API calls in a unified forensic timeline.
* **Primary Sources:**
  * Doppler Documentation, *Service Tokens, Service Accounts & API Reference* (Living doc; Accessed 2026-12-07): `https://docs.doppler.com/`

### 2.11 SPIFFE / SPIRE (CNCF)
* **Classification:** Complementary & Integration Partner (Open Source).
* **Capabilities:** Cryptographically attests workloads (nodes, containers, VMs) using kernel/platform metadata and issues short-lived **X.509-SVIDs** (default 1h) and **JWT-SVIDs** (default 5m) via a local gRPC Workload API, eliminating static secrets; supports cross-domain **SPIFFE Federation** via bundle endpoints.
* **Technical Architecture:** SPIRE Server (CA + registration/OIDC discovery JWKS) and node-level SPIRE Agent exposing the local Unix-domain-socket gRPC Workload API.
* **Documented Limitations:**
  * *Unavailable Features (By Design):* SPIFFE/SPIRE handles **authentication/identity issuance only**—it provides **no authorization (RBAC/ABAC)**, **no OAuth scopes**, **no behavioral analytics**, and **no multi-hop human-to-agent delegation lineage**.
  * *Cloud Federation Friction:* Cloud providers (AWS, GCP, Entra) do **not** accept raw X.509-SVIDs for workload federation; operators must use JWT-SVIDs via SPIRE's OIDC Discovery Provider, and must explicitly reconfigure SPIRE Server's default `ES256` signing algorithm to `RS256` for external IdPs that reject `ES256`.
  * *Revocation & Node Trust:* Favors ultra-short TTLs over CRLs/OCSP, leaving a brief replay window if a JWT-SVID is intercepted; node kernel compromise undermines local agent attestation.
* **APIs & Extension Points:** SPIFFE Workload API (gRPC), SPIRE Server Registration/Bundle APIs, OIDC Discovery JWKS endpoint.
* **Overlap with Arch 03:** Solves the *initial workload credential bootstrapping* problem (eliminating static secrets), directly complementing Arch 03; leaves behavioral graphing, OAuth delegation chains, and network fingerprinting unaddressed.
* **Research Gaps:** Binding SPIFFE workload identities into downstream OAuth 2.0 Token Exchange (`act` claims) and forensic lineage graphs.
* **Primary Sources:**
  * SPIFFE Documentation, *SPIFFE Workload API* (Living doc; Accessed 2026-12-07): `https://spiffe.io/docs/standards/workload-api/`
  * SPIFFE Documentation, *JWT-SVID Standard* (Living doc; Accessed 2026-12-07): `https://spiffe.io/docs/standards/jwt-svid/`
  * SPIFFE Documentation, *SPIFFE Federation Standard* (Living doc; Accessed 2026-12-07): `https://spiffe.io/docs/standards/federation/`

### 2.12 Keycloak (CNCF / Red Hat)
* **Classification:** Integration Partner & Complementary (Open Source).
* **Capabilities:** Full-featured open-source OIDC/OAuth 2.0 IdP supporting **Standard Token Exchange (RFC 8693, Keycloak 26.2+)**, **DPoP sender-constrained tokens (RFC 9449)**, **Token Revocation (RFC 7009)**, and **Token Introspection (RFC 7662)**.
* **Technical Architecture:** Java/Quarkus-based authorization server issuing signed JWTs and maintaining session state; supports cascading revocation of downstream exchanged refresh tokens when the upstream session/token is revoked, and validates DPoP `cnf.jkt` thumbprints during token exchange.
* **Documented Limitations:**
  * *Stateless Access Token Revocation Gap:* Access tokens are stateless JWTs by default; revoking an upstream session/refresh token blocks *new* minting, but **already-issued downstream exchanged access tokens remain valid until `exp`** unless every resource server synchronously calls the **RFC 7662 Introspection Endpoint** on every request.
  * *DPoP + Exchange Constraints:* In DPoP-bound token exchange, the requester's `azp` must match the bound key's client—preventing seamless multi-hop key-bound delegation across distinct microservices without re-binding. DPoP is unsupported on front-channel flows, and legacy V1 token exchange had historical DPoP-stripping bugs prior to Standard Token Exchange (26.2+).
* **APIs & Extension Points:** OIDC/OAuth 2.0 endpoints (`/token`, `/revoke`, `/introspect`), Admin REST API, Event Listener SPI (for streaming token-exchange lineage to forensic collectors), experimental OpenID SSF support.
* **Overlap with Arch 03:** Ideal open-source testbed for Arch 03's RFC 8693/9449/7009/7662 prototypes; does not natively provide behavioral n-gram graphing, JA4+ correlation, or cross-cloud AWS/GCP STS stitching.
* **Research Gaps:** Low-latency branch-level revocation of stateless downstream JWTs in multi-agent DAGs without universal per-request RFC 7662 introspection.
* **Primary Sources:**
  * Keycloak Documentation, *Configuring and using token exchange* (Living doc; Accessed 2026-12-07): `https://www.keycloak.org/securing-apps/token-exchange`
  * Keycloak Documentation, *Securing applications with Demonstrating Proof-of-Possession (DPoP)* (Living doc; Accessed 2026-12-07): `https://www.keycloak.org/securing-apps/dpop`

### 2.13 FoxIO JA4+ Suite
* **Classification:** Complementary & Integration Partner.
* **Capabilities:** Modular network fingerprinting across protocol layers: **JA4** (sorted TLS `ClientHello` `a_b_c` string, defeating TLS extension randomization), **JA4T** (TCP SYN options/window/MSS), **JA4H** (HTTP headers/cookies), plus server/latency variants (`JA4S`, `JA4L`). Exposes proxy/VPN mismatches when `JA4` (browser) conflicts with `JA4T` (cloud/Linux proxy TCP stack).
* **Technical Architecture:** Passive packet/handshake parsing deployed in Zeek, Suricata, Wireshark, or edge proxies (e.g., Cloudflare).
* **Documented Limitations:**
  * *Structural Blind Spots:* **TLS 1.3 Encrypted Client Hello (ECH)** encrypts the inner `ClientHello`, leaving sensors with uniform outer wrappers; **CDNs / ALBs / SSL-inspecting proxies** terminate client TLS, masking the client's `JA4`/`JA4T` behind the proxy's stack unless edge headers (e.g., `CF-JA4`) are injected.
  * *Spoofing:* Custom TLS stacks (`uTLS`, `curl-impersonate`) can hardcode exact browser JA4 vectors.
  * *Licensing Boundary:* Under the **FoxIO License 1.1**, core `JA4` is open/free, whereas embedding the broader `JA4+` suite (`JA4T`, `JA4H`, `JA4S`) into commercial products requires an OEM license.
* **APIs & Extension Points:** Zeek/Suricata plugins, Python/Rust/Go reference parsers, CDN edge headers.
* **Overlap with Arch 03:** Directly implements the network-fingerprinting layer of Arch 03's *Deterministic Automation Sequence & JA4 Fingerprinter*; must be fused with ASN, API n-gram cadence, and token lineage to survive ECH/CDN masking.
* **Research Gaps:** Empirical degradation of JA4 fidelity under ECH (`OQ-03.2`) and multi-signal fusion weights (JA4 + ASN + API n-gram).
* **Primary Sources:**
  * FoxIO, *JA4+ Network Fingerprinting* by John Althouse (September 26, 2023; updated April 23, 2024; Accessed 2026-12-07): `https://blog.foxio.io/ja4`

### 2.14 OpenID Shared Signals Framework (SSF 1.0), CAEP 1.0 & RISC 1.0
* **Classification:** Open Standard / Integration Backbone.
* **Capabilities:** Standardizes asynchronous security event streaming using signed **Security Event Tokens (SETs, RFC 8417)** over **Push (RFC 8935)** or **Poll (RFC 8936)** transports: **CAEP 1.0** propagates near-real-time session/token revocation and assurance changes; **RISC 1.0** shares account-compromise and credential-leak incidents across organizations.
* **Technical Architecture:** Transmitters publish discovery metadata (`/.well-known/ssf-configuration`) and JWKS; Receivers register streams via the Stream Management API, subscribe subjects (RFC 9493 Subject Identifiers), and validate JWS-signed SETs.
* **Documented Limitations:**
  * *Transport Trade-Off:* Push requires Receivers to expose a public HTTPS endpoint (firewall/DDoS exposure); Poll reintroduces latency that undermines real-time CAEP revocation.
  * *Silent Failure & Subject Opacity:* A broken/paused stream looks identical to an idle stream unless Receivers schedule periodic **Verification Events**; Transmitters may silently ignore subject additions (e.g., due to consent/privacy rules) without erroring.
  * *Adoption & CPU Overhead:* Requires per-event JWS/JWKS cryptographic verification and stateful stream management; many SaaS apps, legacy APIs, and MCP servers lack native SSF support, requiring translation middleware.
* **APIs & Extension Points:** `/.well-known/ssf-configuration`, Stream Management API, Push/Poll SET endpoints.
* **Overlap with Arch 03:** Ideal open-standard transport for Arch 03's *Cascading Delegation Revocation* engine; requires a lightweight bridge for non-SSF resource servers and AI agent frameworks.
* **Research Gaps:** Extending CAEP/SSF subject identifiers and event schemas to represent multi-hop AI agent delegation branches (`OQ-03.3`).
* **Primary Sources:**
  * OpenID Foundation, *OpenID Shared Signals Framework (SSF) 1.0 Final* (Accessed 2026-12-07): `https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html`
  * OpenID Foundation, *OpenID Continuous Access Evaluation Profile (CAEP) 1.0 Final* (Accessed 2026-12-07): `https://openid.net/specs/openid-caep-1_0-final.html`
  * OpenID Foundation, *OpenID Risk Incident Sharing and Coordination (RISC) Profile 1.0 Final* (Accessed 2026-12-07): `https://openid.net/specs/openid-risc-1_0-final.html`

---

## 3. Competitive Comparison Matrix

| Existing solution | Provider | Capabilities | Technical approach | Overlap | Limitations | Integration | Research opportunity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Entra ID Protection & Workload ID** | Microsoft | Workload risk detection, Conditional Access, CAE for service principals | Native IdP telemetry + `cp1` CAE token revocation | Medium (Entra-only) | Premium per-identity SKU; no CAE for managed identities or multi-tenant SaaS | Graph API (`signIns`, `riskyServicePrincipals`), Event Hubs | Cross-cloud/SaaS CAE extension & deterministic API n-gram modeling |
| **AWS IAM / STS / Access Analyzer / CloudTrail** | AWS | OIDC federation (`AssumeRoleWithWebIdentity`), `SourceIdentity`, policy analysis | CloudTrail `userIdentity` + automated reasoning | Medium (AWS-only) | `AssumeRoleWithWebIdentity` lacks auto-OIDC `SourceIdentity`; role-level analyzer | STS API, CloudTrail, EventBridge, Access Analyzer API | Auto-correlating OIDC `sub`/ASN to `SourceIdentity` & replay detection |
| **GCP IAM / WIF / Policy Analyzer / Audit Logs** | Google Cloud | External OIDC/SAML pools, CEL mapping, IAM policy analysis | STS token exchange + IAM/STS Data Access logs | Medium (GCP-only) | Data Access logs off by default (cost); no individual STS token revocation | STS API, Policy Analyzer API, Cloud Logging sinks | Decoding opaque `principal://` strings across multi-hop impersonation |
| **Falcon Identity Protection** | CrowdStrike | Hybrid AD/Entra ITDR, service account risk, MFA/block enforcement | DC connectors + cloud IdP APIs + ML UEBA | Medium-High (ITDR) | Enterprise SKU; MFA blocks break NHIs; UEBA false positives on scripts | OAuth2 REST APIs, LogScale, DC connectors | Deterministic machine-behavior baselines & OAuth/STS lineage |
| **Wiz (CIEM / Security Graph)** | Wiz | Agentless multi-cloud NHI & entitlement graph, toxic paths | Polling cloud/SaaS APIs into Security Graph | Low-Medium (Posture) | GraphQL-only (500/page); lag on ephemeral runtime tokens; no replay detection | Wiz GraphQL API, webhooks | Fusing static CIEM graphs with runtime token-exchange & API cadence |
| **Cortex XSIAM ITDR** | Palo Alto Networks | Cross-domain SIEM/XDR/ITDR, OAuth grant & AD-SPM monitoring | Centralized log ingestion + XQL + ML analytics | High (Enterprise SOC) | Heavy proprietary SaaS/ingestion cost; probabilistic UEBA | XSIAM REST APIs, XQL, integration packs | Lightweight open-schema (OCSF) lineage graph without SIEM lock-in |
| **Astrix Security** | Astrix (Cisco) | SaaS-to-SaaS OAuth app, API key & AI agent posture/threat detection | Agentless SaaS/cloud API discovery & risk engine | High (SaaS NHI) | Closed-source commercial SaaS; no passive JA4+ or DPoP enforcement | Enterprise REST APIs, SIEM webhooks | Open-source OAuth lineage + network/API-cadence fusion |
| **Oasis Security** | Oasis Security | NHI lifecycle, owner attribution, automated secret rotation, AI agent access | API/IaC-driven lifecycle & vault governance | Medium (Lifecycle) | Closed-source; posture/rotation focus over runtime forensic lineage | Policy-as-Code, vault & ITSM connectors | Linking vault rotation events to runtime token-transplantation detection |
| **Silverfort** | Silverfort | Hybrid AD/cloud service account discovery, fencing, risk policies | Inline IdP authentication inspection | Medium (Auth fencing) | Closed API docs; auth-time only (blind to post-auth API n-grams/JWTs) | Authenticated REST API, SIEM alerts | Post-auth API-sequence & multi-hop OAuth `act` chain tracking |
| **Doppler** | Doppler | Scoped service tokens, SecretOps sync & rotation | SaaS secrets plane + CLI/K8s/CI sync | Low (Preventive) | Not an ITDR/forensic tool; no token replay or behavioral analytics | REST API (`Bearer`), audit logs, webhooks | Correlating secret-fetch logs with downstream STS/API telemetry |
| **SPIFFE / SPIRE** | CNCF | Kernel/platform workload attestation, short-lived X.509/JWT-SVIDs | Local gRPC Workload API + OIDC JWKS discovery | Low-Medium (Bootstrap) | Identity issuance only (no authz/RBAC/behavior); `ES256` cloud friction | Workload API (gRPC), Registration API, JWKS | Binding SPIFFE IDs into RFC 8693 `act` chains & behavioral graphs |
| **Keycloak** | CNCF / Red Hat | Open-source OIDC/OAuth2, RFC 8693 Token Exchange, DPoP, revocation | Quarkus IdP + session map + introspection | Medium (IdP layer) | Stateless JWTs survive upstream revocation until `exp` without RFC 7662 | OIDC/OAuth endpoints, Admin REST, Event SPI | Sub-second branch-level revocation in multi-agent DAGs without full polling |
| **FoxIO JA4+ Suite** | FoxIO | Modular TLS (`JA4`), TCP (`JA4T`), HTTP (`JA4H`) fingerprinting | Passive ClientHello/SYN/HTTP parsing | Medium (Network layer) | Blinded by TLS 1.3 ECH & CDN/proxy TLS termination; `JA4+` OEM license | Zeek, Suricata, Python/Go parsers, CDN headers | Multi-signal fusion (JA4 + ASN + API n-gram) resilient to ECH/CDNs |
| **OpenID SSF / CAEP / RISC** | OpenID Foundation | Standardized async SET webhooks/polling for session & risk signals | JWS-signed SETs (RFC 8417) over Push/Poll | High (Revocation bus) | Push firewall exposure vs. Poll latency; silent stream failures; sparse SaaS adoption | `/.well-known/ssf-configuration`, Stream API | Extending CAEP/SSF schemas for AI agent delegation-branch pruning |

---

## 4. Real Opportunities for Architecture 03

Synthesizing Stage 1 problems (`3.1`–`3.6`) against Stage 2 capabilities reveals clear boundaries between what the market has solved and where Arch 03 delivers differentiated R&D value:

1. **Solved:**
   - *Static secret sprawl & workload bootstrapping:* Doppler, Oasis, cloud secret managers, and SPIFFE/SPIRE reliably eliminate static `.env` secrets and provide short-lived X.509/JWT-SVIDs.
   - *Single-tenant cloud/AD posture & static CIEM:* Wiz, AWS IAM Access Analyzer, and GCP Policy Analyzer effectively map static cross-account role trusts and unused static keys.
2. **Partially Solved:**
   - *Near-real-time revocation:* Microsoft Entra Workload CAE and OpenID CAEP/SSF work well inside compliant ecosystems (e.g., Microsoft Graph), but break at third-party SaaS, legacy API, and multi-hop agent boundaries.
   - *OAuth Token Exchange & Sender-Constraining:* Keycloak 26.2+ implements RFC 8693 and RFC 9449 DPoP, yet stateless downstream JWTs still outlive upstream revocations unless resource servers poll RFC 7662.
3. **Difficult:**
   - *Deterministic machine-identity anomaly detection:* Probabilistic UEBA (CrowdStrike, Cortex XSIAM) struggles with deterministic cron/CI/CD/agent workloads—causing alert floods on minor autoscaling shifts or missing low-and-slow living-off-the-land mimicry.
   - *Network-layer attribution under modern encryption:* TLS 1.3 ECH and CDN/ALB termination strip `JA4` visibility at origin sensors.
4. **Expensive / Complex:**
   - *Enterprise licensing & log-ingestion walls:* Entra Workload ID Premium (per-identity/month), GCP IAM/STS Data Access logs, AWS CloudTrail data events, Cortex XSIAM, CrowdStrike, Wiz, Astrix, and Oasis impose high recurring costs and enterprise lock-in, leaving a gap for single-developer / MSSP open-source tooling.
5. **Poorly Integrated:**
   - *Cross-plane identity stitching:* AWS `AssumeRoleWithWebIdentity` does not auto-populate `sts:SourceIdentity` from OIDC claims; GCP `principal://` subjects require manual pool-mapping resolution; IdP, cloud STS, SaaS OAuth, and network `JA4` telemetry live in disconnected silos.
6. **Unobservable:**
   - *Multi-hop AI agent delegation chains (`act` DAGs):* Standard OAuth logs rarely capture or cryptographically verify nested `act` attenuations across `Human -> Agent A -> Agent B -> MCP Tool`, making branch-level pruning and confused-deputy forensics impossible post-hoc.
7. **Improvable via Independent Extension (Arch 03 Core Opportunity):**
   - Build a lightweight, open-source **Federated Token-Lineage & Automation-Behavior Graph** that:
     1. Ingests IdP/STS/OAuth/MCP logs (Entra, AWS CloudTrail, GCP Audit Logs, Keycloak Event SPI) into a unified directed graph linking `subject`, `act` hops, `jti`, `SourceIdentity`, and `cnf.jkt`.
     2. Replaces probabilistic UEBA with **deterministic API n-gram cadence + ASN + JA4/JA4T** multi-signal fingerprinting resilient to ECH/CDN masking (`OQ-03.2`).
     3. Implements a **CAEP/SSF + Lightweight Revocation Broker** capable of branch-level AI agent pruning (`OQ-03.3`) and DPoP/bearer fallback auditing (`OQ-03.1`).

---

## 5. Technical Integration Analysis

Architecture 03 can integrate with existing identity providers, cloud control planes, and open standards via documented programmatic interfaces without proprietary appliances:

| Layer | Target Interface / Standard | Key Endpoints / Mechanisms | Forensic & Enforcement Role | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **IdP (Entra ID)** | Microsoft Graph Identity & Audit APIs | `GET /auditLogs/signIns`, `GET /auditLogs/directoryAudits`, `GET /identityProtection/riskyServicePrincipals` | Extracts service principal sign-ins, secret/cert additions, and Entra risk flags. | `https://learn.microsoft.com/entra/identity/workload-id/workload-identities-overview` |
| **IdP (Keycloak)** | OAuth 2.0 / OIDC & Event Listener SPI | `/protocol/openid-connect/token` (RFC 8693), `/revoke` (RFC 7009), `/introspect` (RFC 7662), DPoP `cnf.jkt` | Open-source testbed for `act`-chain minting, DPoP validation, and cascading revocation. | `https://www.keycloak.org/securing-apps/token-exchange` |
| **OAuth Standards** | IETF Token Exchange, DPoP, Revocation, Introspection | RFC 8693 (`subject_token`, `actor_token`, `act`), RFC 9449 (`DPoP` proof), RFC 7009, RFC 7662 | Defines canonical token-lineage claims and sender-constrained verification rules. | `https://www.rfc-editor.org/rfc/rfc8693` |
| **CAE / SSF Webhooks** | OpenID SSF 1.0, CAEP 1.0 & RISC 1.0 | `/.well-known/ssf-configuration`, Stream Management API, Push (RFC 8935) / Poll (RFC 8936) SETs (RFC 8417) | Standardized webhook/poll bus for propagating token revocation and risk events across domains. | `https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html` |
| **AWS Control Plane** | AWS STS, CloudTrail & IAM Access Analyzer | `sts:AssumeRoleWithWebIdentity`, `sts:SourceIdentity`, CloudTrail `userIdentity.sessionContext`, `ListFindingsV2` | Captures OIDC-to-`ASIA` role assumptions and immutable `SourceIdentity` across chained roles. | `https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_source-identity.html` |
| **GCP Control Plane** | Google Cloud STS, IAM & Cloud Audit Logs | `sts.googleapis.com/v1/token`, IAM/STS Data Access logs (*Admin Read*), `analyzeIamPolicy` | Captures external OIDC/SAML exchanges (`principal://.../subject/...`) and service account impersonations. | `https://cloud.google.com/iam/docs/identity-federation-limits` |
| **Workload Bootstrap** | SPIFFE Workload API & OIDC Discovery | Local gRPC `FetchX509SVID` / `FetchJWTSVID`, OIDC JWKS bundle endpoint | Provides cryptographic workload identity roots (`spiffe://...`) for zero-secret OIDC federation. | `https://spiffe.io/docs/standards/workload-api/` |

---

## 6. Alignment with Stage 1 Open Questions & Risk Register

* **`OQ-03.1` (DPoP enforcement vs. bearer fallback):** Confirmed as a real gap—Keycloak supports DPoP (RFC 9449) and Entra supports `cp1` CAE, but heterogeneous SaaS/MCP resource servers and legacy V1 token exchanges risk silent bearer fallback or DPoP-stripping.
* **`OQ-03.2` (ECH/CDN degradation of JA4):** Confirmed—FoxIO `JA4` loses inner `ClientHello` visibility under ECH and behind CDNs/ALBs unless edge headers (`CF-JA4`) are forwarded, validating Arch 03's multi-signal correlation (`JA4T` + ASN + API n-gram cadence).
* **`OQ-03.3` (AI agent per-hop delegation & branch revocation):** Confirmed—neither commercial NHI vendors nor Keycloak/AWS/GCP natively provide standardized, low-latency branch-level revocation of already-minted stateless downstream JWTs without synchronous RFC 7662 introspection.
* **`RSK-03` & `RSK-07`:** Commercial platforms rely on expensive enterprise SKUs and probabilistic UEBA; scoping Arch 03 around open-source primitives (Keycloak, SPIRE, FoxIO `JA4`, OpenID SSF/CAEP, and cloud audit APIs) directly preserves single-developer feasibility.
