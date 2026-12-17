# Publication Venue Assessment (`11_venue_assessment.md`)

**Stage:** 10.2 Phase 1 — Publication Venue Assessment  
**Assessment Date:** December 17, 2026  
**Paper Subject:** Delegated AI-Agent Revocation Architecture (`mcp-gateway` + `revocation-broker` + JWS-signed SETs over authenticated SSE + Redis DPoP replay protection) and Empirical Evaluation (`B1`–`B4`: live crypto overhead, kernel `tc netem` fault resilience, multi-gateway Redis DPoP, and `E4` multi-token comparison against RFC 7662 introspection caching).

---

## 1. Executive Summary & Ranked Shortlist

Based on scope alignment, page budget, formatting, review model, posted 2027 deadlines (as of December 17, 2026), and honest alignment with our current empirical boundaries ([`11_remaining_limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/11_remaining_limitations.md)), the top five recommended venues are:

| Rank | Venue | Tier / Type | Template & Limit | Review Model | 2027 Deadline (Verified) | Fit Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **ACM SACMAT 2027 (Cycle 2)** | Specialized Top-Tier Access Control Conference | ACM `sigconf`, 10 pp. (+2 pp. refs/appx) | Double-blind | **Feb 12, 2027 (AoE)** | **Best Overall Fit.** Delegated authorization & revocation is SACMAT's core domain; 10 pp. fits `B1`–`B4`; Cycle 2 gives ~8 weeks. |
| **2** | **EuroSec 2027** *(co-located with EuroSys 2027)* | Systems Security Workshop | ACM `sigconf`, 6 pp. (excl. refs) | Double-blind | **Jan 22, 2027 (AoE)** | **Best Near-Term Workshop Fit.** Single-host Docker + `tc netem` + `E4` comparison fits a crisp 6-page systems security workshop paper. |
| **3** | **ACM AISec 2027** *(co-located with ACM CCS 2027)* | AI Security Workshop | ACM `sigconf`, 10 pp. (excl. refs; +2 pp. appx) | Double-blind | **TBD / Not yet announced** *(2027 CFP not posted)* | **Best AI-Agent Security Fit.** Directly targets AI/agent security & guardrails; 10 pp. accommodates full architecture + `E4`. |
| **4** | **ACM CCSW 2027** *(co-located with ACM CCS 2027)* | Cloud Security Workshop | ACM `sigconf`, 12 pp. (excl. refs/appx) | Double-blind | **TBD / Not yet announced** *(2027 CFP not posted)* | **Best Cloud Security Workshop Fit.** Cloud-native gateway/broker mediation & `E4` introspection collapse align well with CCSW scope. |
| **5** | **CSET 2027** *(co-located with ACSAC 2027)* | Security Experimentation Workshop | IEEE/ACM 2-col (per year CFP), 8 pp. | Double-blind | **TBD / Not yet announced** *(2027 CFP not posted)* | **Best Testbed/Methodology Fit.** Rewards reproducible Docker/`tc netem` testbeds, SHA-256 provenance, and explicit limitation scoping. |

> [!NOTE]
> **Recently Closed 2027 AI-Agent Workshops:** Two high-fit NDSS 2027 workshops—**STALA 2027** (Security Testing and Assurance for LLMs and Agents; deadline Dec 11, 2026) and **LAST-X 2027** (LLM Assisted Security and Trust Exploration; deadline Dec 15/16, 2026)—closed just prior to this assessment.

---

## 2. Candidate Venue Matrix (All Categories)

All dates and formatting rules below were verified against official CFPs/websites on December 17, 2026. Any 2027 CFP not yet published is explicitly marked **`TBD / Not yet announced`**.

### 2.1 Systems Security Conferences & Workshops

| Venue | Scope | Page Limit | Template | Review Model | Publication Model | 2027 Submission Deadline |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **ACM SACMAT 2027** | Access control models, delegation, authorization, revocation | 10 pp. Research (+2 pp. refs/appx); 6 pp. WiP (incl. refs) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **Cycle 2: Feb 12, 2027 (AoE)** *(Cycle 1 passed Nov 4, 2026)* |
| **EuroSec 2027** *(EuroSys)* | Systems security, isolation, OS/container/cloud enforcement | 6 pp. (excl. refs) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **Jan 22, 2027 (AoE)** |
| **USENIX Security 2027** | Broad systems, network, & software security | 13 pp. body (+1 p. Open Science + Ethics appx; 20 pp. final cap) | USENIX 2-col | Double-blind | USENIX Open Access | **Cycle 2: Jan 26, 2027** *(Reg: Jan 19, 2027)* |
| **ACM CCS 2027** | Flagship computer & communications security | 12 pp. body (excl. refs/appx) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **TBD / Not yet announced** |
| **ACM CCSW 2027** *(CCS)* | Cloud computing security, multi-tenant/microservice auth | 12 pp. (excl. refs/appx) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **TBD / Not yet announced** |
| **CSET 2027** *(ACSAC)* | Cyber security experimentation, testbeds, measurement | 8 pp. long / 2–4 pp. short (excl. refs) | Per-year CFP (IEEE/ACM 2-col) | Double-blind | Proceedings (ACM/IEEE per host) | **TBD / Not yet announced** |
| **ACSAC 2027** | Applied computer security systems & defenses | ~11 pp. body (16 pp. total w/ refs/appx; verify 2027 CFP) | Double-column (per 2027 CFP) | Double-blind | Proceedings | **TBD / Not yet announced** *(historically late May)* |
| **RAID 2027** | Attacks, intrusions, and systems defenses | 20 pp. (excl. refs; unlimited appx) | Springer LNCS | Double-blind | Springer LNCS | **TBD / Not yet announced** *(historically mid–late Apr)* |
| **AsiaCCS 2027** | Computer and communications security | 12 pp. (excl. refs/appx) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **Closed** *(Cycle 1 Aug 21, 2026; Cycle 2 Dec 11, 2026)* |
| **USENIX SOUPS 2027** | Usable privacy and security | Varies (typically 12–13 pp. USENIX) | USENIX 2-col | Double-blind | USENIX Open Access | **TBD / Not yet announced** *(historically Feb)* |
| **HotCloud** | Cloud computing hot topics | *(Historically 5 pp.)* | *(Inactive)* | *(N/A)* | *(Discontinued)* | **Inactive / Discontinued** |

### 2.2 Cloud Security & Distributed Systems Venues

| Venue | Scope | Page Limit | Template | Review Model | Publication Model | 2027 Submission Deadline |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **IEEE ICDCS 2027** | Distributed systems, consensus, fault tolerance, cloud | 11 pp. (incl. refs/appx) | IEEE 2-col (10pt) | Double-blind | IEEE Xplore | **Jan 13, 2027 (AoE)** *(Abstract: Jan 6, 2027)* |
| **IEEE CLOUD 2027** | Cloud computing services, architectures, security | 6–8 pp. (incl. refs, per track) | IEEE 2-col | Track-dependent (double- or single-blind) | IEEE Xplore | **Mar 23, 2027** *(estimated/active track; verify portal)* |
| **ACM SoCC 2027** | Cloud computing systems & infrastructure | ~12 pp. (excl. refs; verify 2027 CFP) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **TBD / Not yet announced** *(historically Jun–Jul)* |
| **ACM Middleware 2027** | Distributed middleware, messaging, brokers, gateways | 12 pp. Research / 6 pp. Big Ideas (excl. refs) | ACM `sigconf` (9pt) | Double-blind | ACM DL Proceedings | **Closed** *(Dec 4, 2026)* |

### 2.3 Digital Forensics Venues

| Venue | Scope | Page Limit | Template | Review Model | Publication Model | 2027 Submission Deadline |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **DFRWS Americas 2027** *(Digital Forensics Conf. Americas)* | Digital forensics, cloud/AI forensic artifacts & readiness | 10 pp. (excl. refs/appx; ~1 p. refs/appx) | 2-col (Elsevier/ACM per CFP) | Double-blind | *FSI: Digital Investigation* (Elsevier) | **Jan 11, 2027 (AoE)** |
| **DFRWS Europe 2027** | Digital forensics (EU edition) | 10 pp. (excl. refs/appx) | 2-col (Elsevier/ACM per CFP) | Double-blind | *FSI: Digital Investigation* (Elsevier) | **Closed** *(Sep 25, 2026)* |
| **FSI: Digital Investigation** *(Journal)* | Digital forensics research & cloud investigation | Journal article (no strict 10-p. cap) | Elsevier Article | Double-blind (double-anonymized) | Elsevier Journal (rolling) | **Rolling** |

### 2.4 AI-Agent Security Workshops

| Venue | Scope | Page Limit | Template | Review Model | Publication Model | 2027 Submission Deadline |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **NDSS STALA 2027** | Security testing & assurance for LLMs and agents (MCP, access control, guardrails) | 8 pp. full / 4 pp. short (excl. refs/appx) | NDSS 2-col (Times 10pt) | Double-blind | NDSS Workshop Proceedings | **Closed** *(Dec 11, 2026)* |
| **NDSS LAST-X 2027** | LLM-assisted security & trust exploration | 10 pp. (excl. refs/appx) | IEEE/NDSS 2-col | Double-blind | NDSS Workshop Proceedings | **Closed** *(Dec 15/16, 2026)* |
| **ACM AISec 2027** *(CCS)* | AI & security (adversarial ML, agent/LLM security) | 10 pp. (excl. refs; +2 pp. appx) | ACM `sigconf` | Double-blind | ACM DL Proceedings | **TBD / Not yet announced** |

---

## 3. Venue-Fit Analysis: Workshops vs. Full Conferences

A critical decision for Stage 10.2 is how our verified empirical scope—specifically **E4 multi-token comparison (`K <= 500`)**, **single-host Docker Compose topology**, and **synthetic JWKS `cnf.jkt` DPoP issuance**—maps to reviewer expectations at **workshops** versus **full conferences**.

### 3.1 Why Tier-1 Flagship Conferences (USENIX Security, ACM CCS, ICDCS, SoCC) Are High-Risk Without Additional Scaling
- **Single-Host Topology Limitation (`B1`–`B4`):** All experiments ran on a single Windows 11 / WSL2 Docker Desktop host. Flagship distributed systems (ICDCS, SoCC) and Tier-1 security (USENIX Security, ACM CCS) PCs routinely expect multi-node/multi-AZ cluster deployments, physical NIC contention, and WAN clock-skew measurements rather than single-host `tc netem` emulation.
- **Synthetic JWKS `cnf.jkt` (`B1`, `B3`):** Because `quay.io/keycloak/keycloak:26.2` (`realm-arch03`) returned `Bearer` without `cnf.jkt`, DPoP verification was exercised with an in-network RS256 JWKS issuer. Flagship conference reviewers may view this as an incomplete end-to-end IdP integration unless paired with a live DPoP-issuing IdP.
- **Token Cardinality (`K <= 500` in `B4`):** While `E4` (`18,000` requests, `K in {1, 50, 500}`) cleanly proves the `rfc7662` cache-thrashing collapse (`97.00% -> 3.33%` hit ratio vs. `sse_local` `0` stale accepts), Tier-1 systems reviewers often ask for `10,000+` concurrent tokens or cache-eviction stress (`max_entries = 100,000`).

### 3.2 Why Specialized Conferences (ACM SACMAT) & Workshops (EuroSec, AISec, CCSW, CSET) Are Ideal
1. **ACM SACMAT 2027 (Rank #1 — Full Specialized Conference):**
   - **Domain Match:** Delegated AI-agent authorization, parent-child `EXPIRED` rejection (`409`), JWS-signed SET revocation propagation, and `E4` vs. RFC 7662 introspection hit at the exact core of access control models and enforcement.
   - **Expectation Alignment:** SACMAT values formalizable authorization invariants (e.g., mediation boundary, fail-closed `503` on Redis outage, monotonic `_last_event_id`) and reproducible prototype benchmarks (`B1`–`B4`) over massive multi-datacenter cluster scale.
   - **Timeline & Budget:** Cycle 2 deadline (**Feb 12, 2027**) gives ~8 weeks to draft a polished **10-page ACM `sigconf`** manuscript with full `B1`–`B4` tables and honest limitation scoping.
2. **EuroSec 2027 (Rank #2 — Systems Security Workshop):**
   - **Domain Match:** Containerized `mcp-gateway` enforcement, kernel `tc netem` fault resilience (`B2`), and Redis-backed DPoP replay prevention (`B3`) are textbook systems security workshop topics.
   - **Expectation Alignment:** Workshops explicitly welcome focused, honest, single-host prototype evaluations with clear threat-model boundaries. A **6-page ACM `sigconf`** paper centered on the architecture + `E4` + `B2`/`B3` is tight, compelling, and achievable before **Jan 22, 2027**.
3. **ACM AISec 2027 & ACM CCSW 2027 (Ranks #3 & #4 — Fall CCS Workshops):**
   - **Domain Match:** Both workshops sit directly at the intersection of AI agents/MCP mediation (AISec) and cloud-native security gateways (CCSW).
   - **Strategic Advantage:** With 2027 CFPs not yet announced (historically summer deadlines), they serve as strong fall targets—either as-is or after an optional multi-node / live-DPoP-IdP extension.
4. **CSET 2027 (Rank #5 — Experimentation & Test Workshop):**
   - **Domain Match:** CSET specifically rewards rigorous experimental methodology—`time.perf_counter_ns()` remediation, `tc netem` link-isolated trials, independent raw-JSON recalculation, and SHA-256 provenance manifests.
5. **Digital Forensics Venues (DFRWS Americas 2027 / FSI:DI — Secondary Fit):**
   - **Caveat:** Unless the manuscript is substantially reframed around *forensic readiness* and tamper-evident delegation audit trails (rather than real-time revocation latency and `E4` throughput), DFRWS reviewers may view the contribution as access-control/systems security rather than digital forensics.

---

## 4. Recommended Submission Strategy

1. **Primary Target:** Prepare the full **10-page ACM `sigconf`** manuscript for **ACM SACMAT 2027 (Cycle 2 — Feb 12, 2027)**, featuring the complete architecture, `A1`–`A6` security invariants, `B1`–`B4` empirical results (`E4` as the centerpiece), and explicit limitation scoping from [`11_remaining_limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/11_remaining_limitations.md).
2. **Fast-Track Workshop Alternative / Backup:** If a shorter **6-page** systems-focused cut is preferred sooner, target **EuroSec 2027 (Jan 22, 2027)** (note: dual submission is prohibited; choose either EuroSec or SACMAT Cycle 2 for the initial submission).
3. **Fall Backup / Follow-On:** If targeting a fall workshop or incorporating multi-node/live-Keycloak-DPoP extensions, monitor **ACM AISec 2027**, **ACM CCSW 2027**, and **CSET 2027** CFPs.
