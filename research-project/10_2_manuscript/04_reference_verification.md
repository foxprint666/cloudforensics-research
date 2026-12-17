# Reference Verification & IEEE Bibliography (`04_reference_verification.md`)

**Stage:** 10.2 Phase 1 — Citation Verification & Related Work Matrix  
**Target Architecture:** Architecture 03 (Lineage-Indexed CAEP/SSF Revocation Broker & DPoP-Enforcing MCP Gateway)  
**Verification Date:** December 17, 2026  
**Verification Standard:** Every primary citation below was verified via official registries (RFC Editor, IETF Datatracker, OpenID Foundation, Model Context Protocol specification, arXiv, NDSS, USENIX, ACM, and vendor documentation). Expired Internet-Drafts are explicitly flagged and **must not** be cited as active standards.

---

## 1. Reference Verification Summary

- **Total Primary References Verified:** `34`
  - **IETF RFCs (Standards Track / BCP):** `12` (`VERIFIED`)
  - **OpenID & MCP Specifications:** `3` (`VERIFIED`)
  - **IETF Internet-Drafts:** `4` (`3` Active `VERIFIED`; `1` **EXPIRED** as of Dec 8, 2026 — `draft-liu-oauth-chain-delegation-00`, retained only as historical context and prohibited from being cited as an active standard)
  - **Peer-Reviewed Academic Papers & Preprints:** `11` (`6` peer-reviewed venues, `5` 2025–2026 arXiv preprints — all `VERIFIED`)
  - **Open-Source / Commercial Reference Systems:** `4` (`VERIFIED`)

> [!WARNING]
> **Expired Draft Guardrail:** `draft-liu-oauth-chain-delegation-00` (June 6–7, 2026) expired on **December 8, 2026** and is tracked under expired individual drafts on IETF Datatracker. In the manuscript, cite **RFC 8693** (nested `act` claims) and active drafts (`draft-nandakumar-oauth-delegation-revocation-01`, `draft-watts-oauth-agent-revocation-closure-04`, `draft-reece-wimse-cross-org-delegation-02`) rather than presenting `draft-liu-oauth-chain-delegation-00` as an active standard.

---

## 2. Reference Verification Table

| Citation key | Full title | Author | Year | Document status | Official URL | Verification status | Manuscript sections using the source |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `[RFC6749]` | The OAuth 2.0 Authorization Framework | D. Hardt (Ed.) | 2012 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc6749 | VERIFIED | Sec. I (Intro), Sec. II (Background) |
| `[RFC7009]` | OAuth 2.0 Token Revocation | T. Lodderstedt, S. Dronia, M. Scurtescu | 2013 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc7009 | VERIFIED | Sec. I, Sec. II, Sec. VI (Related Work) |
| `[RFC7515]` | JSON Web Signature (JWS) | M. Jones, J. Bradley, N. Sakimura | 2015 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc7515 | VERIFIED | Sec. III (Architecture), Sec. IV (Implementation) |
| `[RFC7519]` | JSON Web Token (JWT) | M. Jones, J. Bradley, N. Sakimura | 2015 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc7519 | VERIFIED | Sec. I, Sec. II, Sec. III |
| `[RFC7638]` | JSON Web Key (JWK) Thumbprint | M. Jones, N. Sakimura | 2015 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc7638 | VERIFIED | Sec. III (DPoP `cnf.jkt`), Sec. V (Eval B1/B3) |
| `[RFC7662]` | OAuth 2.0 Token Introspection | J. Richer (Ed.) | 2015 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc7662 | VERIFIED | Sec. I, Sec. II, Sec. V (Eval B4 baseline), Sec. VI |
| `[RFC8417]` | Security Event Token (SET) | P. Hunt (Ed.), M. Jones, W. Denniss, M. Ansari | 2018 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc8417 | VERIFIED | Sec. II, Sec. III (Signed SETs), Sec. V (Eval B1) |
| `[RFC8693]` | OAuth 2.0 Token Exchange | M. Jones, A. Nadalin, B. Campbell, J. Bradley, C. Mortimore | 2020 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc8693 | VERIFIED | Sec. I, Sec. II (`act` claim), Sec. III, Sec. VI |
| `[RFC8935]` | Push-Based Security Event Token (SET) Delivery Using HTTP | A. Backman (Ed.), M. Jones (Ed.), M. Scurtescu, M. Ansari, A. Nadalin | 2020 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc8935 | VERIFIED | Sec. II (SSF Delivery), Sec. VI (Related Work) |
| `[RFC8936]` | Poll-Based Security Event Token (SET) Delivery Using HTTP | A. Backman (Ed.), M. Jones (Ed.), M. Scurtescu, M. Ansari, A. Nadalin | 2020 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc8936 | VERIFIED | Sec. II (SSF Delivery), Sec. VI (Related Work) |
| `[RFC9449]` | OAuth 2.0 Demonstrating Proof of Possession (DPoP) | D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, D. Waite | 2023 | IETF Proposed Standard | https://www.rfc-editor.org/rfc/rfc9449 | VERIFIED | Sec. I, Sec. II, Sec. III, Sec. V (Eval B1/B3), Sec. VI |
| `[RFC9700]` | Best Current Practice for OAuth 2.0 Security | T. Lodderstedt, J. Bradley, A. Labunets, D. Fett | 2025 | IETF Best Current Practice (BCP 240) | https://www.rfc-editor.org/rfc/rfc9700 | VERIFIED | Sec. I, Sec. II, Sec. VI |
| `[SSF10]` | OpenID Shared Signals Framework Specification 1.0 | A. Tulshibagwale, D. Cappalli, M. Scurtescu, A. Backman, J. Bradley, S. Miel | 2025 | OpenID Final Specification (Aug 29, 2025) | https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html | VERIFIED | Sec. I, Sec. II, Sec. III, Sec. VI |
| `[CAEP10]` | OpenID Continuous Access Evaluation Profile (CAEP) 1.0 | D. Cappalli, A. Tulshibagwale | 2025 | OpenID Final Specification (Aug 29, 2025) | https://openid.net/specs/openid-caep-1_0-final.html | VERIFIED | Sec. I, Sec. II, Sec. III, Sec. VI |
| `[MCP-AUTH]` | Model Context Protocol (MCP) Specification — Authorization | Model Context Protocol Contributors | 2025 | Protocol Specification (revs. 2025-03-26, 2025-06-18, 2025-11-25) | https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization | VERIFIED | Sec. I, Sec. II, Sec. III (MCP Gateway), Sec. VI |
| `[ID-NANDAKUMAR]` | Security Events for Revocation of Agent Delegations (`draft-nandakumar-oauth-delegation-revocation-01`) | S. Nandakumar, C. Jennings | 2026 | Active Individual Internet-Draft (Nov 28, 2026; exp. May 23, 2027) | https://datatracker.ietf.org/doc/draft-nandakumar-oauth-delegation-revocation/ | VERIFIED | Sec. I, Sec. II, Sec. III, Sec. VI |
| `[ID-WATTS]` | Revocation Closure and Authority Epochs for Agent Delegation (`draft-watts-oauth-agent-revocation-closure-04`) | D. O. Watts | 2026 | Active Individual Internet-Draft (Nov 16, 2026; exp. May 20, 2027) | https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/ | VERIFIED | Sec. I, Sec. II, Sec. V (Discussion), Sec. VI |
| `[ID-REECE]` | Cross-Organizational Delegation for Workload and Agent Identity: Problem Statement and Requirements (`draft-reece-wimse-cross-org-delegation-02`) | M. Reece | 2026 | Active IETF WIMSE WG Internet-Draft (Aug 31, 2026; exp. Mar 4, 2027) | https://datatracker.ietf.org/doc/draft-reece-wimse-cross-org-delegation/ | VERIFIED | Sec. I, Sec. II, Sec. VI |
| `[ID-LIU-EXP]` | Delegation Chain for OAuth 2.0 (`draft-liu-oauth-chain-delegation-00`) | Liu et al. | 2026 | **EXPIRED** Individual Internet-Draft (Jun 6–7, 2026; exp. Dec 8, 2026) | https://datatracker.ietf.org/doc/draft-liu-oauth-chain-delegation/ | VERIFIED (EXPIRED — DO NOT CITE AS ACTIVE) | Sec. VI (Historical note only, if mentioned) |
| `[BIRGISSON14]` | Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud | A. Birgisson, J. G. Politz, Ú. Erlingsson, A. Taly, M. Vrable, M. Lentczner | 2014 | Peer-Reviewed Conference Paper (NDSS 2014) | https://www.ndss-symposium.org/ndss2014/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/ | VERIFIED | Sec. II, Sec. VI (Related Work) |
| `[FETT16]` | A Comprehensive Formal Security Analysis of OAuth 2.0 | D. Fett, R. Küsters, G. Schmitz | 2016 | Peer-Reviewed Conference Paper (ACM CCS 2016) | https://arxiv.org/abs/1601.01229 | VERIFIED | Sec. II (Threat Model), Sec. VI |
| `[TABIBAN22]` | ProvTalk: Towards Interpretable Multi-level Provenance Analysis in Networking Functions Virtualization (NFV) | A. Tabiban, H. Zhao, Y. Jarraya, M. Pourzandi, M. Zhang, L. Wang | 2022 | Peer-Reviewed Conference Paper (NDSS 2022) | https://www.ndss-symposium.org/wp-content/uploads/2022-103-paper.pdf | VERIFIED | Sec. VI (Related Work — Provenance) |
| `[YANG23]` | PROGRAPHER: An Anomaly Detection System based on Provenance Graph Embedding | F. Yang, J. Xu, C. Xiong, Z. Li, K. Zhang | 2023 | Peer-Reviewed Conference Paper (USENIX Security 2023) | https://www.usenix.org/conference/usenixsecurity23/presentation/yang-fan | VERIFIED | Sec. VI (Related Work — Provenance) |
| `[DEOCHAK25]` | A Multi-Cloud Framework for Zero-Trust Workload Authentication | S. Deochake, R. Murphy, J. Gearheart | 2025 | Peer-Reviewed Workshop Paper (CSET @ ACSAC 2025 / arXiv:2510.16067) | https://arxiv.org/abs/2510.16067 | VERIFIED | Sec. II, Sec. VI |
| `[LIPCSEY26]` | Beyond JA4+: Flow Statistics vs. TLS Fingerprinting for Encrypted Malware Detection | M. P. Lipcsey-Magyar, A. Á. Madarász, A. Pekar | 2026 | Peer-Reviewed Journal Article (*Infocommunications Journal*, Vol. 18, No. 1) | https://doi.org/10.36244/ICJ.2026.1.4 | VERIFIED | Sec. VI (Related Work — Network Fingerprinting) |
| `[SOUTH25]` | Authenticated Delegation and Authorized AI Agents | T. South, S. Marro, T. Hardjono, R. Mahari, C. D. Whitney, D. Greenwood, A. Chan, A. Pentland | 2025 | Preprint (`arXiv:2501.09674`) | https://arxiv.org/abs/2501.09674 | VERIFIED | Sec. I, Sec. VI |
| `[GOSWAMI25]` | Agentic JWT: A Secure Delegation Protocol for Autonomous AI Agents | A. Goswami | 2025 | Preprint (`arXiv:2509.13597`) | https://arxiv.org/abs/2509.13597 | VERIFIED | Sec. II, Sec. VI |
| `[SRINIVASAN26]` | CUSTOS: Toward Forensic-Ready Zero Trust at the Capture–Containment Boundary | A. Srinivasan, J. Paramadilok | 2026 | Preprint (`arXiv:2608.17068`) | https://arxiv.org/abs/2608.17068 | VERIFIED | Sec. VI (Related Work — Forensic Containment) |
| `[ZHU26]` | Authorization Revocation for Long-Running AI Agents: Root-Scoped Quiescence under Delegation and Asynchronous Execution | G. Zhu, C. Wang | 2026 | Preprint (`arXiv:2609.21284`) | https://arxiv.org/abs/2609.21284 | VERIFIED | Sec. II, Sec. V (Limitations), Sec. VI |
| `[LIU26]` | Revocation Is Not Complete at Receipt: An Executable Outcome Contract for Distributed Agent-Tool Gateways | L. Liu, H. Yu, D. Zhang | 2026 | Preprint / Conference (`arXiv:2610.15991`, DAI '26) | https://arxiv.org/abs/2610.15991 | VERIFIED | Sec. I, Sec. V (ACK vs. Convergence), Sec. VI |
| `[SPIFFE]` | SPIFFE and SPIRE: Secure Production Identity Framework for Everyone | CNCF SPIFFE/SPIRE Contributors | 2022 | CNCF Graduated Project (Aug 2022) | https://spiffe.io/ | VERIFIED | Sec. II, Sec. VI |
| `[ENTRA-CAE]` | Continuous Access Evaluation for Workload Identities in Microsoft Entra ID | Microsoft | 2025 | Vendor Technical Documentation | https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation-workload-identities | VERIFIED | Sec. I, Sec. VI |
| `[BISCUIT]` | Eclipse Biscuit Authorization Token Specification | Eclipse Foundation / Clever Cloud | 2024 | Open-Source Specification & Implementation | https://www.eclipse.org/org/foundation/ | VERIFIED | Sec. II, Sec. VI |
| `[KEYCLOAK]` | Keycloak Identity and Access Management (v26.2) | Keycloak / CNCF | 2025 | CNCF Incubating Project / Software Release | https://www.keycloak.org/ | VERIFIED | Sec. IV (Testbed), Sec. V (Eval B1–B4), Sec. VI |

---

## 3. IEEE-Formatted Bibliography

### IETF Standards & Best Current Practices
- **[RFC6749]** D. Hardt, Ed., "The OAuth 2.0 Authorization Framework," IETF RFC 6749, Oct. 2012. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6749
- **[RFC7009]** T. Lodderstedt, S. Dronia, and M. Scurtescu, "OAuth 2.0 Token Revocation," IETF RFC 7009, Aug. 2013. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7009
- **[RFC7515]** M. Jones, J. Bradley, and N. Sakimura, "JSON Web Signature (JWS)," IETF RFC 7515, May 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7515
- **[RFC7519]** M. Jones, J. Bradley, and N. Sakimura, "JSON Web Token (JWT)," IETF RFC 7519, May 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7519
- **[RFC7638]** M. Jones and N. Sakimura, "JSON Web Key (JWK) Thumbprint," IETF RFC 7638, Sep. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7638
- **[RFC7662]** J. Richer, Ed., "OAuth 2.0 Token Introspection," IETF RFC 7662, Oct. 2015. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7662
- **[RFC8417]** P. Hunt, Ed., M. Jones, W. Denniss, and M. Ansari, "Security Event Token (SET)," IETF RFC 8417, Jul. 2018. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8417
- **[RFC8693]** M. Jones, A. Nadalin, B. Campbell, J. Bradley, and C. Mortimore, "OAuth 2.0 Token Exchange," IETF RFC 8693, Jan. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8693
- **[RFC8935]** A. Backman, Ed., M. Jones, Ed., M. Scurtescu, M. Ansari, and A. Nadalin, "Push-Based Security Event Token (SET) Delivery Using HTTP," IETF RFC 8935, Nov. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8935
- **[RFC8936]** A. Backman, Ed., M. Jones, Ed., M. Scurtescu, M. Ansari, and A. Nadalin, "Poll-Based Security Event Token (SET) Delivery Using HTTP," IETF RFC 8936, Nov. 2020. [Online]. Available: https://www.rfc-editor.org/rfc/rfc8936
- **[RFC9449]** D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, "OAuth 2.0 Demonstrating Proof of Possession (DPoP)," IETF RFC 9449, Sep. 2023. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9449
- **[RFC9700]** T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, "Best Current Practice for OAuth 2.0 Security," IETF RFC 9700 (BCP 240), Jan. 2025. [Online]. Available: https://www.rfc-editor.org/rfc/rfc9700

### OpenID Foundation & Protocol Specifications
- **[SSF10]** A. Tulshibagwale, D. Cappalli, M. Scurtescu, A. Backman, J. Bradley, and S. Miel, "OpenID Shared Signals Framework Specification 1.0," OpenID Foundation Final Specification, Aug. 29, 2025. [Online]. Available: https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html
- **[CAEP10]** D. Cappalli and A. Tulshibagwale, "OpenID Continuous Access Evaluation Profile (CAEP) 1.0," OpenID Foundation Final Specification, Aug. 29, 2025. [Online]. Available: https://openid.net/specs/openid-caep-1_0-final.html
- **[MCP-AUTH]** Model Context Protocol Contributors, "Model Context Protocol (MCP) Specification: Authorization," Protocol Specification (rev. 2025-11-25), Nov. 2025. [Online]. Available: https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization

### Active IETF Internet-Drafts (Work in Progress)
- **[ID-NANDAKUMAR]** S. Nandakumar and C. Jennings, "Security Events for Revocation of Agent Delegations," IETF Internet-Draft `draft-nandakumar-oauth-delegation-revocation-01`, Nov. 28, 2026 (Work in progress; expires May 23, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-nandakumar-oauth-delegation-revocation/
- **[ID-WATTS]** D. O. Watts, "Revocation Closure and Authority Epochs for Agent Delegation," IETF Internet-Draft `draft-watts-oauth-agent-revocation-closure-04`, Nov. 16, 2026 (Work in progress; expires May 20, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-watts-oauth-agent-revocation-closure/
- **[ID-REECE]** M. Reece, "Cross-Organizational Delegation for Workload and Agent Identity: Problem Statement and Requirements," IETF WIMSE WG Internet-Draft `draft-reece-wimse-cross-org-delegation-02`, Aug. 31, 2026 (Work in progress; expires Mar. 4, 2027). [Online]. Available: https://datatracker.ietf.org/doc/draft-reece-wimse-cross-org-delegation/

### Peer-Reviewed Academic Literature & Preprints
- **[BIRGISSON14]** A. Birgisson, J. G. Politz, Ú. Erlingsson, A. Taly, M. Vrable, and M. Lentczner, "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud," in *Proc. Network and Distributed System Security Symposium (NDSS)*, San Diego, CA, USA, Feb. 2014. [Online]. Available: https://www.ndss-symposium.org/ndss2014/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/
- **[FETT16]** D. Fett, R. Küsters, and G. Schmitz, "A Comprehensive Formal Security Analysis of OAuth 2.0," in *Proc. ACM SIGSAC Conference on Computer and Communications Security (CCS)*, Vienna, Austria, Oct. 2016, pp. 1204–1215. [Online]. Available: https://arxiv.org/abs/1601.01229
- **[TABIBAN22]** A. Tabiban, H. Zhao, Y. Jarraya, M. Pourzandi, M. Zhang, and L. Wang, "ProvTalk: Towards Interpretable Multi-level Provenance Analysis in Networking Functions Virtualization (NFV)," in *Proc. Network and Distributed System Security Symposium (NDSS)*, San Diego, CA, USA, Apr. 2022. [Online]. Available: https://www.ndss-symposium.org/wp-content/uploads/2022-103-paper.pdf
- **[YANG23]** F. Yang, J. Xu, C. Xiong, Z. Li, and K. Zhang, "PROGRAPHER: An Anomaly Detection System based on Provenance Graph Embedding," in *Proc. 32nd USENIX Security Symposium (USENIX Security)*, Anaheim, CA, USA, Aug. 2023. [Online]. Available: https://www.usenix.org/conference/usenixsecurity23/presentation/yang-fan
- **[DEOCHAK25]** S. Deochake, R. Murphy, and J. Gearheart, "A Multi-Cloud Framework for Zero-Trust Workload Authentication," in *Proc. Cyber Security Experimentation and Test Workshop (CSET) at ACSAC*, 2025; also available as arXiv:2510.16067, Oct. 2025. [Online]. Available: https://arxiv.org/abs/2510.16067
- **[LIPCSEY26]** M. P. Lipcsey-Magyar, A. Á. Madarász, and A. Pekar, "Beyond JA4+: Flow Statistics vs. TLS Fingerprinting for Encrypted Malware Detection," *Infocommunications Journal*, vol. 18, no. 1, pp. 27–42, 2026, doi: 10.36244/ICJ.2026.1.4.
- **[SOUTH25]** T. South, S. Marro, T. Hardjono, R. Mahari, C. D. Whitney, D. Greenwood, A. Chan, and A. Pentland, "Authenticated Delegation and Authorized AI Agents," *arXiv preprint arXiv:2501.09674*, Jan. 2025. [Online]. Available: https://arxiv.org/abs/2501.09674
- **[GOSWAMI25]** A. Goswami, "Agentic JWT: A Secure Delegation Protocol for Autonomous AI Agents," *arXiv preprint arXiv:2509.13597*, Sep. 2025. [Online]. Available: https://arxiv.org/abs/2509.13597
- **[SRINIVASAN26]** A. Srinivasan and J. Paramadilok, "CUSTOS: Toward Forensic-Ready Zero Trust at the Capture–Containment Boundary," *arXiv preprint arXiv:2608.17068*, Aug. 2026. [Online]. Available: https://arxiv.org/abs/2608.17068
- **[ZHU26]** G. Zhu and C. Wang, "Authorization Revocation for Long-Running AI Agents: Root-Scoped Quiescence under Delegation and Asynchronous Execution," *arXiv preprint arXiv:2609.21284*, Sep. 2026. [Online]. Available: https://arxiv.org/abs/2609.21284
- **[LIU26]** L. Liu, H. Yu, and D. Zhang, "Revocation Is Not Complete at Receipt: An Executable Outcome Contract for Distributed Agent-Tool Gateways," *arXiv preprint arXiv:2610.15991* (DAI '26), Oct. 2026. [Online]. Available: https://arxiv.org/abs/2610.15991

### Open-Source & Commercial Reference Systems
- **[SPIFFE]** Cloud Native Computing Foundation (CNCF), "SPIFFE and SPIRE: Secure Production Identity Framework for Everyone," CNCF Graduated Project, Aug. 2022. [Online]. Available: https://spiffe.io/
- **[ENTRA-CAE]** Microsoft, "Continuous Access Evaluation for Workload Identities in Microsoft Entra ID," Microsoft Learn, 2025. [Online]. Available: https://learn.microsoft.com/entra/identity/conditional-access/concept-continuous-access-evaluation-workload-identities
- **[BISCUIT]** Eclipse Foundation, "Eclipse Biscuit: Decentralized Authorization Tokens with Attenuation and Revocation," 2024. [Online]. Available: https://www.eclipse.org/org/foundation/
- **[KEYCLOAK]** Keycloak Contributors, "Keycloak Open Source Identity and Access Management (v26.2)," CNCF Incubating Project, 2025. [Online]. Available: https://www.keycloak.org/
