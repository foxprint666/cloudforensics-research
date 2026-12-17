# Peer Review Report — Reviewer D (Adversarial Related-Work Reviewer)

**Stage:** 10.2 Phase 4 — Independent Peer Review  
**Reviewed Artifacts:**  
- `research-project/10_2_manuscript/01_manuscript_draft.md`  
- `research-project/10_2_manuscript/03_claim_ledger.md`  
- `research-project/10_2_manuscript/04_reference_verification.md`  
- `research-project/10_2_manuscript/05_related_work_matrix.md`  
- *(Cross-checked: `research-project/10_2_manuscript/07_table_inventory.md` Table 1, referenced by Sec. III of `01_manuscript_draft.md`)*

**Expired-Draft Verification Result:** **PASS (with citation-table bug noted).** `draft-liu-oauth-chain-delegation-00` (expired Dec. 8, 2026) is explicitly quarantined in `04_reference_verification.md` (`[ID-LIU-EXP]`) and marked as historical context only in `01_manuscript_draft.md` (Sec. III, Ref. `[34]`). No expired Internet-Draft is cited as an active standard in the manuscript prose. However, a `+1` reference-numbering shift in `07_table_inventory.md` Table 1 accidentally cites `[34]` for Keycloak 26.2 (see Minor Concern #1).

---

## 1. Major Concerns (4)

### M1. Overclaimed Novelty ("Breaking the Consistency-vs-Performance Trade-Off") and Strawman E4 Baselines
- **Location:** `01_manuscript_draft.md` Title, Abstract, Sec. I, Sec. X, Sec. XIII.
- **Critique:** Pushing revocations asynchronously to edge/gateway caches to avoid per-request `RFC 7662` introspection round-trips is a well-established distributed systems pattern (analogous to pushed CRL/OCSP updates, pub/sub `jti` blocklists, and Envoy `ext_authz` streaming). Architecture 03 does **not** "break" the consistency-vs-performance/availability trade-off: it trades `~13–14 MiB` per-replica RAM, a `[0, 5000 ms]` bounded-staleness window (`L8`) during silent disconnects, and availability (`HTTP 503`) after `5000 ms` (`T5`) for `0.18–0.20 ms` local lookup.
- **Baseline Gap:** Centerpiece evaluation E4 only compares `sse_local` against uncached `RFC 7662` and naive fixed-TTL `RFC 7662` caching (`1000 ms`, `5000 ms`). It omits three standard production alternatives:
  1. **Short-lived JWTs** (e.g., `5–60 s` `exp` per `RFC 9700` BCP 240), which require no introspection cache;
  2. **A shared Redis `jti`/branch blocklist** checked at the gateway—especially glaring because Architecture 03 *already* places a synchronous Redis `SET EX NX` round-trip on the critical path for every DPoP request (`B3`, Sec. VIII);
  3. **Standard `RFC 8935` (HTTP Push) / `RFC 8936` (HTTP Poll) SET delivery** from OpenID SSF 1.0 (`[13]`).

### M2. Overstated Alignment with OpenID SSF 1.0 / CAEP 1.0 and Active OAuth Agent Delegation Drafts
- **Location:** `01_manuscript_draft.md` Abstract, Sec. I, Sec. II.C, Sec. III; `05_related_work_matrix.md` §§3–4.
- **Critique:**
  - **OpenID SSF 1.0 / CAEP 1.0 (`[13]`, `[14]`):** The manuscript brands Architecture 03 a "CAEP/SSF Revocation Broker," yet Sec. XIV (`L6`) concedes it has only an *"experimental CAEP/SSF adapter scope vs. full `RFC 8935/8936` federation."* Issuing `application/secevent+jwt` (`RFC 8417`) over a custom SSE endpoint (`/api/v1/events/stream`) with `X-Broker-Subscriber-Key` does not implement SSF 1.0 discovery (`.well-known/ssf-configuration`), stream management, or `RFC 8935`/`8936` transport.
  - **`draft-nandakumar-oauth-delegation-revocation-01` (`[16]`):** Sec. II.C claims Architecture 03 "operationalizes" `[16]`, but the manuscript never specifies whether its SET payload conforms to `nandakumar`'s exact event URIs, recursive subject identifiers, or propagation semantics—or if it merely shares the high-level idea of recursive SETs.
  - **`draft-watts-oauth-agent-revocation-closure-04` (`[17]`):** Watts formalizes end-to-end closure states (`UNKNOWN`/`PARTIAL`/`CLOSED`), authority epochs, and async sink tracking. Architecture 03's `POST /api/v1/revocations/branch` returns `HTTP 200 ACK` upon PostgreSQL commit + SSE enqueue (`C12`) **without** tracking per-gateway closure (`PARTIAL` $\rightarrow$ `CLOSED`), authority epochs, or in-flight async tool closure (`L4`). Gateway `5000 ms` staleness fencing (`MAX_STALENESS_MS`) is a much weaker guarantee than Watts's closure model.
  - **`draft-reece-wimse-cross-org-delegation-02` (`[18]`):** Cited in Sec. III, but the manuscript does not address how a single-organization PostgreSQL `FOR UPDATE` root-row lock could ever operate across cross-organizational trust boundaries where no single broker owns the delegation tree.

### M3. Insufficient Technical Differentiation from Concurrent Academic Agent-Revocation Work (`Liu et al.` `[29]` & `Zhu & Wang` `[28]`)
- **Location:** `01_manuscript_draft.md` Sec. III (line 51), Sec. XIII (line 201); `05_related_work_matrix.md` §6.
- **Critique:** `Liu, Yu, & Zhang` (DAI '26 / `arXiv:2610.15991`, `[29]`) directly investigate distributed agent-tool gateways using **Keycloak + MCP** and empirically separate revocation receipt (`C2/C3`) from gateway enforcement (`C4/C5`). This overlaps heavily with Architecture 03's Stage 10.1 finding (`C12`: broker `200 ACK` $\neq$ global gateway convergence). Similarly, `Zhu & Wang` (`arXiv:2609.21284`, `[28]`) formalize root-scoped quiescence, cutsets, and fences for delegated agents. A single-sentence summary in Sec. III is insufficient: the paper must explicitly contrast Architecture 03's `200 ACK` + `5000 ms` lease against `[29]`'s `C0–C5` outcome contract and explain why `FOR UPDATE` lineage locking + `E4` (`K=500`) benchmarks constitute a distinct, non-incremental systems contribution.

### M4. Missing Related-Work Coverage in the Manuscript Body (Matrix-to-Draft Discrepancy)
- **Location:** `05_related_work_matrix.md` §5 vs. `01_manuscript_draft.md` Sec. III & `07_table_inventory.md` Table 1.
- **Critique:** `05_related_work_matrix.md` (§5, lines 60 & 63) includes **OPA + Envoy `ext_authz`** and **AWS IAM/STS & GCP WIF** as primary commercial/open-source baselines, yet **both are completely absent** from `01_manuscript_draft.md` Sec. III, `04_reference_verification.md`, and `07_table_inventory.md` Table 1. Because Envoy + OPA `ext_authz` is the de facto cloud-native L7 authorization gateway pattern, omitting it from the manuscript's Related Work section and Table 1 leaves an obvious blind spot.

---

## 2. Minor Concerns (5)

1. **Citation Numbering Shift in Table 1 (`07_table_inventory.md`):** In `07_table_inventory.md` Table 1 (explicitly referenced by `01_manuscript_draft.md` Sec. III lines 46 & 53), citation keys from `[20]` onward are shifted by `+1` relative to `01_manuscript_draft.md` References (`[19]` Macaroons $\rightarrow$ `[20]`, `[25]` South et al. $\rightarrow$ `[26]`, `[28]` Zhu & Wang $\rightarrow$ `[29]`, `[33]` Keycloak $\rightarrow$ `[34]`). This causes Table 1 to cite `[34]` (the expired `draft-liu-oauth-chain-delegation-00`) as Keycloak 26.2.
2. **Inaccurate Characterization of `RFC 8935` in `05_related_work_matrix.md`:** Line 27 claims `RFC 8935` *"requires public webhook endpoints."* `RFC 8935` only requires an HTTP endpoint reachable by the SET transmitter; inside a private VPC, Docker bridge, or Kubernetes service mesh, internal HTTP/mTLS endpoints suffice without public exposure.
3. **Tangential Provenance/Malware Citations in Sec. III:** `Tabiban et al.` (`[21]`, NFV provenance), `Yang et al.` (`[22]`, PROGRAPHER), `Lipcsey-Magyar et al.` (`[24]`, TLS malware flow statistics), and `Srinivasan & Paramadilok` (`[27]`, host forensic capture) are tangential to OAuth/MCP token revocation, while closer distributed-revocation systems literature is missing (see Missing Citations).
4. **Heavy Reliance on Unrefereed Preprints for Core Positioning:** Five of the 11 academic citations (`[25]`–`[29]`)—including all AI-agent delegation/revocation papers—are 2025–2026 `arXiv` preprints. The manuscript should clearly distinguish peer-reviewed baselines from concurrent preprints.
5. **Keycloak DPoP Interoperability Framing (`L1`):** While `03_claim_ledger.md` (`C14`) and Sec. V/XIV (`L1`) honestly disclose that live Keycloak 26.2 omitted `cnf.jkt`, Table 1 (`07_table_inventory.md` line 24) summarizes Arch 03's DPoP column as `Yes (synthetic JWKS in B1/B3)` without noting in Sec. III why Keycloak's `RFC 9449` support failed in `realm-arch03`.

---

## 3. Unsupported Claims

| Claim / Location | Why It Is Unsupported or Overstated |
| :--- | :--- |
| **"Breaking the Consistency-vs-Performance Trade-Off"** (`01_manuscript_draft.md` Title, Sec. I, Sec. XIII) | Architecture 03 does not eliminate the CAP/staleness trade-off: it accepts a `[0, 5000 ms]` stale window (`L8`) on silent disconnect and sacrifices availability (`503`) thereafter (`T5`), while trading `~13–14 MiB` RAM. |
| **"CAEP/SSF Revocation Broker"** (`01_manuscript_draft.md` Abstract, Sec. I; `05_related_work_matrix.md`) | Unqualified branding overstates compliance; `L6` admits only an experimental adapter without SSF 1.0 stream management or `RFC 8935`/`8936` delivery. |
| **"Architecture 03 operationalizes these primitives [`draft-nandakumar`, `draft-watts`]"** (`01_manuscript_draft.md` Sec. II.C, line 40) | No schema mapping to `draft-nandakumar` SET event URIs/subject IDs is shown, and `draft-watts` closure states (`UNKNOWN`/`PARTIAL`/`CLOSED`) and authority epochs are not implemented. |
| **"`RFC 8935` Push requires public webhook endpoints"** (`05_related_work_matrix.md` line 27) | `RFC 8935` only requires reachability from the transmitter, not public internet exposure. |

---

## 4. Missing Citations

1. **OPA + Envoy `ext_authz` (Open Policy Agent / CNCF Envoy):** Present in `05_related_work_matrix.md` (§5) but missing from `01_manuscript_draft.md` References, Sec. III, `04_reference_verification.md`, and `07_table_inventory.md` Table 1.
2. **AWS IAM/STS (`AssumeRoleWithWebIdentity`, `sts:SourceIdentity`) & GCP Workload Identity Federation:** Present in `05_related_work_matrix.md` (§5) but missing from `01_manuscript_draft.md` Sec. III and `07_table_inventory.md` Table 1.
3. **Distributed Revocation / Compact Push-Filter Literature:** E.g., **Larisch et al.** (*"CRLite: A Scalable System for Pushing All TLS Revocations to All Browsers"*, IEEE S&P 2017) or **Google Zanzibar / SpiceDB** (Pang et al., *USENIX ATC 2019*) for bounded-staleness distributed authorization/revocation caching—far more relevant than NFV provenance (`[21]`) or TLS malware fingerprinting (`[24]`).
4. **OAuth 2.0 Rich Authorization Requests (`RFC 9396`) / WIMSE Architecture (`draft-ietf-wimse-architecture`):** Relevant context when discussing fine-grained agent scoping and WIMSE (`[18]`).

---

## 5. Required Revisions

1. **Reframe Novelty & Trade-Off Claims:** Replace *"Breaking the Consistency-vs-Performance Trade-Off"* in the Title, Abstract, Sec. I, and Sec. XIII with an accurate systems claim (e.g., *"Eliminating the Introspection-TTL-vs-Staleness Coupling..."* or *"Decoupling Fast-Path MCP Authorization from Subtree Revocation"*), explicitly noting the `[0, 5000 ms]` bounded-staleness grace window (`L8`) and `503` availability trade-off.
2. **Qualify SSF/CAEP and IETF Draft Claims:** Clarify in the Abstract and Sec. I–II.C that Architecture 03 uses *CAEP/SET-inspired (`RFC 8417`) events over authenticated SSE* rather than full OpenID SSF 1.0 (`RFC 8935`/`8936`) federation (`L6`). Explicitly state which parts of `draft-nandakumar-oauth-delegation-revocation-01` and `draft-watts-oauth-agent-revocation-closure-04` are implemented vs. omitted (e.g., closure state tracking, authority epochs).
3. **Justify Missing Baselines (or Add Discussion/Microbenchmark):** In Sec. X or Sec. XIII, explicitly analyze why short-lived JWTs (`RFC 9700`), Redis `jti` blocklist lookups (given Redis is already on the DPoP hot path in `B3`), and `RFC 8935`/`8936` delivery were not chosen as the E4 baseline, and fix the inaccurate *"public webhook"* claim in `05_related_work_matrix.md`.
4. **Deepen Comparison with `Liu et al.` (`[29]`) and `Zhu & Wang` (`[28]`):** Add a dedicated paragraph in Sec. III/XIII contrasting Architecture 03's `200 ACK` + gateway admission fencing against `Liu et al.`'s `C0–C5` outcome contract and `Zhu & Wang`'s async quiescence model.
5. **Reconcile Related-Work Matrix & Fix Table 1 Citations:** Add **OPA + Envoy `ext_authz`** and **AWS STS / GCP WIF** to `01_manuscript_draft.md` Sec. III, `04_reference_verification.md`, and `07_table_inventory.md` Table 1; add relevant distributed-revocation/authz citations (e.g., CRLite / Zanzibar) while trimming or justifying tangential provenance citations; and **fix the `+1` citation numbering shift in `07_table_inventory.md` Table 1** so `[34]` is never misattributed to Keycloak 26.2.

---

## 6. Recommendation

**Recommendation:** **`Major Revision`**

Architecture 03 exhibits strong empirical rigor and unusually transparent limitation tracking (`03_claim_ledger.md` `L1`–`L12`, `04_reference_verification.md` expired-draft quarantine). However, publication as a research paper requires deflating overstated novelty and standards-compliance claims (M1–M2), addressing the missing baseline justification (short-lived JWTs, Redis `jti` blocklist, `RFC 8935`), sharpening differentiation against `Liu et al.` `[29]` and `Zhu & Wang` `[28]` (M3), and reconciling `05_related_work_matrix.md` with `01_manuscript_draft.md` and `07_table_inventory.md` Table 1 (M4, Minor #1).
