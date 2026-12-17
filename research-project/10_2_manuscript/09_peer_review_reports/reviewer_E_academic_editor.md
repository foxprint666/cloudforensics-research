# Peer Review Report — Reviewer E (Academic Editor & Stage 10.2 Challenger)

**Manuscript Title:** *Lineage-Indexed Subtree Revocation for Delegated AI Agents: Breaking the Consistency-vs-Performance Trade-Off at Mediated MCP Gateways*  
**Baseline Commit:** `46496ed` (Stage 10.1)  
**Target Venues Assessed:** ACM SACMAT 2027 (10 pp. `sigconf`, Double-Blind) / EuroSec 2027 (6 pp. `sigconf`, Double-Blind)  
**Inspected Artifacts:** `01_manuscript_draft.md`, `02_abstract.md`, `04_reference_verification.md`, `06_figure_inventory.md`, `07_table_inventory.md`, `11_venue_assessment.md`

---

## Editorial Summary

This manuscript presents **Architecture 03**, a mediated Model Context Protocol (MCP) gateway and PostgreSQL-backed lineage-indexed revocation broker that decouples fast-path tool authorization from asynchronous ES256-signed Security Event Token (SET) propagation over SSE, paired with shared Redis DPoP replay protection and fail-closed `HTTP 503` semantics. The empirical evaluation (`E4`, `B1`–`B3`, and Stage 8 `Exp A`/`C`) is unusually rigorous, statistically transparent (exact Student-$t$ CIs, Clopper-Pearson upper bounds), and refreshingly honest about deployment boundaries (synthetic JWKS `cnf.jkt` in `B1`/`B3`, single-host Docker topology, admission-time-only enforcement).

However, from an academic-editing and publication-readiness standpoint, the draft is **not yet submission-ready**. It suffers from a fundamental venue/format mismatch (drafted as a 15-section IEEE paper with 22 floats despite targeting 10-page/6-page ACM `sigconf` venues), a cross-document citation-numbering desynchronization between the text and Table 1, leaked internal audit tags (`Issue 1`–`Issue 3`, `cp1`), out-of-order figure numbering (`Figure 10` before `Figure 5`), and unembedded tables.

---

## 1. Major Concerns

1. **Venue & Template Mismatch (`IEEE Two-Column` vs. `ACM sigconf`) and Structural Fragmentation:**
   - `11_venue_assessment.md` designates **ACM SACMAT 2027** (10 pp. `sigconf`, double-blind) as Rank #1 and **EuroSec 2027** (6 pp. `sigconf`, double-blind) as Rank #2. Yet `01_manuscript_draft.md` (line 4) explicitly targets *"IEEE Two-Column Research Paper (15 Sections)"*, uses Roman-numeral headings (`I.`–`XV.`), and formats references in IEEE style.
   - Having **15 top-level sections** plus **22 floats** (`10` figures + `12` tables) is structurally incompatible with a 10-page SACMAT (or 6-page EuroSec) `sigconf` submission. Sections IV–IX should be consolidated into 2–3 cohesive sections (*System & Threat Model*, *Protocol & Gateway Design*, *Implementation*), and Tables 1–12 must be pruned/merged (e.g., 4–6 core tables inline, moving detailed registers/matrices to an appendix if allowed).

2. **Critical Citation-Numbering Desynchronization Between `01_manuscript_draft.md` and `07_table_inventory.md`:**
   - `04_reference_verification.md` lists 34 entries with `[ID-LIU-EXP]` at position 19, placing `[BIRGISSON14]`–`[KEYCLOAK]` at 20–34. `01_manuscript_draft.md` moves `draft-liu-oauth-chain-delegation-00` to `[34]`, shifting `[19]`–`[33]` by `-1`. However, **Table 1** in `07_table_inventory.md` (lines 18–23) retains the old numbering, causing systematic misattributions:
     - Keycloak 26.2 is cited as `[34]` (which is the expired `draft-liu` in `01_manuscript_draft.md` instead of `[33]`).
     - Entra Workload CAE is `[32]` instead of `[31]`; SPIFFE/SPIRE is `[31]` instead of `[30]`.
     - Macaroons/Biscuit is `[20], [33]` (Fett et al. and Keycloak!) instead of `[19], [32]`.
     - South et al./Goswami is `[26], [27]` instead of `[25], [26]`; Zhu & Wang/Liu et al. is `[29], [30]` instead of `[28], [29]`.
   - Additionally, `01_manuscript_draft.md` violates IEEE order-of-appearance numbering (the very first citation in Section I, line 20, is `[15]`, followed by `[8]`, `[2]`, `[4]`, `[6]`).

3. **Leaked Internal Review Tags, Working Filenames, and Double-Blind Hygiene:**
   - `01_manuscript_draft.md` leaks internal Stage 10.2 review tags directly into publication prose: `` `Issue 1` `` (lines 82, 171), `` `Issue 2` `` (lines 119, 180), and `` `Issue 3` `` (line 151). `07_table_inventory.md` Table 1 (line 19) leaks `` `cp1` ``.
   - The draft references internal workspace files (`07_table_inventory.md`, `08_statistical_review.md`, `03_claim_ledger.md`) and internal git/stage labels (`stage-10-2-manuscript` branch, `Stage 10.1 baseline commit 46496ed`) instead of embedding tables inline and using anonymized artifact references suitable for double-blind review.

4. **Out-of-Order Figures and Unembedded Tables:**
   - **Figure 10** (`fig10_b3_multi_gateway_deployment.png`) is placed in Section VIII (line 121), **before Figures 5–9** (Sections X–XI). Figures must be numbered sequentially in order of first appearance.
   - None of **Tables 1–12** are embedded in `01_manuscript_draft.md`; every table callout defers to `07_table_inventory.md`.

5. **Overlong, Overly Dense Abstract:**
   - Both `02_abstract.md` and `01_manuscript_draft.md` present a **~415-word, 3-paragraph abstract** packed with raw confidence intervals, sample sizes, and implementation flags. Both ACM `sigconf` and IEEE guidelines typically cap abstracts at **150–250 words** (one concise paragraph). Move detailed CIs and secondary benchmark breakdowns into Sections X–XI while retaining the core thesis, headline E4 numbers, and critical deployment boundaries.

6. **Confounded End-to-End RPS Comparison in B1 and Omitted `Exp C` in Tables 4–5:**
   - In Section XI.A (line 171), `REQUIRE_DPOP=true` is reported as *"reducing pooled throughput from `216.39` to `179.28 RPS` (`159.78 RPS` combined)"*. However, `baseline` (`216.39 RPS`) and `signed_set_only` (`194.77 RPS`) used **Keycloak 26.2**, whereas `dpop_only` (`179.28 RPS`) and `dpop_and_signed_set` (`159.78 RPS`) used the **Synthetic JWKS** issuer (Table 7). Comparing end-to-end RPS across different token issuers conflates issuer/setup differences with DPoP cost; only the gateway-local `X-Gateway-Overhead-Ns` delta (`+0.336 ms`) isolates DPoP overhead cleanly.
   - Stage 8 **`Exp C`** is cited in Section I (line 27), Section XI.D (line 183), and Table 12 (`07_table_inventory.md` line 194), but is **omitted from Table 4 (Experimental Configurations) and Table 5 (Sample Sizes)**.

---

## 2. Minor Concerns

1. **Abstract Wording Alignment (`02_abstract.md` vs. `01_manuscript_draft.md`):** `02_abstract.md` (line 34) states *"zero stale accepts **across all** tested SSE workloads"*, whereas `01_manuscript_draft.md` (lines 14, 154, 220) uses *"in the tested SSE workloads"*. Align `02_abstract.md` to the tighter phrasing.
2. **Figure 6 Caption Fraction Clarity (`06_figure_inventory.md`):** Line 65 writes `3.3% hit ratio (50 / 1,450)` and `36.7% (550 / 950)`, mixing `hits / misses` notation with percentages (`50 / 1,450` reads as `3.45%`). `01_manuscript_draft.md` (line 142) correctly writes `(50/1,500)` and `(550/1,500)`; update `06_figure_inventory.md` to match.
3. **Invariant Count & Labeling Consistency:** Section XII (`01_manuscript_draft.md` line 189) states *"five code-verified invariants (`A1`–`A5`)"*, whereas `11_venue_assessment.md` (line 102) refers to *"`A1`–`A6` security invariants"*, and Section XII's numbered list only labels `A1`, `A2`, and `A3` (omitting `A4` and `A5` labels).
4. **Clustered-Trial Caveat Omitted in Section XI.D:** Table 5 notes `Clustered N_eff <= 6,400` for Stage 8 `Exp A`, but Section XI.D (line 183) reports the `0.0468%` Clopper-Pearson upper bound without noting that the bound assumes trial independence.
5. **Code-Identifier Density in Prose:** Heavy use of internal symbol/file names (`_advance_last_event_id`, `_SUBTREE_IDS_SQL`, `repository.py`, `b4_multi_token_raw.json`, `REQUIRE_SIGNED_SET=true`) in main-body prose reduces readability for access-control reviewers. Prefer conceptual protocol terms in prose and relegate exact identifiers to an implementation table or artifact appendix.
6. **Bibliography Hygiene & URLs (`01_manuscript_draft.md` & `04_reference_verification.md`):**
   - References `[19]`–`[29]` in `01_manuscript_draft.md` drop `[Online]. Available:` URLs, conference cities, and DOIs (e.g., `[24]` drops `doi: 10.36244/ICJ.2026.1.4`) that were verified in `04_reference_verification.md`.
   - `[21]` (Tabiban et al.) uses `et al.` for 6 authors; IEEE style requires listing all 6 authors (`et al.` is reserved for $>6$ authors).
   - `[32]` (Eclipse Biscuit) links to `https://www.eclipse.org/org/foundation/` rather than the Biscuit specification URL (`https://www.biscuitsec.org/` or its repository).
   - `[34]` (`draft-liu-oauth-chain-delegation-00`) expired December 8, 2026; remove it from the active reference list (or mention it in a footnote without a bibliography entry) to avoid reviewer confusion.

---

## 3. Unsupported Claims

Overall, the manuscript's claims are unusually well-disciplined and free of prohibited overclaiming phrases (*"provably secure"*, *"100% secure"*, *"production-ready"*, *"global consistency"* were not found). Two narrow claims require tightening:

1. **B1 End-to-End RPS Attribution (Section XI.A, line 171):** Attributing the pooled RPS drop (`216.39` $\rightarrow$ `179.28 RPS`) solely to `REQUIRE_DPOP=true` is not supported because the token issuer also changed from Keycloak 26.2 to Synthetic JWKS. Only the gateway-local latency delta (`+0.336 ms` via `X-Gateway-Overhead-Ns`) is isolated.
2. **Causal Explanation of `K = 500` Variance at `TTL = 5000 ms` (Section X.A, line 142):** Describing $\tau \approx 3.8\text{ s}$ as *"near the TTL boundary"* (`5.0 s`) to explain bimodal repetition variance (`105.46, 178.79, 111.75 RPS`) is plausible, but `3.8 s` is `24%` below `5.0 s`. Clarify that per-repetition RPS fluctuations (`105–179 RPS`) shift $\tau = K / \text{RPS}$ across `2.8–4.7 s`, straddling the `5.0 s` expiry threshold, rather than implying `3.8 s` itself equals `5.0 s`.

---

## 4. Missing Citations

1. **Clopper-Pearson Exact Binomial Interval:** Used in the Abstract, Sections X–XI, and Tables 5, 8, 9, and 10 without citing Clopper & Pearson (1934), *"The use of confidence or fiducial limits illustrated in the case of the binomial," Biometrika*, vol. 26, no. 4, pp. 404–413.
2. **Core Infrastructure / Fault-Injection Primitives (optional if space permits in `sigconf`):** Linux `tc netem` (Hemminger, *Linux Conf. Au.*, 2005) for `B2` network fault emulation, and PostgreSQL `SELECT ... FOR UPDATE` / Redis `SET NX` documentation if needed by systems reviewers.
3. **Eclipse Biscuit Official URL:** Replace the generic Eclipse Foundation URL in `[32]` with the official Biscuit specification/repository URL.

---

## 5. Required Revisions

1. **Convert to ACM `sigconf` (SACMAT 2027 10-page target) & Consolidate Sections:** Reformat from 15-section IEEE to 7–8 numbered ACM `sigconf` sections, use ACM Reference Format (`ACM-Reference-Format`), and anonymize all commit/branch/stage identifiers for double-blind review.
2. **Fix All Citation Numbers & Bibliography Entries:** Synchronize `01_manuscript_draft.md` and `07_table_inventory.md` Table 1 citation keys, restore missing DOIs/URLs/author lists, fix `[32]` Biscuit URL, remove expired `[34]` from the reference list, and cite Clopper & Pearson (1934).
3. **Remove Internal Audit Tags & Embed Core Tables Inline:** Strip `Issue 1`, `Issue 2`, `Issue 3`, `cp1`, and all references to `07_table_inventory.md`, `08_statistical_review.md`, and `03_claim_ledger.md`. Embed a pruned set of core tables (e.g., Tables 1, 3, 6, 7, 8, 9, 10, 11—merging Tables 4/5 and 6/10 where helpful to fit 10 pages) directly into the manuscript, and add `Exp C` to the experimental configuration/sample-size table.
4. **Reorder Figures Sequentially:** Move `Figure 10` into Section XI.C (after `Figure 9`) or renumber figures sequentially (`1`–`10`) in order of first appearance.
5. **Condense Abstract to 150–250 Words:** Tighten `02_abstract.md` and `01_manuscript_draft.md` to a single cohesive paragraph (~200–240 words) and align `"in the tested SSE workloads"` across both files.
6. **Qualify B1 Issuer Confounder, Exp A Clustering, & `A1`–`A5` Labels:** Explicitly note the Keycloak-vs-Synthetic-JWKS confounder on B1 pooled RPS, add the `N_eff <= 6,400` clustering caveat in Section XI.D, label `A4` and `A5` consistently in Section XII, and align `06_figure_inventory.md` Figure 6 caption (`50/1,500`, `550/1,500`).

---

## 6. Recommendation

**Recommendation:** **`Major Revision`**

The underlying systems engineering, E4 experimental design, and statistical honesty are strong fits for **ACM SACMAT 2027** (10 pp.) or **EuroSec 2027** (6 pp.). However, the manuscript requires structural consolidation to `ACM sigconf`, inline table integration, citation-key synchronization between Table 1 and the text, figure reordering, abstract condensation, and removal of leaked internal audit tags before it is ready for submission.
