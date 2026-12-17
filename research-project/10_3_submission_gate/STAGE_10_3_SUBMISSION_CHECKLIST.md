# Stage 10.3 — Final Submission Checklist & Verdict (`STAGE_10_3_SUBMISSION_CHECKLIST.md`)

**Gate Challenger:** `s103-gate-challenger`  
**Date:** December 17, 2026  
**Target Venue:** ACM SACMAT 2027 (Cycle 2 — Deadline: **February 12, 2027, 11:59 PM AoE**)  
**Inspected Artifacts:**
- [`01_e4_b1_ref_audit.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/01_e4_b1_ref_audit.md)
- [`02_independent_re_review.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/02_independent_re_review.md)
- [`03_latex_and_anonymization_audit.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/03_latex_and_anonymization_audit.md)
- [`main.tex`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.tex), [`references.bib`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/references.bib), and [`main.pdf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.pdf) (`2,446,050` bytes, `11` pages)

---

## 1. Independent Re-Review Summary of All 5 Reviewers' Major Objections

In Phase 1, `02_independent_re_review.md` audited the frozen baseline (`46496ed`) Markdown draft (`01_manuscript_draft.md`) before LaTeX conversion. Subsequently, `latex_sacmat2027/main.tex` resolved the **format, prose, anonymization, and disclosure** blockers (`E-M1`–`E-M6`), while **underlying prototype/experimental limitations** (`L1`–`L16`) remain **explicitly disclosed** rather than re-run/patched:

| Reviewer | Domain | Completed in `main.tex` / `main.pdf` (Format, Prose & Disclosures) | Remaining Disclosed Prototype / Experimental Limitations (Not Re-Run) |
| :--- | :--- | :--- | :--- |
| **A** | Adversarial Security | `L13` (untrusted `X-Delegation-Id`/body fallback), `L14` (`set.pop()` overflow), `L1`/`B1` synthetic JWKS boundary, `L16` (volatile Redis `70 s` replay / `128M` OOM `503`), `L8` (`time.time_ns()` & `5000 ms` grace), and `L5` (**High** severity plaintext internal HTTP) are all disclosed inline and in Table 9 (`L1`–`L16`). | `gateway/app/main.py` fallback, `RevocationFilterCache` `set.pop()` fail-open eviction, and `is_stale()` `time.time_ns()` remain unpatched in the frozen prototype; `B1` not re-run with Keycloak DPoP issuance. |
| **B** | Distributed Systems | `L15` (`SERIAL` vs. `REPEATABLE READ`), `L14`, `L13`, `L8`, `L16`, `nginx` `http_503` passive-check (`S7`), `200 ACK`/publish split, `maxsize=1024` queue drops, and `0/9` vs. `0/6,400` post-sync denominators are documented; missing citations (`[36]`–`[38]`) are included. | `broadcaster_inst.head_seq = 0` restart reset detail (`sse.py:61`) is not itemized separately from general broker/Redis restart behavior; single-broker `SSEBroadcaster` HA limit remains a prototype boundary. |
| **C** | Experimental & Statistical | `B1` `concurrency=1` and mixed-issuer boundary disclosed (§10.1, Table 6); `B2` per-condition (`2.95%`) and recovery (`25.89%`) Clopper-Pearson bounds + clustering caveats (`N_eff <= N`) added; `E4` cumulative vs. per-trial stale-accept counts reconciled; `L10` cross-rep cache coupling disclosed. | `E4` not re-run with cache flushing at $n \ge 10$ or Zipfian workload; `B1` not re-run at `concurrency > 1` with a uniform issuer; `rfc7662` cache `maxsize`/eviction policy, `[-6.43, 73.20] ms` $df=2$ CI artifact, and `72.54 ms` `p99` spike remain disclosed rather than re-measured; no public artifact URL/DOI (redacted for double-blind). |
| **D** | Related Work | Title/claims reframed (*"Eliminating the Introspection-TTL-vs-Staleness Coupling"*); `CAEP`-inspired `RFC 8417` scope qualified; `OPA + Envoy ext_authz`, `AWS STS/GCP WIF`, `Liu et al.`, `Zhu & Wang`, `CRLite`, and `Zanzibar` integrated and cited. | Companion Markdown files (`04_reference_verification.md`, `05_related_work_matrix.md:27`, `13_limitations_register.md:58`) retain minor sync gaps if distributed separately, but `main.tex` / `main.pdf` is clean. |
| **E** | Academic Editor | Converted from IEEE 15-section Markdown to ACM `sigconf` (`\documentclass[sigconf,anonymous,review]{acmart}`, 13 sections + Appendix A, inline Tables 1–11, ordered Figures 1–10); ~215-word abstract; `46496ed`, `exp_race_expanded.json`, and internal tags stripped. | `rfc7515` is in `references.bib` (43 entries) but uncited in `main.tex` (`[1]`–`[42]` rendered in `main.pdf`; see §4 & §7 below). |

---

## 2. E4 Metric Reconciliation Verification (`main.tex` / `main.pdf`)

Verified directly via `pypdf` text extraction on `main.pdf` and `main.tex`:
- **`rfc7662_cached_5000ms`:** Abstract (`main.tex:32`), §9.2 (`main.tex:287`), Table 5, and Conclusion (`main.tex:471`) explicitly report **`547` cumulative stale accepts across `9` trials** (`57.67–62.67` mean/trial, i.e., `57.7–62.7`), matching `b4_multi_token_raw.json` (`173 + 188 + 186 = 547`).
- **`rfc7662_cached_1000ms`:** Reports **`79` cumulative stale accepts across `9` trials** (`7.67–10.67` mean/trial, i.e., `7.7–10.7`), matching `24 + 23 + 32 = 79`.
- **`sse_local` Visibility Delays:** Updated to **`13.98 ms`** min at $K=1$ and **`18.43 ms`** min at $K=50$ per `01_e4_b1_ref_audit.md`.
- **Hit-Ratio Denominators:** Corrected to `50 / 1,500 = 3.33%` and `550 / 1,500 = 36.67%`.

---

## 3. B1 Mixed-Issuer Confound Verification (`main.tex` / `main.pdf`)

Verified directly in `main.tex` and `main.pdf`:
- **Abstract (`main.tex:32`)** and **§10.1 (`main.tex:335`)** explicitly state that `B1` (`concurrency=1`) used **Keycloak 26.2** for `baseline` and `signed_set_only` versus a **Synthetic RS256 JWKS** issuer for `dpop_only` and `dpop_and_signed_set` (because Keycloak 26.2 omitted `cnf.jkt`).
- **`+0.336 ms` Gateway-Local Isolation:** §10.1 clarifies that end-to-end RPS (`216.39` vs. `179.28` / `159.78 RPS`, with overlapping CIs between `baseline` `219.40 ± 35.78` and `dpop_and_signed_set` `164.81 ± 39.70`) is confounded by heterogeneous issuers at `concurrency=1`, and that `X-Gateway-Overhead-Ns` (`+0.336 ms`) provides the closest isolation of DPoP verification cost while still crossing the Keycloak vs. synthetic JWKS boundary.

---

## 4. Reference Verification (43 Entries) & ACM SACMAT 2027 Requirements

- **Bibliography (`references.bib` vs. `main.tex` / `main.pdf`):**
  - All **`43`** references (`[1]`–`[43]` in `01_e4_b1_ref_audit.md`, including `[34]`–`[43]`) are verified and present in `references.bib`, with expired `draft-liu-oauth-chain-delegation-00` excluded from `references.bib` and placed in a footnote.
  - **Observed Discrepancy:** `main.tex` cites **`42`** unique BibTeX keys (`[1]`–`[42]` rendered in `main.pdf`); **`rfc7515`** (RFC 7515 JSON Web Signature) is present in `references.bib` (`43` entries) but is **uncited** in `main.tex` (even though `ES256 JWS` is discussed in §1, Table 2, §5, and §11).
- **ACM SACMAT 2027 Cycle 2 Compliance:**
  - **Deadline:** February 12, 2027, 11:59 PM AoE — **TRACKED**.
  - **Template & Review Mode:** `\documentclass[sigconf,anonymous,review]{acmart}` — **PASS**.
  - **Page Budget:** Main body (`Pages 1–9`, `9` pages, $\le 10$ pp. limit) + References & Appendix A (`Pages 9–11`, `2` pages, $\le 2$ pp. limit) = **`11` pages total** ($\le 12$ pp. limit) — **PASS**.

---

## 5. Compiled Anonymized LaTeX Manuscript (`main.pdf`)

Verified via `pypdf.PdfReader` on [`main.pdf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.pdf):
- **Existence & Size:** Present (`2,446,050` bytes), **`11` pages**.
- **Cross-References & Citations:** `0` occurrences of `??` or `[?]` in extracted PDF text (`0` unresolved references).
- **Page Split:** Main body concludes on Page 9 (followed by References `[1]`–`[5]` on Page 9, `[6]`–`[42]` + floated Table 9 on Page 10, and Appendix A Tables 10–11 on Page 11).

---

## 6. Figure Resolution, Page Limits, Citations & Anonymization Check

- **Figures (`fig01`–`fig10`):** All 10 PNGs in `latex_sacmat2027/figures/` have `300.0` metadata DPI and $\ge 300\text{ DPI}$ effective print resolution even at full 2-column (`7.0 in`) width (`300–418 DPI`; `630–878 DPI` at 1-column `3.33 in`).
- **Double-Blind Anonymization Scan (`pypdf` across all 11 pages of `main.pdf` + `PdfReader.metadata`):**
  - `/Author`: **Omitted** (stripped by `acmart` `anonymous` mode).
  - `ashley`, `allen`, `foxprint`, `C:\Users`, `46496ed`, `github`, `gitlab`: **`0` matches** across all 11 pages.

---

## 7. Final Submission Checklist & Honest Verdict

| Gate Criterion | Status | Notes |
| :--- | :---: | :--- |
| ACM `sigconf` double-blind template (`[sigconf,anonymous,review]`) | **PASS** | Compiled cleanly (`pdflatex` + `bibtex`, exit `0`) |
| Page budget ($\le 10$ pp. main + $\le 2$ pp. refs/appendix) | **PASS** | `11` pages total (`9` main + `2` refs/appendix) |
| Zero unresolved refs/citations (`??` / `[?]`) | **PASS** | `0` matches in `main.pdf` |
| Double-blind anonymization & metadata (`0` leaks) | **PASS** | `/Author` omitted; `0` PII/repo/commit leaks |
| Figure resolution ($\ge 300$ DPI) | **PASS** | All 10 PNGs `300–418 DPI` (2-col) / `630–878 DPI` (1-col) |
| E4 reconciliation & B1 mixed-issuer disclosure | **PASS** | Verified in Abstract, §9.2, §10.1, Table 5, Conclusion |
| Prototype/experimental limitations (`L1`–`L16`) disclosed | **PASS** | Disclosed in Table 9 and inline (frozen `46496ed`) |
| `references.bib` (`43`) vs. `main.tex` (`42` cited) sync | **MINOR POLISH** | `rfc7515` is in `references.bib` but uncited in `main.tex` |
| Accessibility `\Description{...}` & `bibtex`/`hbox` warnings | **MINOR POLISH** | `0` `\Description{...}` tags; `23` optional `bibtex` warnings; `2` small `Overfull \hbox` (`2.90 pt`, `4.74 pt`) |

### Verdict: **`READY WITH MINOR LATEX POLISH`**

The manuscript [`main.pdf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.pdf) satisfies all hard ACM SACMAT 2027 Cycle 2 structural, anonymization, figure-resolution, page-limit, and empirical-disclosure requirements and has **zero** blocking errors or anonymization leaks. Before portal upload (or camera-ready), apply the following quick, non-blocking LaTeX/BibTeX polish:
1. **Cite `rfc7515` in `main.tex`** (e.g., `\cite{rfc7515}` on first mention of ES256 JWS in §1) so all `43` entries in `references.bib` render as `[1]`–`[43]` in `main.pdf`.
2. **Add `\Description{...}` alt-text** to the 10 figures to clear the `acmart` accessibility advisory (and optionally clear the `2` minor `Overfull \hbox` warnings in §12 and optional `bibtex` fields).
