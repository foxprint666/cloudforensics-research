# Stage 10.3 — Anonymized ACM `sigconf` LaTeX Build, Compilation, Figure & Anonymization Audit (`03_latex_and_anonymization_audit.md`)

**Target Venue:** ACM SACMAT 2027 (Cycle 2, Double-Blind `sigconf`, 10-page main body + $\le 2$-page bibliography/appendices)  
**LaTeX Directory:** [`latex_sacmat2027/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.tex)  
**Compiled PDF:** [`main.pdf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.pdf) (`2,446,050` bytes, `11` pages)

---

## 1. Compilation Summary

- **Compiler Toolchain:** `pdflatex` (pdfTeX 3.141592653-2.6-1.40.29, TeX Live 2026) + `bibtex` inside `texlive-acmart:local` (derived from `texlive/texlive:latest-medium` with `acmart v2.22`, `ncctools`, `comment`, `totpages`, `environ`, `trimspaces`, `preprint`, `libertine`, `newtx`, `hyperxmp`, `inconsolata`, `ifmtarg`, `upquote`).
  *(Note: Portable `tectonic.exe` 0.17.0 was also staged in scratch, but `relay.fullyjustified.net` bundle fetch timed out on this host, so compilation ran via TeX Live Docker.)*
- **Build Sequence:** `pdflatex -interaction=nonstopmode main.tex && bibtex main && pdflatex && pdflatex`
- **Exit Status:** `0` (Zero fatal errors, zero undefined `[?]` citations, zero `??` unresolved cross-references).
- **Document Class:** `\documentclass[sigconf,anonymous,review]{acmart}`

---

## 2. Page Count & Venue Budget Verification

Verified via `pypdf.PdfReader` on [`main.pdf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/main.pdf):

| Section / Component | Page(s) | SACMAT 2027 Limit | Status |
| :--- | :---: | :---: | :---: |
| **Main Body** (Abstract, Sec. 1–13, Tables 1–3, 5–8, 11, Figs. 1–10) | **Pages 1–9** (`9` pages) | $\le 10$ pages | **PASS** |
| **References** (43 verified entries `[1]`–`[43]`) | **Pages 9–10** | $\le 2$ pages (with appendices) | **PASS** |
| **Appendix A** (Tables 9–10: Experimental Configs & Sample Sizes) | **Pages 10–11** | (included in $\le 2$-page allowance) | **PASS** |
| **Total Compiled PDF** | **11 pages** | $\le 12$ pages | **PASS** |

---

## 3. Double-Blind Anonymization & PDF Metadata Audit

1. **Author & Repo Redaction:** Replaced author names, `ASHLEY ALLEN`, `foxprint666`, GitHub URLs, local Windows paths, and baseline commit hash (`46496ed`) with `[Anonymized for Double-Blind Review]` / `Anonymous Author(s)`.
2. **PDF Metadata (`pypdf` inspection):**
   - `/Author`: **Omitted** (stripped by `acmart` `anonymous` mode).
   - `/Title`: `Lineage-Indexed Subtree Revocation for Delegated AI Agents: Eliminating the Introspection-TTL-vs-Staleness Coupling at Mediated MCP Gateways`
   - `/Creator`: `LaTeX with acmart 2026/11/24 v2.22 ...`
   - `/Producer`: `pdfTeX, Version 3.141592653-2.6-1.40.29 (TeX Live 2026)`
3. **Full-Text PDF Extraction Scan (`pypdf` across all 11 pages):**
   - `ASHLEY` / `ashley`: `0` matches
   - `foxprint666`: `0` matches
   - `C:\Users`: `0` matches
   - `46496ed`: `0` matches
   - `github` / `gitlab`: `0` matches
   - `??` / `[?]`: `0` matches

---

## 4. Figure Resolution & Anonymization Audit

All 10 PNGs copied into [`latex_sacmat2027/figures/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_3_submission_gate/latex_sacmat2027/figures/) were audited with Python `PIL` (v12.1.1). Effective print DPI is computed at single-column ACM `sigconf` width (`3.33 in`) and two-column width (`7.0 in`):

| Figure | Dimensions (px) | Metadata DPI | Effective DPI (1-Col `3.33 in`) | Effective DPI (2-Col `7.0 in`) | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `fig01_system_architecture.png` | `2629 × 1550` | `300.0` | `789 DPI` | `376 DPI` | **PASS** |
| `fig02_delegation_tree.png` | `2280 × 1319` | `300.0` | `685 DPI` | `326 DPI` | **PASS** |
| `fig03_revocation_sequence.png` | `2675 × 1458` | `300.0` | `803 DPI` | `382 DPI` | **PASS** |
| `fig04_sse_failclosed_state_machine.png` | `2443 × 1365` | `300.0` | `734 DPI` | `349 DPI` | **PASS** |
| `fig05_e4_throughput_vs_k.png` | `2252 × 1364` | `300.0` | `676 DPI` | `322 DPI` | **PASS** |
| `fig06_e4_cache_hit_ratio_vs_k.png` | `2097 × 1318` | `300.0` | `630 DPI` | `300 DPI` | **PASS** |
| `fig07_e4_stale_accepts.png` | `2220 × 1341` | `300.0` | `667 DPI` | `317 DPI` | **PASS** |
| `fig08_revocation_visibility.png` | `2542 × 1387` | `300.0` | `763 DPI` | `363 DPI` | **PASS** |
| `fig09_b1_crypto_overhead.png` | `2924 × 1602` | `300.0` | `878 DPI` | `418 DPI` | **PASS** |
| `fig10_b3_multi_gateway_deployment.png` | `2583 × 1504` | `300.0` | `776 DPI` | `369 DPI` | **PASS** |

- **Figure Text/Label Scan:** `Select-String` across `generate_figures.py` for `ashley|foxprint|C:\Users|github.com|gitlab|46496ed` returned `0` matches.

---

## 5. Content, Citations & Statistical Fidelity Checks

- **E4 Stale-Accepts:** Both per-trial means (`7.67–10.67` / `7.7–10.7` and `57.67–62.67` / `57.7–62.7`) and 9-trial cumulative totals (`79` and `547`) are explicitly stated in the Abstract, Section 9.2, Table 5, and Conclusion; `sse_local` min visibility delays updated to `13.98 ms` ($K=1$) and `18.43 ms` ($K=50$) per `01_e4_b1_ref_audit.md`.
- **B1 Mixed-Issuer Confound:** Section 10.1 and Table 6 explicitly qualify that `baseline` / `signed_set_only` used `Keycloak 26.2` while `dpop_only` / `dpop_and_signed_set` used `Synthetic RS256 JWKS`, so end-to-end RPS at `concurrency=1` is confounded by issuer differences.
- **Bibliography (`references.bib`):** All `43` verified citations (`[1]`–`[43]`) are present and cited; `draft-liu-oauth-chain-delegation-00` (expired Dec 8, 2026) is excluded from `references.bib` and noted only in a historical footnote.

---

## 6. Remaining Minor Formatting Items (Non-Blocking)

1. **`acmart` Accessibility Advisory:** `Class acmart Warning: Some images may lack descriptions` (10 figures lack `\Description{...}` alt-text; recommended before camera-ready).
2. **`bibtex` Metadata Warnings (23 warnings):** Missing optional `publisher`/`address`/`pages` fields on 10 conference/workshop entries in `references.bib`.
3. **Minor Margin Overfulls:** Two small `Overfull \hbox` (`2.90 pt` and `4.74 pt`) in Section 12 (`\texttt{L14}` / `RevocationFilterCache`).
