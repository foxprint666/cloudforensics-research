# Stage 10.3 Audit Report: E4 Reconciliation, B1 Mixed-Issuer Audit, 43-Reference & SACMAT 2027 Verification

**Auditor:** `s103-e4-b1-auditor`  
**Date:** December 17, 2026  
**Baseline Commit:** `46496ed`  
**Authoritative Raw E4 Dataset:** [`research-project/10_1_remediation/07_raw_results/b4_multi_token_raw.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b4_multi_token_raw.json)

---

## 1. E4 Raw-JSON Reconciliation (`b4_multi_token_raw.json`)

### 1.1 Configuration & Sample Structure
- **Modes (`4`):** `sse_local`, `rfc7662_introspect`, `rfc7662_cached_1000ms`, `rfc7662_cached_5000ms`
- **Cardinalities (`3`):** $K \in \{1, 50, 500\}$ (`12` cells total)
- **Throughput/Latency Workload:** `3` repetitions $\times$ `500` requests/rep = `1,500` requests/cell (`4,500`/mode, `18,000` total; `0` errors across all `18,000` requests). Degrees of freedom $df = 2$, $t_{0.975,2} = 4.3027$.
- **Revocation-Under-Load Trials:** `3` trials/cell $\times$ `3` cardinalities = **`9` trials per mode** (`36` trials total across `4` modes; `0` background sibling errors across all `36` trials).

### 1.2 Explicit Reconciliation: Cumulative (`547` / `79`) vs. Per-Trial Mean (`57.7–62.7` / `7.7–10.7`)

Each mode has `9` revocation-under-load trials (`3` reps/trials $\times$ `3` cardinalities $K \in \{1, 50, 500\}$). During each trial, `Agent C` (the revoked sub-agent) polls in a tight loop while `Agent D` executes background sibling calls (`bg_sibling_calls`).
- **`rfc7662_cached_5000ms` (`547` cumulative vs. `57.7–62.7` per-trial mean):**
  - $K=1$: `[56, 57, 60]` $\rightarrow$ cell sum = `173`, per-trial mean = **`57.67`** (`57.7`), max = `60` (`bg_sibling_calls`: `[916, 1023, 1057]`, sum = `2,996`)
  - $K=50$: `[65, 64, 59]` $\rightarrow$ cell sum = `188`, per-trial mean = **`62.67`** (`62.7`), max = `65` (`bg_sibling_calls`: `[988, 967, 958]`, sum = `2,913`)
  - $K=500$: `[60, 64, 62]` $\rightarrow$ cell sum = `186`, per-trial mean = **`62.00`** (`62.0`), max = `64` (`bg_sibling_calls`: `[728, 651, 538]`, sum = `1,917`)
  - **Cumulative across all 9 trials:** $173 + 188 + 186 = \mathbf{547}$ stale accepts (`9/9` trials stale; `7,826` total `bg_sibling_calls`).
- **`rfc7662_cached_1000ms` (`79` cumulative vs. `7.7–10.7` per-trial mean):**
  - $K=1$: `[9, 7, 8]` $\rightarrow$ cell sum = `24`, per-trial mean = **`8.00`** (`8.0`), max = `9` (`bg_sibling_calls`: `[232, 233, 223]`, sum = `688`)
  - $K=50$: `[7, 6, 10]` $\rightarrow$ cell sum = `23`, per-trial mean = **`7.67`** (`7.7`), max = `10` (`bg_sibling_calls`: `[133, 135, 146]`, sum = `414`)
  - $K=500$: `[11, 11, 10]` $\rightarrow$ cell sum = `32`, per-trial mean = **`10.67`** (`10.7`), max = `11` (`bg_sibling_calls`: `[121, 118, 120]`, sum = `359`)
  - **Cumulative across all 9 trials:** $24 + 23 + 32 = \mathbf{79}$ stale accepts (`9/9` trials stale; `1,461` total `bg_sibling_calls`).
- **`sse_local` and `rfc7662_introspect`:** Both recorded **`0` stale accepts across all `9` trials** (`[0, 0, 0]` per cell; `0/9` stale trials; `687` and `351` `bg_sibling_calls` respectively).

### 1.3 Complete Cell-by-Cell Metric Reconciliation

| Mode | $K$ | RPS Mean (SD) | 95% Student-$t$ CI | GW p50 (ms) | Hit Ratio (`hits/misses`) | GW RAM Mean / Max (MiB) | Vis Delay Mean `[min, max]` (ms) | Stale Sum (Mean) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | `218.73` (`1.46`) | `[215.12, 222.35]` | `0.18` (`0.1794`) | `—` (`0/0`) | `60.13 / 63.70` | `16.54` `[13.98, 20.71]` | `0` (`0.00`) |
| `sse_local` | 50 | `216.50` (`23.44`) | `[158.29, 274.72]` | `0.18` (`0.1803`) | `—` (`0/0`) | `59.37 / 59.78` | `33.38` `[18.43, 50.30]` | `0` (`0.00`) |
| `sse_local` | 500 | `191.01` (`6.32`) | `[175.31, 206.70]` | `0.20` (`0.2049`) | `—` (`0/0`) | `59.35 / 59.62` | `37.95` `[33.17, 44.28]` | `0` (`0.00`) |
| `rfc7662_introspect` | 1 | `94.11` (`7.68`) | `[75.03, 113.18]` | `74.54` | `0.00%` (`0/0`) | `46.34 / 50.34` | `57.05` `[49.69, 62.15]` | `0` (`0.00`) |
| `rfc7662_introspect` | 50 | `99.98` (`4.96`) | `[87.65, 112.31]` | `72.85` | `0.00%` (`0/0`) | `46.08 / 46.32` | `58.70` `[41.66, 73.89]` | `0` (`0.00`) |
| `rfc7662_introspect` | 500 | `101.22` (`2.18`) | `[95.80, 106.64]` | `72.95` | `0.00%` (`0/0`) | `46.25 / 46.64` | `54.93` `[44.07, 63.49]` | `0` (`0.00`) |
| `rfc7662_cached_1000ms` | 1 | `197.59` (`3.10`) | `[189.88, 205.30]` | `0.18` (`0.1797`) | `97.00%` (`1,455/45`) | `44.64 / 45.35` | `799.40` `[778.08, 836.31]` | `24` (`8.00`) |
| `rfc7662_cached_1000ms` | 50 | `151.16` (`8.14`) | `[130.94, 171.38]` | `0.22` (`0.2171`) | `74.20%` (`1,113/387`) | `45.69 / 46.20` | `784.41` `[767.61, 814.39]` | `23` (`7.67`) |
| `rfc7662_cached_1000ms` | 500 | `102.08` (`3.84`) | `[92.54, 111.61]` | `72.14` | `3.33%` (`50/1,450`) | `46.19 / 46.95` | `873.05` `[854.52, 889.90]` | `32` (`10.67`) |
| `rfc7662_cached_5000ms` | 1 | `193.96` (`11.33`) | `[165.82, 222.09]` | `0.18` (`0.1837`) | `99.33%` (`1,490/10`) | `45.32 / 46.95` | `4,837.67` `[4,785.74, 4,897.66]` | `173` (`57.67`) |
| `rfc7662_cached_5000ms` | 50 | `200.23` (`15.75`) | `[161.10, 239.35]` | `0.18` (`0.1839`) | `96.67%` (`1,450/50`) | `45.66 / 46.03` | `4,817.62` `[4,778.57, 4,837.55]` | `188` (`62.67`) |
| `rfc7662_cached_5000ms` | 500 | `132.00` (`40.64`) | `[31.04, 232.96]` | `24.12` | `36.67%` (`550/950`) | `46.23 / 46.84` | `4,806.18` `[4,767.88, 4,861.11]` | `186` (`62.00`) |

### 1.4 Minor Discrepancies Flagged in Manuscript / Inventories
1. **`01_manuscript_draft.md` L148 (`sse_local` $K=1$ min visibility delay):** Draft states `[14.21, 20.71]` ms; raw JSON `revocation_trials` values are `[20.7079, 14.9321, 13.9846]` ms, so the exact min is **`13.98` ms** (`[13.98, 20.71]` ms). Similarly `K=50` min is `18.43` ms (draft says `18.45`).
2. **`06_figure_inventory.md` L65 (Figure 6 caption):** States `3.3% (50 / 1,450)` and `36.7% (550 / 950)`—those denominators (`1,450` and `950`) are `cache_misses`, whereas hit ratio is `hits / 1,500` (`50 / 1,500 = 3.33%`, `550 / 1,500 = 36.67%`). Should be corrected to `50 / 1,500` and `550 / 1,500`.
3. **0.01 Rounding Differences (non-material):** Raw `218.73` vs. `218.74` (`sse_local` $K=1$), `216.50` vs. `216.51` (`sse_local` $K=50$), `193.96` vs. `193.95` (`rfc7662_cached_5000ms` $K=1$), `161.10` vs. `161.11` (`rfc7662_cached_5000ms` $K=50$ CI low).
4. **RAM Delta:** `sse_local` mean RAM (`59.35–60.13 MiB`) minus `rfc7662_*` (`44.64–46.34 MiB`) is **`13.10–13.79 MiB`** within matched $K$ vs. uncached `rfc7662_introspect` (matching `~13–14 MiB`).

---

## 2. B1 Mixed-Issuer Interpretation Audit

Inspected all B1 mentions across `01_manuscript_draft.md`, `02_abstract.md`, `03_claim_ledger.md`, `06_figure_inventory.md`, and `07_table_inventory.md`:

| File & Location | Current Framing | Audit Finding | Recommended Tightened Wording |
| :--- | :--- | :--- | :--- |
| `01_manuscript_draft.md` L10 & `02_abstract.md` L26 | Discloses `B1/B3 DPoP used synthetic JWKS cnf.jkt tokens (real Keycloak 26.2 DPoP issuance is not demonstrated)` | **PASS** — clear and accurate. | No change needed. |
| `01_manuscript_draft.md` L78 (Sec. V.3) | Explains `B1` DPoP modes used synthetic RS256 JWKS `cnf.jkt` because Keycloak 26.2 omitted `cnf.jkt`. | **PASS** — clear and accurate. | No change needed. |
| `01_manuscript_draft.md` L161 (Sec. XI.A) | States `REQUIRE_DPOP=true` adds `+0.336 ms` median gateway-local overhead (`0.223 -> 0.559 ms`), and end-to-end RPS is confounded by `concurrency=1` and mixed issuers. | **MINOR TIGHTENING** — `0.223 -> 0.559 ms` also crosses the Keycloak 26.2 (`baseline`) vs. synthetic JWKS (`dpop_only`) validation boundary, even though JWKS is cached in-memory. | Clarify: *"Enabling `REQUIRE_DPOP=true` adds `+0.336 ms` median gateway-local overhead (`0.223 -> 0.559 ms`, comparing Keycloak-issued `baseline` against synthetic-JWKS `dpop_only`; within synthetic-JWKS modes, `dpop_only` vs. `dpop_and_signed_set` is `0.559` vs. `0.596 ms`)."* |
| `01_manuscript_draft.md` L209 (Sec. XV) | `(+0.336 ms for DPoP in B1)` | **MINOR TIGHTENING** — add `(synthetic JWKS)` for standalone precision. | `(+0.336 ms for DPoP with synthetic JWKS in B1)` |
| `03_claim_ledger.md` L16 (`C6`) | Notes `concurrency=1` and `end-to-end RPS confounded by mixed issuers (L1, L10)`. | **PASS** — accurate. | Optionally note `baseline` (Keycloak) vs. `dpop_only` (synthetic JWKS) in Calculation/Limitation. |
| `06_figure_inventory.md` L86 (Fig. 9 caption) | States DPoP modes used synthetic JWKS `cnf.jkt` issuer, but does not explicitly state Panel B RPS is confounded by mixed issuers. | **TIGHTENING NEEDED** — a reader viewing Fig. 9 Panel B alone could attribute the RPS drop exclusively to DPoP/SET crypto. | Append to Panel B sentence: *"...; consequently, Panel B end-to-end RPS differences reflect both DPoP/SET checks and mixed-issuer (`Keycloak 26.2` vs. `Synthetic JWKS`) RTT differences at `concurrency=1`."* |
| `07_table_inventory.md` L114 (Table 7 Note) | *"only gateway-local `X-Gateway-Overhead-Ns` isolates DPoP cost (`+0.336 ms` median)."* | **TIGHTENING NEEDED** — "only ... isolates" slightly overstates isolation since `baseline` vs. `dpop_only` still crosses issuers/JWT claims. | Replace with: *"Gateway-local `X-Gateway-Overhead-Ns` (`+0.336 ms` median) removes IdP token-fetch RTT, though `baseline`/`signed_set_only` validate Keycloak 26.2 JWTs whereas `dpop_*` modes validate synthetic RS256 JWKS JWTs."* |

---

## 3. Reference Verification (`[1]`–`[43]`) & ACM SACMAT 2027 Compliance

### 3.1 Cross-Check of `[1]`–`[43]` vs. `04_reference_verification.md`
- **`[1]`–`[33]`:** All `33` numbered references in `01_manuscript_draft.md` match `04_reference_verification.md` (`[RFC6749]`–`[KEYCLOAK]`, with `[ID-LIU-EXP]` properly excluded from numbered references and placed in Footnote 1 as an expired draft).
  - *Minor URL discrepancy on `[32]` (Eclipse Biscuit):* `04_reference_verification.md` lists `https://www.eclipse.org/org/foundation/`, whereas `01_manuscript_draft.md` lists `https://www.biscuitsec.org/` (prefer `https://www.biscuitsec.org/`).
- **`[34]`–`[43]` (Missing from `04_reference_verification.md` — `10` entries):** `04_reference_verification.md` only cataloged `34` entries (`[1]`–`[33]` + `[ID-LIU-EXP]`) and omitted `[34]`–`[43]` added in `01_manuscript_draft.md`. All `10` are **VERIFIED** below:

| Ref | Title | Authors | Year | Venue / Status | Official URL / Ref | Status |
| :---: | :--- | :--- | :---: | :--- | :--- | :---: |
| `[34]` | Envoy External Authorization (`ext_authz`) and Open Policy Agent (OPA) | CNCF / Styra | 2025 | Vendor/Project Docs | https://www.openpolicyagent.org/docs/latest/envoy-introduction/ | **VERIFIED** |
| `[35]` | The use of confidence or fiducial limits illustrated in the case of the binomial | C. J. Clopper, E. S. Pearson | 1934 | *Biometrika*, vol. 26, no. 4, pp. 404–413 | OUP / Biometrika 26(4) | **VERIFIED** |
| `[36]` | Leases: An efficient fault-tolerant mechanism for distributed file cache consistency | C. G. Gray, D. R. Cheriton | 1989 | *Proc. ACM SOSP*, Dec. 1989, pp. 202–210 | ACM DL (SOSP '89) | **VERIFIED** |
| `[37]` | Design and evaluation of a conit-based continuous consistency model for replicated services | H. Yu, A. Vahdat | 2002 | *ACM Trans. Comput. Syst.*, vol. 20, no. 3, pp. 239–282 | ACM TOCS 20(3) | **VERIFIED** |
| `[38]` | A critique of ANSI SQL isolation levels | H. Berenson, P. Bernstein, J. Gray, J. Melton, E. O'Neil, P. O'Neil | 1995 | *Proc. ACM SIGMOD*, May 1995, pp. 1–10 | ACM DL (SIGMOD '95) | **VERIFIED** |
| `[39]` | Web caching and Zipf-like distributions: evidence and implications | L. Breslau, P. Cao, L. Fan, G. Phillips, S. Shenker | 1999 | *Proc. IEEE INFOCOM*, Mar. 1999, pp. 126–134 | IEEE Xplore | **VERIFIED** |
| `[40]` | HTML Living Standard — Section 9.2 Server-sent events | WHATWG | 2025 | Living Standard | https://html.spec.whatwg.org/multipage/server-sent-events.html | **VERIFIED** |
| `[41]` | Network emulation with NetEm | S. Hemminger | 2005 | *Proc. Linux Conf. Au.*, Apr. 2005 | OSDL / linux.conf.au 2005 | **VERIFIED** |
| `[42]` | CRLite: A scalable system for pushing all TLS revocations to all browsers | J. Larisch, D. Choffnes, D. Levin, B. M. Maggs, A. Mislove, C. Wilson | 2017 | *Proc. IEEE S&P*, May 2017, pp. 539–556 | IEEE S&P 2017 | **VERIFIED** |
| `[43]` | Zanzibar: Google's consistent, global authorization system | R. Pang et al. | 2019 | *Proc. USENIX ATC*, Jul. 2019, pp. 33–46 | USENIX ATC '19 | **VERIFIED** |

### 3.2 ACM SACMAT 2027 Compliance Check
Verified against official SACMAT 2027 CFP requirements:
- **Cycle 2 Submission Deadline:** **February 12, 2027, 11:59 PM AoE** (Notification: March 29, 2027; Camera-Ready: May 3, 2027).
- **Format & Anonymization:** Official ACM double-column **`sigconf`** LaTeX template; **double-blind review** (must anonymize repository/artifact links, commit hashes if tied to author identity, and local Windows/hardware identifiers if needed—note `01_manuscript_draft.md` currently uses IEEE format and references commit `46496ed`).
- **Page Limit (Main Research Track):** Maximum **10 pages** of main body, excluding up to **2 additional pages** for bibliography and well-marked appendices.
