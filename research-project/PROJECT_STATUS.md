# Project Status

**Last Updated**: 2026-12-12
**Current Phase**: **Stage 8 (Experimental Analysis & Research Contribution Validation) Complete (`Verdict B. READY WITH ADDITIONAL EXPERIMENTS`)** — **Paused for User Decision on Verdict B Experiments (`E1`–`E4`) vs. Stage 9 / Arch 02**.

## Stage Progress
| Stage | Name | Status | Notes |
| :--- | :--- | :--- | :--- |
| 00–07.1 | Charter through Arch 03 Hardening & Revalidation | Complete | All Stage 0–7.1 deliverables verified (`6/6` Stage 7.1 suites green). |
| 08 | Research Validation (`08_research_validation/`) | Complete | 11 core docs, `analysis_scripts/`, `figures/` (5 PNGs), `bibliography/` (23 sources), and 3 independent reviews (`#224`, `#225`, `#226`) complete (`TD-012`). |
| 08b / 09 | Verdict B Experiments (`E1`–`E4`) vs. Stage 9 / Arch 02 | **Paused (Awaiting User Decision)** | User to decide whether to run Verdict B experiments (`E1`–`E4` for conference submission) or proceed to Arch 02 MVRD / Stage 9. |
| 10–12 | Outreach, Papers, Final Roadmap | Not Started | Pending user decision / Stage 9. |

## Stage 8 Key Outcomes (`TD-012` / `STAGE_8_FINAL_REPORT.md`)
- **Mathematical & Reproducibility Audit**: `recalculate_all.py` verified `0` CSV mismatches and `0.0000` recalculation diff across `32,000` requests/mode (`Exp C`), retiring Stage 7's `352.12x` gateway-only headline in favor of **`1.48x–2.93x` throughput** (median `2.155x`), **`1.41x–5.51x` p50 RTT** (median `2.61x`), **`0.85x–2.86x` p99 RTT** (median `1.40x`), and **`9.09x–821.30x` gateway-local p99** speedup.
- **Novelty Rating**: **`Moderate`** in **Architecture**, **Integration**, and **Evaluation** (`C1` subtree serialization, `C2` fail-closed `503` SSE gateway, `C3` multi-layer RFC 7662 characterization); **`Low` / `Not established`** for fundamental algorithms or production readiness (`C4`).
- **Section 14 Final Decision Gate — Verdict `B. READY WITH ADDITIONAL EXPERIMENTS`**:
  - **P0 (`E1`)**: Runtime RFC 9449 DPoP + JWS-signed SETs (`RFC 8417`) overhead vs. RFC 7662.
  - **P1 (`E2`, `E3`)**: Kernel `tc netem` WAN fault testing (`E2`) and `N >= 2` multi-gateway consistency skew (`E3`).
  - **P2 (`E4` + Review Additions)**: `MAX_STALENESS_MS` sensitivity sweep + full raw latency vectors (`E4`), cached RFC 7662 / bounded-TTL baseline, and deep/wide single-root `FOR UPDATE` contention check.
