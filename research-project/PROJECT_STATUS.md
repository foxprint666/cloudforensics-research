# Project Status

**Last Updated**: 2026-12-17
**Current Phase**: **Stage 10.1 (Remediation & Live Revalidation on `stage-10-1-remediation`) Complete — `READY FOR PAPER DRAFTING`**.

## Stage Progress
| Stage | Name | Status | Notes |
| :--- | :--- | :--- | :--- |
| 00–09 | Charter through Stage 9 Targeted Validation | Complete | Preserved at immutable commits `ca84363` (Stage 7), `e7814ef` (Stage 7.1), `a0dc1f2` (Stage 8), `97a40ef` (Stage 9). |
| 10.1 | Remediation & Live Revalidation (`10_1_remediation/`) | **Complete** | `A1`–`A6` fixes, `82/82` offline `pytest`, `B1`–`B4` live-Docker experiments, `08_SHA256SUMS.txt` (`9/9`), `09_independent_review.md`, `10_updated_claim_evidence_matrix.md`, `11_remaining_limitations.md`, and `STAGE_10_1_FINAL_REPORT.md` complete (`TD-014`). |
| 11–12 | Paper Drafting, Outreach, Arch 02, Roadmap | **Next** | **READY FOR PAPER DRAFTING** (`08_research_paper_outline.md` / `11_academic_research/`) grounded in `10_updated_claim_evidence_matrix.md` and `11_remaining_limitations.md`. |

## Stage 10.1 Verified Outcomes (`TD-014` / `STAGE_10_1_FINAL_REPORT.md`)
- **Category A (`A1`–`A6`, all `PASS`)**: Authenticated `/api/v1/events/{stream,snapshot}` + JWS-signed snapshots (`A1`), monotonic `_last_event_id` & `head_seq` (`A2`), expired parent `409` rejection (`A3`), `perf_counter_ns()` timer fix (`A4`), UTF-8 no-BOM `SHA256SUMS.txt` manifests (`10/10`, `16/16`, `11/11`, `9/9`) & phantom `61d69c5` removal (`A5`), and tightened claim scoping (`A6`).
- **Offline Regression Gate**: **`82 / 82` passed** across all 4 services (with `test_b3_redis_dpop.py`).
- **Category B (`B1`–`B4`)**:
  - **B1 (`PASS WITH LIMITATIONS`)**: `4,000` live-stack requests (`0` errors) + `200` revocations (`dpop_and_signed_set` GW p50 `0.5873 ms`, p99 `1.5891 ms`, `159.78 RPS`; gateway-integrated JWKS `cnf.jkt`).
  - **B2 (`PASS`)**: `800` link-isolated `tc netem` propagation trials + `10` pause/unpause (`0` unauth accepts, `0` false `503`s, `ss -ti` port-`8001` retransmits logged).
  - **B3 (`PASS WITH LIMITATIONS`)**: `8/8` scenarios via `nginx-lb` + `2` gateways + `redis:7.0-alpine` (`20/20` LB split, cross-replica replay `401`, GW2 restart `44/44`, Redis outage `10/10` `503`, `0.0 ms` cross-GW skew).
  - **B4 (`PASS`)**: `18,000` requests (`K in {1, 50, 500}`, `0` errors) + `36` revocations (`sse_local` `218.73 / 216.50 / 191.01 RPS`, `0` stale accepts vs. `rfc7662_cached` hit-ratio collapse `97% -> 3.33%` / `99.33% -> 36.67%`).
