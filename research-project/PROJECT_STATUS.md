# Project Status

**Last Updated**: 2026-12-15
**Current Phase**: **Stage 9 (Targeted Experimental Validation — E1–E4) Complete (`Verdict B. READY FOR PAPER DRAFTING WITH EXPLICIT LIMITATIONS`)**.

## Stage Progress
| Stage | Name | Status | Notes |
| :--- | :--- | :--- | :--- |
| 00–08 | Charter through Stage 8 Research Validation | Complete | All Stage 0–8 deliverables verified. |
| 09 | Targeted Experimental Validation (`09_targeted_experimental_validation/`) | **Complete** | E1 (`PASS WITH LIMITATIONS`), E2 (`PASS`), E3 (`PASS`), E4 (`PASS`), 4 PNG figures, 11 SHA-256 raw datasets, and 3 independent reviews complete (`STAGE_9_FINAL_REPORT.md`, `TD-013`). |
| 10–12 | Paper Drafting, Outreach, Arch 02, Final Roadmap | **Next (Verdict B)** | Ready for academic paper drafting (`08_research_paper_outline.md` / `11_academic_research/`) with explicit Stage 9 limitations disclosed, or user-directed Arch 02 MVRD. |

## Stage 9 E1–E4 Verified Outcomes (`TD-013` / `STAGE_9_FINAL_REPORT.md`)
- **E1 (RFC 9449 DPoP & JWS-Signed RFC 8417 SETs — `PASS WITH LIMITATIONS`)**: `21/21` security/combined pytest tests passing (`1.31 s`); valid `perf_counter_ns()` deltas (`N=30` in-process ASGI): `+0.5783 ms` DPoP client RTT p50, `+0.2315 ms` SET sign+verify p50 (`gateway_overhead_ms` omitted due to Windows `time.monotonic_ns()` ~15.6 ms tick quantization).
- **E2 (Kernel `tc netem` WAN — `PASS`)**: `10` scenarios (`2,600` tool calls, `50` propagation trials, `10` pause/unpause checks) with real `Tcp:RetransSegs` (`21`/`133` at `1%`/`5%` loss), `0` errors, `0` unauthorized accepts, `0` false `503`s (`0.000000 ms` raw-vector recalculation diff).
- **E3 (Multi-Gateway Skew & `FOR UPDATE` Scaling — `PASS`)**: `N=2` replicas achieved `0.5498 ms` p50 skew (`2.5957 ms` max, `0/25` inversions); `tc u32` isolation of GW2 produced clean asymmetric `503` fail-closed; Part C scaled to `126`-node trees (`31.70 ms`), `0` leaks, and `1.73x` same-root serialization overhead.
- **E4 (`MAX_STALENESS_MS` Sweep & Cached RFC 7662 — `PASS`)**: `500–5000 ms` at `0.2 s` heartbeat yielded `0.0%` false `503`s (`500 ms / 2.0 s` mismatch yielded `86.0%`); across `8,000` requests (`0.0` errors), `sse_local` (`51.10 RPS`, `37.68 ms` visibility, `0` stale accepts) beat uncached `rfc7662_introspect` (`31.74 RPS`, `1.61x`) and matched `rfc7662_cached` (`46.56–47.11 RPS`) while eliminating `16`/`141` stale accepts.
