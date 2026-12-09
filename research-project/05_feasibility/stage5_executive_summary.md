# Section 8: Stage 5 Executive Summary & Final Prioritization

> **Decision Basis:** Strictly grounded in [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md) (`15.71 GiB` RAM / `3.07 GiB` free at inspection, `8 GB` RTX 5050 Laptop GPU, Windows 11 + WSL2 Docker Desktop stopped, PowerShell `Restricted`, Python `3.14.3` -> `3.12` via `uv 0.10.11`, `$0` local budget) and the empirical audits in Sections 4–7.

---

## 8.1 Cross-Cutting Workstation Prerequisites (Required Before Any Build)

Regardless of which architecture is selected first, the single developer must execute four one-time environment preparations:
1. **Start Docker Desktop & Cap WSL2 RAM:** Configure `%USERPROFILE%\.wslconfig` (`memory=5GB`–`10GB`, `swap=2GB`–`4GB` depending on architecture) and close heavy host browser/IDE tabs during container runs to reclaim RAM from the `3.07 GiB` free baseline.
2. **Pin Python `3.12` via `uv` (`TDR-10`):** Run `uv python install 3.12` and `uv venv --python 3.12` (or standardize containers on `python:3.12-slim`) to avoid Windows `cp314` C-extension wheel failures (`timesketch-api-client`, `spacy`/`thinc`/`blis`, `torch`/`vllm`, `volatility3`).
3. **Avoid PowerShell `.ps1` Shims:** Run scripts via `cmd.exe`, `.exe`, or WSL2/Docker Linux shells because Windows PowerShell `ExecutionPolicy` is `Restricted`.
4. **Containerize Missing Host CLIs:** Run `opa`, `maven`/`jdk`, and `go`-based tools inside Docker rather than installing and maintaining parallel host toolchains.

---

## 8.2 Final Prioritization Table

| Architecture | Weighted Score | Rank | Classification | Recommended Role | Realistic Effort (MVRD / Full) | Local `$0` Viability |
| :--- | :---: | :---: | :--- | :--- | :---: | :--- |
| **Arch 03: Federated Token-Lineage & Cascading Revocation** | **8.75 / 10** | **1st** | **`BUILD NOW`** | **Primary Prototype** | **12–15 d** / 22.0 d | **100% Local (`$0`)** — single tuned Compose stack (`~3.5–4.5 GiB` RAM), zero GPU, zero kernel rebuilds |
| **Arch 02: Edge-Pruned OCSF Lakehouse & Causality Stitcher** | **8.40 / 10** | **2nd** | **`BUILD AFTER CORE PROTOTYPE`** | **Secondary Prototype** | **14–17 d** / 23.0 d | **100% Local (`$0`)** — staged 2-profile Compose (`3.75 GB` / `4.85 GB`), zero GPU |
| **Arch 04: Sovereign Evidence Custody & Dual-Track Sidecar** | **7.75 / 10** | **3rd** | **`DEFER`** | **Optional Future Prototype** | **15–18 d** / 20.0 d | **100% Local (`$0`)** — requires staged 2-profile Compose (`immudb` + `DFIR-IRIS`), `en_core_web_sm` |
| **Arch 05: AI Execution Flight Recorder** | **7.55 / 10** | **4th** | **`DEFER`** | *Deferred (AI/GPU Track)* | **16–19 d** / 24.0 d | **Downsized Local (`$0`)** on 8 GB RTX 5050 (`Ollama`/`llama.cpp` 3B–8B `Q4_K_M`); cloud `vLLM` check `~$7–$20` |
| **Arch 01: Ephemeral Cloud & Container Triage** | **6.50 / 10** | **5th** | **`RESEARCH ONLY`** *(for `16–32 GB` `OQ-01.1`)* / **`DEFER`** *(local `1–4 GB`)* | *Deferred / Cloud-Gated* | **17.5 d** *(local)* / 20.0 d *(+cloud)* | **Partial Only** — `1–4 GB` local after WSL2 kernel/`criu` setup; `16–32 GB` `OQ-01.1` **infeasible** locally (`~$13–$18` EKS) |

---

## 8.3 Portfolio Recommendation (1 Primary, 1 Secondary, 1 Optional Future)

1. **Primary Prototype (`BUILD NOW`): Architecture 03 — *Federated Token-Lineage & Cascading Delegation Revocation***
   * **Why First:** Achieves the highest weighted score (**`8.75 / 10`**) and fits the `15.71 GiB` workstation with the **lowest resource footprint (`~3.5–4.5 GiB` RAM)** and **zero GPU or WSL2 kernel dependencies**. Its MVRD (deferring the DuckDB CloudTrail/`JA4` correlator) delivers a complete, falsifiable, three-plane research proof in **`12–15 working days`**.
   * **Core Risk to Manage Early:** Prototype and lock down the Keycloak 26.2+ DPoP (`cnf.jkt`) + RFC 8693 `azp` token-exchange choreography in Phase 1 before building the Broker.

2. **Secondary Prototype (`BUILD AFTER CORE PROTOTYPE`): Architecture 02 — *Edge-Pruned OCSF Lakehouse & Causality Stitcher***
   * **Why Second:** Scores **`8.40 / 10`** and executes all three proving experiments (`OQ-02.1`, `OQ-02.2`, `OQ-02.3`) at **`$0` cloud cost** using a clean 2-profile Docker Compose split (`ingest-stitch` vs. `workbench`). It complements Arch 03 by addressing high-volume cloud/SaaS telemetry reduction ($\ge 70\%$ hot-byte savings, `0.0%` causal-pivot loss) and cross-cloud causality stitching.

3. **Optional Future Prototype (`DEFER`): Architecture 04 — *Sovereign Evidence Custody & Dual-Track Decision-Support Sidecar***
   * **Why Optional Future:** Scores **`7.75 / 10`** and runs at `$0` locally when `immudb` replaces `Rekor v2`, local Tink replaces `SoftHSM2`, and `DFIR-IRIS` (6 containers) is isolated in a second Compose profile. Defer it until Arch 03 and Arch 02 are complete due to its 8-phase breadth and unresolved legal/DPA boundaries (`OQ-04.1`, Category E).
   * *(Note on Arch 05 & Arch 01: Arch 05 is deferred behind Arch 04 for single-developer execution due to `sm_120` 8 GB VRAM ceilings and custom `CAR`/`RAGOrigin` replay glue; Arch 01's `16–32 GB` `OQ-01.1` benchmark is classified **`RESEARCH ONLY`** locally because `15.71 GiB` RAM physically blocks it.)*

---

## 8.4 Defensible Answer to the Core Stage 5 Question

> *"What should one developer actually build first, on the hardware and budget available, to produce the strongest credible research demonstration?"*

**Build Architecture 03 (the MVRD subset: `Keycloak 26.2+` with multi-stage Maven Event SPI + `PostgreSQL 16` + Python `3.12-slim` `FastAPI` Revocation Broker + Inline SSE-Synced MCP Gateway + `20 RPS` Multi-Agent Simulator) first.**

On a **`15.71 GiB` RAM** Windows 11 laptop with a **`$0` cloud budget**, Architecture 03 is the only candidate that:
1. **Runs its entire core proving experiment (`OQ-03.3`) in a single ~3.5–4.5 GiB Compose stack** without needing a 24 GB cloud GPU (`Arch 05`), an AWS EKS cluster (`Arch 01`), a custom WSL2 kernel rebuild (`Arch 01`), or multi-profile RAM juggling for 6-container `DFIR-IRIS` (`Arch 04`) or `Timesketch + OpenSearch` (`Arch 02`).
2. **Produces an unambiguous, falsifiable, three-plane empirical result in `12–15 working days`:** demonstrating sub-second (`<1,000 ms` even with injected `50–250 ms` SSE jitter) stateless JWT branch revocation, `0` post-sync tool calls reaching `Mock MCP`, `0.0%` sibling `Agent D` disruption, `0%` mint-vs-revoke race leakage across `100` concurrent trials, and `<2 ms` gateway p99 overhead ($\ge 5\times$ faster than RFC 7662 introspection).
3. **Targets the highest-urgency industry gap (MCP / multi-agent OAuth 2.1 delegation revocation)** with zero hidden cloud bills and zero Category E legal-admissibility overclaiming.
