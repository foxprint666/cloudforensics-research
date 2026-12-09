# Master Research Index

Central navigation index for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## Root Tracking Documents
- [PROJECT_CHARTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/00_project_charter/PROJECT_CHARTER.md) — Scope, 5 architectures, constraints, 12-stage methodology, and quality rules.
- [PROJECT_STATUS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/PROJECT_STATUS.md) — Current stage, Stage 7 Arch 03 PoC results, and pause for user review before Arch 02.
- [RESEARCH_REFERENCES.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RESEARCH_REFERENCES.md) — Primary blueprint, standards, and external literature citations.
- [TECHNICAL_DECISIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) — Architectural, feasibility, and PoC decisions log (`TD-001` through `TD-010`).
- [OPEN_QUESTIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md) — Unresolved technical, design, and legal research questions.
- [RISK_REGISTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md) — Technical, security, workstation, and scope risks with mitigations.
- [IMPLEMENTATION_ROADMAP.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/IMPLEMENTATION_ROADMAP.md) — 12-stage R&D plan + Stage 7 Arch 03 PoC completion & Arch 02 next gate.

## Stage 1–6 Deliverables (Verified)
- **Stage 1 (`01_industry_research/`)**: `stage1_arch01_02_ephemeral_telemetry.md`, `stage1_arch03_04_identity_governance.md`, `stage1_arch05_ai_forensics.md`
- **Stage 2 (`02_competitor_analysis/`)**: `competitor_arch01..05.md`, `unified_competitor_matrix.md`, `integration_opportunities.md`, `industry_opportunity_assessment.md`, `stage2_executive_summary.md`
- **Stage 3 (`03_research_gaps/`)**: `novelty_arch01..05.md`, `unified_novelty_matrix.md`, `prior_art_references.md`, `research_contribution_candidates.md`, `stage3_executive_summary.md`
- **Stage 4 (`04_architectures/`)**: `architecture_01..05/` (45 docs), `unified_framework_architecture.md`, `shared_data_model.md`, `integration_contracts.md`, `technology_decision_records.md`, `architecture_comparison.md`, `stage4_executive_summary.md`
- **Stage 5 (`05_feasibility/`)**: `developer_environment_inventory.md`, `architecture_01..05_feasibility.md`, `hardware_and_cost_analysis.md`, `development_time_estimates.md`, `mvp_research_demonstrations.md`, `feasibility_scoring_matrix.md`, `stage5_executive_summary.md`
- **Stage 6 (`06_environment/`)**: 12 environment/lab/spec docs + `.wslconfig` (`6GB/3GB`), `Python 3.12.13` `.venv` + `uv.lock`, `arch03.compose.yaml`, `healthcheck-test/compose.yaml`.

## Stage 7 Deliverables — Architecture 03 PoC (`07_prototype/architecture_03/` & `architecture_03/` — Verified)
- **Documentation (`07_prototype/architecture_03/`, 13 docs)**: [stage7_executive_summary.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/stage7_executive_summary.md), [prototype_status.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/prototype_status.md), [system_architecture.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/system_architecture.md), [implementation_overview.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/implementation_overview.md), [database_schema.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/database_schema.md), [delegation_model.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/delegation_model.md), [revocation_protocol.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/revocation_protocol.md), [gateway_enforcement.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/gateway_enforcement.md), [api_contracts.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/api_contracts.md), [security_analysis.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/security_analysis.md), [benchmark_methodology.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/benchmark_methodology.md), [test_strategy.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/test_strategy.md), [limitations.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/limitations.md).
- **Code & Results (`architecture_03/`)**: `shared/`, `identity-provider/`, `revocation-broker/`, `gateway/`, `mock-resource/`, `agent-simulator/`, `experiments/results/` (`benchmark_propagation.json`, `benchmark_race_100.json`, `benchmark_rfc7662_vs_sse.json`, `e2e_milestone5.json`, `test_failure_security.json`).

## Stage Directories
| Stage | Directory | Status | Purpose |
| :--- | :--- | :--- | :--- |
| 00–06 | `00_`–`06_` | Complete | Charter, research, competitors, novelty, redesigns, feasibility, local lab |
| 07 | `07_prototype/architecture_03/` | Complete | Arch 03 PoC (`14/14` criteria met, 0 CRITICAL review findings); **Paused for User Review before Arch 02** |
| 08–12 | `08_experiments/` – `12_final_roadmap/` | Pending | Arch 02 MVRD (after user sign-off), cross-arch experiments, framework, outreach, papers, roadmap |

## Primary Source Material
- [Enterprise & MSSP Automated Digital Forensics Architectures.pdf](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/Enterprise%20&%20MSSP%20Automated%20Digital%20Forensics%20Architectures.pdf)
