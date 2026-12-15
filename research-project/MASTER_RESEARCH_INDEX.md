# Master Research Index

Central navigation index for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## Root Tracking Documents
- [PROJECT_CHARTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/00_project_charter/PROJECT_CHARTER.md) — Scope, 5 architectures, constraints, 12-stage methodology, and quality rules.
- [PROJECT_STATUS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/PROJECT_STATUS.md) — Current stage, Stage 8 Verdict B, and pause for user decision on Verdict B experiments vs. Stage 9 / Arch 02.
- [RESEARCH_REFERENCES.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RESEARCH_REFERENCES.md) — Primary blueprint, standards, and external literature citations.
- [TECHNICAL_DECISIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) — Architectural, feasibility, hardening, and research-gate decisions (`TD-001` through `TD-012`).
- [OPEN_QUESTIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md) — Unresolved technical, design, and legal research questions (including E1–E4).
- [RISK_REGISTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md) — Technical, security, publication, workstation, and scope risks with mitigations.
- [IMPLEMENTATION_ROADMAP.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/IMPLEMENTATION_ROADMAP.md) — 12-stage R&D plan + Stage 8 Verdict B & Arch 02 / Stage 9 decision gate.

## Stage 1–7.1 Deliverables (Verified)
- **Stage 1 (`01_industry_research/`)**: `stage1_arch01_02_ephemeral_telemetry.md`, `stage1_arch03_04_identity_governance.md`, `stage1_arch05_ai_forensics.md`
- **Stage 2 (`02_competitor_analysis/`)**: `competitor_arch01..05.md`, `unified_competitor_matrix.md`, `integration_opportunities.md`, `industry_opportunity_assessment.md`, `stage2_executive_summary.md`
- **Stage 3 (`03_research_gaps/`)**: `novelty_arch01..05.md`, `unified_novelty_matrix.md`, `prior_art_references.md`, `research_contribution_candidates.md`, `stage3_executive_summary.md`
- **Stage 4 (`04_architectures/`)**: `architecture_01..05/` (45 docs), `unified_framework_architecture.md`, `shared_data_model.md`, `integration_contracts.md`, `technology_decision_records.md`, `architecture_comparison.md`, `stage4_executive_summary.md`
- **Stage 5 (`05_feasibility/`)**: `developer_environment_inventory.md`, `architecture_01..05_feasibility.md`, `hardware_and_cost_analysis.md`, `development_time_estimates.md`, `mvp_research_demonstrations.md`, `feasibility_scoring_matrix.md`, `stage5_executive_summary.md`
- **Stage 6 (`06_environment/`)**: 12 environment/lab/spec docs + `.wslconfig` (`6GB/3GB`), `Python 3.12.13` `.venv` + `uv.lock`, `arch03.compose.yaml`, `healthcheck-test/compose.yaml`.
- **Stage 7 (`07_prototype/architecture_03/` & `architecture_03/`)**: 13 PoC deliverables + `stage7_baseline/` results (`14/14` criteria met).
- **Stage 7.1 (`07_1_hardening/` & `stage7_1_hardening/`)**: 15 hardening/review/summary docs + `6/6` green revalidation suites (`exp_fail_closed_503`, `exp_broker_auth`, `exp_gateway_bypass`, `exp_network_resilience`, `exp_race_expanded`, `exp_rfc7662_rebenchmark`).

## Stage 8 Deliverables — Research Validation (`08_research_validation/` — Verified)
- **Final Report & Executive Assessment**: [STAGE_8_FINAL_REPORT.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/STAGE_8_FINAL_REPORT.md), [00_executive_research_assessment.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/00_executive_research_assessment.md).
- **Core Validation Reports (`01`–`10`)**: [01_evidence_inventory.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/01_evidence_inventory.md), [02_experimental_analysis.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/02_experimental_analysis.md), [03_performance_comparison.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/03_performance_comparison.md), [04_security_and_threat_model.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/04_security_and_threat_model.md), [05_standards_compliance.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/05_standards_compliance.md), [06_related_work_and_prior_art.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/06_related_work_and_prior_art.md), [07_novelty_and_contribution_assessment.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/07_novelty_and_contribution_assessment.md), [08_research_paper_outline.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/08_research_paper_outline.md), [09_reproducibility_checklist.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/09_reproducibility_checklist.md), [10_limitations_and_future_work.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/10_limitations_and_future_work.md).
- **Supporting Assets**: `analysis_scripts/` (`recalculate_all.py`, `generate_figures.py`, `recalculated_summary.json`), `figures/` (`fig1_rtt_comparison.png`–`fig5_race_trial_matrix.png`), `bibliography/` (`references.bib`, `sources.md`).

## Stage Directories
| Stage | Directory | Status | Purpose |
| :--- | :--- | :--- | :--- |
| 00–07.1 | `00_`–`07_1_hardening/` | Complete | Charter through Arch 03 PoC & Stage 7.1 Hardening/Revalidation |
| 08 | `08_research_validation/` | Complete | Experimental Analysis & Research Contribution Validation (**Verdict B**); **Paused for User Decision on E1–E4 vs. Stage 9 / Arch 02** |
| 09–12 | `09_unified_framework/` – `12_final_roadmap/` | Pending | Unified framework, outreach, publication prep, final roadmap |

## Primary Source Material
- [Enterprise & MSSP Automated Digital Forensics Architectures.pdf](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/Enterprise%20&%20MSSP%20Automated%20Digital%20Forensics%20Architectures.pdf)
