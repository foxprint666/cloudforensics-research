# Master Research Index

Central navigation index for the **Next-Generation Cloud Forensics Architectures** R&D initiative.

## Root Tracking Documents
- [PROJECT_CHARTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/00_project_charter/PROJECT_CHARTER.md) — Scope, 5 architectures, constraints, 12-stage methodology, and quality rules.
- [PROJECT_STATUS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/PROJECT_STATUS.md) — Current stage, Stage 7.1 revalidation results, and pause for user review before Arch 02 / Stage 8.
- [RESEARCH_REFERENCES.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RESEARCH_REFERENCES.md) — Primary blueprint, standards, and external literature citations.
- [TECHNICAL_DECISIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/TECHNICAL_DECISIONS.md) — Architectural, feasibility, PoC, and hardening decisions log (`TD-001` through `TD-011`).
- [OPEN_QUESTIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md) — Unresolved technical, design, and legal research questions.
- [RISK_REGISTER.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/RISK_REGISTER.md) — Technical, security, workstation, and scope risks with mitigations.
- [IMPLEMENTATION_ROADMAP.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/IMPLEMENTATION_ROADMAP.md) — 12-stage R&D plan + Stage 7.1 completion & Arch 02 / Stage 8 gate.

## Stage 1–7 Deliverables (Verified)
- **Stage 1 (`01_industry_research/`)**: `stage1_arch01_02_ephemeral_telemetry.md`, `stage1_arch03_04_identity_governance.md`, `stage1_arch05_ai_forensics.md`
- **Stage 2 (`02_competitor_analysis/`)**: `competitor_arch01..05.md`, `unified_competitor_matrix.md`, `integration_opportunities.md`, `industry_opportunity_assessment.md`, `stage2_executive_summary.md`
- **Stage 3 (`03_research_gaps/`)**: `novelty_arch01..05.md`, `unified_novelty_matrix.md`, `prior_art_references.md`, `research_contribution_candidates.md`, `stage3_executive_summary.md`
- **Stage 4 (`04_architectures/`)**: `architecture_01..05/` (45 docs), `unified_framework_architecture.md`, `shared_data_model.md`, `integration_contracts.md`, `technology_decision_records.md`, `architecture_comparison.md`, `stage4_executive_summary.md`
- **Stage 5 (`05_feasibility/`)**: `developer_environment_inventory.md`, `architecture_01..05_feasibility.md`, `hardware_and_cost_analysis.md`, `development_time_estimates.md`, `mvp_research_demonstrations.md`, `feasibility_scoring_matrix.md`, `stage5_executive_summary.md`
- **Stage 6 (`06_environment/`)**: 12 environment/lab/spec docs + `.wslconfig` (`6GB/3GB`), `Python 3.12.13` `.venv` + `uv.lock`, `arch03.compose.yaml`, `healthcheck-test/compose.yaml`.
- **Stage 7 (`07_prototype/architecture_03/` & `architecture_03/`)**: 13 PoC deliverables + `stage7_baseline/` results (`14/14` criteria met).

## Stage 7.1 Deliverables — Hardening & Revalidation (`07_1_hardening/` & `stage7_1_hardening/` — Verified)
- **Summary & Overviews**: [stage7_1_executive_summary.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/stage7_1_executive_summary.md), [hardening_overview.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/hardening_overview.md), [statistical_methodology_review.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/statistical_methodology_review.md), [limitations_and_future_work.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/limitations_and_future_work.md).
- **Revalidated Results**: [fail_closed_validation.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/fail_closed_validation.md), [network_resilience_results.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/network_resilience_results.md), [race_condition_revalidation.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/race_condition_revalidation.md), [rfc7662_vs_sse_rebenchmark.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/rfc7662_vs_sse_rebenchmark.md).
- **Security & Protocol Assessments**: [broker_api_security.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/broker_api_security.md), [gateway_bypass_assessment.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/gateway_bypass_assessment.md), [dpop_security_assessment.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md), [caep_ssf_protocol_compliance_matrix.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/caep_ssf_protocol_compliance_matrix.md).
- **Independent Reviews**: [independent_research_review.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/independent_research_review.md), [independent_security_review.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/independent_security_review.md), [independent_engineering_review.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/independent_engineering_review.md).
- **Artifacts (`architecture_03/experiments/results/stage7_1_hardening/`)**: `exp_fail_closed_503.*`, `exp_broker_auth.*`, `exp_gateway_bypass.*`, `exp_network_resilience.*`, `exp_race_expanded.*`, `exp_rebenchmark_sse_local.*`, `exp_rebenchmark_rfc7662_introspect.*`, `exp_rfc7662_rebenchmark_comparison.*`.

## Stage Directories
| Stage | Directory | Status | Purpose |
| :--- | :--- | :--- | :--- |
| 00–07 | `00_`–`07_prototype/` | Complete | Charter, research, competitors, novelty, redesigns, feasibility, lab, Arch 03 PoC |
| 07.1 | `07_1_hardening/` | Complete | Hardening, adversarial security audit & revalidation (`6/6` suites green); **Paused for User Review before Arch 02 / Stage 8** |
| 08–12 | `08_experiments/` – `12_final_roadmap/` | Pending | Arch 02 MVRD / Stage 8 (after user sign-off), unified framework, outreach, papers, roadmap |

## Primary Source Material
- [Enterprise & MSSP Automated Digital Forensics Architectures.pdf](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/Enterprise%20&%20MSSP%20Automated%20Digital%20Forensics%20Architectures.pdf)
