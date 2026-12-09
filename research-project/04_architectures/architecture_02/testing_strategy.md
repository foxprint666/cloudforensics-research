# Testing Strategy, Proving Experiments & Falsification Criteria

## Section P: Proving Experiments & Quantitative Falsification Criteria

Per Stage 3 ([`novelty_arch02.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch02.md#L88-L93), [`research_contribution_candidates.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/research_contribution_candidates.md#L53-L58)), Architecture 02's Category C/D claims are evaluated through a **Controlled 30-Day Multi-Cloud Breach Replay Benchmark** with explicit falsification thresholds:

### P.1 Experiment 1 — Forensic-Safe Entropy Pruning Pareto Frontier (`OQ-02.3`)
* **Dataset:** Synthetic 30-day multi-cloud/SaaS corpus (Okta System Log, AWS CloudTrail Management + S3 Data Events, Entra ID Sign-in/Audit, Google Workspace, Salesforce `EventLogFile`) injected with **10 multi-hop identity-chaining attack scenarios** (including low-entropy "living off the land" `S3:GetObject` and Graph API mimicry).
* **Metrics Measured:**
  1. Hot-tier byte reduction ratio $R_{\text{bytes}}$ vs. unpruned OCSF JSON/Parquet baseline.
  2. Relative hot-tier information loss $\Delta I_{\text{rel}}(S)$ and **Causal-Pivot False-Drop Rate** (percentage of attack-path edges missing from `ocsf_hot_events`).
  3. **Cold Rehydration Integrity Rate:** Percentage of hot events successfully rehydrated to byte-exact `raw_data` with `SHA256(raw_data) == raw_sha256`.
* **Pass / Falsification Criteria:**
  * **Pass:** $R_{\text{bytes}} \ge 70\%$ (targeting ~75%) on mixed control/data-plane workloads, **0.0% Causal-Pivot False-Drop Rate** (strictly improving on `RADAR`'s 14.4% rare-trace drop rate), and **100% Cold Rehydration Integrity**.
  * **Falsification:** If achieving $\ge 70\%$ hot reduction forces $>0\%$ attack-pivot drops, or if enforcing the Causal-Pivot Allowlist yields $<30\%$ hot reduction on realistic enterprise blends.

### P.2 Experiment 2 — Hybrid Causality Stitcher Precision/Recall & Timesketch Compactness (`OQ-02.2`)
* **Protocol:** Progressively strip deterministic anchors (`sts:SourceIdentity`, SAML `SessionIndex`, OIDC `sid`) across four ablation tiers (`100%`, `50%`, `25%`, `0%` anchor availability) and inject shared corporate NAT/VPN egress noise.
* **Metrics Measured:**
  1. Attack-subgraph **Precision** and **Recall** across `deterministic` vs. `probabilistic` edges.
  2. **Timesketch Sketch Compactness:** Total timelines exported per incident Sketch and query responsiveness in OpenSearch.
* **Pass / Falsification Criteria:**
  * **Pass:** Precision $\ge 0.95$ / Recall $\ge 0.98$ at 100% anchors; graceful degradation with explicit confidence bounds (`<= 0.85`) and `nat_ambiguity_flag` at 0% anchors; **$\le 25$ timelines/Sketch** (strictly $< 150$).
  * **Falsification:** If probabilistic fallback under shared NAT/VPN causes unmitigated dependency explosion (Precision $< 0.40$ or $> 150$ timelines/Sketch).

### P.3 Experiment 3 — Weaver/Rego `unmapped` Schema Drift Gate (`OQ-02.1`)
* **Protocol:** Replay SaaS schema mutations (e.g., new Salesforce nested security attributes, renamed Okta actor fields) against `policies/ocsf_drift.rego`.
* **Pass / Falsification Criteria:** **100% detection** of injected `unmapped_key_ratio > 0.15` spikes and missing `F_core` fields in CI/CD within $<5\text{ s}$ per 10,000-event batch.

---

## Section Q: Single-Developer Testbed & Verification Plan

### Q.1 Local Docker Compose Testbed (`8 vCPU, 32 GB RAM`)
A single developer can stand up and verify the full Architecture 02 stack locally using 5 containers:
1. `tenzir-node`: Executes TQL `ocsf_cast`, entropy pruner, and `to_iceberg` writers.
2. `iceberg-rest`: `tabulario/iceberg-rest` backed by SQLite/Postgres on local volume.
3. `minio`: S3-compatible object store holding `ocsf_hot_events` and `ocsf_cold_raw` Parquet/Zstd partitions.
4. `stitcher-api`: Python 3.12 service (`pyiceberg`, `duckdb`, `networkx`, `opa` CLI, `timesketch-api-client`).
5. `timesketch`: Single-node Timesketch + OpenSearch (`OPENSEARCH_JAVA_OPTS="-Xms2g -Xmx2g"`).

### Q.2 Automated CI/CD & Integration Verification Checklist
- [ ] **Unit Tests:** Entropy scorer ($H_{\text{norm}}(f)$, $\Delta I_{\text{rel}}$), `F_core` allowlist invariance, and SHA-256 canonicalizer.
- [ ] **Schema Gate Tests:** `opa eval -d policies/ocsf_drift.rego` passes on baseline fixtures and returns exit code `2` on synthetic `unmapped` drift fixtures.
- [ ] **End-to-End Integration Test:** Replay 100k synthetic multi-cloud events -> verify Iceberg row counts (`hot == cold == 100k`) -> run `POST /v1/stitch/subgraph` -> verify Timesketch Sketch created with `< 150` timelines -> run `POST /v1/rehydrate` and assert `hash_verified == true` for 100% of sampled nodes.
