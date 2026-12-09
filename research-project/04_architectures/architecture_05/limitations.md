# Limitations, Category E Exclusions & Deferred Work

**Architecture:** Architecture 05 (`AI Execution Flight Recorder`)  
**Sections Covered:** Section O (Explicit Scope Exclusions, Category E Boundaries & Deferred Work)

---

## Section O: Explicit Scope Exclusions, Category E Boundaries & Deferred Work

In strict alignment with Stage 3 ([`novelty_arch05.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch05.md), [`stage3_executive_summary.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/stage3_executive_summary.md)), the following boundaries are explicit design constraints:

1. **Category E — Closed-Weight Third-Party LLM API Bitwise Replay (`OQ-05.2`):**
   * *Constraint:* Commercial SaaS LLM APIs (e.g., OpenAI, Anthropic, Google Gemini) use dynamic multi-tenant batching, non-batch-invariant GPU reductions, and silent model/quantization updates. Even at `temperature=0` with `seed`, bitwise counterfactual replay is **structurally infeasible**.
   * *Design Impact:* Architecture 05 **excludes** closed-weight SaaS APIs from deterministic counterfactual replay. All replay claims apply strictly to self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1`) or `LLM-42` endpoints.

2. **Explicitly Deferred — Billion-Vector HNSW Provenance (`OQ-05.1`):**
   * *Constraint:* Continuous query-time HNSW neighborhood delta-manifesting and frequent collection snapshotting at billion-vector enterprise scale incur unbenchmarked write amplification and storage bloat requiring multi-node GPU/vector cluster infrastructure.
   * *Design Impact:* Deferred out of Stage 4–7 single-developer scope. The current design targets single-node `Qdrant` collections using per-query `RetrievalManifest` escrowing and on-demand `Snapshots API` freezing.

3. **The Semantic Attribution Gap (Cryptography $\ne$ Causality):**
   * *Constraint:* A SHA-256 hash linking `source_uri` $\rightarrow$ `RetrievalManifest` $\rightarrow$ `execute_tool` proves **cryptographic inclusion and integrity**, not **causal necessity** inside Transformer attention layers.
   * *Design Impact:* Causality must be established post-incident via `CAR` / `RAGOrigin` counterfactual ablation ($do(D_i \notin C)$), which incurs $O(k)$ to $O(N \cdot k)$ replay inference cost.

4. **Authorized Insider In-Place Document Replacement (`RSK-06`):**
   * *Constraint:* As documented in `RAGShield` (`arXiv:2604.00387`), ingestion-time cryptographic signing cannot prevent an authorized insider with valid credentials from replacing a corpus document in-place with a poisoned version.
   * *Design Impact:* Mitigated partially by append-only `RetrievalManifest` escrowing and `RAGOrigin` impact scoring, but not eliminated without external cross-source NLI verification.

5. **Legacy Pickle Archive-Mismatch Evasions (`nullifAI`):**
   * *Constraint:* Static blocklist scanners (`Fickling`, `ModelScan`) can be challenged by malformed archive wrappers (e.g., 7z-compressed pickles).
   * *Design Impact:* Legacy `.pt`/`.pkl` files are quarantined and never loaded in production inference; only `safetensors` + `OpenSSF Model Signing` are permitted on the serving path.

6. **Legal Admissibility & GDPR Erasure (`TD-003`, `OQ-04.1`):**
   * Architecture 05 provides tamper-evidence, not automatic FRE 901/902 admissibility or GDPR Article 17 crypto-shredding resolution (scoped under Architecture 04).
