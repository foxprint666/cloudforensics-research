# Stage 2 Existing Solution & Competitor Analysis: Architecture 05 — Generative AI, RAG & Autonomous Agents

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Architecture Scope:** Architecture 05 (`AI Execution Flight-Recorder & Weight/RAG Provenance Engine`)  
**Research Stage:** Stage 2 — Competitor & Existing-Solution Analysis  
**Last Updated:** 2026-12-07  

---

## 1. Executive Summary & Scope

Architecture 05 addresses five operational forensic blind spots identified in [Stage 1 Industry Problem Discovery](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/01_industry_research/stage1_arch05_ai_forensics.md): (1) unauthorized agent tool execution and indirect prompt injection masked by valid service-account credentials, (2) non-batch-invariant LLM inference non-determinism breaking replay, (3) mutable RAG vector indices and vector-to-source attribution loss, (4) model deserialization RCE and supply-chain attestation gaps, and (5) opt-in OpenTelemetry (OTel) payload omissions severing end-to-end causal Directed Acyclic Graphs (DAGs).

This analysis evaluates **16 commercial, open-source, standards-based, and academic solutions** across four domains:
1. **AI Agent Observability & Telemetry Standards:** LangSmith, Langfuse, Arize Phoenix, Weights & Biases Weave, and OpenTelemetry GenAI Semantic Conventions.
2. **AI Runtime Security & Posture Management (AI-SPM):** Lakera Guard, Palo Alto Networks Prisma AIRS, Microsoft Defender for Cloud (Defender for AI Services), and Wiz AI-SPM.
3. **Model Artifact Security & Supply Chain Signing:** Hugging Face Safetensors, Trail of Bits Fickling, Protect AI ModelScan, and OpenSSF Model Signing (`sigstore/model-transparency`).
4. **Academic & Open-Source Attribution / Replay Frameworks:** Causal Agent Replay (`CAR`), `RAGOrigin` (`RAG-Responsibility-Attribution`), and `llm-forensics`.

### Epistemic & Legal Boundaries
* **Marketed vs. Validated Capabilities:** Commercial vendor claims (e.g., real-time prompt injection detection, AI-BOM coverage) are reported strictly as documented capabilities and are not equated with independently benchmarked forensic accuracy or zero-false-negative guarantees.
* **Unavailable Features vs. Licensing/Configuration:** Documented limitations explicitly distinguish *structurally absent* capabilities (e.g., lack of cryptographic chunk-to-source binding or batch-invariant replay) from *enterprise-gated or opt-in* features (e.g., LangSmith self-hosting, Langfuse `/ee` audit logs, OTel `capture_content`).
* **Cryptographic Integrity vs. Legal Admissibility (Arch 04 Boundary):** Technical mechanisms evaluated here—such as OpenSSF Model Signing bundles, SHA-256 content hashes, and Safetensors structural checks—establish **cryptographic integrity and tamper-evidence**, not **legal admissibility**. Judicial admissibility depends on jurisdictional rules of evidence (e.g., FRE 902(13)/(14)), procedural chain-of-custody, and governance controls scoped under Architecture 04.

---

## 2. Solution-by-Solution Technical Analysis

### 2.1 AI Agent Observability & Telemetry Standards

#### 1. LangSmith (LangChain)
* **Classification:** Complementary / Partial Direct Competitor (observability & LangGraph state checkpointing).
* **Capabilities:** End-to-end LLM and agent trajectory tracing (`LANGSMITH_TRACING=true`), nested JSON search via SmithDB, prompt engineering/evaluation, and **LangGraph Time Travel** via the LangSmith Agent Server API (`client.threads.get_history` to inspect `checkpoint_id` states, set breakpoints, fork, or resume execution) [[1]](#ref-1)[[2]](#ref-2).
* **Technical Architecture:** SaaS-first observability platform backed by SmithDB; optional **Self-Hosted** deployment via Kubernetes Helm charts (EKS, GKE, AKS) with add-ons for Agent Server, Sandboxes, and LLM Gateway [[1]](#ref-1)[[2]](#ref-2).
* **Documented Limitations:**
  * *Licensing / Cost Gate:* Self-hosting, SSO/RBAC/ABAC, and extended trace retention (beyond the 14-day default up to 180 days) require paid/Enterprise plans rather than the free Developer tier (5,000 base traces/mo) [[1]](#ref-1)[[2]](#ref-2).
  * *Unavailable Forensic Features:* Focuses on application debugging and state-graph checkpointing rather than tamper-evident forensic custody (no cryptographic hash chaining of retrieved RAG chunks, no hardware-backed signing, and no batch-invariant GPU kernel replay for non-deterministic inference).
* **APIs & Extension Points:** LangChain/LangGraph native callbacks, REST/Python SDK (`langsmith`), Agent Server API (`threads.get_history`), and OTel trace ingestion [[1]](#ref-1)[[2]](#ref-2).
* **Overlap with Arch 05 & Research Gaps:** Strong overlap on agent step tracing and LangGraph state branching; leaves gaps in vendor-neutral forensic escrow, RAG chunk-to-source cryptographic binding, and model artifact verification.

#### 2. Langfuse
* **Classification:** Integration Partner / Complementary (open-source LLM observability backend).
* **Capabilities:** Multi-step agent/RAG trace visualization, prompt version management, LLM-as-a-judge evaluations, and an optional AI Gateway proxy [[3]](#ref-3).
* **Technical Architecture:** Core platform is **MIT-licensed** and self-hostable via Docker Compose or Kubernetes using PostgreSQL, ClickHouse, Redis, and S3-compatible object storage [[3]](#ref-3)[[4]](#ref-4). Native **OpenTelemetry OTLP over HTTP** ingestion (JSON/Protobuf) [[3]](#ref-3).
* **Documented Limitations:**
  * *Enterprise Licensing Gate:* Governance and compliance features—specifically **SCIM provisioning, advanced audit logging, and custom data retention policies**—reside in `/ee` directories and require a commercial Enterprise license key [[4]](#ref-4).
  * *Unavailable Forensic Features:* Lacks immutable vector-index snapshotting, cryptographic provenance envelopes linking retrieved chunks to uploader identities, and counterfactual GPU replay.
* **APIs & Extension Points:** OTLP/HTTP trace endpoint, Python/JS SDKs, LangChain/LlamaIndex integrations, and ClickHouse/S3 backend storage [[3]](#ref-3).
* **Overlap with Arch 05 & Research Gaps:** Highly aligned with Arch 05's single-developer, open-source-first constraint as a local/self-hosted trace store; requires external extensions for tamper-evident forensic escrow and RAG/model provenance.

#### 3. Arize Phoenix (with OpenInference)
* **Classification:** Complementary / Integration Partner (local-first AI observability & RAG evaluation).
* **Capabilities:** Step-by-step RAG and agent tracing (`LLM`, `RETRIEVER`, `TOOL` span kinds), built-in RAG evaluators (Context Relevance, Hallucination/Groundedness, Q&A Correctness), and pandas-based trace/dataset analysis [[5]](#ref-5).
* **Technical Architecture:** Local-first collector and UI (`px.launch_app()`) ingesting OTLP traces structured via **OpenInference**, an open-source semantic convention suite with auto-instrumentors for LlamaIndex, LangChain, LangGraph, DSPy, and CrewAI [[5]](#ref-5)[[6]](#ref-6).
* **Documented Limitations:**
  * *Licensing Constraint:* Licensed under **Elastic License 2.0 (ELv2)** (source-available, free for internal self-hosting, but **prohibits offering Phoenix as a managed/commercial service to third parties** and is not OSI-approved) [[7]](#ref-7). Enterprise governance features map to the commercial **Arize AX** platform [[7]](#ref-7).
  * *Unavailable Forensic Features:* Built for developer debugging and quality evaluation; does not provide cryptographic chain-of-custody, vector DB snapshot binding, or model deserialization auditing.
* **APIs & Extension Points:** OTLP HTTP/gRPC endpoints (`http://127.0.0.1:6006/v1/traces`), `openinference-instrumentation-*` packages, and `phoenix.evals` [[5]](#ref-5)[[6]](#ref-6).
* **Overlap with Arch 05 & Research Gaps:** OpenInference's `RETRIEVER` and `TOOL` span conventions provide useful structural schemas, though Arch 05 requires OTel GenAI alignment and immutable forensic payload escrow.

#### 4. Weights & Biases (W&B) Weave
* **Classification:** Complementary (MLOps experiment & LLM evaluation platform).
* **Capabilities:** Hierarchical tracing via `@weave.op()`, automatic patching of OpenAI/Anthropic clients, session/turn grouping for multi-agent loops, and `weave.Evaluation` leaderboards [[8]](#ref-8).
* **Technical Architecture:** Client SDKs (`weave`) are **Apache 2.0**, while the backend platform is a **proprietary SaaS** integrated with W&B experiment tracking (dedicated/hybrid enterprise deployments require custom enterprise agreements) [[7]](#ref-7)[[8]](#ref-8).
* **Documented Limitations:**
  * *Self-Hosting / Licensing:* No open-source self-hostable backend; unsuitable for air-gapped or zero-cost local sovereign forensic labs [[7]](#ref-7).
  * *Unavailable Forensic Features:* No RAG vector-index snapshotting, no prompt-injection causal attribution, and no model weight deserialization scanning.
* **APIs & Extension Points:** Python/TypeScript `weave` SDK (`@weave.op()`), integrations for LangChain, LlamaIndex, and DSPy [[8]](#ref-8).
* **Overlap with Arch 05 & Research Gaps:** Minimal overlap with DFIR custody requirements; useful only if an organization already standardizes on W&B SaaS.

#### 5. OpenTelemetry GenAI Semantic Conventions (`semantic-conventions-genai`)
* **Classification:** Infrastructure Provider / Open Standard (foundational telemetry schema).
* **Capabilities:** Standardizes span hierarchies and attribute names for agent workflows (`invoke_agent`, `execute_tool`, `chat`, `generate_content`), agent metadata (`gen_ai.agent.name`, `gen_ai.agent.id`), and tool calls (`gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.type`) [[9]](#ref-9).
* **Technical Architecture:** Vendor-neutral specification maintained by OpenTelemetry (`open-telemetry/semantic-conventions-genai`), consumed by OTel SDKs and OTLP collectors [[9]](#ref-9).
* **Documented Limitations:**
  * *Configuration / Privacy-by-Default:* Intentionally **omits prompt bodies, system instructions, tool arguments, and model outputs by default**; full payload recording requires explicit opt-in (`capture_content` / content-capturing configuration) [[9]](#ref-9).
  * *Unavailable Forensic Features:* Does not define cryptographic content hashing, off-band forensic escrow references, or immutable RAG retrieval snapshot schemas.
* **APIs & Extension Points:** OTLP span/event attributes (`gen_ai.*`) extensible via custom forensic attributes (e.g., content-addressed SHA-256 pointers).
* **Overlap with Arch 05 & Research Gaps:** Core telemetry backbone for Arch 05; requires an independent extension mapping `gen_ai.*` spans to encrypted, content-addressed forensic escrow without bloating standard APM pipelines (see `OQ-05.4`).

---

### 2.2 AI Runtime Security & Posture Management (AI-SPM)

#### 6. Lakera Guard
* **Classification:** Complementary (inline runtime guardrail API).
* **Capabilities:** Real-time screening of user prompts, conversation history, and tool outputs for prompt injection, jailbreaks, PII, and content moderation via `POST /v2/guard`, plus non-blocking analysis via `/guard/results` [[10]](#ref-10). Supports `Enforce` and `Detect` (monitor-only) modes [[10]](#ref-10).
* **Technical Architecture:** Cloud REST API (`https://api.lakera.ai`, multi-region) using Bearer token auth and OpenAI-compatible message schemas [[10]](#ref-10).
* **Documented Limitations:**
  * *Commercial / SaaS Dependency:* Proprietary SaaS API (enterprise self-hosted/VPC options require commercial licensing); adds external network dependency and latency.
  * *Unavailable Forensic Features:* Probabilistic classifier—provides binary/score flags (`flagged: true/false`, `request_uuid`) rather than causal DAG reconstruction, RAG chunk-to-source attribution, or counterfactual replay. As noted in Stage 1, probabilistic XPIA/injection classifiers can be bypassed by novel formatting/encoding attacks [[11]](#ref-11).
* **APIs & Extension Points:** REST API (`/v2/guard`, `/guard/results`, `/policies`, `/projects`) [[10]](#ref-10).
* **Overlap with Arch 05 & Research Gaps:** Preventive guardrail only; if bypassed, Lakera Guard does not preserve frozen RAG state or explain downstream causal tool execution.

#### 7. Palo Alto Networks Prisma AIRS (AI Runtime Security)
* **Classification:** Complementary / Partial Competitor (commercial runtime security & agent governance).
* **Capabilities:** Direct and indirect prompt injection inspection, enterprise DLP on prompts/responses, zero-trust identity governance for AI agents and MCP workflows, and tool/API access control [[12]](#ref-12).
* **Technical Architecture:** Dual deployment model: **AI Runtime API (API Intercept)** via REST or Python `pan-aisecurity` SDK (synchronous/asynchronous scan APIs + management APIs) and **Network Intercept / AI Gateway** [[12]](#ref-12)[[13]](#ref-13).
* **Documented Limitations:**
  * *Licensing & Complexity:* Commercial enterprise platform requiring PAN licensing, security profiles, and `x-pan-token`/OAuth2 infrastructure—infeasible for zero-cost, single-developer open-source labs.
  * *Unavailable Forensic Features:* Focuses on inline allow/alert/block enforcement rather than bitwise LLM replay, RAG embedding inversion/poisoning traceback, or model weight cryptographic attestation.
* **APIs & Extension Points:** Prisma AIRS Scan & Management APIs (`pan.dev`), `pan-aisecurity` Python SDK (`PaloAltoNetworks/aisecurity-python-sdk`) with MCP server scan examples [[12]](#ref-12)[[13]](#ref-13).
* **Overlap with Arch 05 & Research Gaps:** Overlaps on MCP/agent tool-call gating; lacks open-source forensic flight-recorder escrow and counterfactual attribution.

#### 8. Microsoft Defender for Cloud (Defender for AI Services / AI Threat Protection)
* **Classification:** Complementary / Infrastructure Provider (cloud-native AI threat detection & CSPM).
* **Capabilities:** Runtime alerts for jailbreaks, direct/indirect prompt injection (XPIA), and credential theft/data leakage; posture recommendations flagging agents lacking tool guardrails or Human-in-the-Loop (HITL) approval on MCP/plugin actions; feeds alerts into **Microsoft Defender XDR** [[14]](#ref-14).
* **Technical Architecture:** Integrated into Azure AI Foundry, Azure AI Content Safety Prompt Shields, and Microsoft Defender XDR [[14]](#ref-14).
* **Documented Limitations:**
  * *Platform Lock-In & Licensing:* Requires Azure/Defender for Cloud licensing and is tightly coupled to Azure AI Services and Defender XDR.
  * *Unavailable Forensic Features:* Emits SOC alerts rather than immutable prompt/RAG/tool-payload escrow, does not solve GPU inference non-determinism, and as demonstrated by EchoLeak (CVE-2025-32711), XPIA classifiers can be evaded [[11]](#ref-11).
* **APIs & Extension Points:** Defender XDR alert streams, Azure AI Content Safety Prompt Shields.
* **Overlap with Arch 05 & Research Gaps:** Alerts SOC teams to suspected XPIA, but leaves DFIR analysts without causal DAGs or frozen vector-DB retrieval snapshots.

#### 9. Wiz AI-SPM (AI Security Posture Management)
* **Classification:** Complementary (cloud posture & DSPM for AI).
* **Capabilities:** Agentless discovery of managed (Bedrock, Vertex AI) and self-hosted AI models, **AI-BOM** generation, **DSPM for AI** (discovering PII/PHI/secrets in vector databases and training buckets), model artifact scanning for vulnerabilities/exposed secrets, and **Security Graph** attack-path analysis linking exposed inference APIs to sensitive vector stores [[15]](#ref-15).
* **Technical Architecture:** Commercial SaaS CNAPP querying cloud control planes and scanning cloud storage/workloads [[15]](#ref-15).
* **Documented Limitations:**
  * *Licensing & Accessibility:* Commercial enterprise CNAPP (docs gated behind `docs.wiz.io` customer portal); unavailable for single-developer open-source deployments.
  * *Unavailable Forensic Features:* Posture-focused (pre-incident misconfiguration and exposure mapping); does not capture per-inference OTel execution traces, prompt-level causal DAGs, or counterfactual replay.
* **APIs & Extension Points:** Wiz Security Graph / API (commercial).
* **Overlap with Arch 05 & Research Gaps:** Complements Arch 05 by mapping static cloud/vector-DB exposure, while Arch 05 covers runtime execution provenance and chunk-level poisoning attribution.

---

### 2.3 Model Artifact Security & Supply Chain Signing

#### 10. Hugging Face Safetensors
* **Classification:** Infrastructure Provider / Integration Partner (foundational safe weight format).
* **Capabilities:** Replaces Python `pickle` checkpoints with a zero-copy (`mmap`), framework-agnostic tensor format containing zero executable opcodes [[16]](#ref-16). Enforces strict non-overlapping `data_offsets` and full buffer coverage (no unindexed gaps/polyglots) [[16]](#ref-16).
* **Technical Architecture:** Binary layout: 8-byte little-endian `u64` header size (parsers typically cap at 100 MB to prevent DoS), UTF-8 JSON header (tensor `dtype`, `shape`, `data_offsets`, optional string-only `__metadata__`), and contiguous raw tensor data buffer [[16]](#ref-16).
* **Documented Limitations:**
  * *Scope Boundary (By Design):* Guarantees **deserialization safety only**. Does not provide cryptographic publisher identity, prevent post-creation weight tampering, or detect training-time backdoors/poisoning.
* **APIs & Extension Points:** `safetensors` Python/Rust library, `use_safetensors=True` in Hugging Face `transformers`/`diffusers`.
* **Overlap with Arch 05 & Research Gaps:** Essential baseline for Arch 05's Model Weight & Serialization Inspector; must be paired with cryptographic signing (OpenSSF Model Signing) and admission verification.

#### 11. Fickling (Trail of Bits)
* **Classification:** Integration Partner / Complementary (open-source pickle static analyzer & decompiler).
* **Capabilities:** Decompiles Python pickle bytecode into human-readable Python AST, performs safe symbolic execution without running untrusted code, runs static safety checks (`fickling --check-safety`), and provides `fickling.hook.activate_safe_ml_environment()` plus `PyTorchModelWrapper` for `.pth` archives [[17]](#ref-17).
* **Technical Architecture:** Open-source Python CLI and library (`trailofbits/fickling`) implementing a symbolic Pickle Machine [[17]](#ref-17).
* **Documented Limitations:**
  * *Static Analysis Limits:* Addresses pickle deserialization risk only; cannot verify model provenance, detect weight-level backdoors, or secure non-pickle formats. As shown by `nullifAI` (Feb 2025), archive-format mismatches (e.g., 7z vs. ZIP) and malformed structures can challenge static pickle scanners unless archive wrappers are strictly validated [[11]](#ref-11).
* **APIs & Extension Points:** CLI (`fickling --check-safety`, `--trace`), Python AST/wrapper API (`fickling.pickle.Pickled`, `fickling.pytorch.PyTorchModelWrapper`) [[17]](#ref-17).
* **Overlap with Arch 05 & Research Gaps:** Directly usable inside Arch 05's Model Weight & Serialization Inspector when legacy `.pt`/`.pkl` artifacts must be triaged forensically.

#### 12. ModelScan (Protect AI)
* **Classification:** Integration Partner / Complementary (open-source multi-format model scanner).
* **Capabilities:** Static, no-execution scanning for unsafe serialization operators across **Pickle** (`.pkl`), **HDF5/H5** (`.h5`), and **TensorFlow SavedModel** (covering PyTorch, TensorFlow, Keras, scikit-learn, XGBoost), classifying operator risks by severity [[18]](#ref-18).
* **Technical Architecture:** Open-source Python CLI/library (`protectai/modelscan`) inspecting model file structures without deserialization [[18]](#ref-18).
* **Documented Limitations:**
  * *Static Blocklist Limits:* Like other static scanners, blocklist/operator-based inspection faces evasion risks from novel archive encodings or unsupported formats, and provides no cryptographic publisher attestation or runtime execution tracing.
* **APIs & Extension Points:** CLI (`modelscan -p <path>`) and Python scanning API [[18]](#ref-18).
* **Overlap with Arch 05 & Research Gaps:** Useful multi-format static gate alongside Fickling; insufficient alone without `safetensors` enforcement and cryptographic signing.

#### 13. OpenSSF Model Signing (`sigstore/model-transparency`)
* **Classification:** Infrastructure Provider / Integration Partner (open standard & signing CLI/SDK).
* **Capabilities:** Cryptographically signs and verifies ML model directories of arbitrary size/format by recursively hashing files/shards into a manifest and generating a detached Sigstore bundle (`.sig` containing a DSSE wrapper around an `in-toto` statement) [[19]](#ref-19)[[20]](#ref-20). Supports Sigstore keyless OIDC + Rekor transparency log, elliptic-curve keys, and PKI, and links into **SPDX 3.0 / CycloneDX AI-BOM** `externalReferences` (`digital-signature`) [[19]](#ref-19)[[20]](#ref-20).
* **Technical Architecture:** OpenSSF Model Signing v1.0 specification implemented in Python (`model-signing` on PyPI) with `model_signing.hashing`, `model_signing.signing`, and `model_signing.verifying` modules [[19]](#ref-19)[[20]](#ref-20).
* **Documented Limitations:**
  * *Adoption & Performance Unknowns:* Ecosystem adoption among third-party fine-tuned models remains fragmented, and startup latency of hashing 70B+ parameter sharded models in Kubernetes admission controllers requires empirical benchmarking (captured in `OQ-05.3`).
  * *Cryptographic vs. Semantic Scope:* Proves publisher identity and file integrity, not training-data safety or legal admissibility (Arch 04).
* **APIs & Extension Points:** CLI (`model_signing sign`, `model_signing verify`), Python API (`model_signing.{hashing,signing,verifying}`) [[19]](#ref-19)[[20]](#ref-20).
* **Overlap with Arch 05 & Research Gaps:** Directly fulfills Arch 05's model attestation layer; needs integration with container admission controllers and OTel runtime provenance so traces record *which verified weight manifest* served an inference.

---

### 2.4 Academic & Open-Source Attribution / Replay Frameworks

#### 14. Causal Agent Replay (`CAR`)
* **Classification:** Research Project / Integration Partner (counterfactual agent failure attribution).
* **Capabilities:** Models agent trajectories as Pearl-style Structural Causal Models (SCMs) and executes causal interventions (`do_resample(k)`, `do_context`) forward under stochastic policies to isolate the pivotal decision step causing a failure, using a budget-bounded Monte-Carlo Shapley estimator for multi-step credit assignment [[21]](#ref-21)[[22]](#ref-22).
* **Technical Architecture:** Academic paper (*arXiv:2606.08275*) and open-source Python framework (`jaineet17/causal-agent-replay`) with adapters for LangGraph/LangChain, OpenAI Agents SDK, and CrewAI [[21]](#ref-21)[[22]](#ref-22).
* **Documented Limitations:**
  * *Research Maturity & Replay Cost:* Requires multiple forward re-executions per step (token/compute cost) and assumes access to replayable tool/environment state. Does not solve non-batch-invariant GPU floating-point drift on closed third-party APIs (`OQ-05.2`).
* **APIs & Extension Points:** Python SCM intervention API and LangGraph/OpenAI Agents/CrewAI adapters [[21]](#ref-21).
* **Overlap with Arch 05 & Research Gaps:** Directly informs Arch 05's Counterfactual Inference Replay Sandbox; needs integration with frozen RAG/tool-response snapshots from forensic escrow.

#### 15. RAGOrigin (`RAG-Responsibility-Attribution`)
* **Classification:** Research Project (black-box RAG poisoning attribution).
* **Capabilities:** Traces misgenerations in RAG systems back to specific poisoned corpus documents in a **black-box** setting (no white-box model gradients required) by scoring retrieval ranking, semantic relevance, and response impact, then isolating malicious chunks via unsupervised clustering [[23]](#ref-23)[[24]](#ref-24).
* **Technical Architecture:** Academic paper (*"Who Taught the Lie?"*, *arXiv:2509.13772*) and open-source repository (`zhangbl6618/RAG-Responsibility-Attribution`) [[23]](#ref-23)[[24]](#ref-24).
* **Documented Limitations:**
  * *Research Prototype Scope:* Designed for post-hoc attribution over static evaluation corpora; does not provide production ingestion-time cryptographic chunk-to-source binding, uploader identity logging, or vector-DB snapshot capture.
* **APIs & Extension Points:** Research codebase for black-box attribution scoring [[24]](#ref-24).
* **Overlap with Arch 05 & Research Gaps:** Complements Arch 05's RAG Vector-Chunk & Poisoning Attribution Engine by providing algorithmic attribution once frozen query-time chunks are preserved.

#### 16. `llm-forensics`
* **Classification:** Research Project / Open-Source Toolkit (static model weight & lineage forensics).
* **Capabilities:** Audits local models, LoRA adapters, training checkpoints, and GGUF files via weight-difference analysis, token-shift inspection, hub lineage checks, and behavioral probes to uncover undeclared derivatives or fine-tune payloads [[25]](#ref-25).
* **Technical Architecture:** Open-source Python toolkit (`rbidou/llm-forensics`) [[25]](#ref-25).
* **Documented Limitations:**
  * *Scope Boundary:* Focuses on static weight/adapter forensics rather than runtime agent execution traces, RAG retrieval provenance, or OTel telemetry.
* **APIs & Extension Points:** Python CLI/toolkit for local weight/GGUF inspection [[25]](#ref-25).
* **Overlap with Arch 05 & Research Gaps:** Useful forensic complement for post-incident model weight investigation when signed manifests are absent or suspected of unauthorized fine-tuning.

---

## 3. Competitive Comparison Matrix

| Existing solution | Provider | Capabilities | Technical approach | Overlap | Limitations | Integration | Research opportunity |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **LangSmith** | LangChain | Agent/LLM tracing, SmithDB search, evals, LangGraph Time Travel | SaaS platform + Enterprise Helm self-hosting; state checkpoints | Medium (agent trace & state fork) | Self-hosting & >14d retention gated to paid/Enterprise; no RAG chunk crypto-binding or GPU replay | `LANGSMITH_TRACING`, LangGraph `threads.get_history`, OTel | Export LangGraph checkpoints into vendor-neutral content-addressed forensic escrow |
| **Langfuse** | Langfuse | MIT OSS tracing, prompt versioning, evals, AI Gateway | Docker/K8s stack (Postgres, ClickHouse, Redis, S3); OTLP/HTTP | Medium (OSS trace store) | SCIM, audit logs, custom retention gated to `/ee` Enterprise; no RAG/model provenance | OTLP/HTTP endpoint, Python/JS SDKs, ClickHouse/S3 | Extend self-hosted Langfuse with hash-chained forensic escrow & signed RAG refs |
| **Arize Phoenix** | Arize AI | Local-first RAG/agent tracing, RAG evals (relevance, groundedness) | OTLP collector + OpenInference (`LLM`, `RETRIEVER`, `TOOL` spans) | Medium (RAG span structure) | ELv2 license (no managed 3rd-party SaaS); no custody hashing or model/replay security | `http://127.0.0.1:6006/v1/traces`, `openinference-instrumentation-*` | Bridge OpenInference `RETRIEVER` spans to immutable vector-DB snapshot IDs |
| **W&B Weave** | Weights & Biases | Hierarchical `@weave.op()` tracing, session tracking, evals | Apache 2.0 SDK + proprietary W&B SaaS backend | Low-Medium (app tracing) | No OSS self-hosted backend; no DFIR custody, RAG provenance, or weight scanning | Python/TS `weave` SDK, LangChain/LlamaIndex hooks | Minimal; SaaS-first model conflicts with sovereign/local lab constraints |
| **OTel GenAI SemConv** | OpenTelemetry | Standardized `invoke_agent`, `execute_tool`, `chat` spans | Vendor-neutral telemetry specification (`gen_ai.*`) | High (core telemetry schema) | Prompt/tool payloads omitted by default (`capture_content` opt-in); no hashing/escrow specs | OTLP exporters, OTel Python/JS SDKs | Define forensic extension attributes linking `gen_ai.*` spans to encrypted escrow |
| **Lakera Guard** | Lakera (Check Point) | Real-time prompt injection, jailbreak, PII, tool-output screening | Cloud REST API (`/v2/guard`, `/guard/results`) | Low (preventive guardrail) | Probabilistic classifier (bypassable); proprietary SaaS; no causal DAG or replay | REST API (`api.lakera.ai`), `Enforce`/`Detect` modes | Log guardrail scores/decisions into Arch 05 causal DAGs for post-bypass triage |
| **Prisma AIRS** | Palo Alto Networks | Direct/indirect injection defense, DLP, agent/MCP tool governance | API Intercept (`pan-aisecurity` SDK) & Network Intercept/Gateway | Medium (MCP/tool gating) | Commercial enterprise licensing; no bitwise replay or RAG chunk crypto-lineage | `pan.dev` Scan/Mgmt APIs, `aisecurity-python-sdk` | Open-source capability-scoped MCP proxy inspired by inline intercept pattern |
| **Defender for AI** | Microsoft | XPIA/jailbreak/credential-leak alerts, HITL MCP posture checks | Azure AI Content Safety Prompt Shields + Defender XDR | Low-Medium (cloud SOC alerts) | Azure/Defender lock-in; probabilistic XPIA filters (bypassed in CVE-2025-32711) | Defender XDR alerts, Azure AI Foundry | Correlate XDR AI alerts with off-Azure OTel/forensic escrow artifacts |
| **Wiz AI-SPM** | Wiz | AI-BOM, DSPM for AI (vector-store PII), Security Graph attack paths | Agentless CNAPP querying cloud APIs & storage | Low-Medium (posture & AI-BOM) | Commercial enterprise SaaS; static posture only (no per-inference execution DAGs) | Wiz API / Security Graph (gated docs) | Combine posture inventory concepts with open-source SPDX 3.0 + runtime tracing |
| **Safetensors** | Hugging Face | Zero-copy tensor loading; zero executable opcodes; no polyglot gaps | 8B `u64` header size + JSON header + raw tensor buffer | High (safe weight format) | Deserialization safety only; no publisher identity, tamper detection, or backdoor check | `safetensors` lib, `use_safetensors=True` | Enforce `safetensors` + OpenSSF Model Signing in admission controllers |
| **Fickling** | Trail of Bits | Pickle AST decompilation, safe symbolic VM, `--check-safety`, ML hooks | Symbolic Pickle Machine (`fickling.pickle`, `PyTorchModelWrapper`) | Medium-High (legacy weight triage) | Pickle-only; archive-format mismatches (`nullifAI`) challenge static pickle scanners | CLI (`--check-safety`), `activate_safe_ml_environment()` | Integrate into Arch 05 triage sandbox for legacy `.pt`/`.pkl` artifacts |
| **ModelScan** | Protect AI | Static no-exec scan of Pickle, H5, and TensorFlow SavedModel | Static file/operator inspection across ML formats | Medium-High (multi-format scan) | Blocklist/operator scanning faces evasion; no cryptographic provenance | CLI (`modelscan -p`), Python API | Pair with Fickling as defense-in-depth static gate before weight loading |
| **OpenSSF Model Signing** | OpenSSF / Sigstore | Detached Sigstore/PKI signatures & file manifests for ML models | Recursive file hashing + DSSE/`in-toto` `.sig` bundle + Rekor | High (weight attestation) | Fragmented ecosystem adoption; 70B+ hashing latency unbenchmarked (`OQ-05.3`) | `model_signing` CLI & Python API (`hashing`/`signing`/`verifying`) | Bind verified model manifest digest directly into OTel `gen_ai.*` inference spans |
| **Causal Agent Replay (CAR)** | Academic / OSS (`jaineet17`) | Step-level counterfactual failure attribution (`do_resample`, Shapley) | Pearl-style SCMs over agent trajectories | High (counterfactual replay) | High token/re-run cost; requires frozen external state; closed-API drift (`OQ-05.2`) | Python SCM API; LangGraph/OpenAI Agents/CrewAI adapters | Feed frozen RAG/tool snapshots from Arch 05 escrow into `CAR` interventions |
| **RAGOrigin** | Academic / OSS (`zhangbl6618`) | Black-box attribution of poisoned RAG chunks from misgenerations | Retrieval rank + relevance + impact scoring + clustering | High (RAG attribution) | Research prototype; lacks ingestion-time crypto-binding & live DB snapshot hooks | Python research codebase (`arXiv:2509.13772`) | Operationalize RAGOrigin scoring over immutable Qdrant/Pinecone retrieval snapshots |
| **`llm-forensics`** | OSS (`rbidou`) | Weight-diff, token-shift, GGUF/LoRA lineage & behavior probing | Static weight & adapter forensic analysis | Medium (weight forensics) | Static model inspection only; no runtime agent or RAG telemetry | Python CLI/toolkit | Use in post-incident weight triage when signed manifests are missing |

---

## 4. Real Opportunities Analysis

Grouping the ecosystem landscape against Architecture 05's five Stage 1 problems reveals clear boundaries between solved primitives and genuine R&D opportunities:

1. **Solved (Adopt, Do Not Rebuild):**
   * *Safe Tensor Serialization Format:* **Hugging Face Safetensors** solves deserialization RCE for new checkpoints via strict JSON headers and zero executable opcodes [[16]](#ref-16).
   * *Detached Model Signing Standard:* **OpenSSF Model Signing v1.0** (`model-signing`) provides a standardized Sigstore/PKI manifest and DSSE bundle format [[19]](#ref-19)[[20]](#ref-20).
   * *Structural Agent Span Taxonomy:* **OpenTelemetry GenAI Semantic Conventions** (`invoke_agent`, `execute_tool`, `chat`) and **OpenInference** provide standardized trace hierarchies [[5]](#ref-5)[[9]](#ref-9).

2. **Partially Solved:**
   * *Legacy Pickle Inspection:* **Fickling** and **ModelScan** detect known dangerous opcodes statically [[17]](#ref-17)[[18]](#ref-18), but archive-format mismatches (`nullifAI` 7z bypass [[11]](#ref-11)) demonstrate that static blocklists are not airtight without format normalization and sandboxing.
   * *Agent State Time-Travel:* **LangGraph** checkpoints allow branching/rewinding agent state [[1]](#ref-1), but only within LangGraph's own persistence layer and without external vector-DB or tool-response immutability.

3. **Difficult (Fundamental Technical Constraints):**
   * *Closed-Weight API Bitwise Replay (`OQ-05.2`):* Non-batch-invariant GPU kernels on multi-tenant cloud LLM APIs prevent deterministic replay even at `temperature=0` [[11]](#ref-11). Self-hosted `batch_size=1` or batch-invariant kernels are required for strict reproducibility.
   * *Adversarial Prompt Injection Detection:* Probabilistic guardrails (Lakera Guard, Azure Prompt Shields) reduce noise but remain structurally vulnerable to novel indirect prompt injection encodings (e.g., CVE-2025-32711 [[11]](#ref-11)).

4. **Expensive / Complex:**
   * *Enterprise Governance & CNAPP Platforms:* **LangSmith Enterprise**, **Wiz AI-SPM**, **Prisma AIRS**, and **Microsoft Defender XDR** impose commercial licensing, cloud lock-in, or Kubernetes enterprise complexity incompatible with single-developer, zero-cost lab constraints.
   * *Exhaustive Counterfactual Re-Execution:* Monte-Carlo Shapley attribution in **Causal Agent Replay** multiplies LLM inference costs across trajectories [[21]](#ref-21).

5. **Poorly Integrated:**
   * *Disconnected Silos:* Model signing (`OpenSSF`), runtime observability (`Langfuse`/`OTel`), vector databases (`Qdrant`/`Pinecone`), and counterfactual attribution (`CAR`/`RAGOrigin`) operate independently. Today, an OTel `chat` span does not cryptographically reference the verified `model_signing` manifest digest or the immutable vector-DB snapshot ID that produced the retrieved context.

6. **Unobservable (Current Production Blind Spots):**
   * *Opt-In Payload Loss:* Default OTel GenAI spans omit prompt bodies, retrieved RAG chunks, and tool arguments [[9]](#ref-9), leaving DFIR teams with latency/token metadata but zero causal evidence.
   * *Mutable Vector Neighborhoods (`OQ-05.1`):* Live HNSW/IVF index upserts and deletions erase the exact top-$k$ retrieval neighborhood that existed at query time $T_0$.

7. **Improvable via Independent Extension (Primary Arch 05 R&D Target):**
   * Build an **open-source, single-developer forensic flight-recorder** that: (a) extends OTel `gen_ai.*` spans with content-addressed SHA-256 pointers to an encrypted local/S3 forensic escrow (capturing prompts, tool args, and retrieved chunks without bloating APM traces, `OQ-05.4`), (b) binds vector-DB metadata and collection snapshots (`Qdrant` Snapshots API) to ingestion manifests, (c) records verified `model_signing` digests at inference startup, and (d) feeds frozen escrow bundles into `CAR` / `RAGOrigin` for post-incident causal attribution.

---

## 5. Technical Integration Analysis

To avoid proprietary lock-in and maintain single-developer feasibility, Architecture 05 can integrate directly with four verified open/standard extension surfaces:

### 5.1 OpenTelemetry GenAI Spans & Content-Addressed Escrow
* **Official Spec:** `open-telemetry/semantic-conventions-genai` ([github.com/open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai), migrated from [opentelemetry.io/docs/specs/semconv/gen-ai/](https://opentelemetry.io/docs/specs/semconv/gen-ai/)) [[9]](#ref-9).
* **Hook Surface:** Custom `SpanProcessor` in the OTel Python SDK intercepting `invoke_agent`, `chat`, and `execute_tool` spans. Instead of enabling raw PII-heavy `capture_content` into general APM backends (or in addition to local Langfuse OTLP ingestion at `http://.../api/public/otel`), the processor hashes `gen_ai.input.messages`, `gen_ai.output.messages`, and tool payloads with SHA-256, writes encrypted blobs to local/S3 forensic escrow, and attaches lightweight pointer attributes (e.g., `forensic.escrow.sha256`, `forensic.model.manifest_digest`, `forensic.rag.snapshot_id`) to the OTel span.

### 5.2 LangChain, LangGraph & MCP Callbacks / Middleware
* **LangChain / LangGraph:**
  * Official Docs: [docs.smith.langchain.com](https://docs.smith.langchain.com) [[1]](#ref-1).
  * Hook Surface: Subclass `langchain_core.callbacks.BaseCallbackHandler` (`on_tool_start`, `on_tool_end`, `on_llm_start`) to capture pre-execution tool arguments and post-execution outputs synchronously before agent state mutation; use LangGraph `client.threads.get_history` / `checkpoint_id` for state-graph snapshotting [[1]](#ref-1)[[26]](#ref-26).
* **Model Context Protocol (MCP):**
  * Official Docs: [modelcontextprotocol.io](https://modelcontextprotocol.io) [[26]](#ref-26).
  * Hook Surface: Register async middleware on `mcp.server.Server` (`app.middleware = [forensic_middleware]`) receiving `(ctx: ServerRequestContext, call_next: CallNext)` to enforce capability-scoped tool policies and log immutable pre/post-execution JSON-RPC `CallToolRequestParams` / `CallToolResult` payloads before returning to `MCPAdapter` [[26]](#ref-26).

### 5.3 Vector Database Metadata & Snapshot Hooks
* **Qdrant:**
  * Official Docs: [qdrant.tech/documentation](https://qdrant.tech/documentation/) [[27]](#ref-27).
  * Hook Surface: Require cryptographic provenance fields in point payloads (`source_uri`, `content_sha256`, `ingested_by`, `ingested_at`) indexed via `PUT /collections/{collection_name}/index` (`field_schema: "keyword"`/`"datetime"`), and trigger point-in-time collection freezing via the **Snapshots API** (`POST /collections/{collection_name}/snapshots`, `GET .../snapshots/{snapshot_name}`) for forensic preservation [[27]](#ref-27).
* **Pinecone:**
  * Official Docs: [docs.pinecone.io](https://docs.pinecone.io) [[26]](#ref-26).
  * Hook Surface: Enforce provenance metadata fields during upsert and pass `include_metadata=True` with metadata `filter` predicates on `index.query()` so every `RETRIEVER` span logs deterministic vector IDs and source hashes [[26]](#ref-26).

### 5.4 Model Registry Signing & Admission APIs
* **OpenSSF Model Signing (`model-signing`):**
  * Official Docs: [github.com/sigstore/model-transparency](https://github.com/sigstore/model-transparency) and [openssf.org](https://openssf.org/blog/2025/04/04/launch-of-model-signing-v1-0-openssf-ai-ml-working-group-secures-the-machine-learning-supply-chain/) [[19]](#ref-19)[[20]](#ref-20).
  * Hook Surface: Invoke `model_signing.verifying` (or CLI `model_signing verify --signature model.sig`) in container startup / admission hooks prior to `safetensors` (`use_safetensors=True`) loading; link `.sig` DSSE/`in-toto` bundles into SPDX 3.0 `externalReferences` (`digital-signature`) and record the verified manifest digest on every downstream OTel inference span [[19]](#ref-19)[[20]](#ref-20).
* **Legacy Checkpoint Fallback:** Run `fickling.hook.activate_safe_ml_environment()` or `modelscan -p` inside an isolated triage container when `.pt`/`.pkl` files cannot be converted to `safetensors` [[17]](#ref-17)[[18]](#ref-18).

---

## 6. Unresolved Stage 1 Questions Carried Forward

The following Stage 1 open questions from [OPEN_QUESTIONS.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/OPEN_QUESTIONS.md) remain unresolved by existing commercial or open-source tools and must be benchmarked in Stages 4–8:
* **OQ-05.1:** Storage amplification and query-latency overheads of cryptographic chunk-to-source binding and immutable retrieval snapshots in vector databases at billion-vector scale.
* **OQ-05.2:** Achievable counterfactual replay fidelity during root-cause bisection on closed-weight third-party LLM APIs lacking batch-invariant kernels or verbatim logit traces.
* **OQ-05.3:** Startup latency overhead of hashing 70B+ parameter `safetensors` models and verifying OpenSSF Model Signing / SPDX 3.0 ML-BOM attestations in container admission controllers.
* **OQ-05.4:** Latency overhead and false-positive rates of capability-scoped tool proxies combined with content-addressed forensic escrow linked to OTel `gen_ai.*` spans.

---

## 7. Primary References

1. <a id="ref-1"></a>LangChain. (Accessed 2026-12-07). *LangSmith Documentation Portal (Observability, LangGraph Time Travel, Self-Hosting & Pricing)*. [https://docs.smith.langchain.com](https://docs.smith.langchain.com)
2. <a id="ref-2"></a>LangChain. (2025–2026; Accessed 2026-12-07). *LangSmith Self-Hosted & Agent Server API Documentation*. [https://docs.langchain.com/langsmith](https://docs.langchain.com/langsmith)
3. <a id="ref-3"></a>Langfuse. (Accessed 2026-12-07). *Langfuse Documentation (OpenTelemetry Integration, Self-Hosting, Tracing)*. [https://langfuse.com/docs](https://langfuse.com/docs)
4. <a id="ref-4"></a>Langfuse. (Accessed 2026-12-07). *Langfuse Open Source & Enterprise Licensing (`langfuse/langfuse`)*. [https://github.com/langfuse/langfuse](https://github.com/langfuse/langfuse)
5. <a id="ref-5"></a>Arize AI. (Accessed 2026-12-07). *Arize Phoenix Documentation (Tracing & RAG Evaluation)*. [https://phoenix.arize.com/](https://phoenix.arize.com/) and [https://github.com/Arize-ai/phoenix](https://github.com/Arize-ai/phoenix)
6. <a id="ref-6"></a>Arize AI. (Accessed 2026-12-07). *OpenInference Specification (`Arize-ai/openinference`)*. [https://github.com/Arize-ai/openinference](https://github.com/Arize-ai/openinference)
7. <a id="ref-7"></a>Arize AI / Weights & Biases. (Accessed 2026-12-07). *Phoenix Elastic License 2.0 (`LICENSE`) & W&B Weave Apache-2.0 SDK (`wandb/weave`)*. [https://github.com/Arize-ai/phoenix/blob/main/LICENSE](https://github.com/Arize-ai/phoenix/blob/main/LICENSE) and [https://github.com/wandb/weave](https://github.com/wandb/weave)
8. <a id="ref-8"></a>Weights & Biases. (Accessed 2026-12-07). *W&B Weave Documentation*. [https://weave-docs.wandb.ai/](https://weave-docs.wandb.ai/)
9. <a id="ref-9"></a>OpenTelemetry. (Accessed 2026-12-07). *OpenTelemetry Semantic Conventions for Generative AI (`semantic-conventions-genai`)*. [https://github.com/open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai) and [https://opentelemetry.io/docs/specs/semconv/gen-ai/](https://opentelemetry.io/docs/specs/semconv/gen-ai/)
10. <a id="ref-10"></a>Lakera (Check Point). (Accessed 2026-12-07). *Lakera Guard API Documentation (`/v2/guard`, `/guard/results`)*. [https://platform.lakera.ai/docs](https://platform.lakera.ai/docs)
11. <a id="ref-11"></a>Stage 1 Industry Research. (2026-12-07). *EchoLeak (CVE-2025-32711), nullifAI PickleScan Bypass, and Batch-Invariance Non-Determinism* in [stage1_arch05_ai_forensics.md](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/01_industry_research/stage1_arch05_ai_forensics.md).
12. <a id="ref-12"></a>Palo Alto Networks. (Accessed 2026-12-07). *Prisma AIRS AI Runtime Security API Guide (`pan.dev`) & TechDocs*. [https://pan.dev/prisma-airs/scan/api/](https://pan.dev/prisma-airs/scan/api/) and [https://docs.paloaltonetworks.com/](https://docs.paloaltonetworks.com/)
13. <a id="ref-13"></a>Palo Alto Networks. (Accessed 2026-12-07). *AI Runtime Security API Intercept Python SDK (`PaloAltoNetworks/aisecurity-python-sdk`)*. [https://github.com/PaloAltoNetworks/aisecurity-python-sdk](https://github.com/PaloAltoNetworks/aisecurity-python-sdk)
14. <a id="ref-14"></a>Microsoft. (Accessed 2026-12-07). *AI Threat Protection in Microsoft Defender for Cloud & Defend Against Indirect Prompt Injection Attacks*. [https://learn.microsoft.com](https://learn.microsoft.com)
15. <a id="ref-15"></a>Wiz. (Accessed 2026-12-07). *Wiz AI-SPM (AI Security Posture Management) & DSPM for AI*. [https://www.wiz.io](https://www.wiz.io) and [https://docs.wiz.io](https://docs.wiz.io) (customer-authenticated portal).
16. <a id="ref-16"></a>Hugging Face. (Accessed 2026-12-07). *Safetensors Documentation & Format Specification*. [https://huggingface.co/docs/safetensors](https://huggingface.co/docs/safetensors)
17. <a id="ref-17"></a>Trail of Bits. (Accessed 2026-12-07). *Fickling: Python Pickle Decompiler & Static Analyzer (`trailofbits/fickling`)*. [https://github.com/trailofbits/fickling](https://github.com/trailofbits/fickling)
18. <a id="ref-18"></a>Protect AI. (Accessed 2026-12-07). *ModelScan: ML Model Serialization Scanner (`protectai/modelscan`)*. [https://github.com/protectai/modelscan](https://github.com/protectai/modelscan)
19. <a id="ref-19"></a>Open Source Security Foundation (OpenSSF). (April 4, 2025). *Launch of Model Signing v1.0: OpenSSF AI/ML Working Group Secures the Machine Learning Supply Chain*. [https://openssf.org/blog/2025/04/04/launch-of-model-signing-v1-0-openssf-ai-ml-working-group-secures-the-machine-learning-supply-chain/](https://openssf.org/blog/2025/04/04/launch-of-model-signing-v1-0-openssf-ai-ml-working-group-secures-the-machine-learning-supply-chain/)
20. <a id="ref-20"></a>Sigstore / OpenSSF AI/ML Working Group. (2025; Accessed 2026-12-07). *Model Transparency (`sigstore/model-transparency` / `model-signing`)*. [https://github.com/sigstore/model-transparency](https://github.com/sigstore/model-transparency)
21. <a id="ref-21"></a>Causal Agent Replay Authors. (June 2026). *Causal Agent Replay: Counterfactual Attribution for LLM-Agent Failures*. arXiv:2606.08275. [https://arxiv.org/abs/2606.08275](https://arxiv.org/abs/2606.08275)
22. <a id="ref-22"></a>Jaineet17. (2026; Accessed 2026-12-07). *`causal-agent-replay` Open-Source Framework*. [https://github.com/jaineet17/causal-agent-replay](https://github.com/jaineet17/causal-agent-replay)
23. <a id="ref-23"></a>Zhang et al. (September 2025). *Who Taught the Lie? Responsibility Attribution for Poisoned Knowledge in Retrieval-Augmented Generation*. arXiv:2509.13772. [https://arxiv.org/abs/2509.13772](https://arxiv.org/abs/2509.13772)
24. <a id="ref-24"></a>Zhang, B. (2025; Accessed 2026-12-07). *RAG-Responsibility-Attribution (`RAGOrigin`)*. [https://github.com/zhangbl6618/RAG-Responsibility-Attribution](https://github.com/zhangbl6618/RAG-Responsibility-Attribution)
25. <a id="ref-25"></a>rbidou. (Accessed 2026-12-07). *`llm-forensics`: Open-Source Model Weight & Lineage Forensics Toolkit*. [https://github.com/rbidou/llm-forensics](https://github.com/rbidou/llm-forensics)
26. <a id="ref-26"></a>Anthropic / Model Context Protocol & Pinecone. (Accessed 2026-12-07). *Model Context Protocol (MCP) Python SDK & Middleware Docs* ([https://modelcontextprotocol.io](https://modelcontextprotocol.io)) and *Pinecone Vector Query Docs* ([https://docs.pinecone.io](https://docs.pinecone.io)).
27. <a id="ref-27"></a>Qdrant. (Accessed 2026-12-07). *Qdrant Documentation: Snapshots API & Payload Indexing*. [https://qdrant.tech/documentation/](https://qdrant.tech/documentation/)
