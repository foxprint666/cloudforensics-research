# Stage 1 Industry Problem Discovery: Architecture 05 — Generative AI, RAG & Autonomous Agents

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Architecture Scope:** Architecture 05 (Generative AI, Retrieval-Augmented Generation, Model Supply Chain & Autonomous Agents)  
**Research Stage:** Stage 1 — Operational Problem Discovery  
**Last Updated:** 2026-12-07

---

## 1. Executive Summary & Scope

Enterprise adoption of Large Language Models (LLMs), Retrieval-Augmented Generation (RAG) pipelines, and autonomous tool-calling agents introduces forensic failure modes that break assumptions of conventional host, network, and cloud-control-plane Digital Forensics and Incident Response (DFIR). Unlike deterministic microservices where execution paths are governed by static binaries and explicit API contracts, agentic and RAG systems blend untrusted external data with control instructions inside a shared token stream, execute probabilistic inference across non-batch-invariant GPU kernels, and load serialized model weights from third-party registries.

This report documents **five specific operational problems** across Architecture 05:
1. **AI Agent Security, Unauthorized Tool Execution & Context Leakage**
2. **Non-Determinism in LLM Inference & Forensic Replay Failure**
3. **RAG Poisoning Investigations & Vector-to-Source Attribution Gaps**
4. **Model Artifact Security — Deserialization RCE & Supply Chain Attestation Gaps**
5. **AI Execution Provenance, Causal DAGs & Counterfactual Replay Feasibility Gaps**

Throughout this document, **Source-Derived Facts** (directly observed in cited primary literature, advisories, or specifications) are explicitly separated from **Hypotheses, Engineering Assumptions & Uncertainties** requiring empirical validation in later R&D stages. Furthermore, **cryptographic integrity** (e.g., model signatures, hash chains) is treated strictly as a technical tamper-evidence property and is **not** conflated with **legal admissibility** (which depends on chain-of-custody governance, authentication under rules of evidence, and judicial scrutiny).

---

## 2. Operational Problem Analysis

### Problem 1: AI Agent Security, Unauthorized Tool Execution & Context Leakage

#### Technical Mechanism
Autonomous AI agents combine an LLM reasoning loop with external tool integrations (e.g., email, cloud APIs, shell execution, Model Context Protocol [MCP] servers) and retrieved context. Two primary mechanisms drive unauthorized actions and data leakage:
* **Data/Instruction Boundary Collapse (Indirect Prompt Injection — OWASP LLM01:2025):** As formalized by Greshake et al. (2023) [[1]](#ref-1), LLMs process system instructions, user prompts, and retrieved external content within the same token stream. Adversaries embed hidden instructions in emails, web pages, or shared documents; when the agent ingests that content, the model treats the untrusted data as authoritative commands.
* **Excessive Agency (OWASP LLM06:2025) & Confused Deputy Execution:** Agents are frequently provisioned with over-privileged service accounts or broad tool schemas without independent parameter validation or human-in-the-loop (HITL) confirmation [[2]](#ref-2). When hijacked via indirect prompt injection, the agent abuses its legitimate OAuth/API credentials to execute unauthorized actions or exfiltrate data—for example, via auto-fetched Markdown image links or allowed proxy channels, as demonstrated in **EchoLeak (CVE-2025-32711, CVSS 9.3)** against Microsoft 365 Copilot [[3]](#ref-3)[[4]](#ref-4) and **Morris-II** self-replicating zero-click AI worms [[5]](#ref-5).
* **System Prompt & Cross-Context Leakage (OWASP LLM02:2025 / LLM07:2025):** Sensitive instructions, API secrets, or multi-tenant data retrieved into the context window can be elicited by adversarial prompts or leaked across tenant boundaries [[2]](#ref-2).

#### Why Conventional Host & Network DFIR Approaches Struggle
* **Legitimate Credential Masking:** Tool calls executed by a hijacked agent use valid, authorized service-account tokens over TLS to sanctioned endpoints (e.g., Microsoft Graph, Slack, internal REST APIs). Conventional IAM and network-flow logs record an authorized principal performing an allowed API call, showing no exploit payload at the OS or TCP/IP layer.
* **Ephemeral Prompt/Context State:** The causal trigger—the assembled prompt window containing both the system prompt and the poisoned external snippet—resides in volatile application memory and is rarely persisted in standard SIEM or EDR telemetry.
* **Zero-Click Proxy Exfiltration:** As seen in CVE-2025-32711, exfiltration can occur through CSP-approved domains or client-side Markdown rendering proxies rather than anomalous outbound C2 connections [[3]](#ref-3)[[4]](#ref-4).

#### Operational Consequences
* Silent exfiltration of confidential emails, SharePoint/OneDrive documents, and workspace chat logs without user interaction [[3]](#ref-3).
* Automated propagation of adversarial payloads across interconnected email/RAG workflows (zero-click AI worms) [[5]](#ref-5).
* Destructive state mutations (unauthorized file deletion, database writes, external communications) executed under trusted enterprise identities [[2]](#ref-2).

#### Who Experiences the Problem
Enterprise SOC/DFIR teams, Managed Security Service Providers (MSSPs), AI platform engineering teams, and SaaS/copilot vendors deploying tool-enabled agents.

#### Frequency & Conditions Under Which It Occurs
* **Conditions:** Occurs whenever an LLM with tool-calling permissions or external rendering capabilities ingests untrusted third-party content (external emails, public web pages, shared documents, multi-user chat channels) into the same context window as privileged enterprise data [[1]](#ref-1)[[2]](#ref-2).
* **Observed Incidents:** Confirmed in production enterprise platforms including Microsoft 365 Copilot (CVE-2025-32711, patched June 2025) [[3]](#ref-3)[[4]](#ref-4) and Slack AI [[6]](#ref-6), as well as proof-of-concept worm propagation across GPT-4, Gemini Pro, and LLaVA [[5]](#ref-5). Comprehensive industry-wide incident frequency statistics are not reliably established in public datasets due to under-reporting and lack of agent-level telemetry.

#### Why Existing Solutions Are Insufficient
* **Classifier/Filter Evasion:** Cross-Prompt Injection Attempt (XPIA) classifiers and link-redaction filters are probabilistic and were bypassed in CVE-2025-32711 using reference-style Markdown and formatting quirks [[3]](#ref-3).
* **IAM Least-Privilege Limits:** Even read-only scopes allow an agent to read sensitive documents and exfiltrate them via outbound HTTP/Markdown side channels if egress/tool-output boundaries are not enforced.

#### Source-Derived Facts vs. Hypotheses & Uncertainties
* **Source-Derived Facts:** LLMs lack architectural separation between instructions and data [[1]](#ref-1); OWASP LLM01:2025, LLM02:2025, LLM06:2025, and LLM07:2025 classify prompt injection, sensitive disclosure, excessive agency, and system prompt leakage as top operational risks [[2]](#ref-2); CVE-2025-32711 (CVSS 9.3) enabled zero-click exfiltration from M365 Copilot by bypassing XPIA and link filters [[3]](#ref-3)[[4]](#ref-4); Morris-II demonstrated zero-click self-replicating prompt worms [[5]](#ref-5).
* **Hypotheses & Uncertainties:** It is hypothesized that capability-based tool gating combined with immutable pre-execution context logging can reduce blast radius and restore post-incident attribution; however, latency overhead and false-positive rates of inline policy enforcement in multi-step agent loops remain unquantified across diverse enterprise workloads.

---

### Problem 2: Non-Determinism in LLM Inference & Forensic Replay Failure

#### Technical Mechanism
During incident response, DFIR analysts expect that re-running an identical input against an identical software artifact will reproduce the observed behavior. In LLM inference, this fails even when `temperature = 0` (greedy decoding) and a fixed `seed` are supplied:
* **Lack of Batch Invariance:** As demonstrated by Horace He and Thinking Machines Lab (September 2025) [[7]](#ref-7), the primary driver of inference non-determinism is not GPU thread concurrency in isolation, but **lack of batch invariance** in inference servers (e.g., vLLM, SGLang). Dynamic batching groups a target request with varying numbers of concurrent requests from other users based on real-time server load.
* **Floating-Point Non-Associativity:** Standard GPU kernels (attention, RMSNorm, matrix multiplication) alter tensor layouts and parallel reduction orders as batch size changes. Because floating-point addition is non-associative ($(a + b) + c \neq a + (b + c)$), microscopic rounding differences shift raw logit values [[7]](#ref-7). Near a token-selection boundary, a negligible logit shift flips the argmax token, causing cascading divergence across all subsequent generated tokens and downstream tool calls.
* **Inadequacy of `seed` and `system_fingerprint`:** API `seed` parameters only govern the pseudo-random number generator during sampling and cannot prevent floating-point logit drift upstream. Diagnostic metadata such as `system_fingerprint` indicates backend infrastructure shifts (hardware, drivers, kernel versions) rather than providing a mechanism for bitwise replay.

#### Why Conventional Host & Network DFIR Approaches Struggle
* Conventional DFIR relies on deterministic binary replay, memory-image analysis, or packet capture replay. None of these capture GPU kernel reduction orders or co-scheduled multi-tenant batch compositions in managed LLM APIs.
* Cloud inference providers update weights, quantization schemes, and serving kernels transparently, making historical outputs structurally irreproducible days or hours after an incident.

#### Operational Consequences
* **Inability to Reproduce Security Failures:** Investigators cannot reliably prove whether a harmful tool call or policy bypass was deterministic given the captured prompt, or a low-probability artifact of transient batching noise.
* **Weakened Root-Cause & Evidentiary Rigor:** Without bitwise reproducibility, internal audit reviews and regulatory post-mortems (e.g., under NIST AI 600-1 incident disclosure and measurement expectations [[8]](#ref-8)) cannot definitively separate model-level defects from environmental inference variance.

#### Who Experiences the Problem
DFIR investigators, AI safety/red-teaming engineers, compliance auditors, and MLOps teams operating self-hosted or API-consumed LLMs.

#### Frequency & Conditions Under Which It Occurs
* **Conditions:** Occurs routinely in production GPU inference clusters using dynamic/continuous batching, multi-tenant serving, or tensor parallelism whenever batch size or hardware/kernel state varies between the original run and the forensic replay [[7]](#ref-7).

#### Why Existing Solutions Are Insufficient
* **Batch-Invariant Kernels:** Custom batch-invariant kernels (e.g., Triton-based reductions) can achieve bitwise determinism, but impose latency and throughput penalties that prevent production inference engines from enabling them by default [[7]](#ref-7).
* **API Pinning:** Pinning model snapshots and `temperature=0` reduces variance but does not eliminate batching-induced drift on shared cloud endpoints.

#### Source-Derived Facts vs. Hypotheses & Uncertainties
* **Source-Derived Facts:** Thinking Machines Lab (Sept 2025) established that batch-size-dependent reduction orders combined with floating-point non-associativity cause non-determinism even at `temperature=0`, and that batch-invariant kernels incur performance trade-offs [[7]](#ref-7).
* **Hypotheses & Uncertainties:** Dedicated single-tenant replay sandboxes with fixed batch size (`batch_size=1`) or batch-invariant kernels are hypothesized to restore forensic replayability for self-hosted models; however, for closed-weight third-party LLM APIs, forensic replay remains fundamentally constrained unless providers expose verbatim token-logit traces or deterministic replay endpoints.

---

### Problem 3: RAG Poisoning Investigations & Vector-to-Source Attribution Gaps

#### Technical Mechanism
Retrieval-Augmented Generation (RAG) pipelines chunk source documents, compute dense vector embeddings, and store them in vector databases (e.g., Pinecone, Qdrant, Weaviate, pgvector) for top-$k$ similarity retrieval. Two coupled mechanisms create severe forensic blind spots:
* **Knowledge Corruption / RAG Poisoning (OWASP LLM04:2025 & LLM08:2025):** As demonstrated by Zou et al. in *PoisonedRAG* (arXiv:2402.07867; USENIX Security) [[9]](#ref-9), an attacker can craft a small number of malicious texts optimized to achieve high cosine/dot-product similarity to target queries and manipulate the LLM's generation. In experiments over corpora scaling to millions of documents, injecting **5 poisoned texts per target question** achieved roughly a **90% attack success rate** [[9]](#ref-9).
* **Vector-to-Source Provenance Loss & Embedding Inversion:** Vector databases store high-dimensional float arrays alongside optional, mutable JSON metadata. When ingestion pipelines lack cryptographic binding (e.g., content SHA-256, source URI, ingestion timestamp, uploader identity, and source ACLs) between the raw document, the text chunk, and the vector ID, investigators cannot trace a retrieved embedding back to its authoritative origin after a document is updated or deleted. Conversely, assuming embeddings are anonymized is false: Morris et al. (*Vec2Text*, EMNLP 2023 / arXiv:2310.06816) [[10]](#ref-10) demonstrated iterative embedding inversion capable of **exactly recovering 92% of 32-token text inputs** from dense embeddings, including PII from clinical notes.

#### Why Conventional Host & Network DFIR Approaches Struggle
* **Semantic Rather Than Syntactic Indicators:** Poisoned chunks rarely contain traditional malware signatures, shellcode, or known IOCs; they are natural-language sentences semantically tuned to hijack top-$k$ retrieval [[9]](#ref-9).
* **Mutable Index State:** Vector indices undergo continuous upserts, deletions, and HNSW/IVF graph re-indexing. By the time a DFIR team investigates an incident, the exact top-$k$ neighborhood that existed at query time $T_0$ may no longer exist.
* **Missing Access-Control Lineage:** Weak metadata filtering in shared vector stores (OWASP LLM08:2025) allows cross-tenant chunk leakage without leaving traditional database SQL-injection or file-access artifacts [[2]](#ref-2).

#### Operational Consequences
* Persistent, stealthy manipulation of enterprise AI outputs (e.g., falsified policy guidance, fraudulent payment instructions, biased medical/financial summaries) [[2]](#ref-2)[[9]](#ref-9).
* Inability to determine *which* external contributor, compromised SaaS connector, or stale sync job introduced a poisoned chunk.
* Confidentiality exposure if vector indices or embedding caches are exfiltrated and inverted via Vec2Text-style attacks [[10]](#ref-10).

#### Who Experiences the Problem
Enterprises operating internal knowledge-base RAG chatbots, MSSPs monitoring SaaS AI copilots, and data-governance/privacy teams.

#### Frequency & Conditions Under Which It Occurs
* **Conditions:** Occurs when RAG ingestion pipelines index user-generated, public, or multi-tenant data sources (wikis, ticketing systems, emails, public PDFs) without source-level cryptographic provenance, chunk-level ACL enforcement, or ingestion anomaly monitoring [[2]](#ref-2)[[9]](#ref-9).
* **Observed Efficacy:** Demonstrated at ~90% attack success rate with 5 poisoned texts per target query in *PoisonedRAG* [[9]](#ref-9), and 92% exact 32-token recovery in *Vec2Text* [[10]](#ref-10).

#### Why Existing Solutions Are Insufficient
* **Perplexity / Deduplication Defenses:** Zou et al. evaluated existing defenses against PoisonedRAG and found them insufficient against optimized black-box and white-box corpus corruption [[9]](#ref-9).
* **Standard Vector DB Logging:** Commercial vector databases log API request counts and latency, not immutable cryptographic lineage linking retrieved vector IDs to signed source documents and ingestion principals.

#### Source-Derived Facts vs. Hypotheses & Uncertainties
* **Source-Derived Facts:** *PoisonedRAG* achieved ~90% ASR with 5 poisoned texts per target question in million-document databases, bypassing tested defenses [[9]](#ref-9); *Vec2Text* achieved 92% exact recovery of 32-token inputs from embeddings [[10]](#ref-10); OWASP LLM08:2025 identifies vector poisoning, cross-context leaks, and embedding inversion as core RAG weaknesses [[2]](#ref-2).
* **Hypotheses & Uncertainties:** Binding every vector record to an immutable content hash, signed ingestion manifest, and query-time retrieval snapshot is hypothesized to enable deterministic source attribution; however, storage amplification and query-latency impact of cryptographic metadata verification at billion-vector scale remain unmeasured.

---

### Problem 4: Model Artifact Security — Deserialization RCE & Supply Chain Attestation Gaps

#### Technical Mechanism
ML models are distributed as serialized weight files across public and internal registries (e.g., Hugging Face Hub, NGC, Kaggle, S3). Two distinct failure modes affect model artifacts:
* **Pickle Deserialization Arbitrary Code Execution (OWASP LLM03:2025):** Legacy PyTorch checkpoints (`.bin`, `.pt`, `.pkl`) rely on Python's `pickle` module, a stack-based opcode virtual machine. Calling `torch.load()` on an untrusted pickle file executes embedded opcodes capable of importing arbitrary modules and spawning reverse shells [[11]](#ref-11).
* **Static Scanner Evasion (`nullifAI`):** Automated registry scanners such as Hugging Face's *PickleScan* inspect pickle opcodes against blocklists. In **February 2025**, ReversingLabs disclosed **nullifAI** [[11]](#ref-11), where malicious models on Hugging Face used **7z compression** (instead of standard ZIP) and intentionally malformed pickle structures. This format mismatch caused PickleScan to fail or skip deep inspection while still allowing permissive loaders to execute embedded reverse-shell payloads [[11]](#ref-11).
* **`safetensors` vs. Supply Chain Provenance Gaps:** Hugging Face's **`safetensors`** format eliminates deserialization RCE by storing a strict JSON header (shapes, dtypes, byte offsets) followed purely by contiguous raw tensor bytes, with zero executable opcodes [[12]](#ref-12). However, `safetensors` only guarantees *deserialization safety*; it does not prevent post-creation weight tampering, training-time backdoors/poisoning (OWASP LLM04:2025), or repository spoofing. While **OpenSSF Model Signing v1.0** (`sigstore/model-transparency`, released April 2025) [[13]](#ref-13)[[14]](#ref-14) and AI-BOM standards (**SPDX 3.0 AI/Dataset profiles**, **CycloneDX ML-BOM**) provide detached cryptographic signatures and structured dependency/dataset inventories, enterprise adoption remains fragmented.

#### Why Conventional Host & Network DFIR Approaches Struggle
* **Execution Within Legitimate ML Runtimes:** RCE occurs inside the `python` / `torch.load()` process during routine model loading, blending into normal MLOps container startup behavior.
* **Large Binary Artifacts:** Multi-gigabyte weight files are typically excluded from endpoint AV/EDR full-file hashing or SIEM payload inspection, leaving DFIR teams unable to verify whether a deployed weight file matches an upstream signed release.
* **Missing Training Lineage:** Even if a model file is intact, conventional host forensics cannot determine which base weights, fine-tuning scripts, or datasets produced a backdoored model without an AI-BOM/SLSA provenance record [[8]](#ref-8)[[13]](#ref-13).

#### Operational Consequences
* Immediate remote code execution and credential theft on developer workstations or GPU training/inference clusters upon loading compromised weights [[11]](#ref-11).
* Silent deployment of tampered or backdoored models when cryptographic verification is absent or bypassed.

#### Who Experiences the Problem
MLOps engineers, AI application developers, enterprise security/AppSec teams, and DFIR responders investigating compromised ML training or inference nodes.

#### Frequency & Conditions Under Which It Occurs
* **Conditions:** Occurs whenever teams load `.bin`/`.pt`/`.pkl` checkpoints without enforcing `safetensors` (`use_safetensors=True`), sandboxing, or cryptographic signature verification against trusted publisher identities [[11]](#ref-11)[[12]](#ref-12)[[13]](#ref-13).
* **Observed Incidents:** Actively exploited in the wild on Hugging Face (e.g., ReversingLabs `nullifAI` disclosure, February 2025) [[11]](#ref-11).

#### Why Existing Solutions Are Insufficient
* **Blocklist Static Scanners:** PickleScan and similar static analyzers suffer from a structural cat-and-mouse problem against polyglots, archive-format mismatches, and obfuscated opcodes [[11]](#ref-11).
* **`safetensors` Alone:** Eliminates deserialization RCE [[12]](#ref-12) but provides no cryptographic provenance, build attestation, or dataset lineage.
* **Cryptographic Signing Limits:** OpenSSF Model Signing [[13]](#ref-13)[[14]](#ref-14) establishes cryptographic integrity and publisher identity (who signed the weights), which is necessary for tamper detection but **not sufficient** for proving training-data safety or establishing legal admissibility in court without broader governance and chain-of-custody controls.

#### Source-Derived Facts vs. Hypotheses & Uncertainties
* **Source-Derived Facts:** `safetensors` contains no executable opcodes and supports zero-copy tensor loading [[12]](#ref-12); ReversingLabs disclosed in Feb 2025 that `nullifAI` bypassed Hugging Face PickleScan using 7z-compressed malformed pickle payloads [[11]](#ref-11); OpenSSF Model Signing v1.0 (`sigstore/model-transparency`, April 2025) provides detached Sigstore/PKI signatures for ML models [[13]](#ref-13)[[14]](#ref-14); NIST AI 600-1 (July 2024) emphasizes AIBOMs and training-data provenance across Govern/Map/Measure/Manage [[8]](#ref-8).
* **Hypotheses & Uncertainties:** Combining mandatory `safetensors` enforcement with OpenSSF Model Signing verification and SPDX 3.0 / CycloneDX ML-BOM admission controllers is hypothesized to close the deserialization and artifact-tampering gap; however, ecosystem coverage of signed third-party fine-tunes and performance overhead of hashing 70B+ parameter models at container startup require benchmarking.

---

### Problem 5: AI Execution Provenance, Causal DAGs & Counterfactual Replay Feasibility Gaps

#### Technical Mechanism
Investigating an autonomous agent incident requires answering causal attribution questions: *Did the unauthorized tool call result from a poisoned RAG chunk, a user prompt, a tool output, or stochastic model behavior?* Formally, this maps to a **Causal Directed Acyclic Graph (DAG)** linking User Query ($U$) $\rightarrow$ Retriever ($R_v$) $\rightarrow$ Retrieved Chunks ($D_i$) $\rightarrow$ Assembled Context ($C$) $\rightarrow$ Model Inference ($M$) $\rightarrow$ Output/Tool Call ($O$), enabling counterfactual testing ($do(D_{poison} \notin C)$).

In production, building and replaying this causal DAG fails due to three architectural gaps:
* **Opt-In Telemetry Blind Spots:** Emerging standards such as **OpenTelemetry (OTel) GenAI Semantic Conventions** (`gen_ai.operation.name`, `invoke_agent`, `execute_tool`, `chat`) standardize span hierarchy and metadata (model name, token counts, duration) [[15]](#ref-15). However, because prompt bodies, completions, retrieved documents, and tool payloads often contain PII or exceed span size limits, OTel treats full content capture as **opt-in events** [[15]](#ref-15). Default production traces therefore preserve the *shape* of execution without the *causal payload*.
* **Mutable External State:** Agents interact with live vector databases, SaaS APIs, and mutable memory stores. Unless every retrieved chunk, tool response, and system prompt version is immutably snapshotted at inference time, counterfactual replay cannot reconstruct the exact context $C$ that existed at $T_0$.
* **Compounded Non-Determinism:** As established in Problem 2, even with an immutable context snapshot, non-batch-invariant GPU inference introduces stochastic drift across multi-step agent loops [[7]](#ref-7), complicating deterministic counterfactual validation.

#### Why Conventional Host & Network DFIR Approaches Struggle
* Traditional APM and cloud audit logs (e.g., CloudTrail, HTTP access logs) lack semantic parent-child linking between a specific retrieved vector chunk, an intermediate LLM reasoning step, and a downstream API call.
* Without standardized provenance envelopes binding `trace_id`/`span_id` to immutable artifact hashes, DFIR analysts must manually correlate disparate application logs, vector DB queries, and SaaS audit trails.

#### Operational Consequences
* **Root-Cause Ambiguity:** Teams cannot definitively attribute whether an incident was caused by external corpus poisoning, user misuse, or model hallucination.
* **Regulatory & Audit Non-Compliance:** Inability to produce verifiable, end-to-end execution lineage undermines compliance with governance frameworks such as NIST AI 600-1 (content provenance, incident disclosure, and lifecycle traceability) [[8]](#ref-8).

#### Who Experiences the Problem
Incident responders, AI governance/compliance officers, MSSPs offering AI security monitoring, and platform engineers debugging multi-agent workflows.

#### Frequency & Conditions Under Which It Occurs
* **Conditions:** Occurs in virtually all production multi-step RAG and agentic deployments that rely on default OTel/APM telemetry (metadata-only without opt-in content/artifact capture) or lack immutable state snapshotting at tool and retrieval boundaries [[15]](#ref-15).

#### Why Existing Solutions Are Insufficient
* **OTel GenAI Conventions Alone:** Provide standardized structural spans (`invoke_agent`, `execute_tool`) [[15]](#ref-15) but do not mandate cryptographic hashing of retrieved chunks, immutable snapshot storage, or PII-safe forensic redaction/escrow.
* **Commercial LLM Observability Tools:** Focus on latency, cost, and prompt-engineering evaluation rather than tamper-evident forensic provenance or counterfactual replay over frozen vector/tool states.

#### Source-Derived Facts vs. Hypotheses & Uncertainties
* **Source-Derived Facts:** OpenTelemetry GenAI Semantic Conventions model agent workflows via `invoke_agent`, `execute_tool`, and `chat` spans, and explicitly treat prompt/completion content capture as opt-in due to privacy/PII concerns [[15]](#ref-15); NIST AI 600-1 (July 2024) defines provenance, traceability, AIBOMs, and incident disclosure as core risk-management actions [[8]](#ref-8); batch-invariance gaps limit deterministic replay [[7]](#ref-7).
* **Hypotheses & Uncertainties:** Extending OTel GenAI spans with content-addressed references (hashes of retrieved chunks, system prompts, and tool payloads stored in encrypted, access-controlled forensic escrow) is hypothesized to make causal DAG reconstruction and counterfactual replay feasible without bloating APM traces; however, storage cost, PII/GDPR redaction trade-offs, and replay accuracy under non-deterministic closed APIs remain open engineering questions.

---

## 3. Cross-Cutting Synthesis: DFIR Blind Spots for Architecture 05

| Problem Area | Primary Technical Mechanism | Conventional DFIR Blind Spot | Key R&D Requirement for Architecture 05 |
| :--- | :--- | :--- | :--- |
| **1. Agent Security & Context Leakage** | Data/instruction collapse (LLM01) + excessive agency (LLM06) | Valid service-account API calls mask hijacked intent; volatile prompt state | Capability-scoped tool proxies + pre-execution context/intent capture |
| **2. LLM Inference Non-Determinism** | Non-batch-invariant GPU kernels + FP non-associativity | Re-running inputs fails to reproduce historical outputs/tool calls | Token/logit trace capture + batch-invariant or `batch_size=1` replay |
| **3. RAG Poisoning & Attribution** | Optimized corpus corruption (*PoisonedRAG*) + mutable vector indices | Natural-language payloads lack IOCs; index mutates post-incident | Cryptographic chunk-to-source binding + immutable retrieval snapshots |
| **4. Model Artifact Security** | Pickle opcode RCE (`nullifAI` 7z bypass) + missing AI-BOMs | Runtime RCE inside `torch.load()`; huge binaries skipped by EDR | Mandatory `safetensors` + OpenSSF Model Signing + SPDX 3.0/ML-BOM |
| **5. Execution Provenance & Causal DAGs** | Opt-in OTel content capture + mutable external tool/RAG state | Spans record latency/tokens, not causal inputs/retrieved artifacts | Content-addressed forensic escrow linked to OTel `gen_ai.*` spans |

---

## 4. Primary References

1. <a id="ref-1"></a>Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (February 2023). *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*. arXiv:2302.12173. [https://arxiv.org/abs/2302.12173](https://arxiv.org/abs/2302.12173)
2. <a id="ref-2"></a>OWASP GenAI Security Project. (November 17–18, 2024). *OWASP Top 10 for Large Language Model Applications (2025 v2.0)*. [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/) and [https://genai.owasp.org/](https://genai.owasp.org/)
3. <a id="ref-3"></a>Aim Security (Aim Labs). (June 2025). *EchoLeak: First Zero-Click Indirect Prompt Injection Vulnerability in Microsoft 365 Copilot (CVE-2025-32711)*. [https://www.aim.security/lp/aim-labs-echoleak-m365](https://www.aim.security/lp/aim-labs-echoleak-m365)
4. <a id="ref-4"></a>Microsoft Security Response Center (MSRC). (June 2025). *Security Update Guide: CVE-2025-32711 — Microsoft 365 Copilot Information Disclosure Vulnerability*. [https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32711](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32711)
5. <a id="ref-5"></a>Cohen, S., Bitton, R., & Nassi, B. (March 2024). *Here Comes The AI Worm: Unleashing Zero-click Worms that Target GenAI-Powered Applications*. arXiv:2403.02817. [https://arxiv.org/abs/2403.02817](https://arxiv.org/abs/2403.02817)
6. <a id="ref-6"></a>PromptArmor. (August 20, 2024). *Data Exfiltration from Slack AI via Indirect Prompt Injection*. [https://www.promptarmor.com/blog/data-exfiltration-from-slack-ai-via-indirect-prompt-injection](https://www.promptarmor.com/blog/data-exfiltration-from-slack-ai-via-indirect-prompt-injection)
7. <a id="ref-7"></a>He, H., & Thinking Machines Lab. (September 2025). *Defeating Nondeterminism in LLM Inference*. [https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/)
8. <a id="ref-8"></a>National Institute of Standards and Technology (NIST). (July 26, 2024). *Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile (NIST AI 600-1)*. DOI: `10.6028/NIST.AI.600-1`. [https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf)
9. <a id="ref-9"></a>Zou, W., Geng, R., Wang, B., & Jia, J. (February 2024; 34th USENIX Security Symposium). *PoisonedRAG: Knowledge Corruption Attacks to Retrieval-Augmented Generation of Large Language Models*. arXiv:2402.07867. [https://arxiv.org/abs/2402.07867](https://arxiv.org/abs/2402.07867)
10. <a id="ref-10"></a>Morris, J. X., Kuleshov, V., Shmatikov, V., & Rush, A. M. (October 2023; EMNLP 2023). *Text Embeddings Reveal (Almost) As Much As Text*. arXiv:2310.06816. [https://arxiv.org/abs/2310.06816](https://arxiv.org/abs/2310.06816)
11. <a id="ref-11"></a>ReversingLabs. (February 6, 2025). *nullifAI: Malicious ML Models on Hugging Face Bypassing PickleScan via 7z/Pickle Format Mismatches*. [https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)
12. <a id="ref-12"></a>Hugging Face. (Accessed 2026-12-07). *Safetensors Documentation*. [https://huggingface.co/docs/safetensors](https://huggingface.co/docs/safetensors)
13. <a id="ref-13"></a>Open Source Security Foundation (OpenSSF). (April 4, 2025). *Launch of Model Signing v1.0: OpenSSF AI/ML Working Group Secures the Machine Learning Supply Chain*. [https://openssf.org/blog/2025/04/04/launch-of-model-signing-v1-0-openssf-ai-ml-working-group-secures-the-machine-learning-supply-chain/](https://openssf.org/blog/2025/04/04/launch-of-model-signing-v1-0-openssf-ai-ml-working-group-secures-the-machine-learning-supply-chain/)
14. <a id="ref-14"></a>Sigstore / OpenSSF AI/ML Working Group. (2025; Accessed 2026-12-07). *Model Transparency (`sigstore/model-transparency`)*. [https://github.com/sigstore/model-transparency](https://github.com/sigstore/model-transparency)
15. <a id="ref-15"></a>OpenTelemetry. (Accessed 2026-12-07). *OpenTelemetry Semantic Conventions for Generative AI (`semantic-conventions-genai`)*. [https://github.com/open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai) (migrated from [https://opentelemetry.io/docs/specs/semconv/gen-ai/](https://opentelemetry.io/docs/specs/semconv/gen-ai/)).
