# Technology Decision Records (Section 7)

**Initiative:** Next-Generation Cloud Forensics Architectures (Stage 4 Cross-Architecture Synthesis)  
**Scope:** Formal Technology Decision Records (TDRs) for every major technology choice across **Architectures 01–05**, adhering to `TD-001` (Open-Source-First & Single-Developer Scope) and avoiding unnecessary complexity.

---

### TDR-01: Event Normalization & Streaming Pipeline (`Tenzir` + `OCSF v1.x` + `OTel Weaver/OPA Rego`)
* **Selected Technology:** `Tenzir` (`tenzir-node`, TQL) with `OCSF v1.x` schemas and an `OTel Weaver`-inspired `OPA/Rego` schema drift gate.
* **Alternatives Considered:** Cribl Stream (proprietary/credit-priced), Fluent Bit / Vector (lack native OCSF casting + Iceberg REST commit), Apache NiFi / Spark Streaming (heavy JVM/cluster footprint), zero-shot LLM auto-mapping (hallucination risk).
* **Reason:** Tenzir provides native C++/Arrow streaming performance, built-in `ocsf_cast` normalization, and direct `to_iceberg` REST catalog writes in a single lightweight container (~512 MB–1.5 GB RAM). Pairing it with deterministic OPA/Rego drift gating (`OQ-02.1`) prevents silent `unmapped` key inflation without LLM hallucinations.
* **Advantages:** Zero JVM, `Apache-2.0` licensed, native Arrow/Parquet pipeline, unit-testable Rego drift policies in CI/CD.
* **Disadvantages:** Smaller community connector ecosystem than Logstash/Cribl; custom TQL mappings must be maintained for niche SaaS sources.
* **Development Cost:** Low–Medium (~300–500 LOC TQL + Rego policies per connector).
* **Hardware Requirements:** 1–2 vCPU, 512 MB–1.5 GB RAM.
* **Known Limitations:** Cannot recover upstream provider events that expired before collector onboarding (e.g., 24h Salesforce `EventLogFile` without Shield).

### TDR-02: Analytical Lakehouse & Query Engine (`Apache Iceberg REST` + `PyIceberg` + `DuckDB`)
* **Selected Technology:** `Apache Iceberg` (REST Catalog + Parquet/Zstd) queried via `PyIceberg` + `DuckDB`.
* **Alternatives Considered:** Elasticsearch / OpenSearch as primary store (high RAM/cost, shard limits), Apache Spark / Trino (heavy JVM cluster), commercial SIEMs (Sentinel $2.05–$4.30/GB, Splunk).
* **Reason:** Decouples storage from compute on open Parquet/Zstd files, supports ACID snapshots and hidden partitioning (`[class_uid, day(time)]`), and enables fast local/single-VM analytical SQL and graph stitching in `DuckDB` without a JVM cluster.
* **Advantages:** Open table format, zero per-GB ingestion licensing, 180-day CISA CSRB retention at object-storage prices, predicate/projection pushdown.
* **Disadvantages:** Requires periodic small-file compaction (`>500` files/partition) to sustain DuckDB scan speed.
* **Development Cost:** Low (~300–400 LOC Python for Iceberg scan-to-DuckDB bridge + compaction daemon).
* **Hardware Requirements:** 2–4 vCPU, 1–2 GB RAM (for `iceberg-rest` + `DuckDB` queries).
* **Known Limitations:** Not suited for sub-second operational alerting (handled inline by Arch 03/05).

### TDR-03: Object Storage & WORM Evidence Store (`MinIO` / `AWS S3 Object Lock`)
* **Selected Technology:** S3-compatible object storage (`MinIO` with Object Lock locally; `AWS S3 Object Lock` / GCS Bucket Lock in cloud).
* **Alternatives Considered:** POSIX NFS/local filesystem only (lacks WORM immutability), Ceph RGW (too complex for single-dev lab).
* **Reason:** Provides a single `s3://` contract across Arch 01 (CRIU/AVML), Arch 02 (Iceberg hot/cold), Arch 04 (PII Vault), and Arch 05 (AES-GCM escrow), with native WORM Object Lock support in both local Docker (`MinIO`) and cloud (`S3`).
* **Advantages:** Identical API locally and in cloud; hardware-independent; supports Compliance/Governance retention locks.
* **Disadvantages:** `MinIO` community edition is `AGPL-3.0` (acceptable for internal/research deployment, though SaaS redistribution requires care).
* **Development Cost:** Minimal (configuration + standard `boto3`/`obstore` SDK).
* **Hardware Requirements:** ~512 MB RAM locally; NVMe/disk sized to test corpus (50–200 GB).
* **Known Limitations:** Object Lock provides tamper-evidence from upload time onward, not pre-acquisition authenticity (`TD-003`).

### TDR-04: Cryptographic Integrity, Merkle Custody & LTV Timestamping (`SoftHSM2/KMS` + `Rekor v2/immudb` + `sigstore/timestamp-authority`)
* **Selected Technology:** 3-method `SignerInterface` (`SoftHSM2` locally / Cloud KMS `ECDSA_SHA_384`), private `Rekor v2 (Tessera)` or `immudb` + `C2SP tlog-witness`, and `sigstore/timestamp-authority` with automated **ETSI EN 319 142 LTV** `/DSS` renewal.
* **Alternatives Considered:** Public `rekor.sigstore.dev` (leaks case metadata), public blockchains (cost/privacy/GDPR conflict), raw `openssl ts` without `/DSS` archival (breaks when TSA certs expire in 1–5 years).
* **Reason:** Solves `RSK-04` (TSA cert expiration + OCSP/CRL disappearance) while keeping sensitive case metadata private and abstracting HSM/KMS behind a 3-method interface for solo-dev testing.
* **Advantages:** Verifiable inclusion/consistency proofs, automated LTV renewal before cert expiry, `Apache-2.0` stack.
* **Disadvantages:** Private transparency logs have lower external witness diversity than public logs unless paired with cross-account/third-party C2SP witnesses.
* **Development Cost:** Medium (~600–800 LOC Python/Go for `SignerInterface`, LTV scheduler, and `asn1crypto` `/DSS` bundler).
* **Hardware Requirements:** ~512 MB–1 GB RAM for `immudb`/`Rekor` + `tsa` + `SoftHSM2`.
* **Known Limitations:** Does **not** confer automatic FRE 901/902 legal admissibility (`TD-003`) or resolve EDPB vs. CNIL GDPR Art. 17 ambiguity (`OQ-04.1`).

### TDR-05: Identity Provider, Token Exchange & Revocation Signaling (`Keycloak 26.2+` + `OpenID SSF/CAEP` + `SSE`)
* **Selected Technology:** `Keycloak 26.2+` (RFC 8693 Standard Token Exchange + RFC 9449 DPoP + Java Event SPI), Python/Go `Revocation Broker` with `SSE` delta push, and `OpenID SSF 1.0 / CAEP 1.0` (`draft-nandakumar-oauth-delegation-revocation-01`).
* **Alternatives Considered:** Per-request RFC 7662 Token Introspection (high p99 latency, IdP bottleneck), ultra-short 60 s JWT TTLs alone (no immediate sub-second branch pruning), proprietary commercial ITDR/CIEM.
* **Reason:** Enables sub-second (`<1 s`) branch-level pruning of already-minted stateless downstream JWTs (`OQ-03.3`) with `0%` sibling-branch disruption and $O(1)$ local gateway verification.
* **Advantages:** Standards-aligned, reproducible on 1 VM/laptop, zero commercial licenses.
* **Disadvantages:** Requires per-hop DPoP key pairs and per-branch RFC 8693 tokens (breaks if orchestrators cache/reuse a single `jti` across siblings).
* **Development Cost:** Medium (~1,800–2,500 LOC across Event SPI, Broker DAG, Gateway filter, and simulator).
* **Hardware Requirements:** 4 vCPU, ~2.5 GB RAM (`Keycloak` ~1 GB + services ~1.5 GB).
* **Known Limitations:** Cannot revoke tokens sent directly to unmediated, non-SSF third-party SaaS APIs.

### TDR-06: Policy-as-Code & PII Governance (`OPA/Rego` + `Microsoft Presidio` + `HMAC-SHA-256`)
* **Selected Technology:** `Open Policy Agent (OPA)` (`Apache-2.0`) for residency/egress and schema-drift gates; `Microsoft Presidio` (`MIT`) + `langdetect` + case-scoped `HMAC-SHA-256` canonical tokenizer.
* **Alternatives Considered:** Hardcoded Python `if/else` rules (poor auditability), default Presidio redaction without canonicalization (breaks cross-log correlation and DKIM/JWT verification).
* **Reason:** OPA provides declarative, unit-testable (`opa test`) residency and drift policies with masked decision logs; canonicalized HMAC tokenization preserves cross-log entity linking while isolating raw PII in the sovereign vault.
* **Advantages:** Lightweight single Go binary (`opa`), deterministic entity linking across logs, detached original-payload proofs preserve pre-redaction DKIM/JWT status.
* **Disadvantages:** Presidio's default NER models are English-centric and require language-specific spaCy/Stanza models + custom regexes for regional IDs.
* **Development Cost:** Low–Medium (~300 LOC Python canonicalizer + Rego policy packs).
* **Hardware Requirements:** ~512 MB–1 GB RAM (Presidio NER models).
* **Known Limitations:** Intra-incident quasi-identifiers (timestamps + ASN) remain linkable if combined with external auxiliary data.

### TDR-07: Case Management & DFIR Timeline Workbench (`DFIR-IRIS` + `Timesketch`)
* **Selected Technology:** `DFIR-IRIS` (`LGPL-3.0`) for dual-track case/dossier management (Arch 04) and `Timesketch` (`Apache-2.0`) for interactive POI timeline/graph pivoting (Arch 02/03/05).
* **Alternatives Considered:** TheHive (commercial licensing restrictions in newer versions), Splunk/Kibana raw log indices (cost/shard bloat).
* **Reason:** `DFIR-IRIS` supports RBAC-isolated case tracks and REST `/api/v2` evidence attachment; `Timesketch` excels at analyst timeline pivoting when fed minimal POI subgraphs strictly `<150` timelines/Sketch.
* **Advantages:** Mature open-source DFIR tools with official Docker Compose stacks and Python APIs.
* **Disadvantages:** `Timesketch` hits OpenSearch shard degradation above ~150 timelines/Sketch, requiring strict pre-export subgraph consolidation.
* **Development Cost:** Low (~200–300 LOC Python export/dossier adapters).
* **Hardware Requirements:** ~4–6 GB RAM for `Timesketch` + single-node OpenSearch; ~1–2 GB RAM for `DFIR-IRIS`.
* **Known Limitations:** Technical RBAC in `DFIR-IRIS` does not substitute for proper outside-counsel SOWs under *Capital One* / *Rutter's*.

### TDR-08: Container & Host Forensic Acquisition (`KEP-2008 /checkpoint` + `CRIU` + `AVML` + `Volatility 3` + `Velociraptor`)
* **Selected Technology:** Kubernetes `v1.30+` KEP-2008 `/checkpoint` + `CRIU` (strictly offline inspection via `checkpointctl`), `AVML`, `dwarf2json` ISF cache, `Volatility 3`, `Velociraptor`, and `AWS EBS Direct APIs`.
* **Alternatives Considered:** Live `criu restore` (insecure `seccomp`/capability bypass risk), reactive `vmlinux` symbol hunting (fails on stripped cloud AMIs), volume-attach disk forensics (slow, violates isolation).
* **Reason:** Uses native K8s/cloud APIs and pre-staged `dwarf2json` symbols to beat the "forensic shredder effect" on managed nodes while enforcing offline-only CRIU inspection.
* **Advantages:** 100% open-source, testable locally on `kind`/`k3d` before AWS EKS deployment.
* **Disadvantages:** KEP-2008 checkpoints one container at a time (no multi-container pod atomicity); `AVML` 16–64 GB dumps exceed 30 s Spot eviction windows.
* **Development Cost:** Medium–High (~1,200–1,800 LOC Go/Python for Capture Controller, DaemonSet budget guard, and Volatility 3 cgroup plugin).
* **Hardware Requirements:** 16–32 GB RAM workstation for local `kind` + triage sandbox; multi-node EKS for 16–32 GB `OQ-01.1` benchmarks.
* **Known Limitations:** Strictly excluded on AWS Fargate / restricted GKE Autopilot (`OQ-01.2`), and cannot pause `kubelet` `SIGKILL` or Spot reclaims (Category E).

### TDR-09: AI Execution Serving, Vector Provenance & Replay (`vLLM` + `Qdrant` + `OTel` + `OpenSSF Model Signing` + `CAR/RAGOrigin`)
* **Selected Technology:** Self-hosted `vLLM` (`VLLM_BATCH_INVARIANT=1` / `LLM-42`), `Qdrant` (payload indexes + `Snapshots API`), `opentelemetry-python` `SpanProcessor`, `OpenSSF Model Signing v1.0` + `Safetensors` + `Fickling`, and `CAR` / `RAGOrigin`.
* **Alternatives Considered:** Closed-weight SaaS LLM APIs (bitwise replay infeasible — Category E), LangSmith/Arize proprietary tracing (vendor lock-in, omits encrypted escrow), legacy `.pt`/`.pkl` loading (vulnerable to `nullifAI` bypasses).
* **Reason:** Provides end-to-end cryptographic binding from model weights $\rightarrow$ RAG retrieval $\rightarrow$ OTel/MCP escrow $\rightarrow$ counterfactual causal attribution (`OQ-05.4`) on a self-hosted open-weight stack.
* **Advantages:** $<15\text{ ms}$ p99 inline proxy target; decouples sensitive payloads into `AES-256-GCM` escrow; quarantines unsafe pickle files.
* **Disadvantages:** Counterfactual ablation (`CAR`/`RAGOrigin`) incurs $O(k)$ to $O(N \cdot k)$ post-incident GPU replay cost.
* **Development Cost:** Medium (~1,200–1,600 LOC Python for `SpanProcessor`, MCP middleware, escrow, and `CAR`/`RAGOrigin` runner).
* **Hardware Requirements:** GPU workstation/VM (e.g., 16–24 GB VRAM for 7B–8B quantized `vLLM` lab tests; multi-GPU for 70B `OQ-05.3`).
* **Known Limitations:** Closed-weight APIs excluded (`OQ-05.2`); billion-vector HNSW provenance deferred (`OQ-05.1`).

### TDR-10: Shared Service Runtime & Local Orchestration (`Python 3.11/3.12 FastAPI` + `Go` + `Docker Compose` + `OpenTofu`)
* **Selected Technology:** `Python 3.11/3.12` (`FastAPI`, `httpx`, `cryptography`, `pyiceberg`) for analytical/control APIs, `Go` for low-overhead node/gateway agents where needed, `Docker Compose` / `kind` for local labs, and `OpenTofu`/`Terraform` for enclave IaC.
* **Alternatives Considered:** Java/Spring Boot or Rust microservices (higher solo-dev iteration cost for Python-native ML/DFIR libraries like `PyIceberg`, `Volatility 3`, `Presidio`).
* **Reason:** Maximizes single-developer velocity (`TD-001`) by aligning with the native ecosystems of `PyIceberg`, `DuckDB`, `Presidio`, `Volatility 3`, `OpenTelemetry`, and `vLLM`.
* **Advantages:** Minimal context switching, rapid prototyping, easy `docker compose up` reproducibility.
* **Disadvantages:** Python GIL limits CPU-bound concurrency (mitigated by `DuckDB` C++ engine and `Go` for node/gateway hot paths).
* **Development Cost:** Low (standard tooling).
* **Hardware Requirements:** 4–8 vCPU, 8–32 GB RAM depending on which architecture stack is active.
* **Known Limitations:** None beyond standard container/VM resource limits.
