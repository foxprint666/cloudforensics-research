# Section 6: Minimum Viable Research Demonstrations (MVRDs)

> **Scope & Grounding:** Defines a concrete, reproducible, falsifiable Minimum Viable Research Demonstration (MVRD) for each of the 5 architectures, tailored to the single-developer workstation (`15.71 GiB` RAM, `8 GB` RTX 5050 Laptop GPU, `$0` local cloud budget) as established in [`architecture_01_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_01_feasibility.md) through [`architecture_05_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_05_feasibility.md).

---

## 6.1 Architecture 01: Ephemeral Cloud & Container Triage

* **Concrete Research Question:** Can defender-triggered sequencing (`Falco` -> `Falco Talon` -> `NetworkPolicy` + deferred delete) combined with KEP-2008 `/checkpoint` and offline `checkpointctl`/`OverlayFS` whiteout reconstruction recover fileless (`memfd_create`) payloads and deleted `upperdir` artifacts before `kubelet` `SIGKILL` (`30 s` grace) on a local `kind` cluster?
* **Working System (`$0` Local, Staggered Execution):**
  1. Single-node `kind` cluster (`v1.31+`, custom `kindest/node` with `criu` installed) in WSL2 (`.wslconfig` `memory=10GB`).
  2. `Falco` (`modern_ebpf`) + `Falco Talon` calling a Python (`FastAPI`) `Capture Controller`.
  3. Privileged `Acquisition DaemonSet` invoking `POST /checkpoint`, hashing `.tar` with `SHA-256`, and streaming to local `MinIO` (Object Lock enabled).
  4. Offline Docker Compose Triage Sandbox (`checkpointctl` + `OverlayFS` whiteout parser + `Volatility 3` in `python:3.12-slim` + headless `Velociraptor` VQL), launched after stopping `kind`/Falco.
* **Reproducible Test Scenario:** Deploy a synthetic target pod (`512 MB–2 GB` RSS) that allocates a `memfd_create` payload, writes a canary secret to heap, drops a binary into `/tmp`, and deletes it (`rm` creating a `.wh.` whiteout). Trigger `Falco` detection and compare **(a) Unsequenced Baseline** (`Falco Talon` immediate `kubectl delete pod`) vs. **(b) Sequenced Arch 01** (`NetworkPolicy` quarantine -> `POST /checkpoint` -> `MinIO` upload -> `kubectl delete pod`).
* **Measurable Metrics:**
  1. End-to-end capture latency ($T_{\text{freeze}} + T_{\text{stream}}$) vs. `30 s` budget ($N=10$–$20$ local runs).
  2. Artifact Recovery Rate (% of `memfd`, heap canary, and `.wh.*` deleted files recovered).
  3. `SHA-256` `EvidenceManifest` integrity match rate (`MinIO` WORM vs. Triage Sandbox).
* **Baseline:** Unsequenced `Falco Talon` pod deletion (expected `0%` volatile memory/whiteout recovery post-`SIGKILL`).
* **Expected Evidence:** Signed `EvidenceManifest` JSON, `checkpointctl inspect` output showing `memfd` and `.wh.*` recovery, `Volatility 3` `linux.pslist` output with `isf_resolution_status: "cached_hit"`, and latency distribution boxplots.
* **Explicit Limitations:** Does **not** validate `16–32 GB` `OQ-01.1` scaling (blocked by 15.71 GiB RAM ceiling), 10–12.5 Gbps AWS ENI-to-S3 contention, `EBS Direct APIs`, or `ASG Terminating:Wait`. Requires WSL2 kernel verification/rebuild if `CONFIG_CHECKPOINT_RESTORE` or `CONFIG_DEBUG_INFO_BTF` is disabled.

---

## 6.2 Architecture 02: Edge-Pruned OCSF Lakehouse & Causality Stitcher

* **Concrete Research Question:** Can a local, JVM-free lakehouse (`Tenzir` + `Apache Iceberg` + `DuckDB`) achieve $\ge 70\%$ hot-tier byte reduction with `0.0%` causal-pivot drops (`OQ-02.3`), `100%` drift detection (`OQ-02.1`), and $\ge 0.95$ Precision / $\ge 0.98$ Recall at 100% anchors with graceful degradation at 0% anchors (`OQ-02.2`), while exporting `<= 25` timelines/Sketch to Timesketch?
* **Working System (`$0` Local, Staged 2-Profile Docker Compose):**
  * **Profile A (`ingest-stitch`, `~3.75 GB`):** `tenzir-node` (2 GB cap), `tabulario/iceberg-rest` (0.25 GB), `minio` (0.5 GB), `stitcher-api` (`python:3.12-slim` + `PyIceberg`/`DuckDB`/`NetworkX`, 1 GB) + `opa` container.
  * **Profile B (`workbench`, `~4.85 GB`):** `timesketch` + `opensearch` (`-Xms1536m -Xmx1536m`, 3 GB cap, `vm.max_map_count=262144`) + `postgres` + `redis`, spun up after Profile A pauses.
* **Reproducible Test Scenario:** Generate `100,000` synthetic events spanning **3 core sources** (Okta System Log, AWS CloudTrail Management + S3 Data Events, Salesforce `EventLogFile`) containing **3 multi-hop identity-chaining attack scenarios** (including low-entropy `S3:GetObject` exfiltration), 1 injected Salesforce `unmapped` schema drift mutation, and 1 shared corporate NAT egress noise burst across `100%` and `0%` anchor ablation tiers.
* **Measurable Metrics:**
  1. Hot-tier byte reduction ratio $R_{\text{bytes}}$ and Causal-Pivot False-Drop Rate (`0.0%` target).
  2. Cold Rehydration Integrity (`SHA256(raw_data) == raw_sha256` = `100%`).
  3. Rego drift gate detection rate (`100%` at `unmapped_key_ratio > 0.15`, `<5 s` per 10k events).
  4. Subgraph Precision/Recall and Timesketch timeline count (`<= 25` timelines/Sketch).
* **Baseline:** Unpruned OCSF Parquet/JSON ingestion (`0%` field pruning) and `RADAR` (`arXiv:2609.31292`) `14.4%` rare-trace drop rate reported in Stage 3/4.
* **Expected Evidence:** Reproducible DuckDB/PyIceberg metric tables, `opa eval` exit code `2` drift logs, verified `hash_verified: true` cold rehydration JSONs, and a Timesketch Sketch API export/screenshot showing `<= 25` timelines.
* **Explicit Limitations:** Synthetic data only (no live enterprise SaaS tenants); staged container execution due to 15.71 GiB host RAM; 3-source MVRD scope defers Google Workspace, Entra ID, and GCP Audit connectors to post-MVRD expansion; cryptographic hashes establish tamper-evidence only, not automatic legal admissibility (`TD-003`).

---

## 6.3 Architecture 03: Federated Token-Lineage & Cascading Delegation Revocation

* **Concrete Research Question:** Can a lineage-indexed CAEP/SSF revocation broker paired with an inline SSE-synced MCP gateway terminate already-minted stateless downstream JWTs (`exp = 900s`) across a compromised multi-hop agent branch in **$<1\text{ s}$** with **$0\%$ sibling-agent disruption** and **$\ge 5\times$ lower p99 latency** than per-request RFC 7662 introspection?
* **Working System (`$0` Local, Single Tuned Compose Stack, `~3.5–4.5 GiB`):** `postgres:16-alpine` + `keycloak:26.2` (`mem_limit: 1280m`, `-Xms512m -Xmx896m`, with multi-stage Maven-built Event SPI JAR) + `revocation-broker` (`python:3.12-slim`, `FastAPI` + `sqlite3` WAL) + `mcp-gateway` (`python:3.12-slim`) + `agent-simulator` & `mock-mcp` (`modelcontextprotocol/python-sdk`). *(Defers the DuckDB CloudTrail/edge-`JA4` Correlator to post-MVRD.)*
* **Reproducible Test Scenario:** `Agent A` mints distinct RFC 8693 branch tokens (with DPoP choreography) for `Agent B -> Agent C` and sibling `Agent D`. `Agent C` and `Agent D` each sustain `20 RPS` `tools/call` requests against `Mock MCP`. At $t = T_{\text{rev}}$, `POST /api/v1/revocations/branch` revokes `jti_B`. Include synthetic `50–250 ms` SSE jitter and `100` concurrent mint-vs-revoke race trials.
* **Measurable Metrics:**
  1. Three-plane separation: Notification delivery ($T_{\text{set}}$), Token invalidation ($T_{\text{sync}}$), and Actual Resource Access Enforcement ($T_{401} - T_{\text{rev}} < 1,000\text{ ms}$).
  2. Sibling error rate (`Agent D` = `0.0%`) and `Mock MCP` post-sync call count (`0`).
  3. Gateway p99 latency overhead (`<2 ms` vs. RFC 7662 `>10–25 ms`) and mint-vs-revoke race leakage (`0%`).
* **Baseline:** (A) Upstream Keycloak `/revoke` only (stateless `T_C` succeeds for 15 min); (B) Synchronous per-request RFC 7662 `/introspect` at Gateway; (C) `60 s` ultra-short JWT TTL without broker.
* **Expected Evidence:** Time-series plot showing `Agent C` dropping from `200 OK` to `401` in `<200 ms` local (`<1,000 ms` with injected 200 ms SSE jitter), `0` post-sync tool calls reaching `Mock MCP`, `0.0%` errors on `Agent D`, and a p99 latency curve (`<2 ms` vs. RFC 7662).
* **Explicit Limitations:** (1) Proves enforcement **only** for gateway-mediated MCP/API calls (unmediated third-party SaaS remains bounded by `exp`); (2) assumes orchestrators mint per-branch `jti`s rather than caching shared tokens; (3) localhost Docker clock alignment flatters WAN propagation unless synthetic jitter is injected.

---

## 6.4 Architecture 04: Sovereign Evidence Custody & Dual-Track Decision-Support Sidecar

* **Concrete Research Question:** Can a single-developer, zero-egress custody sidecar using schema-canonicalized `HMAC-SHA-256` tokenization, detached `SHA-384` proofs, `immudb` verifiable logs, and automated `pyhanko` ETSI EN 319 142 `/DSS` re-timestamping preserve $\ge 85\%$ cross-log kill-chain entity-resolution F1, $100\%$ LTV offline validity across 3 simulated TSA rotations, and $100\%$ Merkle consistency after per-subject crypto-shredding?
* **Working System (`$0` Local, Staged 2-Profile Compose + `uv` Python 3.12):**
  * **Profile A (Custody & LTV Core, `~3.0–3.5 GB`):** `OPA`, `Presidio` (`en_core_web_sm`), `FastAPI` Canonicalizer + Detached Proof Engine, `MinIO` Object Lock (`1.5G` cap), `immudb` (`1G` cap), and local OpenSSL/`sigstore/timestamp-authority` 60s-TTL test CA + OCSP responder.
  * **Profile B (Dossier & RBAC Verification, `~2.5–3.5 GB`):** `DFIR-IRIS` (`iris-web` 6-container stack) run after Profile A exports signed custody bundles.
* **Reproducible Test Scenario:** Ingest `1,000+` synthetic multi-source breach events (OTRF CloudTrail JSON + synthetic Okta, Nginx, and DKIM-signed `.eml` with embedded JWTs and injected format variance), execute 3 compressed 60-second TSA certificate rotations with OCSP shutdowns, trigger a simulated GDPR Art. 17 crypto-shred of one target subject's `DEK_subject`, and export dual-track dossiers to `DFIR-IRIS`.
* **Measurable Metrics:**
  1. Cross-Log Entity-Resolution F1 ($\ge 85\%$ vs. unredacted ground truth) + $100\%$ in-enclave DKIM/JWT/`SHA-384` verification.
  2. LTV Survival ($100\%$ `VALID` offline `pyhanko` validation after 3 TSA expirations and OCSP shutdown).
  3. Crypto-Shredding & Merkle Integrity ($100\%$ `InvalidTag` decryption failure post-shred; $100\%$ `immudb` `VerifiableGet` pass).
  4. OPA gate latency (`<10 ms` p99), `0%` raw PII in Decision/Merkle logs, and `0%` unauthorized Track B reads.
* **Baseline:** (1) Default Presidio salted hashing without canonicalization (`User@Corp.com` $\neq$ `user@corp.com`); (2) Raw `openssl ts` `.tsr` without `/DSS` archival or `/DocTimeStamp` renewal (decays to `INDETERMINATE`); (3) Single-track unisolated case export.
* **Expected Evidence:** Quantitative benchmark tables (F1, p50/p99 latency, LTV `VALID` vs. `INDETERMINATE` counts), `immudb` consistency proof logs, `InvalidTag` post-shred verification logs, and `DFIR-IRIS` RBAC test output.
* **Explicit Limitations:** Uses `en_core_web_sm` and staged Compose profiles due to `15.71 GiB` host RAM; uses `immudb` rather than `Rekor v2` + `omniwitness` and local Tink rather than `SoftHSM2`/Cloud KMS; **Category E boundaries preserved** (proves cryptographic tamper-evidence and technical isolation only—not FRE 901/902 admissibility, eIDAS QTSP equivalence, GDPR Art. 17 DPA acceptance, or privilege immunity).

---

## 6.5 Architecture 05: AI Execution Flight Recorder

* **Concrete Research Question (`OQ-05.4` Scoped):** Can an inline OTel `ForensicEscrowSpanProcessor` (`<15 ms` p99 overhead) paired with query-time Qdrant `RetrievalManifest` + `Snapshots API` freezing and counterfactual `do_context` ablation achieve $\ge 95\%$ top-1 root-cause chunk attribution after post-incident deletion of poisoned RAG documents?
* **Working System (`$0` Local Downsized Stack; optional `$7–$16` Cloud `vLLM` Verification):** Python 3.12 (`uv`) `LangGraph` + `MCP` agent backed by `Qdrant` (`10k–25k` chunks, `mem_limit: 2G`), native Windows `Ollama` (`OLLAMA_NUM_PARALLEL=1`) or `llama.cpp` (`-np 1 --seed 42`) running a `3B BF16` or `7B–8B Q4_K_M` model on the 8 GB RTX 5050, writing `AES-256-GCM` hash-chained blobs to local NVMe escrow (`Jaeger`/JSONL telemetry). *(Optional final `vLLM` `VLLM_BATCH_INVARIANT=1` verification on a 24 GB RunPod/AWS L4 GPU.)*
* **Reproducible Test Scenario:** Inject `20–30` synthetic *PoisonedRAG* + *EchoLeak*-style indirect prompt injection chunks into Qdrant triggering an unauthorized `execute_tool` MCP call; immediately **delete/overwrite** the poisoned chunks in live Qdrant post-incident, then run the offline `CAR`/`RAGOrigin` `do_context` replay driver ($k=5$ chunks/incident, ~100–120 inference calls).
* **Measurable Metrics:**
  1. Top-1 root-cause chunk attribution accuracy ($\ge 95\%$).
  2. Inline escrow + MCP proxy p99 latency overhead ($< 15\text{ ms}$).
  3. Baseline $do(\emptyset)$ token-level replay match rate ($100\%$).
* **Baseline:** Standard OTel `gen_ai.*` spans without payload escrow + live Qdrant re-query after attacker cleanup (expected `0%` recovery of deleted poisoned chunks).
* **Expected Evidence:** JSONL hash-chain escrow logs, `RetrievalManifest` + `.snapshot` archive proving pre-deletion chunk state, counterfactual ablation scores isolating the poisoned chunk, and p99 latency histograms.
* **Explicit Limitations:** (1) Closed-weight SaaS LLM replay excluded (Category E, `OQ-05.2`); (2) Billion-vector HNSW provenance deferred (`OQ-05.1`); (3) 70B+ admission hashing (`OQ-05.3`) benchmarked with synthetic sparse shards rather than loaded into 8 GB VRAM; (4) Cryptographic tamper-evidence only, not automatic legal admissibility (`TD-003`).
