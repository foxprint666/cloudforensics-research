# Part 5: Technical Integration Analysis

**Initiative:** Next-Generation Cloud Forensics Architectures  
**Stage:** Stage 2 — Cross-Architecture Integration Blueprint  
**Principle:** **Prioritize integration over rebuilding existing products.** Where mature open-source engines, cloud control-plane APIs, or open standards already solve a primitive (e.g., eBPF alerting, OCSF-to-Iceberg I/O, KMS HSM signing, Merkle transparency logging, OTel GenAI spans), the architecture should hook into documented APIs, SDKs, and webhooks rather than re-implementing core infrastructure.

---

## 1. Integration Architecture Strategy: Adopt vs. Bridge vs. Build

| Layer | Adopt (Do Not Rebuild) | Bridge / Extend (High-Leverage Integration) |
| :--- | :--- | :--- |
| **Runtime Detection & Isolation (Arch 01)** | CNCF Falco, Falco Talon (`NetworkPolicy` isolation), Aqua Tracee, `AVML`, Volatility 3, AWS EBS Direct APIs | Custom Falco Talon actioner $\rightarrow$ Kubelet `POST /checkpoint` / `avml` $\rightarrow$ S3; pre-built `dwarf2json` ISF cache + cgroup-to-pod Volatility plugin |
| **Telemetry & Lakehouse (Arch 02)** | Apache Iceberg REST Catalog, `PyIceberg`, DuckDB/Polars, Tenzir (`to_iceberg`), OCSF Schema, Timesketch | Weaver-style Rego OCSF drift guard; entropy pruner linking hot OCSF to Zstd cold `raw_data`; Iceberg-to-Timesketch (`timesketch-api-client`) causal subgraph exporter |
| **Identity & Revocation (Arch 03)** | SPIFFE/SPIRE (`Workload API`), Keycloak (RFC 8693/9449), FoxIO `JA4`, OpenID SSF/CAEP, Cloud Audit/STS APIs | Cross-cloud token-lineage graph (Entra + AWS `SourceIdentity` + GCP `principal://`); deterministic API n-gram + `JA4T`/ASN fusion; CAEP/SSF branch-pruning broker |
| **Evidence Custody & Privacy (Arch 04)** | AWS S3 Object Lock, AWS/GCP KMS, Azure Confidential Ledger, Sigstore Rekor v2 & TSA, OPA, Microsoft Presidio, Velociraptor, DFIR-IRIS | Sovereign Custody Sidecar: VQL $\rightarrow$ OPA geofence $\rightarrow$ Presidio deterministic tokenization (with detached original KMS/Rekor proof) $\rightarrow$ RFC 3161 LTV daemon $\rightarrow$ Dual-track dossier |
| **AI & Agent Forensics (Arch 05)** | OTel GenAI SemConv, Langfuse (OTLP), `safetensors`, OpenSSF `model-signing`, `fickling`, `modelscan`, Qdrant Snapshots, `CAR`/`RAGOrigin` | Custom OTel `SpanProcessor` writing encrypted prompts/chunks to escrow (`forensic.escrow.sha256`); MCP/LangGraph callback middleware; admission hook binding `model_signing` digests |

---

## 2. Detailed Technical Integration Surfaces

### 2.1 Forensic Acquisition & Ephemeral Triage (Arch 01)

| Target | Interface / Protocol | Key Endpoints, SDKs & Auth | Integration Pattern | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **Kubernetes Kubelet (KEP-2008)** | HTTPS REST / CRI | Client cert / RBAC Bearer; `POST /checkpoint/{namespace}/{pod}/{container}` $\rightarrow$ `/var/lib/kubelet/checkpoints/*.tar` | Trigger stealth CRIU process-memory + OverlayFS `upperdir` snapshot prior to pod teardown; inspect offline via `checkpointctl`. | [K8s Forensic Checkpointing](https://kubernetes.io/blog/2022/12/05/forensic-container-checkpointing-alpha/) |
| **Falco & Falco Talon** | HTTP Webhook / K8s Controller | Falco JSON alert $\rightarrow$ Talon HTTP server $\rightarrow$ K8s `NetworkPolicy` / custom actioner | Extend Talon with a custom actioner that fires Kubelet `/checkpoint` or `avml` immediately on high-severity eBPF alerts. | [Falco Talon GitHub](https://github.com/falcosecurity/falco-talon) |
| **AWS EventBridge & SSM** | EventBridge Rules $\rightarrow$ SSM Automation | IAM Role; GuardDuty findings $\rightarrow$ `ssm:StartAutomationExecution` | Intercept EC2/EKS/ASG lifecycle events (`Terminating:Wait`) to trigger automated isolation and acquisition runbooks. | [AWS SSM Automation Reference](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-runbook-reference.html) |
| **AWS EBS Direct APIs** | AWS SDK / SigV4 REST | IAM `ebs:ListSnapshotBlocks`, `ebs:GetSnapshotBlock` | Read forensic disk blocks directly from EBS snapshots out-of-band without attaching volumes to live EC2 instances. | [AWS EBS Direct APIs](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-apis.html) |
| **Velociraptor** | gRPC / `pyvelociraptor` / VQL | mTLS client/server certs + API key; `Hunt` / `CollectArtifact` RPCs | Orchestrate `avml`, CRIU, and host artifact collection via VQL; stream SHA-256 manifests to Arch 04 custody. | [Velociraptor Docs](https://docs.velociraptor.velocidex.com/) |
| **Volatility 3 & `dwarf2json`** | Python Library API | `volatility3.framework.contexts` + pre-built ISF `.json.xz` store | Run headless memory triage over node RAM dumps using pre-cached cloud-AMI ISF symbols and custom cgroup-to-pod plugins. | [Volatility 3 GitHub](https://github.com/volatilityfoundation/volatility3) |
| **CrowdStrike Falcon (Partner)** | OAuth2 REST / `falconpy` | `client_id` + `client_secret`; `ContainerSecurity`, `RealTimeResponse` | Optional enterprise ingestion of Falcon runtime alerts and RTR host collection into open triage pipelines. | [CrowdStrike Developer Center](https://developer.crowdstrike.com/) |
| **Microsoft Defender (Partner)** | OAuth2 REST (Entra ID) | `POST /api/machines/{id}/liveresponse` (3 GB download cap) | Trigger VM-node acquisition scripts; stage >3 GB RAM dumps directly to object storage to bypass the 3 GB API cap. | [MDE Live Response API](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/mde-live-response-api) |

---

### 2.2 OCSF Ingestion, SIEM & Open Lakehouse (Arch 02)

| Target | Interface / Protocol | Key Endpoints, SDKs & Auth | Integration Pattern | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **OCSF Schema** | JSON Schema / REST | `schema.ocsf.io` definitions, classes, profiles, `unmapped` & `raw_data` | Validate compiled SaaS/cloud mappings against OCSF v1.x schemas; track `unmapped` attribute leakage. | [OCSF Schema](https://schema.ocsf.io/) |
| **OpenTelemetry Collector & Weaver** | OTLP (gRPC/HTTP), OTTL, YAML/Rego | `otel/weaver` CLI (`live-check`, OPA/Rego policy checks), Collector `filter` processor | Adapt Weaver's Rego CI/CD validation as a drift regression guard for OCSF schema compilation. | [OTel Weaver GitHub](https://github.com/open-telemetry/weaver) |
| **Tenzir** | TQL Pipelines / Arrow / MCP | `ocsf_cast`, `to_iceberg`, `from_iceberg`, Tenzir MCP server | Primary open-source streaming ETL engine normalizing raw logs to OCSF and writing directly to Iceberg REST catalogs. | [Tenzir `to_iceberg` Docs](https://docs.tenzir.com/operators/to_iceberg) |
| **Apache Iceberg & `PyIceberg`** | Iceberg REST Catalog OpenAPI / Python | `GET /v1/config`, table commit endpoints, `pyiceberg` + `duckdb` + `polars` | Store pruned hot OCSF tables (`[class_uid, day(time)]`) and Zstd cold `raw_data` sidecars without JVM/Spark overhead. | [PyIceberg Docs](https://py.iceberg.apache.org/) |
| **AWS Security Lake** | REST / AWS CLI / S3 Parquet | `CreateCustomLogSource` (`POST /v1/datalake/logsources/custom`), `CreateSubscriber` | Export OCSF v1.x Parquet files to `ext/<source-name>/` for organizations standardized on AWS Security Lake. | [AWS Security Lake Custom Sources](https://docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html) |
| **Timesketch** | REST API / Python SDK | `timesketch-api-client` (Pandas DataFrame / JSONL import), custom Analyzers | Push *only* stitched causal subgraphs from Iceberg/DuckDB into Sketches to avoid OpenSearch's ~150-timeline/Sketch limit. | [Timesketch API Client](https://timesketch.org/guides/user/api-client/) |
| **SIEM Hot-Tier Forwarders (Optional)** | REST / HEC / DCR | Azure Logs Ingestion API (DCR), Splunk HEC, Cortex XSIAM HTTP Collector (10 MB / 400 rps cap) | Route only high-entropy pruned OCSF summaries to expensive hot SIEMs while retaining full Zstd payloads in Iceberg/S3. | [Microsoft Sentinel Data Tiers](https://learn.microsoft.com/en-us/azure/sentinel/data-tiers-overview) |

---

### 2.3 Identity Providers, Federation & Revocation Buses (Arch 03)

| Target | Interface / Protocol | Key Endpoints, SDKs & Auth | Integration Pattern | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **Microsoft Entra ID** | Microsoft Graph REST API | `GET /auditLogs/signIns`, `/auditLogs/directoryAudits`, `/identityProtection/riskyServicePrincipals` | Extract service-principal sign-ins, credential additions, and Entra risk flags into the unified lineage graph. | [Entra Workload Identities](https://learn.microsoft.com/entra/identity/workload-id/workload-identities-overview) |
| **Keycloak** | OAuth 2.0 / OIDC / Event Listener SPI | `/protocol/openid-connect/token` (RFC 8693), `/revoke` (RFC 7009), `/introspect` (RFC 7662), DPoP `cnf.jkt` | Open-source testbed for `act`-chain minting, DPoP validation, and Event SPI streaming to forensic collectors. | [Keycloak Token Exchange](https://www.keycloak.org/securing-apps/token-exchange) |
| **IETF OAuth Standards** | RFC 8693, 9449, 7009, 7662 | `subject_token`, `actor_token`, `act` claim, `DPoP` proof header | Canonical schema for multi-hop delegation lineage and sender-constrained verification. | [RFC 8693 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693) |
| **OpenID SSF 1.0 / CAEP / RISC** | HTTPS Push (RFC 8935) / Poll (RFC 8936) | `/.well-known/ssf-configuration`, Stream Management API, JWS-signed SETs (RFC 8417) | Standardized async revocation bus; extend with lightweight middleware for non-SSF SaaS/MCP servers. | [OpenID SSF 1.0 Final](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) |
| **AWS STS & CloudTrail** | AWS SDK / EventBridge | `sts:AssumeRoleWithWebIdentity`, `sts:SourceIdentity`, CloudTrail `userIdentity.sessionContext` | Correlate OIDC JWT `sub`/ASN claims with `ASIA...` temporary credentials and chained `SourceIdentity`. | [AWS STS SourceIdentity](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_source-identity.html) |
| **Google Cloud STS & IAM** | GCP REST / Cloud Logging Sink | `sts.googleapis.com/v1/token`, IAM/STS Data Access logs (*Admin Read*), `analyzeIamPolicy` | Resolve opaque `principal://.../subject/...` federated identities across service-account impersonation hops. | [GCP Identity Federation Limits](https://cloud.google.com/iam/docs/identity-federation-limits) |
| **SPIFFE / SPIRE** | Local gRPC / OIDC JWKS | `FetchX509SVID`, `FetchJWTSVID`, SPIRE OIDC Discovery JWKS | Bootstrap workload identity roots (`spiffe://...`) without static secrets for downstream OAuth `act` chains. | [SPIFFE Workload API](https://spiffe.io/docs/standards/workload-api/) |
| **FoxIO JA4+** | Passive Zeek/Suricata/Python/Go | `JA4`, `JA4T`, `JA4H`, edge `CF-JA4` headers | Fuse network-layer fingerprints with ASN and API n-gram cadence to survive TLS 1.3 ECH/CDN masking. | [FoxIO JA4+ Overview](https://blog.foxio.io/ja4) |

---

### 2.4 Evidence Custody, Policy-as-Code, PII Redaction & Case Management (Arch 04)

| Target | Interface / Protocol | Key Endpoints, SDKs & Auth | Integration Pattern | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **AWS KMS & S3 Object Lock** | AWS SDK (`boto3`) / REST | KMS `Sign` (`ECDSA_SHA_384`), `GetPublicKey`; S3 `PutObjectRetention` / `PutObjectLegalHold` | Hardware-backed asymmetric digest signing paired with Compliance Mode WORM evidence persistence. | [AWS KMS `Sign` API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html) |
| **GCP KMS & Azure Confidential Ledger** | REST / Python SDKs | GCP `asymmetricSign`; ACL `POST /app/transactions` & `GET .../receipt` | Cross-cloud HSM signing and TEE-backed (AMD SEV-SNP) Merkle receipt generation. | [Azure Confidential Ledger API](https://learn.microsoft.com/rest/api/confidentialledger/) |
| **Sigstore Rekor & TSA** | REST / gRPC OpenAPI | Rekor `POST /api/v1/log/entries`; TSA `POST /api/v1/timestamp` & `GET .../certchain` | Self-hosted private Rekor v2 (Tessera) Merkle log + RFC 3161 `.tsr` issuance + automated LTV re-timestamping. | [Sigstore Rekor Overview](https://docs.sigstore.dev/logging/overview/) |
| **Codenotary `immudb`** | gRPC / REST / SDKs | `VerifiableSet`, `VerifiableGet` (requires client-side `ImmutableState` persistence) | Self-hostable immutable metadata/custody store as an alternative to Rekor. | [immudb Docs](https://docs.immudb.io/) |
| **Open Policy Agent (OPA)** | REST Data API / Envoy `ext_authz` | `POST /v1/data/forensics/residency/allow`; Decision Logs HTTP sink | Pre-egress geofencing gate (GDPR/DPDP/HIPAA) emitting auditable Decision Logs anchored to Merkle custody. | [OPA REST API](https://www.openpolicyagent.org/docs/latest/rest-api/) |
| **Microsoft Presidio** | REST API / Python SDK | `POST /analyze` (explicit `language` param), `POST /anonymize`, custom `EntityRecognizer` | Zero-egress PII redaction filter; pair with detached original-payload KMS/Rekor proofs to avoid signature breakage. | [Microsoft Presidio Docs](https://microsoft.github.io/presidio/) |
| **DFIR-IRIS** | REST API / Webhooks | `Authorization: Bearer <API_KEY>`, `/api/v2` (`cid`-scoped), `IrisWebHooksModule` | Case-management spine attaching Merkle custody proofs and triggering dual-track (counsel vs. regulator) dossiers. | [DFIR-IRIS Docs](https://docs.dfir-iris.org/) |
| **ServiceNow SIR & OneTrust (Partner)** | REST APIs / Webhooks | ServiceNow Table/Scripted REST (`sn_si_incident`); OneTrust outbound webhooks | Sync statutory breach clocks (GDPR 72h, HIPAA 60d, SEC 8-K 4d) without leaking privileged root-cause narratives. | [OneTrust Incident & Breach](https://www.onetrust.com/solutions/incident-and-breach-response/) |

---

### 2.5 AI Agent Instrumentation, Vector DBs & Model Provenance (Arch 05)

| Target | Interface / Protocol | Key Endpoints, SDKs & Auth | Integration Pattern | Official Documentation URL (`Accessed 2026-12-07`) |
| :--- | :--- | :--- | :--- | :--- |
| **OTel GenAI SemConv** | OTLP / Python & JS SDKs | Custom `SpanProcessor` on `invoke_agent`, `chat`, `execute_tool` spans (`gen_ai.*`) | Hash prompts/tool args/chunks into encrypted escrow and attach `forensic.escrow.sha256` pointers without bloating APM. | [OTel GenAI SemConv](https://github.com/open-telemetry/semantic-conventions-genai) |
| **Langfuse & Arize Phoenix** | OTLP/HTTP (`OpenInference`) | Langfuse `/api/public/otel`; Phoenix `http://127.0.0.1:6006/v1/traces` | Self-hosted trace visualization backends consuming OTLP spans alongside `RETRIEVER`/`TOOL` metadata. | [Langfuse Docs](https://langfuse.com/docs) |
| **LangChain / LangGraph** | Python Callbacks / Agent Server API | `BaseCallbackHandler` (`on_tool_start`, `on_llm_start`); `client.threads.get_history` (`checkpoint_id`) | Synchronous pre/post tool-argument capture and state-graph checkpoint export to forensic escrow. | [LangSmith / LangGraph Docs](https://docs.smith.langchain.com) |
| **Model Context Protocol (MCP)** | Python SDK Async Middleware | `mcp.server.Server` (`app.middleware`) intercepting `CallToolRequestParams` / `CallToolResult` | Capability-scoped tool policy enforcement and immutable pre/post-execution JSON-RPC payload logging. | [MCP Docs](https://modelcontextprotocol.io) |
| **Qdrant & Pinecone** | REST / Python SDKs | Qdrant `PUT /collections/{name}/index`, `POST /collections/{name}/snapshots`; Pinecone `include_metadata=True` | Enforce `source_uri`/`content_sha256` payload schemas and freeze point-in-time retrieval neighborhoods via Snapshots API. | [Qdrant Docs](https://qdrant.tech/documentation/) |
| **OpenSSF Model Signing & Safetensors** | CLI / Python API | `model_signing.{hashing,signing,verifying}` (DSSE/`in-toto` `.sig`); `use_safetensors=True` | Verify `.sig` bundles at container startup/admission and embed verified manifest digests into OTel spans. | [OpenSSF Model Transparency](https://github.com/sigstore/model-transparency) |
| **Fickling & ModelScan** | CLI / Python API | `fickling --check-safety`, `activate_safe_ml_environment()`; `modelscan -p <path>` | Isolated static triage gate for legacy `.pt`/`.pkl`/`.h5`/SavedModel weights when `safetensors` is unavailable. | [Fickling GitHub](https://github.com/trailofbits/fickling) |
| **CAR & RAGOrigin (Research)** | Python Frameworks | `causal-agent-replay` SCM `do_resample` API; `RAG-Responsibility-Attribution` scoring | Consume frozen escrow + Qdrant snapshots for post-incident counterfactual bisection and poisoned-chunk attribution. | [Causal Agent Replay GitHub](https://github.com/jaineet17/causal-agent-replay) |
