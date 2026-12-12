# Stage 8: Related Work & Authoritative Prior-Art Analysis

**Initiative:** Next-Generation Cloud Forensics Architectures — Architecture 03 (`OQ-03.3`)  
**Stage:** Stage 8 — Research Validation  
**Scope:** Comparative analysis of IETF/OpenID standards, IETF Internet-Drafts, decentralized/graph authorization systems, agentic/MCP security literature, and distributed cache invalidation & bounded-staleness mechanisms.  
**Bibliography:** Verified metadata and BibTeX entries are maintained in [`bibliography/sources.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/bibliography/sources.md) and [`bibliography/references.bib`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/bibliography/references.bib).

---

## 1. Executive Synthesis & Positioning

Architecture 03 (`OQ-03.3`) addresses a specific gap at the intersection of **multi-hop OAuth delegation**, **selective subtree revocation**, and **low-latency, bounded-staleness enforcement** at a Model Context Protocol (MCP) gateway. Existing standards and systems solve parts of this problem in isolation:

- **OAuth 2.0 core & token-lifecycle RFCs** (RFC 7009, RFC 7662, RFC 8693, RFC 9449) standardize token revocation, synchronous introspection, delegation via `act` claims, and sender-constraining, but lack native subtree pruning, asynchronous invalidation push, or bounded-staleness guarantees at the Resource Server (RS).
- **Event-driven security standards** (RFC 8417, RFC 8935, RFC 8936, OpenID SSF 1.0, OpenID CAEP 1.0) standardize signed Security Event Tokens (SETs) and push/poll delivery, while emerging IETF drafts (`draft-nandakumar-oauth-delegation-revocation-01`, `draft-liu-oauth-chain-delegation-00`) extend these ideas to multi-hop agent delegations—yet neither standardizes transactional mint-vs-revoke serialization or fail-closed staleness bounds at an inline enforcement proxy.
- **Capability & ReBAC systems** (Macaroons, Biscuit, Google Zanzibar / SpiceDB, SPIFFE/SPIRE) provide offline attenuation, zookie-based causal consistency, or workload mTLS identity, but either lack selective mid-chain revocation without central state (Macaroons/Biscuit) or focus on general graph/workload identity rather than OAuth `jti` lineage trees.
- **Agentic & distributed-systems literature** (MCP OAuth 2.1, A2A, South et al. 2025, Zhou et al. 2026, Gray & Cheriton 1989, Spanner 2013, TAO 2013, Chen et al. 2016) establishes the threat model for autonomous agent delegation and the theoretical foundation for lease/bounded-staleness cache invalidation.

---

## 2. Comparative Prior-Art Matrix

| System / Standard | Year | Primary Domain | Revocation Model | Consistency Guarantee | Enforcement Latency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 7009** (OAuth Revocation) | 2013 | OAuth 2.0 | Central AS revocation endpoint | Eventual (no RS push) | Depends on RS polling/introspection |
| **RFC 7662** (Introspection) | 2015 | OAuth 2.0 | Synchronous AS query per request | Strong (per-call) / Cached TTL | High (network RTT + AS DB load) |
| **RFC 8417** (SET) | 2018 | Security Events | Signed JWT event payload | Transport-dependent | Transport-dependent |
| **RFC 8693** (Token Exchange) | 2020 | Delegation | Relies on RFC 7009/7662; no tree pruning | None specified for chains | Inherited from AS/RS |
| **RFC 9449** (DPoP) | 2023 | Sender-Constraining | Orthogonal (prevents stolen bearer replay) | Cryptographic PoP per request | Local JWK + `htu`/`htm` check |
| **RFC 8935 / 8936** (SET Push/Poll) | 2020 | Event Delivery | Async HTTP POST push or poll | At-least-once (ack/err) | Sub-second (push) / Poll interval |
| **OpenID SSF 1.0 / CAEP 1.0** | 2025 | Continuous Access | Session/token event URIs over SSF | Stream-dependent; no fail-closed | Near-real-time push/poll |
| **`draft-nandakumar-...-01`** | 2026 | Agent Revocation | Cascading SETs over delegation chains | Eventual / async propagation | Async SET delivery |
| **`draft-liu-...-00`** | 2026 | Agent Delegation | Structured `delegation_chain` claim | Attestation per hop | Token-validation time |
| **Macaroons** (Birgisson et al.) | 2014 | Capabilities | Third-party caveats / root key rotation | No native mid-chain selective revoke | Local HMAC chain verification |
| **Biscuit** (Couprie et al.) | 2021 | Capabilities | Revocation IDs (external list/push) | External revocation list staleness | Local Ed25519 + Datalog |
| **Zanzibar / SpiceDB** | 2019 / 2021 | Global ReBAC | Tuple deletion + zookie causality | External consistency (TrueTime/DB) | Sub-10ms (cached/quantized) |
| **SPIFFE / SPIRE** | CNCF | Workload Identity | Short-lived SVIDs + CRL/bundle rotation | Bounded by SVID TTL | Local mTLS handshake |
| **MCP Auth (OAuth 2.1) / A2A** | 2025 | Agent Protocols | Standard OAuth 2.1 token lifecycle | No native chain revocation | Per-request bearer validation |
| **Leases** (Gray & Cheriton) | 1989 | Cache Consistency | Server invalidation or lease expiry | Strict bounded staleness | Local read until expiry/revoke |
| **Architecture 03 (Ours)** | 2026 | Agentic MCP Gateway | PostgreSQL `FOR UPDATE` tree + SSE push | Bounded staleness (`MAX_STALENESS_MS=5000ms`), fail-closed `503` | `15.996 ms` median SSE prop; `0.91–1.02 ms` gw p99 |

---

## 3. OAuth 2.0 & Security Event Standards (IETF RFCs)

### 3.1 RFC 7009: OAuth 2.0 Token Revocation (Lodderstedt et al., 2013)
- **Problem addressed:** Standardizes a mechanism for OAuth 2.0 clients to notify the Authorization Server (AS) that a previously obtained refresh or access token is no longer needed, preventing lingering valid credentials.
- **Mechanism:** Defines an HTTP `POST` revocation endpoint accepting `token` and optional `token_type_hint` (`access_token` or `refresh_token`), returning HTTP `200 OK` upon invalidation or when the token is already invalid.
- **Architecture:** Client-to-AS control-plane call; Resource Servers (RSs) are not directly notified by RFC 7009.
- **Revocation model:** Central invalidation at the AS; revoking a refresh token *may* revoke associated access tokens, but cascading across multi-hop delegated tokens is unspecified.
- **Consistency guarantees:** Eventual consistency at best for stateless JWT access tokens, which remain valid at RSs until natural `exp` expiry unless paired with introspection or push invalidation.
- **Performance evaluation:** Lightweight single HTTP `POST` per revocation event; does not address RS read-path overhead.
- **Limitations:** No RS notification mechanism, no multi-hop delegation-tree awareness, and no bounded-staleness enforcement at the RS.
- **Relationship to our prototype:** Architecture 03's `revocation-broker` (`POST /api/v1/delegations/{id}/revoke`) replaces RFC 7009's flat token revocation with lineage-aware subtree pruning, while optionally complementing Keycloak's token lifecycle.

### 3.2 RFC 7662: OAuth 2.0 Token Introspection (Richer, 2015)
- **Problem addressed:** Enables Resource Servers to query the Authorization Server at runtime to determine the active state and metadata of an opaque or revocable OAuth 2.0 token.
- **Mechanism:** The RS sends an authenticated `POST` containing `token` to the AS introspection endpoint; the AS returns JSON with `"active": true|false` plus `scope`, `sub`, `exp`, and `jti`.
- **Architecture:** Synchronous request-response coupling on the data plane between every RS (or gateway) and the AS.
- **Revocation model:** Centralized; once a token is revoked at the AS, subsequent introspection calls return `"active": false`.
- **Consistency guarantees:** Strong consistency if uncached (`0` staleness window), or TTL-bounded staleness if the RS caches introspection responses.
- **Performance evaluation:** Introduces a synchronous network RTT and AS database lookup on every uncached resource request. In Architecture 03's Stage 7.1 re-benchmark (`exp_rfc7662_rebenchmark_comparison.json`), `rfc7662_introspect` exhibited `9.09x–821.30x` higher gateway-overhead p99 latency than `sse_local` (`266.91 ms` vs. `1.02 ms` at `1000` reqs, concurrency `10`; `746.81 ms` vs. `0.91 ms` at `100` reqs, concurrency `25`) and `1.48x–2.93x` lower end-to-end throughput.
- **Limitations:** High tail latency under concurrency, AS availability becomes a hard runtime dependency on every request, and flat `active` checks do not model parent-child delegation trees.
- **Relationship to our prototype:** Serves as the primary experimental baseline (`rfc7662_introspect` mode in `mcp-gateway`) against which Architecture 03's push-based `sse_local` mode is benchmarked.

### 3.3 RFC 8693: OAuth 2.0 Token Exchange (Jones et al., 2020)
- **Problem addressed:** Defines a protocol for exchanging an existing security token for a new token in delegation and impersonation scenarios across services.
- **Mechanism:** Uses `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` with `subject_token`, optional `actor_token`, and nested `act` (actor) claims inside issued JWTs to represent delegation chains.
- **Architecture:** Client/intermediary service exchanges tokens with an AS before calling downstream RSs.
- **Revocation model:** None specified. RFC 8693 explicitly leaves token revocation and cascading invalidation across exchanged tokens out of scope.
- **Consistency guarantees:** None beyond standard JWT `exp` claims or external RFC 7662 introspection.
- **Performance evaluation:** One AS round-trip per delegation hop at mint time; no runtime overhead beyond JWT signature verification.
- **Limitations:** Nested `act` claims record *who* acted, but carry no parent-child revocation handles, no policy constraints per hop, and no mechanism to prune a compromised intermediate branch without revoking the entire root session.
- **Relationship to our prototype:** Architecture 03's `revocation-broker` models the delegation tree created across RFC 8693-style hops (`root_delegation_id`, `parent_delegation_id`, `jti`) in PostgreSQL, enabling selective branch pruning that RFC 8693 lacks.

### 3.4 RFC 8417: Security Event Token (SET) (Hunt et al., 2018)
- **Problem addressed:** Provides a standardized, cryptographically verifiable JSON Web Token (JWT) format for conveying security-related state changes (e.g., revocation, session termination) between identity providers and relying parties.
- **Mechanism:** Defines a JWT with `typ: "secevent+jwt"`, `iss`, `iat`, `jti`, optional `aud`/`toe`, and an `events` JSON object keyed by event-type URIs, signed via JWS.
- **Architecture:** Producer-consumer model decoupled from specific transport protocols (delivered via RFC 8935/8936).
- **Revocation model:** Carries event assertions (not an enforcement engine itself); receivers map SET `events` and subject identifiers to local session/token invalidation.
- **Consistency guarantees:** Eventual; depends on delivery transport and receiver acknowledgement/replay handling (`jti` deduplication).
- **Performance evaluation:** Compact JWT parsing and JWS signature verification (microseconds to sub-millisecond per event).
- **Limitations:** Does not define delivery semantics, stream management, or receiver fail-closed behavior if events are delayed.
- **Relationship to our prototype:** Architecture 03's `CAEPStreamEvent` is a **SET-aligned experimental JSON adapter** (`caep_ssf_protocol_compliance_matrix.md`), not a wire-compliant RFC 8417 JWT: it omits JWS signatures, `iss`/`aud`, and `typ: "secevent+jwt"`.

### 3.5 RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP) (Fett et al., 2023)
- **Problem addressed:** Prevents stolen bearer access tokens from being replayed by unauthorized clients by cryptographically binding tokens to an asymmetric keypair held by the legitimate client.
- **Mechanism:** The client generates a fresh signed JWT (`typ: "dpop+jwt"`) per HTTP request containing `htm`, `htu`, `iat`, `jti`, and `ath` (access token hash); the AS binds the client's public key thumbprint (`cnf.jkt`) into the access token, and the RS verifies the `DPoP` proof header against `cnf.jkt`.
- **Architecture:** Client-AS-RS cryptographic binding without requiring mTLS.
- **Revocation model:** Orthogonal to revocation; DPoP prevents token replay *before* revocation occurs, assuming the client's private key is not exfiltrated.
- **Consistency guarantees:** Per-request cryptographic proof verification (`jti` replay cache + `iat` freshness).
- **Performance evaluation:** Adds one asymmetric signature generation (client) and verification (RS) per request.
- **Limitations:** Does not protect against a compromised host that possesses both the token and the DPoP private key, nor does it propagate revocation when an agent's delegation is rescinded.
- **Relationship to our prototype:** Explicitly **unenforced at runtime** in Architecture 03 (`SEC-02`, `dpop_security_assessment.md`): `cnf.jkt` is extracted, but HTTP `DPoP` proof headers are not verified, leaving stolen bearer tokens replayable prior to revocation.

---

## 4. Continuous Access Evaluation & Emerging Agent Delegation Drafts

### 4.1 RFC 8935 (Push) & RFC 8936 (Poll) SET Delivery (Backman et al., 2020)
- **Problem addressed:** Standardizes reliable HTTP-based delivery of RFC 8417 SETs from Transmitters to Receivers.
- **Mechanism:** **RFC 8935** uses Transmitter-initiated HTTP `POST` (`Content-Type: application/secevent+jwt`) returning `202 Accepted` or `400 Bad Request` (`err`/`description`). **RFC 8936** uses Receiver-initiated HTTP `POST` polling with `ack` (acknowledged `jti`s), `setErrs`, `maxEvents`, and `returnImmediately` (long polling).
- **Architecture:** Decoupled Transmitter/Receiver HTTP endpoints.
- **Revocation model:** Asynchronous event delivery; Transmitters retain unacknowledged SETs until `ack`ed (RFC 8936) or accepted (RFC 8935).
- **Consistency guarantees:** At-least-once delivery; no built-in bounded-staleness enforcement at the Receiver if the Transmitter is unreachable.
- **Performance evaluation:** RFC 8935 push achieves low-latency delivery when Receivers expose reachable HTTPS endpoints; RFC 8936 polling trades poll frequency against server load.
- **Limitations:** RFC 8935 requires Receivers to expose inbound HTTP endpoints (harder behind NAT/firewalls); neither RFC defines an `O(R)` snapshot resync endpoint for cold-start or queue-overflow recovery.
- **Relationship to our prototype:** Architecture 03 uses unidirectional Server-Sent Events (`GET /api/v1/events/stream`) + `GET /api/v1/events/snapshot` instead of RFC 8935/8936, avoiding inbound gateway listeners while bounding staleness (`MAX_STALENESS_MS = 5000 ms`), at the cost of non-standard wire transport.

### 4.2 OpenID SSF 1.0 & CAEP 1.0 (Tulshibagwale, Cappalli, et al., 2025)
- **Problem addressed:** Provides an interoperable framework (**SSF 1.0**) for managing security event streams and a standardized event vocabulary (**CAEP 1.0**) for continuous access evaluation (e.g., `session-revoked`, `token-claims-change`, `credential-change`).
- **Mechanism:** SSF 1.0 defines `/.well-known/ssf-configuration`, stream CRUD (`/ssf/stream`), stream status (`/ssf/status`), subject management, and verification challenges over RFC 8935/8936. CAEP 1.0 defines registered event URIs (`https://schemas.openid.net/secevent/caep/event-type/*`) and SSF `sub_id` subject formats.
- **Architecture:** Federated Transmitter-Receiver control plane and data plane.
- **Revocation model:** Continuous near-real-time signaling of session/token state changes so Relying Parties can re-evaluate access mid-session.
- **Consistency guarantees:** Best-effort/at-least-once event delivery; Receivers decide independently whether to fail open or closed on stream interruption.
- **Performance evaluation:** Designed for enterprise IdP-to-SaaS federation; latency depends on RFC 8935/8936 transport and JWKS verification.
- **Limitations:** Lacks native multi-hop delegation-tree semantics (pruning a sub-branch while sparing siblings) and does not mandate Receiver-side fail-closed staleness bounds.
- **Relationship to our prototype:** Architecture 03 is a **SET-aligned experimental SSE adapter** inspired by CAEP/SSF (`caep_ssf_protocol_compliance_matrix.md`), using custom `CAEPStreamEventType` enums and lacking `/.well-known/ssf-configuration`, `/ssf/stream`, and JWS signing.

### 4.3 `draft-nandakumar-oauth-delegation-revocation-01` (Nandakumar & Jennings, 2026)
- **Problem addressed:** Addresses cascading revocation across multi-organization AI agent delegation chains when a delegator revokes a task or credential.
- **Mechanism:** Proposes Security Event Tokens (SETs) and propagation semantics specifically for revoking agent delegations along downstream chains.
- **Architecture:** Multi-party SET-based revocation signaling across delegating and receiving authorization boundaries.
- **Revocation model:** Cascading revocation along delegation edges when an upstream delegation is terminated.
- **Consistency guarantees:** Asynchronous eventual propagation; does not specify transactional database serialization between concurrent mint and revoke operations.
- **Performance evaluation:** Conceptual IETF Individual Draft; no empirical benchmark published.
- **Limitations:** Experimental/non-finalized draft; leaves inline gateway staleness bounds and local mint-vs-revoke race conditions unaddressed.
- **Relationship to our prototype:** Explicitly cited in `events.py` as conceptual inspiration for Architecture 03's delegation-subtree revocation semantics, which our prototype operationalizes with PostgreSQL `FOR UPDATE` root serialization and SSE fail-closed enforcement.

### 4.4 `draft-liu-oauth-chain-delegation-00` (Liu, Zhu, Krishnan, & Parecki, 2026)
- **Problem addressed:** RFC 8693's `act` claim only identifies actors in a multi-hop chain without conveying authorization constraints or cryptographic attestations from delegating agents.
- **Mechanism:** Introduces the `delegation_chain` JWT claim—an ordered array of structured delegation records containing AS attestations, delegated policy constraints, and optional cryptographic confirmations.
- **Architecture:** Token-carried lineage across multi-hop AI agent workflows.
- **Revocation model:** Improves auditability and constraint verification at token validation time, but still relies on external mechanisms for mid-flight revocation of individual hops.
- **Consistency guarantees:** Cryptographic integrity of the delegation chain at issuance time; no runtime revocation consistency model.
- **Performance evaluation:** IETF Individual Draft; no runtime benchmark reported.
- **Limitations:** Increases JWT size with chain depth and does not by itself solve sub-second mid-flight branch revocation.
- **Relationship to our prototype:** Complementary to Architecture 03: `delegation_chain` standardizes the *on-wire* lineage representation, whereas Architecture 03's `revocation-broker` maintains the *server-side* lineage graph for atomic branch pruning.

---

## 5. Distributed Authorization & Capability Systems

### 5.1 Macaroons (Birgisson et al., NDSS 2014)
- **Problem addressed:** Enables decentralized, flexible authorization delegation in cloud services where clients can attenuate (restrict) credentials without contacting the issuing authority.
- **Mechanism:** Bearer credentials constructed via chained HMACs; any holder can append first-party or third-party *caveats* (attenuation predicates) by chaining the HMAC tag, and the target service verifies the full HMAC chain using its root key.
- **Architecture:** Decentralized client-side attenuation; centralized verification at the target service using shared symmetric root keys.
- **Revocation model:** Coarse-grained; revoking a Macaroon requires rotating the root key (invalidating all derived tokens) or maintaining an external revocation list/third-party caveat discharge service.
- **Consistency guarantees:** Immediate for root-key rotation; eventual/external for selective revocation lists.
- **Performance evaluation:** Sub-millisecond local HMAC verification; avoids AS round-trips for attenuation.
- **Limitations:** No native selective mid-chain revocation (pruning one delegated branch without invalidating siblings or consulting centralized state) and relies on symmetric shared secrets at verifiers.
- **Relationship to our prototype:** Architecture 03 trades Macaroons' offline attenuation for centralized brokered minting (`revocation-broker`) so that any compromised branch can be selectively pruned (`BRANCH_PRUNED`) in `15.996 ms` median without disturbing siblings.

### 5.2 Eclipse Biscuit (Couprie et al., 2021)
- **Problem addressed:** Improves on Macaroons by supporting public-key (asymmetric) verification and expressive policy evaluation via embedded Datalog, eliminating shared symmetric keys at verifiers.
- **Mechanism:** Protocol-Buffer-serialized tokens signed with Ed25519 keychains; holders append attenuated Datalog blocks offline, and verifiers evaluate Datalog facts/rules/checks locally against the root public key.
- **Architecture:** Decentralized offline attenuation with asymmetric verification at microservices.
- **Revocation model:** Each block carries a unique revocation ID; selective revocation requires verifiers to check an external revocation list (pushed or polled), reintroducing state distribution.
- **Consistency guarantees:** Dependent on how revocation IDs are distributed to verifiers; no built-in fail-closed staleness bound.
- **Performance evaluation:** Fast local Ed25519 + Datalog evaluation (sub-millisecond).
- **Limitations:** Revocation IDs are flat per-block identifiers; pruning an entire compromised agent subtree requires tracking lineage externally unless all ancestor revocation IDs are checked.
- **Relationship to our prototype:** Biscuit's revocation-ID model is conceptually similar to Architecture 03's `RevocationFilterCache` (which tracks `revoked_jtis` and `revoked_delegation_ids`), but Architecture 03 adds server-side lineage traversal and fail-closed `503` staleness bounds.

### 5.3 Google Zanzibar (Pang et al., USENIX ATC 2019) & SpiceDB (AuthZed, 2021)
- **Problem addressed:** Provides globally consistent, low-latency Relationship-Based Access Control (ReBAC) across heterogeneous cloud applications while preventing the "new enemy" problem (stale ACL reads exposing newly restricted data).
- **Mechanism:** Stores relation tuples in a globally distributed database (Spanner in Zanzibar; PostgreSQL/CockroachDB/Spanner in SpiceDB) and uses opaque consistency tokens (*zookies* / *ZedTokens*) encoding logical timestamps to bound snapshot-read staleness.
- **Architecture:** Centralized, horizontally scalable authorization service queried via gRPC (`Check`, `Expand`, `Write`) by Resource Servers.
- **Revocation model:** Tuple deletion/mutation in the authoritative store; causal consistency is preserved by passing updated zookies on subsequent checks.
- **Consistency guarantees:** External consistency / bounded-staleness snapshot reads tied to TrueTime (Zanzibar) or transactional timestamps (SpiceDB).
- **Performance evaluation:** Zanzibar reports `<10 ms` 95th-percentile latency across trillions of tuples globally via aggressive caching, leopard indexing, and quantized timestamps.
- **Limitations:** Requires an online `Check` RPC (similar to RFC 7662) on the request path unless the caller caches decisions, and models general object-subject ReBAC graphs rather than OAuth 2.0 `jti` token-exchange lifecycles.
- **Relationship to our prototype:** Architecture 03's `FOR UPDATE` root-row serialization in PostgreSQL and monotonic `seq` numbers mirror Zanzibar/SpiceDB's causal ordering, while pushing revocation deltas to an inline gateway cache (`sse_local`) eliminates per-request `Check` RPCs (`9.09x–821.30x` gateway p99 speedup vs. RFC 7662).

### 5.4 SPIFFE / SPIRE (CNCF)
- **Problem addressed:** Establishes cryptographic workload identity across dynamic, multi-cloud, and containerized environments without static secrets or API keys.
- **Mechanism:** SPIRE Server and node Agents attest workloads and issue short-lived X.509-SVIDs or JWT-SVIDs containing a `spiffe://trust-domain/workload` URI, enabling mutual TLS (mTLS) between services.
- **Architecture:** Control-plane SPIRE Server + node-local SPIRE Agents exposing the Workload API over Unix domain sockets.
- **Revocation model:** Primarily relies on short SVID lifetimes (e.g., minutes to hours) and trust-bundle/CRL rotation rather than per-delegation-branch revocation.
- **Consistency guarantees:** Bounded by SVID TTL (or CRL propagation delay).
- **Performance evaluation:** Local mTLS handshakes with negligible runtime overhead after connection establishment.
- **Limitations:** Authenticates *workload* identity, not fine-grained user-to-agent-to-tool OAuth delegation chains or per-task `jti` trees.
- **Relationship to our prototype:** Complementary; Architecture 03 currently relies on a static `X-Gateway-Secret` header between `mcp-gateway` and `mock-mcp-server` (`gateway_bypass_assessment.md`), and Stage 7.1 explicitly identifies SPIFFE/SPIRE mTLS as the required production upgrade for multi-host mediation.

---

## 6. Agentic / MCP Security & Distributed Cache Invalidation

### 6.1 Model Context Protocol (MCP) Authorization (OAuth 2.1, 2025) & A2A Protocol (2025)
- **Problem addressed:** Standardizes how LLM hosts/clients authenticate to remote tool servers (**MCP**) and how independent AI agents discover and collaborate across frameworks (**A2A**).
- **Mechanism:** MCP (March 2025+) adopts **OAuth 2.1** with PKCE (`S256`), Authorization Server Metadata (RFC 8414), Protected Resource Metadata (RFC 9728), and Dynamic Client Registration (RFC 7591) for HTTP transports. A2A exposes OpenAPI-aligned security schemes (OAuth 2.0, OIDC, API keys) via JSON Agent Cards.
- **Architecture:** Client-to-MCP-Server (or Client-Agent-to-Server-Agent) HTTP/SSE/JSON-RPC/gRPC interactions with bearer tokens.
- **Revocation model:** Delegates entirely to standard OAuth 2.0/2.1 mechanisms (short-lived tokens, RFC 7009, or RS introspection); neither MCP nor A2A defines multi-hop branch pruning or push-based gateway invalidation.
- **Consistency guarantees:** None specified beyond bearer token `exp` validation.
- **Performance evaluation:** Standard OAuth 2.1 token validation overhead.
- **Limitations:** As demonstrated in recent empirical measurements, real-world MCP deployments frequently suffer from missing authentication, misconfigured OAuth, and lack of fine-grained tool-invocation revocation.
- **Relationship to our prototype:** Architecture 03 implements an inline `mcp-gateway` in front of `mock-mcp-server` that adds multi-hop delegation revocation and bounded-staleness fail-closed enforcement on top of MCP's HTTP transport.

### 6.2 Academic Agentic Delegation & MCP Measurement Literature (2025–2026)
- **South et al. (2025), *"Authenticated Delegation and Authorized AI Agents"* (`arXiv:2501.09674`):**
  - *Problem & Mechanism:* Addresses the gap between static IAM and autonomous AI agents by extending OAuth 2.0/OIDC with agent-specific credentials, explicit chains of custody, and natural-language-to-policy translation.
  - *Revocation & Consistency:* Emphasizes auditable delegation and scoped authority, but focuses on issuance/accountability rather than sub-second runtime branch pruning or gateway staleness bounds.
  - *Relationship:* Provides the conceptual agent-delegation motivation that Architecture 03 tests empirically at the revocation enforcement layer.
- **Zhou et al. (2026), *"A First Measurement Study on Authentication Security in Real-World Remote MCP Servers"* (`arXiv:2605.22333`):**
  - *Problem & Mechanism:* Empirical measurement of live remote MCP servers, uncovering widespread unauthenticated tool exposure and OAuth/Dynamic Client Registration misconfigurations leading to CVEs.
  - *Relationship:* Directly validates Architecture 03's core architectural premise: unmediated MCP servers are vulnerable, and an enforcing `mcp-gateway` with strict mediation (`X-Gateway-Secret` in lab; mTLS/SPIFFE in prod) is essential—while also underscoring Architecture 03's explicit limitation that revocation is enforced *only* for gateway-mediated resources.

### 6.3 Distributed Cache Invalidation & Bounded Staleness
- **Leases (Gray & Cheriton, SOSP 1989, `DOI: 10.1145/74851.74870`):**
  - *Problem & Mechanism:* Solves distributed cache consistency under network partitions and crashes by granting time-bounded *leases*; clients read locally during the lease term, and servers must either invalidate leaseholders or wait for lease expiry before mutating state.
  - *Consistency & Limitations:* Guarantees strict bounded staleness without requiring synchronous per-read RPCs, at the cost of blocking or failing operations when a lease cannot be renewed during a partition.
  - *Relationship:* Architecture 03's `MAX_STALENESS_MS` (`5000 ms`) heartbeat/sync window with fail-closed `503` on disconnect is a direct application of lease-style bounded staleness to an OAuth revocation cache.
- **Spanner (Corbett et al., ACM TOCS 2013, `DOI: 10.1145/2491245`) & TAO (Bronson et al., USENIX ATC 2013):**
  - *Problem & Mechanism:* Spanner uses TrueTime to provide externally consistent distributed transactions and *bounded-staleness reads* without locking; TAO scales Facebook's social graph via a write-through distributed cache with asynchronous invalidation.
  - *Relationship:* Illustrates the fundamental read-latency vs. staleness trade-off: TAO favors availability with eventual invalidation, whereas security-critical revocation (like Architecture 03 and Zanzibar) must bound staleness and fail closed (`503`) when the invalidation channel partitions.
- **Fast Consensus Using Bounded Staleness (Chen et al., IEEE TPDS 2016, `DOI: 10.1109/TPDS.2016.2539953`):**
  - *Problem & Mechanism:* Formalizes bounded-staleness synchronization for read-mostly workloads to avoid consensus overhead on every read while preserving safety bounds.
  - *Relationship:* Aligns with Architecture 03's read-mostly MCP gateway workload, where `sse_local` serves `99.9%+` reads from local memory (`0.91–1.02 ms` p99) while serializing writes (`FOR UPDATE`) at the broker and bounding cache age.

---

## 7. Summary of Prototype Contributions vs. Prior Art

1. **Mint-vs-Revoke Serialization (`FOR UPDATE`):** Eliminates the `9/100` pre-fix race condition (`0 / 6,400` post-sync leaks across 12 concurrency cells; 95% Clopper-Pearson upper bound `0.0468%`)—a concurrency hazard unaddressed by RFC 8693, CAEP/SSF, and `draft-nandakumar-oauth-delegation-revocation-01`.
2. **Selective Branch Pruning with Sibling Preservation:** Enforces `401` on compromised subtrees while preserving `200` on unaffected sibling branches, bridging the gap between flat token revocation (RFC 7009, Biscuit) and heavy global ReBAC RPCs (Zanzibar/SpiceDB).
3. **Fail-Closed Bounded-Staleness Gateway (`503`):** Combines lease-inspired staleness bounds (`MAX_STALENESS_MS = 5000 ms`) with `O(R)` snapshot recovery and `sse_local` caching, achieving `9.09x–821.30x` gateway-overhead p99 speedup (`0.85x–2.86x` client RTT p99 speedup) over RFC 7662 introspection with `0` upstream hits during broker partitions.
4. **Honest Boundary Positioning:** Unlike full SSF/CAEP 1.0 or DPoP (RFC 9449) deployments, Architecture 03 remains a single-host experimental prototype requiring JWS-signed SETs (`SEC-03`), runtime DPoP proof verification (`SEC-02`), and SPIFFE/mTLS mediation for production multi-host deployment.
