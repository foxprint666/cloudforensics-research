# Component Design & Notification vs. Enforcement Model

## D. Core Components & Responsibilities

### 1. Identity Provider & Lineage Emitter (`Keycloak 26.2+`)
- **Role:** Authoritative OIDC/OAuth 2.0 Authorization Server supporting **Standard Token Exchange (RFC 8693)**, **DPoP (RFC 9449)**, and **Token Revocation (RFC 7009)**.
- **Lineage Instrumentation:**
  - Every token exchange mints a **fresh, branch-unique `jti`** (UUIDv7) and embeds a nested `act` claim (RFC 8693 §4.1) plus a structured `delegation_chain` claim (`draft-liu-oauth-chain-delegation-00` / custom protocol mapper) containing `root_jti`, `parent_jti`, `depth`, and `azp`.
  - A custom lightweight **Keycloak Event Listener SPI** (Java/Quarkus JAR, ~150 LOC) emits asynchronous HTTP/JSON webhooks to the Revocation Broker on `TOKEN_EXCHANGE`, `CODE_TO_TOKEN`, and `REVOKE_GRANT` events.
- **Boundary:** Keycloak does **not** perform per-request RFC 7662 introspection for downstream MCP tool calls; it delegates runtime stateless JWT enforcement to the Gateway Filter.

### 2. Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker
- **Role:** Central brain of the Category D contribution (`OQ-03.3`). Translates upstream revocations or correlator alerts into **branch-scoped** pruning decisions.
- **Internal Sub-Modules:**
  1. **DAG Lineage Store:** In-memory adjacency map backed by **SQLite (WAL mode)** for crash recovery. Indexes `jti -> {parent_jti, root_jti, sub, azp, scope, exp, dpop_jkt, status, children[]}`. Expired nodes (`exp + clock_skew < now`) are garbage-collected every 60 s to keep memory bounded ($<50\text{ MB}$ for $10^5$ active tokens).
  2. **Subtree Pruner:** Given a target `jti` (e.g., `jti_B`) or `(root_jti, compromised_azp)` pair, executes a BFS/DFS traversal over `children[]` to collect **only the descendant `jti` set** (`{jti_B, jti_C}`), leaving parallel sibling branches (`jti_D`) and the root session (`jti_0`) untouched.
  3. **CAEP/SSF SET Transmitter:** Implements OpenID SSF 1.0 (`/.well-known/ssf-configuration`, Stream Management API) and emits JWS-signed (`ES256`) **Security Event Tokens (RFC 8417)** with `draft-nandakumar-oauth-delegation-revocation-01` event URIs (`https://schemas.openid.net/secevent/caep/event-type/delegation-revoked`) over Push (RFC 8935) or Poll (RFC 8936), plus periodic **Verification Events** to prevent silent stream failures.
  4. **Gateway Filter Delta Publisher:** Computes monotonic sequence-numbered `RevocationFilterDelta` frames (exact `jti` tombstone list + optional Cuckoo filter snapshot) and broadcasts them over persistent **SSE (Server-Sent Events) / gRPC streams** to all registered Inline MCP Gateways.

### 3. Inline MCP / API Gateway Enforcement Filter
- **Role:** Enforces authorization decisions synchronously on every incoming agent tool call (`MCP JSON-RPC` or `HTTP REST`) in **$O(1)$ local time**.
- **Verification Pipeline (Ordered):**
  1. **JWT Cryptographic Check:** Validates JWS signature against cached Keycloak JWKS, `iss`, `aud`, and `exp`/`nbf`.
  2. **DPoP Sender-Constraining Guard (`OQ-03.1`):** If the token carries `cnf.jkt` (or the route policy requires DPoP), verifies the `DPoP` HTTP proof header (`htm`, `htu`, `iat`, `ath` SHA-256 of access token, and JWK thumbprint match). **Explicitly blocks silent bearer-token fallback** (`HTTP 401` + `DPoP-Error` telemetry event).
  3. **Local Lineage Revocation Check:** Looks up `jwt.jti` (and optionally `jwt.parent_jti` / `delegation_chain` hashes) in the local in-memory **Exact `jti` HashSet + Prefix/Cuckoo Filter** synced from the Broker. If matched, immediately rejects with `HTTP 401` (`error="invalid_token"`, `error_description="delegation_branch_revoked"`).
  4. **Monotonic Scope Attenuation Check:** Verifies that `scope` in the presented token is a subset of the route's allowed MCP tool scope.
- **Fail-Safe Posture:** Tracks `last_broker_heartbeat_ms`. Configurable per-route policy: **Fail-Closed** (`HTTP 503` if delta stream is disconnected $>5\text{ s}$) for high-privilege tools, or **Graceful Short-TTL Fallback** for low-risk read tools.

### 4. Cross-Plane Token-Lineage & Transplantation Correlator
- **Role:** Supporting forensic analytics engine (Category B/C) bridging IdP, cloud STS, and MCP gateway telemetry.
- **Capabilities:**
  - Ingests Keycloak Event SPI, Gateway tool-call logs, and optional cloud exports (AWS CloudTrail `AssumeRoleWithWebIdentity`, GCP STS Data Access, Entra `WorkloadIdentitySignIns`) into **DuckDB** using OCSF-aligned schemas.
  - Detects **Token Transplantation** (same `jti` or `cnf.jkt` appearing from conflicting ASNs or `JA4T` TCP stacks) and **DPoP Downgrades** (`OQ-03.1`).
  - Evaluates **Deterministic Automation Cadence (`OQ-03.2`)** using API call n-grams + ASN + **edge-forwarded** `CF-JA4`/`CloudFront-Viewer-JA4-Fingerprint` (never passive origin-only `JA4` behind ECH/CDNs).

### 5. Experimental Local Harness & Mock MCP Services
- **Role:** Reproducible single-developer testbed (`Agent A -> Agent B -> Agent C` + sibling `Agent D`) executing MCP `tools/call` requests against Mock MCP Tool Servers behind the Inline Gateway.

### Diagram 2: Detailed Component Architecture

```mermaid
flowchart LR
    subgraph KC["Keycloak 26.2+"]
        KC_TX["RFC 8693 Token Exchange<br/>+ DPoP Validator"]
        KC_REV["RFC 7009 /revoke"]
        KC_SPI["Event Listener SPI<br/>(Async Webhook)"]
        KC_TX --> KC_SPI
        KC_REV --> KC_SPI
    end

    subgraph Broker["Lineage-Indexed CAEP/SSF Revocation Broker"]
        ING["Event Ingest API<br/>(/events/keycloak)"]
        DAG["In-Memory DAG Store<br/>+ SQLite WAL"]
        PRN["BFS/DFS Subtree Pruner<br/>(Branch Isolation)"]
        SET["SSF/CAEP SET Signer<br/>(ES256 JWS + Verification)"]
        PUB["Delta Stream Publisher<br/>(SSE / gRPC Seq Stream)"]
        ING --> DAG --> PRN
        PRN --> SET
        PRN --> PUB
    end

    subgraph Gateway["Inline MCP / API Gateway Filter"]
        SYNC["Filter Sync Client<br/>(SSE + Heartbeat Watchdog)"]
        MEM["O(1) Local Filter<br/>(Exact jti Set / Cuckoo)"]
        AUTH["JWT + DPoP + Scope<br/>Verifier"]
        ENF["Policy Enforcer<br/>(401/403 or Proxy)"]
        SYNC --> MEM
        AUTH --> ENF
        MEM --> ENF
    end

    subgraph Target["Downstream"]
        MCP["Mock MCP Tool Servers"]
        SSF_R["External SSF Receiver"]
    end

    KC_SPI -->|"POST /events/keycloak"| ING
    PUB -->|"SSE RevocationFilterDelta"| SYNC
    SET -->|"RFC 8935 Push / 8936 Poll"| SSF_R
    ENF -->|"Authorized MCP JSON-RPC"| MCP
```

---

## E. Notification Delivery vs. Authorization Enforcement Model

A central finding of Stage 3 ([`novelty_arch03.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/03_research_gaps/novelty_arch03.md)) is that **notification delivery is not authorization enforcement**. Conflating the two leads to silent security failures when stateless JWTs continue to be accepted after an upstream revocation event. Architecture 03 enforces a strict separation:

| Dimension | Notification Delivery Plane (CAEP / SSF SETs) | Authorization Enforcement Plane (Inline Gateway Filter) |
| :--- | :--- | :--- |
| **Standards & Protocols** | OpenID SSF 1.0, CAEP 1.0, RFC 8417 (SET), RFC 8935 (Push) / RFC 8936 (Poll), `draft-nandakumar-oauth-delegation-revocation-01` | OAuth 2.0 Bearer/DPoP (RFC 6750 / 9449), Local In-Memory `jti` Filter, HTTP `401`/`403` |
| **Latency & Transport** | Asynchronous webhooks (Push) or periodic polling (Poll); subject to HTTP retries, firewall NAT, and JWS verification overhead | Synchronous inline check on every MCP/API request; **$<1\text{ ms}$ p99 local lookup** via persistent SSE/gRPC delta stream |
| **Target Consumers** | Federated external IdPs, SIEM/SOAR platforms, and SSF-compliant SaaS resource servers | Non-SSF MCP Tool Servers, internal microservices, and legacy APIs sitting behind the Inline Gateway |
| **Stateless JWT Handling** | Informs the receiver that a delegation branch was revoked; relies on the receiver to maintain its own local blocklist | Immediately blocks **already-minted stateless downstream JWTs** (`exp = 15m`) prior to expiry with **zero per-request RFC 7662 polling** |
| **Silent Failure Mode** | Broken Push webhook or paused Poll stream looks identical to an idle stream unless **Verification Events** are scheduled | Detected within seconds via **SSE Heartbeat Watchdog** (`last_broker_heartbeat_ms`), triggering fail-closed or short-TTL degradation |
| **Sibling Isolation** | SET `subject` / `delegation_chain` identifies the pruned `jti` list (`[jti_B, jti_C]`) | Exact `jti` tombstones ensure `jti_D` (sibling branch) and `jti_0` (human root) continue receiving `HTTP 200 OK` |
