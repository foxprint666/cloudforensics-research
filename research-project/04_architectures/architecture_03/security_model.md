# Security Model & Trust Boundaries

## I. Security Model & Trust Boundaries

### 1. Adversary Model
Architecture 03 defends against four concrete non-human identity threats identified in Stage 1–3:
1. **Compromised Intermediate Sub-Agent (Prompt Injection / Container Escape):** `Agent B` is hijacked and attempts to misuse its delegated token `T_B` or downstream `T_C` at MCP tool servers. *Mitigation:* Sub-second branch pruning revokes `{jti_B, jti_C}` at the Inline Gateway without breaking `Agent D` or `Human`.
2. **Bearer Token Transplantation (`OQ-03.1`):** An attacker exfiltrates a token (`T_B` or cloud OIDC JWT) and replays it from an external ASN or without the client's DPoP private key. *Mitigation:* Inline Gateway enforces RFC 9449 DPoP (`cnf.jkt` + `htm`/`htu`/`iat`/`ath`) and rejects silent bearer fallback; Correlator flags ASN/`JA4T` mismatches.
3. **Scope Escalation Across `act` Hops:** A downstream agent attempts to widen `scope` during RFC 8693 Token Exchange. *Mitigation:* Keycloak Token Exchange policy + Gateway monotonic scope check enforces `scope(child) ⊆ scope(parent)`.
4. **Control-Plane Spoofing / Silent Stream Drop:** An attacker injects fake revocation events or silently drops CAEP/SSF Push webhooks. *Mitigation:* Keycloak Event SPI and Broker-to-Gateway SSE streams authenticate via mutual TLS / HMAC-SHA256 bearer secrets; SSF SETs are signed with `ES256` JWS; Gateway Heartbeat Watchdog detects stream loss within 5 seconds.

### 2. Trust Boundaries
- **TB-1 (Untrusted Agents $\rightarrow$ Keycloak & Inline Gateway):** Agents are untrusted beyond their cryptographic proof (`DPoP` + `JWT`). An agent's self-reported headers (e.g., `User-Agent`, unverified `X-Forwarded-For`) are never trusted for authorization.
- **TB-2 (Keycloak $\rightarrow$ Revocation Broker):** Authenticated internal control-plane boundary. Event SPI webhooks are signed (`X-Arch03-Signature` HMAC-SHA256 or mTLS) so unauthenticated callers cannot poison the DAG Store.
- **TB-3 (Revocation Broker $\rightarrow$ Inline MCP Gateway):** Authenticated SSE/gRPC stream. Gateways verify monotonic `seq` numbers; any `seq` gap triggers an immediate `GET /api/v1/filter/snapshot` resync before serving traffic.
- **TB-4 (Inline MCP Gateway $\rightarrow$ Mock/Internal MCP Tool Servers):** **Mandatory Mediation Boundary.** Downstream MCP servers accept requests **only** from the Inline Gateway's internal network/mTLS identity. Direct agent-to-MCP bypass is blocked by network policy (or invalidated as a known limitation for external third-party SaaS).
- **TB-5 (Revocation Broker $\rightarrow$ External SSF Receivers):** Federated boundary. Receivers verify `ES256` JWS signatures against `/.well-known/ssf-configuration` JWKS and schedule periodic Verification Events.

### 3. Gateway Fail-Safe Posture
- **High-Privilege / Mutating Tools (`db_write`, `cloud_deploy`):** **Fail-Closed** (`HTTP 503 Service Unavailable`) if the Gateway's `last_broker_heartbeat_ms` exceeds `5,000 ms`.
- **Low-Privilege Read Tools:** Configurable **Short-TTL Grace Mode** (allows tokens only if `exp - now <= 60s`), balancing availability against revocation lag (`RSK-03`).

### Diagram 5: Trust-Boundary Diagram

```mermaid
flowchart TB
    subgraph Untrusted["Zone 1: Untrusted / Potentially Compromised Agents (TB-1)"]
        AG["Agent B / Agent C / Sibling Agent D"]
        EXT_ATK["External Attacker<br/>(Stolen Bearer / Replay)"]
    end

    subgraph AuthBoundary["TB-1: Cryptographic Auth (JWT + DPoP cnf.jkt)"]
        KC["Zone 2: Keycloak 26.2+<br/>(IdP & RFC 8693 Exchange)"]
        GW["Zone 3: Inline MCP Gateway<br/>(JWT + DPoP + O(1) jti Filter<br/>+ Fail-Closed Watchdog)"]
    end

    subgraph ControlPlane["Zone 4: Control & Forensic Plane (TB-2 / TB-3)"]
        BRK["Revocation Broker<br/>(HMAC/mTLS Ingest + DAG + ES256 SET)"]
        COR["DuckDB Correlator<br/>(OCSF + DPoP Downgrade + ASN/n-gram)"]
    end

    subgraph Protected["Zone 5: Protected Resource Plane (TB-4)"]
        MCP["MCP Tool Servers<br/>(Network-Isolated behind Gateway)"]
    end

    subgraph Federated["Zone 6: External Federated Receivers (TB-5)"]
        SSF["Third-Party SSF/CAEP Receivers<br/>(Verify ES256 SET + JWKS)"]
    end

    AG -->|"JWT + DPoP Proof"| GW
    EXT_ATK -.->|"Bearer Replay -> 401 Blocked"| GW
    AG <-->|"mTLS / Client Auth + DPoP"| KC
    KC -->|"TB-2: Signed Event SPI"| BRK
    BRK -->|"TB-3: Auth SSE Delta + Seq Check"| GW
    GW -->|"TB-4: Internal mTLS / Isolated Net"| MCP
    GW -->|"Audit Telemetry"| COR
    COR -->|"Signed Alert"| BRK
    BRK -->|"TB-5: ES256 JWS SET"| SSF
```
