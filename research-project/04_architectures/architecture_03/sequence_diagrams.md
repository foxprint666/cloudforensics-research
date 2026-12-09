# Sequence Diagrams, Race Conditions & Recovery

## J. Key Sequence Diagrams

### Normal Multi-Hop Exchange & Sub-Second Branch Pruning (`OQ-03.3`)
The sequence below illustrates `Human -> Agent A -> Agent B -> Agent C` alongside parallel sibling `Agent A -> Agent D`, followed by compromise of `Agent B`. Notice how **notification delivery** (CAEP/SSF SET) and **authorization enforcement** (SSE `RevocationFilterDelta` at the Inline MCP Gateway) execute in parallel, blocking `Agent C` in $<1\text{ s}$ while `Agent D` continues uninterrupted.

### Diagram 4: Sequence Diagram — Multi-Hop Token Exchange & Cascading Branch Revocation

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent A (Orchestrator)
    participant KC as Keycloak 26.2+
    participant BRK as Revocation Broker
    participant GW as Inline MCP Gateway
    participant C as Agent C (Under Agent B)
    participant D as Agent D (Healthy Sibling)
    participant MCP as Mock MCP Server

    Note over A,KC: 1. Multi-Hop RFC 8693 Token Exchange (exp = 15m)
    A->>KC: Token Exchange (T_A -> T_B for Agent B)
    KC-->>A: T_B (jti_B, parent=jti_A, root=jti_0)
    KC->>BRK: Event SPI: MINT(jti_B, parent=jti_A)
    A->>KC: Token Exchange (T_A -> T_D for Sibling Agent D)
    KC-->>A: T_D (jti_D, parent=jti_A, root=jti_0)
    KC->>BRK: Event SPI: MINT(jti_D, parent=jti_A)
    A->>KC: (Agent B exchanges T_B -> T_C for Agent C)
    KC->>BRK: Event SPI: MINT(jti_C, parent=jti_B)

    Note over C,MCP: 2. Normal Execution Before Compromise
    C->>GW: MCP tools/call (Bearer/DPoP T_C)
    GW->>GW: Verify JWT + DPoP + Local jti Filter (Not Revoked)
    GW->>MCP: Forward Tool Call
    MCP-->>GW: 200 OK
    GW-->>C: 200 OK

    Note over BRK,GW: 3. Compromise Detected at Agent B -> Branch Pruning (< 1s)
    BRK->>BRK: BFS Subtree Prune(jti_B) -> {jti_B, jti_C}
    par Enforcement Sync
        BRK-->>GW: SSE RevocationFilterDelta(seq=42, add=[jti_B, jti_C])
        GW->>GW: Update Local O(1) jti Filter
    and Notification Delivery
        BRK-->>MCP: Async CAEP/SSF SET (delegation-revoked: [jti_B, jti_C])
    end

    Note over C,D: 4. Post-Revocation Enforcement & Sibling Isolation
    C->>GW: MCP tools/call (Stateless T_C, still 14m before exp)
    GW->>GW: Local jti Filter HIT (jti_C) -> 0 RFC 7662 calls
    GW-->>C: HTTP 401 invalid_token (delegation_branch_revoked)

    D->>GW: MCP tools/call (Stateless T_D)
    GW->>GW: Local jti Filter MISS (jti_D)
    GW->>MCP: Forward Tool Call
    MCP-->>GW: 200 OK
    GW-->>D: 200 OK (0% Collateral Disruption)
```

---

## K. Failure Modes, Race Conditions & Recovery

### 1. Minting-vs-Revocation Race Condition
- **Scenario:** `Agent B` calls Keycloak's `/token` endpoint to mint `T_C` at $t = 100\text{ ms}$, while the Broker triggers `BFS(jti_B)` at $t = 105\text{ ms}$ *before* Keycloak's async Event SPI webhook for `jti_C` arrives at $t = 130\text{ ms}$.
- **Mitigation:**
  1. The Broker stores `jti_B` as a **Revoked Branch Tombstone** until `jti_B.exp`.
  2. When `MINT(jti_C, parent=jti_B)` arrives at $t = 130\text{ ms}$, the Broker checks `is_revoked(parent_jti)` **on insert**, immediately marks `jti_C` revoked, and pushes `RevocationFilterDelta(add=[jti_C])`.
  3. **Gateway Belt-and-Suspenders Check:** Because `T_C` embeds `parent_jti` / `delegation_chain` (`draft-liu-oauth-chain-delegation-00`), the Gateway checks **every ancestor `jti` in `delegation_chain`** against its local `jti` filter. Thus, even before `jti_C` is explicitly added, `T_C` is blocked immediately because `jti_B` is already in the Gateway's filter.

### 2. SSE Stream Disconnect / Sequence Gap
- **Scenario:** Network blip drops the Broker-to-Gateway SSE stream, or the Gateway misses `seq=43` and receives `seq=44`.
- **Mitigation:**
  1. On any `seq != last_seq + 1` or SSE reconnect, the Gateway immediately calls `GET /api/v1/filter/snapshot` to fetch the active tombstone set before resuming normal `seq` delta processing.
  2. If `last_broker_heartbeat_ms > 5,000 ms`, high-privilege routes fail closed (`HTTP 503`).

### 3. Silent CAEP/SSF Push Stream Failure
- **Scenario:** An external SSF receiver's firewall silently drops Push SETs, making a broken stream indistinguishable from an idle stream.
- **Mitigation:** Broker schedules OpenID SSF **Verification Events** every 60 s; missed acknowledgments flag the stream `UNHEALTHY` in the Correlator and alert operators.

### 4. Sibling Shared-`jti` Anti-Pattern
- **Scenario:** `Agent A` caches a single exchanged token and reuses it across both `Agent B` and `Agent D`.
- **Mitigation:** Enforced client policy + Correlator check flagging duplicate `(jti, azp)` across distinct downstream agent containers; `Agent A` must mint per-branch `jti`s.

### Diagram 6: Failure & Recovery Flow (Mint-vs-Revoke Race & Stream Resync)

```mermaid
flowchart TD
    START["Gateway Receives Request (T_C)<br/>Claims: jti_C, delegation_chain=[jti_0, jti_A, jti_B]"] --> HB{"Broker Heartbeat<br/>< 5,000 ms?"}
    HB -- No --> FC{"High-Privilege<br/>Route?"}
    FC -- Yes --> R503["Fail-Closed: HTTP 503<br/>+ Trigger SSE Reconnect"]
    FC -- No --> TTL{"exp - now <= 60s<br/>Grace Mode?"}
    TTL -- No --> R503
    TTL -- Yes --> CHK

    HB -- Yes --> SEQ{"SSE seq ==<br/>last_seq + 1?"}
    SEQ -- No / Gap --> SNAP["Fetch GET /api/v1/filter/snapshot<br/>Before Allowing Traffic"]
    SNAP --> CHK
    SEQ -- Yes --> CHK

    CHK["Check Local O(1) Filter:<br/>jti_C OR any ancestor in delegation_chain<br/>(jti_B, jti_A, jti_0)"]
    CHK -- Hit (even if MINT webhook lagged!) --> R401["Reject: HTTP 401<br/>delegation_branch_revoked"]
    CHK -- Miss --> DPOP{"DPoP Valid?<br/>(No Bearer Fallback)"}
    DPOP -- No --> R401D["Reject: HTTP 401<br/>+ Log DPoP Downgrade"]
    DPOP -- Yes --> ALLOW["Proxy to MCP Tool Server (200 OK)"]
```
