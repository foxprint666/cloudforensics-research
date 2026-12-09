# Data Flow & Experimental Local Environment

## F. Data Flow & Lineage-Indexed Revocation Mechanics

Architecture 03 processes two coupled data flows: **(1) Forward Lineage Construction** as multi-hop agent tokens are minted via RFC 8693 Token Exchange, and **(2) Reverse Subtree Pruning** when a compromised agent branch is revoked.

### 1. Forward Lineage Construction (`Human -> Agent A -> Agent B -> Agent C` & Sibling `Agent D`)
1. **Root Authentication:** Human authenticates to Keycloak 26.2+, receiving root access token `T_0` with `jti = jti_0`, `sub = user-123`, `exp = t0 + 900s`. Keycloak Event SPI emits `MINT(jti_0, parent=null, root=jti_0)`.
2. **Hop 1 (`Agent A`):** `Agent A` exchanges `T_0` (`subject_token`) + its own client credential (`actor_token`) at Keycloak `/protocol/openid-connect/token` (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`). Keycloak mints `T_A` with unique `jti_A`, `parent_jti = jti_0`, `root_jti = jti_0`, `act = {"sub": "agent-a"}`, and `azp = "agent-a"`.
3. **Hop 2 Branching (`Agent B` and Sibling `Agent D`):**
   - `Agent A` delegates a scoped task to `Agent B` $\rightarrow$ Keycloak mints `T_B` (`jti_B`, `parent_jti = jti_A`, `root_jti = jti_0`).
   - `Agent A` concurrently delegates an independent parallel task to `Agent D` $\rightarrow$ Keycloak mints `T_D` (`jti_D`, `parent_jti = jti_A`, `root_jti = jti_0`).
   - **Critical Invariant:** `Agent A` **never** passes its own `T_A` directly to `Agent B` or `Agent D`, nor caches a single exchanged token across siblings. Every delegation hop mints a distinct `jti` bound to its branch.
4. **Hop 3 (`Agent C`):** `Agent B` delegates to `Agent C` $\rightarrow$ Keycloak mints `T_C` (`jti_C`, `parent_jti = jti_B`, `root_jti = jti_0`).
5. **DAG Ingestion:** Each Event SPI webhook inserts a node into the Broker's DAG Store (`jti -> parent_jti`, plus reverse index `parent_jti -> [child_jti]`).

### 2. Reverse Subtree Pruning & Filter Sync
1. **Trigger:** Analyst, Keycloak RFC 7009 `/revoke`, or Cross-Plane Correlator flags `jti_B` (Agent B compromised via prompt injection or token transplantation).
2. **Subtree Traversal:** Broker executes BFS from `jti_B` over `children[]`, yielding `PrunedSet = {jti_B, jti_C}`. Notice `jti_0`, `jti_A`, and sibling `jti_D` are **excluded**.
3. **Dual Dispatch:**
   - **Enforcement Delta:** Broker assigns monotonic `seq = 42`, packages `RevocationFilterDelta(add_jtis=[jti_B, jti_C], ttl_until=max_exp)`, and pushes it over SSE to all connected Inline MCP Gateways in `< 50 ms`.
   - **Notification SET:** Broker signs a CAEP/SSF SET (`ES256`) referencing `jti_B` and `jti_C` and transmits it via RFC 8935 Push (or queues for RFC 8936 Poll) to subscribed SSF receivers.
4. **Inline Enforcement:** `Agent C` presents `T_C` (`jti_C`) to the Inline MCP Gateway. The Gateway checks its local `jti` filter in $O(1)$ time ($\sim 0.05\text{ ms}$) and returns `HTTP 401`. `Agent D` presents `T_D` (`jti_D`) and receives `HTTP 200 OK`.

### Diagram 3: Data-Flow Diagram (Lineage Ingestion, Subtree Pruning & Telemetry)

```mermaid
flowchart LR
    subgraph MintFlow["1. Forward Lineage Flow"]
        E1["Keycloak Event SPI<br/>(TOKEN_EXCHANGE / MINT)"]
        N1["Normalizer<br/>(Extract jti, parent_jti, root_jti, cnf.jkt)"]
        DAG["DAG Lineage Store<br/>(Adjacency Map + SQLite WAL)"]
        E1 -->|JSON Webhook| N1 -->|Upsert Node| DAG
    end

    subgraph PruneFlow["2. Revocation & Enforcement Flow"]
        TRG["Revocation Trigger<br/>(RFC 7009 / Analyst / Correlator)"]
        BFS["Subtree Pruner<br/>(BFS from target jti)"]
        DLT["Delta Publisher<br/>(seq, add_jtis, exp)"]
        SET["CAEP/SSF SET Signer<br/>(RFC 8417 ES256)"]
        GW_F["Gateway Local Filter<br/>(Exact jti HashSet / Cuckoo)"]
        TRG --> BFS
        DAG -->|Read children| BFS
        BFS -->|PrunedSet| DLT -->|SSE Stream| GW_F
        BFS -->|PrunedSet| SET -->|Push/Poll| EXT["External SSF Receivers"]
    end

    subgraph ForensicsFlow["3. Cross-Plane Correlation Flow"]
        GW_L["Gateway Tool Audit Logs<br/>(jti, dpop_ok, edge_ja4, asn)"]
        CLD["Optional Cloud Logs<br/>(AWS STS / GCP WIF / Entra)"]
        DUCK["DuckDB OCSF Correlator<br/>(Transplantation + n-gram)"]
        GW_L --> DUCK
        CLD --> DUCK
        N1 --> DUCK
        DUCK -->|Anomaly Alert| TRG
    end
```

---

## G. Experimental Local Environment Design

To satisfy **single-developer reproducibility (`TD-001`, `TD-005`)**, the entire Architecture 03 proving testbed runs locally on one Linux/macOS/Windows-WSL2 machine via **Docker Compose** (total footprint: ~2.5 GB RAM, 2–4 vCPU):

| Service Container | Technology / Image | Role in Local Testbed |
| :--- | :--- | :--- |
| **`keycloak`** | `quay.io/keycloak/keycloak:26.2` (dev/prod-local mode + Postgres/H2) | Issues OIDC tokens, executes **RFC 8693 Standard Token Exchange** (`--features=token-exchange-standard`), validates **DPoP (RFC 9449)**, and runs the custom `lineage-event-spi.jar` webhook emitter. |
| **`revocation-broker`** | Python 3.12 (FastAPI + `uvicorn` + `cryptography` + SQLite WAL) or Go 1.23 | Hosts `/events/keycloak`, `/api/v1/revoke-branch`, `/api/v1/filter/stream` (SSE), and OpenID SSF endpoints (`/.well-known/ssf-configuration`, `/ssf/streams`, `/ssf/poll`). |
| **`mcp-gateway`** | Python 3.12 (FastAPI/Starlette reverse proxy) or Go 1.23 (`net/http`) | Inline MCP JSON-RPC / REST gateway. Maintains SSE connection to `revocation-broker`, validates JWT + DPoP + local `jti` filter, and logs structured OCSF tool-call telemetry. |
| **`mock-mcp-servers`** | Python 3.12 (`mcp` SDK / FastAPI mock tool servers) | Simulates downstream MCP tools (`fs_read`, `db_query`, `cloud_deploy`) that **lack native SSF/CAEP support** and trust requests forwarded by `mcp-gateway`. |
| **`agent-simulator`** | Python 3.12 (`httpx` + `jwcrypto` for DPoP) | Orchestrates concurrent `Agent A -> Agent B -> Agent C` and sibling `Agent A -> Agent D` workflows, performing RFC 8693 exchanges and continuous MCP tool calls to measure propagation latency and collateral disruption. |
| **`correlator`** | Python 3.12 + **DuckDB** | Consumes gateway logs + Event SPI JSONL + synthetic AWS/GCP/Entra STS fixtures to evaluate DPoP downgrade detection (`OQ-03.1`) and API n-gram + ASN + edge-JA4 rules (`OQ-03.2`). |
