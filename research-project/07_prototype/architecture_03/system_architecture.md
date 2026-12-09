# Architecture 03: System Architecture

## 1. Topology & Network Isolation

All runtime services run inside a single Docker bridge network (`arch03_isolated_net`) defined in [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml).

```
+-----------------------------------------------------------------------------------+
| arch03_isolated_net (Docker Bridge)                                               |
|                                                                                   |
|  +------------------+   OIDC / RFC 8693    +--------------------+                 |
|  | agent-simulator  | -------------------> | keycloak (:8080)   |                 |
|  | (experiments)    |                      | Realm: arch03      |                 |
|  +--------+---------+                      +---------+----------+                 |
|           |                                          | JDBC                       |
|           | POST /api/v1/delegations                 v                            |
|           | POST /api/v1/revocations/branch  +-------+----------+                 |
|           v                                  | postgres (:5432) |                 |
|  +--------+-------------------+              | DB: keycloak     |                 |
|  | revocation-broker (:8001)  | <----------> +------------------+                 |
|  | FastAPI + psycopg_pool     |                                                   |
|  +--------+-------------------+                                                   |
|           | GET /api/v1/events/snapshot                                           |
|           | GET /api/v1/events/stream (SSE)                                       |
|           v                                                                       |
|  +--------+-------------------+   POST /mcp/tools/call   +---------------------+  |
|  | mcp-gateway (:8002)        | -----------------------> | mock-mcp-server     |  |
|  | Inline Enforcement Proxy   |   (X-Gateway-Secret)     | (:8003, internal)   |  |
|  +----------------------------+                          +---------------------+  |
|           ^                                                                       |
|           | POST /mcp/tools/call (Bearer JWT)                                     |
|  +--------+---------+                                                             |
|  | agent-simulator  |                                                             |
|  +------------------+                                                             |
+-----------------------------------------------------------------------------------+
```

### Port & Exposure Boundaries

- **Host-bound (`127.0.0.1` only)**:
  - `keycloak`: `127.0.0.1:8080` (HTTP), `127.0.0.1:9000` (management/health)
  - `revocation-broker`: `127.0.0.1:8001`
  - `mcp-gateway`: `127.0.0.1:8002`
- **Internal-only (no host port binding)**:
  - `postgres`: `5432`
  - `mock-mcp-server`: `8003` (`expose: ["8003"]` only)

---

## 2. Container Resource Budgets

Defined in [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml) for a memory-constrained local lab (total container limits sum to `2,944 MiB`):

| Service | Container Name | CPU Limit | Memory Limit | Memory Reservation |
| :--- | :--- | :---: | :---: | :---: |
| `postgres` | `arch03-postgres` | `0.50` | `384M` | `128M` |
| `keycloak` | `arch03-keycloak` | `1.50` | `1280M` | `640M` |
| `revocation-broker` | `arch03-revocation-broker` | `0.50` | `384M` | `64M` |
| `mcp-gateway` | `arch03-mcp-gateway` | `0.50` | `384M` | `64M` |
| `mock-mcp-server` | `arch03-mock-mcp-server` | `0.50` | `256M` | `48M` |
| `agent-simulator` | `arch03-agent-simulator` | `0.50` | `256M` | `48M` |

Keycloak is additionally bounded via `JAVA_OPTS_APPEND="-Xms512m -Xmx896m -XX:+UseG1GC"`.

---

## 3. Control Plane vs. Data Plane Separation

1. **Identity Plane (`keycloak`)**:
   - Configured via [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json) with `accessTokenLifespan: 900` seconds (15 minutes).
   - Clients `agent-a`, `agent-b`, `agent-c`, and `agent-d` have `standard.token.exchange.enabled: "true"` and `dpop.bound.access.tokens: "false"`.
   - Client scope `arch03-delegation-audiences` attaches `oidc-audience-mapper` entries for `agent-b`, `agent-c`, `agent-d`, and `mcp-gateway`.
   - Client `mcp-gateway` is configured as a confidential service-account client (`standardFlowEnabled: false`, `directAccessGrantsEnabled: false`, `serviceAccountsEnabled: true`) used for RFC 7662 introspection.

2. **Lineage & Revocation Control Plane (`revocation-broker`)**:
   - Uses `psycopg_pool.AsyncConnectionPool` (`min_size=2`, `max_size=10`) against PostgreSQL 16.
   - Executes `delegation_schema.sql` on startup (`init_schema`).
   - Serializes concurrent tree mutations (`create_delegation` vs. `revoke_branch`) using `SELECT ... FOR UPDATE` on `root_delegation_id`.
   - Uses an in-process `SSEBroadcaster` (`asyncio.Queue` per subscriber, `max_queue_size=1024`) to push committed `CAEPStreamEvent` objects to connected gateways, with periodic `heartbeat` frames every `SSE_HEARTBEAT_SEC` (default `2` seconds).

3. **Inline Enforcement Plane (`mcp-gateway`)**:
   - Validates bearer JWTs locally against cached Keycloak JWKS (`JWKSClient`, `cache_ttl_sec=300`, `min_refresh_interval_sec=5.0`).
   - In `broker_sse` mode (`ENFORCEMENT_MODE=broker_sse` or `sse_local`), maintains an in-memory `RevocationFilterCache` synchronized by `SSESyncWorker`.
   - Enforces fail-closed staleness (`503 GATEWAY_STATE_STALE`) if `now_ns - last_sync_ns > MAX_STALENESS_MS * 1_000_000` (default `5000 ms`).

4. **Protected Resource Plane (`mock-mcp-server`)**:
   - Exposes `POST /mcp/tools/call` for three mock tools: `get_status`, `read_mock_record`, and `execute_mock_action`.
   - Validates `X-Gateway-Secret` using `hmac.compare_digest`. Direct calls without the valid secret are rejected with HTTP `403` and logged as `via_gateway=false`, `outcome="REJECTED"`.
   - Exposes `GET /api/v1/audit/logs` and `DELETE /api/v1/audit/logs` for independent experiment verification.

---

## 4. Persistent Volumes

Defined in [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L255-L261):
- `arch03_pg_data`: PostgreSQL data directory (`/var/lib/postgresql/data`).
- `arch03_broker_data`: Mounted at `/data` in `revocation-broker` (legacy `BROKER_DB_PATH` env var is present in compose, though `revocation-broker` persists directly to PostgreSQL).
- `arch03_experiment_results`: Declared volume; `agent-simulator` bind-mounts `../../architecture_03/experiments/results:/results`.
