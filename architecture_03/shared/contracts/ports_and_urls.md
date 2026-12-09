# Architecture 03: Service Ports, Hostnames, Health Endpoints & Environment Variables

**Frozen Stage 7 Contract** — Derived strictly from [`infrastructure/compose/arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml) and [`.env.example`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/.env.example).

All containers communicate over the isolated Docker bridge network `arch03_isolated_net` (`arch03_net`). Host-exposed ports are bound exclusively to `127.0.0.1`.

---

## 1. Service Matrix (Hostnames, Ports & Health Endpoints)

| Service | Container Name | Internal Hostname | Internal Port | Host Port Binding | Healthcheck Endpoint |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **`postgres`** | `arch03-postgres` | `postgres` | `5432` | None *(internal only)* | `pg_isready -U ${KC_DB_USER:-keycloak} -d ${KC_DB_NAME:-keycloak}` |
| **`keycloak`** | `arch03-keycloak` | `keycloak` | `8080` (HTTP)<br>`9000` (Mgmt) | `127.0.0.1:8080:8080`<br>`127.0.0.1:9000:9000` | `GET http://keycloak:9000/health/ready`<br>*(Host: `http://127.0.0.1:9000/health/ready`)* |
| **`revocation-broker`** | `arch03-revocation-broker` | `revocation-broker` | `8001` | `127.0.0.1:8001:8001` | `GET http://revocation-broker:8001/healthz` *(and `/`)*<br>*(Host: `http://127.0.0.1:8001/healthz`)* |
| **`mcp-gateway`** | `arch03-mcp-gateway` | `mcp-gateway` | `8002` | `127.0.0.1:8002:8002` | `GET http://mcp-gateway:8002/healthz` *(and `/`)*<br>*(Host: `http://127.0.0.1:8002/healthz`)* |
| **`mock-mcp-server`** | `arch03-mock-mcp-server` | `mock-mcp-server` | `8003` | None *(internal only)* | `GET http://mock-mcp-server:8003/healthz` *(and `/`)* |
| **`agent-simulator`** | `arch03-agent-simulator` | `agent-simulator` | None | None *(`experiments` profile)* | On-demand CLI runner (`depends_on: mcp-gateway`) |

---

## 2. Canonical Internal Service URLs

| Logical Endpoint | Internal Docker URL | Producer / Consumer |
| :--- | :--- | :--- |
| **Keycloak Base URL** | `http://keycloak:8080` | `revocation-broker` |
| **Keycloak Token Endpoint** | `http://keycloak:8080/realms/arch03/protocol/openid-connect/token` | `agent-simulator` |
| **Keycloak JWKS URI** | `http://keycloak:8080/realms/arch03/protocol/openid-connect/certs` | `mcp-gateway` |
| **Keycloak Introspect (RFC 7662)** | `http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect` | `mcp-gateway` (`rfc7662_introspect` mode) |
| **Broker Base URL** | `http://revocation-broker:8001` | `agent-simulator`, `keycloak` Event SPI |
| **Broker Lineage Ingest** | `POST http://revocation-broker:8001/api/v1/events/keycloak` | `keycloak` Event SPI $\rightarrow$ `revocation-broker` |
| **Broker Branch Revocation** | `POST http://revocation-broker:8001/api/v1/revocations/branch` | `agent-simulator` / Analyst $\rightarrow$ `revocation-broker` |
| **Broker SSE Filter Stream** | `GET http://revocation-broker:8001/api/v1/filter/stream` | `mcp-gateway` $\leftarrow$ `revocation-broker` |
| **Broker Filter Snapshot** | `GET http://revocation-broker:8001/api/v1/filter/snapshot` | `mcp-gateway` $\rightarrow$ `revocation-broker` |
| **Broker SSF Discovery** | `GET http://revocation-broker:8001/.well-known/ssf-configuration` | SSF Receivers $\rightarrow$ `revocation-broker` |
| **Gateway Base URL** | `http://mcp-gateway:8002` | `agent-simulator` |
| **Upstream Mock MCP URL** | `http://mock-mcp-server:8003` | `mcp-gateway` |

---

## 3. Environment Variables Contract

### A. Compose Service Environment Variables (`arch03.compose.yaml`)

| Service | Variable | Default / Value in Compose | Purpose |
| :--- | :--- | :--- | :--- |
| `postgres` | `POSTGRES_DB` | `${KC_DB_NAME:-keycloak}` | PostgreSQL database name |
| `postgres` | `POSTGRES_USER` | `${KC_DB_USER:-keycloak}` | PostgreSQL user |
| `postgres` | `POSTGRES_PASSWORD` | `${KC_DB_PASSWORD:-arch03_dev_pg_pass}` | PostgreSQL password (dev-only) |
| `keycloak` | `KC_DB` | `postgres` | Keycloak DB vendor |
| `keycloak` | `KC_DB_URL` | `jdbc:postgresql://postgres:5432/${KC_DB_NAME:-keycloak}` | JDBC connection string |
| `keycloak` | `KC_DB_USERNAME` | `${KC_DB_USER:-keycloak}` | Keycloak DB user |
| `keycloak` | `KC_DB_PASSWORD` | `${KC_DB_PASSWORD:-arch03_dev_pg_pass}` | Keycloak DB password |
| `keycloak` | `KC_BOOTSTRAP_ADMIN_USERNAME` | `${KC_ADMIN_USER:-admin}` | Bootstrap admin username |
| `keycloak` | `KC_BOOTSTRAP_ADMIN_PASSWORD` | `${KC_ADMIN_PASSWORD:-arch03_dev_admin_pass}` | Bootstrap admin password |
| `keycloak` | `KC_HEALTH_ENABLED` | `"true"` | Enables `:9000/health/ready` |
| `keycloak` | `KC_METRICS_ENABLED` | `"true"` | Enables `:9000/metrics` |
| `keycloak` | `KC_HTTP_ENABLED` | `"true"` | Enables HTTP on `:8080` |
| `keycloak` | `KC_HOSTNAME_STRICT` | `"false"` | Allows `keycloak` / `127.0.0.1` |
| `keycloak` | `JAVA_OPTS_APPEND` | `"-Xms512m -Xmx896m -XX:+UseG1GC"` | Bounded JVM heap |
| `revocation-broker` | `APP_ENV` | `local-lab` | Runtime environment |
| `revocation-broker` | `KEYCLOAK_BASE_URL` | `http://keycloak:8080` | Keycloak base URL |
| `revocation-broker` | `BROKER_DB_PATH` | `/data/broker_lineage.db` | SQLite WAL persistence path |
| `revocation-broker` | `SSE_HEARTBEAT_SEC` | `"2"` | SSE heartbeat interval (seconds) |
| `revocation-broker` | `LOG_LEVEL` | `INFO` | Logging verbosity |
| `mcp-gateway` | `APP_ENV` | `local-lab` | Runtime environment |
| `mcp-gateway` | `KEYCLOAK_JWKS_URL` | `http://keycloak:8080/realms/arch03/protocol/openid-connect/certs` | JWKS verification endpoint |
| `mcp-gateway` | `KEYCLOAK_INTROSPECT_URL` | `http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect` | RFC 7662 introspection endpoint |
| `mcp-gateway` | `BROKER_SSE_URL` | `http://revocation-broker:8001/api/v1/filter/stream` | SSE delta stream URL |
| `mcp-gateway` | `BROKER_SNAPSHOT_URL` | `http://revocation-broker:8001/api/v1/filter/snapshot` | Full snapshot resync URL |
| `mcp-gateway` | `UPSTREAM_MCP_URL` | `http://mock-mcp-server:8003` | Upstream protected MCP server |
| `mcp-gateway` | `ENFORCEMENT_MODE` | `${ENFORCEMENT_MODE:-broker_sse}` | `broker_sse` \| `rfc7662_introspect` \| `none` |
| `mcp-gateway` | `LOG_LEVEL` | `INFO` | Logging verbosity |
| `mock-mcp-server` | `APP_ENV` | `local-lab` | Runtime environment |
| `mock-mcp-server` | `LOG_LEVEL` | `INFO` | Logging verbosity |
| `agent-simulator` | `KEYCLOAK_TOKEN_URL` | `http://keycloak:8080/realms/arch03/protocol/openid-connect/token` | OAuth 2.0 / RFC 8693 token URL |
| `agent-simulator` | `GATEWAY_URL` | `http://mcp-gateway:8002` | Inline gateway base URL |
| `agent-simulator` | `BROKER_URL` | `http://revocation-broker:8001` | Revocation broker base URL |
| `agent-simulator` | `EXPERIMENT_RESULTS_DIR` | `/results` | JSONL/Parquet output directory |
| `agent-simulator` | `RANDOM_SEED` | `${RANDOM_SEED:-42}` | Deterministic experiment seed |

### B. Root `.env.example` Host-Side Variables

`.env.example` also defines host-level placeholders (`APP_ENV`, `LOG_LEVEL`, `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `KEYCLOAK_ADMIN`, `KEYCLOAK_ADMIN_PASSWORD`, `OIDC_CLIENT_SECRET`, `API_PORT`, `GATEWAY_PORT`) for local host scripts. Never commit real secrets to `.env`.
