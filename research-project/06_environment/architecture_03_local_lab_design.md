# Architecture 03 Local Research Lab Design (Stage 6)

**Architecture Target:** Architecture 03 — *Federated Token-Lineage & Cascading Delegation Revocation Broker* (`OQ-03.3`, `OQ-03.1`, `OQ-03.2`)  
**Source Specifications:** [`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/README.md), [`architecture_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/architecture_overview.md), [`api_specification.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/api_specification.md), [`testing_strategy.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/testing_strategy.md)  
**Feasibility & Host Baseline:** [`architecture_03_feasibility.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/architecture_03_feasibility.md), [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md)  
**Stage 6 Boundary:** Design and template specification **only**. No revocation algorithms, token-lineage logic, CAEP/SSF business logic, gateway enforcement code, or benchmark scripts are implemented in Stage 6.

---

## 1. Design Objectives & Host Adaptation

The local research lab provides a self-contained, single-developer Docker Compose environment to empirically validate (or falsify) Architecture 03's Category D contribution (`OQ-03.3`) at **$0.00 cloud cost**. Grounded in [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md), the lab design adapts Stage 4's conceptual topology to the actual workstation:

| Host Constraint | Observed State | Stage 6 Lab Adaptation |
| :--- | :--- | :--- |
| **Installed / Free RAM** | 15.71 GiB total; **3.07 GiB free** at inspection | Cap all containers (`2,944 MiB` sum), set Keycloak JVM `-Xms512m -Xmx896m`, enforce `.wslconfig` `memory=5GB–6GB`, and close heavy host apps during benchmark runs. |
| **Missing Host Toolchains** | No `go`, `java`/`mvn`, `sqlite3` CLI, or `duckdb` CLI | Standardize all Python services on `python:3.12-slim` containers (dropping Go); build the Keycloak Event Listener SPI JAR in Stage 7 using a multi-stage `maven:3.9-eclipse-temurin-21` Docker build. |
| **Host Python Version** | Python `3.14.3` on Windows | Containerize runtime services in `python:3.12-slim` to avoid C-extension wheel lag (`cryptography`, `duckdb`) and host `MSVC` build friction. |
| **PowerShell Policy** | `Restricted` (blocks `.ps1` shims) | Execute all lab orchestration via `docker compose`, Python scripts, or Linux container entrypoints rather than `.ps1` wrappers. |
| **Keycloak 26.2+ Behavior** | Standard Token Exchange V2 is enabled by default | Omit obsolete `--features=token-exchange-standard` flag; account for `azp == client_id` + matching DPoP proof constraint during multi-hop RFC 8693 exchange. |

---

## 2. Logical Lab Topology & Plane Separation

To prevent Stage 3's conflation pitfall (*Notification $\neq$ Enforcement*), the lab isolates five functional planes across dedicated containers on an internal Docker bridge network (`arch03_isolated_net`):

```
+-------------------------------------------------------------------------+
|                        arch03_isolated_net (bridge)                     |
|                                                                         |
|  [1. Identity Plane]                                                    |
|    postgres:16-alpine (:5432) <--- keycloak:26.2 (:8080, :9000/health)  |
|                                          |                              |
|                          Event SPI Webhook (MINT / EXCHANGE / REVOKE)   |
|                                          v                              |
|  [2. Revocation & Lineage Plane]                                        |
|    revocation-broker (:8001)  [SQLite WAL volume + SSF/CAEP SET + SSE]  |
|           |                                                             |
|           +--- SSE RevocationFilterDelta (/api/v1/filter/stream)        |
|           v                                                             |
|  [3. Inline Enforcement Plane]                                          |
|    mcp-gateway (:8002)  [O(1) local jti/ancestor filter + DPoP guard]   |
|           |                                                             |
|           +--- Proxied tool calls (only if not revoked & DPoP valid)    |
|           v                                                             |
|  [4. Protected Resource Plane]                                          |
|    mock-mcp-server (:8003, internal-only; no host port binding)         |
|                                                                         |
|  [5. Workload & Experiment Plane (profile: experiments)]                  |
|    agent-simulator  [Human -> Agent A -> (Agent B -> C | Agent D)]      |
+-------------------------------------------------------------------------+
```

### Key Architectural Invariants Enforced by Topology
1. **Unbypassable Resource Boundary (Default Mode):** `mock-mcp-server` exposes port `8003` only on `arch03_isolated_net` (no host port binding), forcing all normal `agent-simulator` tool calls through `mcp-gateway` (`:8002`). Partial-coverage experiments (`Scenario 10` in the baseline experiment spec) explicitly model bypass by toggling an unmediated route or direct internal call.
2. **Explicit Separation of Planes:**
   - **Notification Delivery:** Broker emits signed `ES256` CAEP/SSF `DelegationRevocationSET` events (RFC 8417 / 8935 / 8936).
   - **Token Invalidation:** Broker prunes `{jti_B, jti_C}` in its DAG and pushes `RevocationFilterDelta` over SSE to `mcp-gateway`.
   - **Actual Resource Enforcement:** `mcp-gateway` rejects `Agent C` with `HTTP 401` and prevents the request from ever reaching `mock-mcp-server`, while `Agent D` continues receiving `HTTP 200 OK`.
3. **Zero Clock Skew for Sub-Second Telemetry:** All containers share the WSL2 Linux kernel clock, enabling sub-millisecond `time.monotonic_ns()` / `time.time_ns()` correlation across `agent-simulator`, `revocation-broker`, `mcp-gateway`, and `mock-mcp-server` without NTP drift.

---

## 3. Repository Skeleton Layout

The following directory structure is established in Stage 6 as empty `.gitkeep` placeholders and configuration templates ready for Stage 7 implementation:

| Path | Ownership / Purpose |
| :--- | :--- |
| [`infrastructure/compose/arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml) | Declarative Docker Compose template for the 6-service Arch 03 lab |
| `architecture_03/identity-provider/` | Keycloak realm export templates and Stage 7 Event Listener SPI Java source/JAR mount |
| `architecture_03/revocation-broker/` | Stage 7 FastAPI Lineage DAG, BFS pruner, SQLite WAL store, SSE stream, and SSF/CAEP SET transmitter |
| `architecture_03/gateway/` | Stage 7 FastAPI Inline MCP Gateway (`broker_sse`, `rfc7662_introspect`, and `none` baseline modes) |
| `architecture_03/mock-resource/` | Stage 7 Mock MCP Tool Server (`fs_read`, `db_query` tools) + invocation counter |
| `architecture_03/agent-simulator/` | Stage 7 Multi-agent RFC 8693 / DPoP workload generator and fault-injection harness |
| `architecture_03/experiments/` | Experiment manifests, synthetic jitter configs, and output result schemas |
| `tests/`, `scripts/`, `docs/` | Shared test suites, provisioning/cleanup scripts, and operational docs |

---

## 4. Clean-Machine Reproducibility Contract

To ensure the lab can be reproduced from a clean Windows 11 + WSL2 + Docker Desktop machine:
1. **Prerequisite Host Setup:** Apply `.wslconfig` (`memory=5GB` or `6GB`, `swap=2GB`) and start Docker Desktop (managed by `s6-env-ops` deliverables).
2. **Zero Manual ClickOps:** Stage 7 must provision the `arch03` Keycloak realm, confidential/DPoP agent clients (`agent-a`, `agent-b`, `agent-c`, `agent-d`), and Standard Token Exchange permissions via declarative realm JSON import or `kcadm.sh` / Admin REST API scripts under `scripts/`.
3. **Pinned Container Images:** All services pin explicit major/minor tags (`quay.io/keycloak/keycloak:26.2`, `postgres:16-alpine`, `python:3.12-slim`) and declare healthchecks so `docker compose up -d` brings up the stack deterministically.
