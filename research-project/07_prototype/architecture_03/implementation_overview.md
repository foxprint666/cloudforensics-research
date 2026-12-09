# Architecture 03: Implementation Overview

## 1. Purpose & Scope

Architecture 03 implements a local reproducible prototype of a **Lineage-Indexed Cascading Delegation Revocation Broker** (`architecture_03/`) addressing `OQ-03.3`: sub-second, branch-level pruning of already-minted stateless downstream JWTs without per-request RFC 7662 introspection polling and with zero sibling-branch disruption.

The prototype is orchestrated via Docker Compose ([`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml)) under the `arch03-lab` project name and an isolated bridge network (`arch03_isolated_net`).

---

## 2. Implemented Components

| Component | Directory / File | Runtime / Stack | Port | Role |
| :--- | :--- | :--- | :---: | :--- |
| **PostgreSQL 16** | [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L28-L53) | `postgres:16-alpine` | `5432` (internal) | Stores Keycloak realm state plus `delegations`, `revocation_events`, `gateway_audit_log`, and `resource_access_log` DDL |
| **Keycloak IdP** | [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json) | `quay.io/keycloak/keycloak:26.2` | `8080`, `9000` | Issues OIDC tokens and performs RFC 8693 Standard Token Exchange (V2) for `agent-a`..`agent-d`; exposes JWKS & RFC 7662 `/introspect` |
| **Revocation Broker** | [`revocation-broker/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py) | Python 3.12, FastAPI, `psycopg_pool` | `8001` | Maintains the delegation DAG in PostgreSQL, prunes subtrees via recursive CTE, records `revocation_events`, and fans out `CAEPStreamEvent` frames over SSE |
| **MCP Enforcement Gateway** | [`gateway/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py) | Python 3.12, FastAPI, `httpx`, `PyJWT` | `8002` | Inline enforcement proxy supporting `broker_sse` (alias `sse_local`), `rfc7662_introspect`, and `none` modes |
| **Mock MCP Resource** | [`mock-resource/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py) | Python 3.12, FastAPI | `8003` (internal) | Protected upstream MCP tool server requiring `X-Gateway-Secret`; maintains independent `AuditStore` |
| **Agent Simulator** | [`agent-simulator/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/agent-simulator/app/orchestrator.py) | Python 3.12, `httpx`, `PyJWT` | N/A (`experiments` profile) | Executes 5-actor delegation trees (`alice -> agent-a -> agent-b -> agent-c`, `agent-a -> agent-d`) and runs benchmarks/security suites |
| **Shared Contracts** | [`shared/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py) | Pydantic v2, PostgreSQL DDL | N/A | Canonical data models, enums, JSON schema exports, and SQL DDL |

---

## 3. Repository Layout

- [`architecture_03/shared/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/): Frozen Stage 7 contracts ([`delegation_schema.sql`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/delegation_schema.sql), [`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py), [`ports_and_urls.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/ports_and_urls.md), [`schemas/__init__.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/schemas/__init__.py)).
- [`architecture_03/identity-provider/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json): Keycloak `arch03` realm export.
- [`architecture_03/revocation-broker/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py): FastAPI service, PostgreSQL repository, SSE broadcaster, and unit tests.
- [`architecture_03/gateway/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py): FastAPI inline gateway, JWKS verifier, O(1) revocation cache, SSE sync worker, and unit tests.
- [`architecture_03/mock-resource/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py): FastAPI protected resource server, `AuditStore`, and unit tests.
- [`architecture_03/agent-simulator/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/agent-simulator/app/cli.py): CLI, Keycloak/Broker/Gateway clients, and multi-agent orchestrator.
- [`architecture_03/experiments/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/e2e_milestone5.json): Workload scripts and recorded JSON/CSV experiment results.

---

## 4. Key Implemented Capabilities & Observed Results

From the recorded artifacts in `architecture_03/experiments/results/`:
- **End-to-End Milestone 5** ([`e2e_milestone5.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/e2e_milestone5.json)): All 5 pre-revocation calls (`alice`, `agent-a`, `agent-b`, `agent-c`, `agent-d`) returned HTTP `200` (`ALLOW`). After revoking `agent-b`, post-revocation calls for `agent-b` and `agent-c` returned HTTP `401` (`DENY_REVOKED`) with zero leaked calls in `mock-mcp-server`, while sibling `agent-d` and root `alice` continued to return HTTP `200` (`ALLOW`).
- **Propagation Latency** ([`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json)): Across 50 completed trials, end-to-end propagation `l_prop_ms` measured `min=3.4954 ms`, `median=15.9962 ms`, `p95=22.8652 ms`, `p99=38.3123 ms`, `max=45.0784 ms`, with `0` failures and `0.0%` sibling disruption across `243` sibling requests.
- **SSE Local vs. RFC 7662 Introspection** ([`benchmark_rfc7662_vs_sse.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_rfc7662_vs_sse.json)): Over 200 requests (concurrency 10), `sse_local` achieved `235.5 rps` (`p99` gateway overhead `0.4335 ms`) compared to `81.73 rps` for `rfc7662_introspect` (`p99` gateway overhead `152.6427 ms`), a `352.12x` p99 gateway-overhead speedup.
- **Concurrent Mint-vs-Revoke Race** ([`benchmark_race_100.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_race_100.json)): Across 100 trials, `unauthorized_accepted=0`, `legitimate_rejected=0`, `inconsistent_records=0`, and `failed_revocations=0`.
- **Failure & Security Suite** ([`test_failure_security.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/test_failure_security.json)): Verified idempotent duplicate revocation replay, revoked JTI rejection (`401`), out-of-order child rejection after parent revoke (`HTTP_409`), invalid signature / expired / wrong audience / wrong issuer rejection (`401`), and direct mock-resource bypass rejection (`403`).

---

## 5. Known Prototype Boundaries

1. **Explicit Lineage Registration**: No custom Keycloak Java Event Listener SPI JAR is present in `identity-provider/`; `agent-simulator` registers each delegation hop via `POST /api/v1/delegations` after Keycloak token issuance/exchange.
2. **Experimental CAEP/SSF Adapter**: `CAEPStreamEvent` is a local JSON/SSE payload aligned with SET concepts, not a full RFC 8417 signed SET or OpenID SSF discovery/transmitter implementation.
3. **Gateway Audit Persistence**: `gateway_audit_log` DDL exists in `delegation_schema.sql`, while `mcp-gateway` emits enforcement telemetry in `ToolCallResponse` and structured logs rather than inserting rows into PostgreSQL.
