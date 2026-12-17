# Architecture 03: Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker (PoC)

**Stage 7 Implementation Workspace** — Implements the local reproducible prototype for `OQ-03.3` (*sub-second, branch-level pruning of already-minted stateless downstream JWTs without per-request RFC 7662 polling and with 0% sibling-branch disruption*).

---

## Directory Layout

| Path | Purpose |
| :--- | :--- |
| [`shared/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/) | **Frozen Stage 7 Contracts**: PostgreSQL 16 DDL, Pydantic v2 models, JSON schemas, and service ports/URLs |
| [`shared/contracts/delegation_schema.sql`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/delegation_schema.sql) | PostgreSQL 16 schema (`delegations`, `revocation_events`, `gateway_audit_log`, `resource_access_log`) |
| [`shared/contracts/ports_and_urls.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/ports_and_urls.md) | Canonical hostnames, ports, health endpoints, and environment variables |
| [`shared/models/events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py) | Pydantic v2 models (`DelegationCreateRequest`, `DelegationRecord`, `RevokeBranchRequest`, `RevokeBranchResponse`, `CAEPStreamEvent`, `GatewayDeltaSync`, `IntrospectRequest`, `IntrospectResponse`, `ToolCallRequest`, `ToolCallResponse`, `ResourceAccessLogEntry`) |
| [`shared/schemas/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/schemas/__init__.py) | JSON Schema export helpers (`get_all_json_schemas()`) |
| `identity-provider/` | Keycloak 26.8.3 realm configuration & Event Listener SPI |
| `revocation-broker/` | FastAPI Lineage DAG store, BFS subtree pruner, SSE delta stream, and CAEP/SSF transmitter (`:8001`) |
| `gateway/` | Inline MCP / API Gateway supporting `broker_sse`, `rfc7662_introspect`, and `none` modes (`:8002`) |
| `mock-resource/` | Network-isolated Mock MCP Tool Server (`:8003`, internal-only) + independent `resource_access_log` |
| `agent-simulator/` | Multi-agent RFC 8693 / DPoP workload generator & 10-scenario fault-injection harness |
| `experiments/` | Experiment manifests, configurations, and JSONL/Parquet telemetry outputs |

---

## Frozen Contract Verification

Verify the shared Python contracts import cleanly from the repository root:

```powershell
.\.venv\Scripts\python.exe -c "from architecture_03.shared.models import events; from architecture_03.shared.schemas import get_all_json_schemas; print(len(get_all_json_schemas()))"
```

## References

- Architecture Specs: [`research-project/04_architectures/architecture_03/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/README.md)
- Local Lab & Experiment Specs: [`research-project/06_environment/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/06_environment/architecture_03_local_lab_design.md)
- Docker Compose Stack: [`infrastructure/compose/arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml)
