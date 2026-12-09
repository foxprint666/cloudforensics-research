# Architecture 03: API Contracts

All request/response schemas are defined as frozen Pydantic v2 models in [`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py) and broker-local [`models.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/models.py).

> **Contract vs. Implementation Path Note**: [`ports_and_urls.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/ports_and_urls.md) lists `/api/v1/filter/stream`, `/api/v1/filter/snapshot`, `/api/v1/events/keycloak`, and `/.well-known/ssf-configuration`. In the implemented `revocation-broker` (`main.py`) and `arch03.compose.yaml`, the active stream and snapshot endpoints are `/api/v1/events/stream` and `/api/v1/events/snapshot`; `/api/v1/events/keycloak` and `/.well-known/ssf-configuration` are not implemented.

---

## 1. Revocation Broker (`revocation-broker:8001`)

### Health & Readiness
- `GET /` and `GET /healthz` -> `200 OK` (`HealthResponse`: `status="ok"`, `service="revocation-broker"`, `postgres=null`).
- `GET /health/ready` -> `200 OK` (`status="ready"`, `postgres="ok"`) or `503 Service Unavailable` (`status="not_ready"`, `postgres="unavailable"`).

### Delegation Registry
- `POST /api/v1/delegations` (`201 Created`)
  - **Request**: `DelegationCreateRequest` (`delegation_id`, `parent_delegation_id`, `root_delegation_id`, `child_identity`, `subject`, `issuer`, `audience`, `token_jti`, `token_fingerprint_sha256` `[0-9a-fA-F]{64}`, `scope`, `dpop_jkt`, `act_chain`, `issued_at`, `expires_at`, `correlation_id`).
  - **Response**: `DelegationRecord` (`status="ACTIVE"`).
  - **Errors**: `404` if `parent_delegation_id` not found; `409` if parent is `REVOKED` or `delegation_id`/`token_jti` already exists; `422` if `expires_at <= issued_at` or schema constraint fails.
- `GET /api/v1/delegations/{delegation_id}` -> `200 OK` (`DelegationRecord`) or `404`.
- `GET /api/v1/delegations/{delegation_id}/descendants?include_self=false` -> `200 OK` (`list[DelegationRecord]`) or `404`.

### Branch Revocation
- `POST /api/v1/revocations/branch` (`200 OK`)
  - **Request**: `RevokeBranchRequest` (`target_delegation_id`, `target_jti`, `include_target=true`, `reason` [`prompt_injection` | `token_transplantation` | `dpop_downgrade` | `manual_incident_response` | `upstream_revoke`], `initiated_by`, `correlation_id`, `idempotency_key`). At least one of `target_delegation_id` or `target_jti` is required (`422` otherwise).
  - **Response**: `RevokeBranchResponse` (`event_id`, `seq`, `root_delegation_id`, `target_delegation_id`, `revoked_delegation_ids`, `revoked_jtis`, `preserved_sibling_count`, `t0_committed_ns`, `t1_generated_ns`, `idempotent_replay`).
  - **Errors**: `404` if target delegation or JTI does not exist.

### Event Streaming & Snapshot
- `GET /api/v1/events/stream` (`text/event-stream`)
  - Supports `Last-Event-ID` header or `last_event_id` query parameter (non-negative integer; `400` if invalid).
  - Replays missed `revocation_events` where `seq > last_seq`, then streams live `CAEPStreamEvent` frames (`id: <seq>`, `event: caep_revocation`, `data: <json>`) and periodic `event: heartbeat` frames (`{"type": "HEARTBEAT", "server_time_ns": <int>}`).
- `GET /api/v1/events/snapshot` (`200 OK`)
  - **Response**: `EventsSnapshotResponse` (`head_seq`, `revoked_delegation_ids`, `revoked_jtis`, `server_time_ns`).

---

## 2. Inline MCP Enforcement Gateway (`mcp-gateway:8002`)

### Health & Status
- `GET /` and `GET /healthz` -> `200 OK` (`{"status": "ok", "service": "mcp-gateway", "enforcement_mode": ...}`).
- `GET /health/ready` -> `200 OK` (`ready=true`, `enforcement_mode`, `head_seq`) or `503` (`ready=false`, `reason="GATEWAY_STATE_STALE"`) when in `broker_sse` mode and cache is stale.
- `GET /api/v1/gateway/status` -> `200 OK` (`enforcement_mode`, `head_seq`, `last_sync_ns`, `t2_received_ns`, `t3_updated_ns`, `stale`, `revoked_count`, `sse_connected`).

### Tool Execution Proxy
- `POST /mcp/tools/call`
  - **Headers**: `Authorization: Bearer <jwt>` (required), optional `X-Delegation-Id`.
  - **Request**: `ToolCallRequest` (`tool_name`, `arguments`, `correlation_id`, `delegation_id`).
  - **Response**: `ToolCallResponse` (`correlation_id`, `tool_name`, `enforcement_mode`, `decision`, `http_status`, `t4_enforced_ns`, `gateway_overhead_ns`, `result`, `error`, `resource_audit`).
  - **Status Codes**:
    - `200`: `ALLOW` (forwarded to `mock-mcp-server`).
    - `401`: `DENY_INVALID`, `DENY_EXPIRED`, or `DENY_REVOKED`.
    - `503`: `FAIL_CLOSED_503` (`GATEWAY_STATE_STALE` or `upstream_unavailable:<Exc>`).

---

## 3. Mock MCP Protected Resource (`mock-mcp-server:8003`, Internal Only)

- `GET /` and `GET /healthz` -> `200 OK` (`status`, `service`, `audit_summary`).
- `POST /mcp/tools/call`
  - **Headers**: `X-Gateway-Secret` (required, compared with `hmac.compare_digest`), `X-Token-Jti`, `X-Delegation-Id`, `X-Child-Identity`, `X-Correlation-Id`, `X-Enforcement-Mode`.
  - **Body**: `ToolCallRequest`.
  - **Supported Tools**: `get_status`, `read_mock_record`, `execute_mock_action`.
  - **Status Codes**: `200` (`ALLOW`), `400` (unsupported tool), `403` (`Missing or invalid X-Gateway-Secret`, logged with `via_gateway=false`).
- `GET /api/v1/audit/logs?token_jti=&outcome=&via_gateway=` -> `200 OK` (`count`, `total`, `accepted`, `rejected`, `logs`).
- `DELETE /api/v1/audit/logs` -> `200 OK` (`{"cleared": <int>}`).
