# Architecture 03: Database Schema

The canonical schema is defined in [`delegation_schema.sql`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/delegation_schema.sql) and applied automatically by `PostgresBrokerRepository.init_schema()` during `revocation-broker` startup. It enables `pgcrypto` (`CREATE EXTENSION IF NOT EXISTS pgcrypto;`) and defines four tables.

---

## 1. Security & Integrity Invariants

1. **No Raw Bearer Tokens**: Only `token_jti` and `token_fingerprint_sha256` (64-character hex SHA-256 digest) are persisted in `delegations`.
2. **Idempotent Event Log**: `revocation_events` enforces `event_id` as `PRIMARY KEY`, `seq` as `BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE`, and an optional `idempotency_key TEXT NULL UNIQUE`.
3. **Audit Plane Separation**: `gateway_audit_log` and `resource_access_log` are defined as separate tables.

---

## 2. Table Definitions

### 2.1 `delegations` (Delegation DAG)

| Column | Type / Constraints | Description |
| :--- | :--- | :--- |
| `delegation_id` | `UUID PRIMARY KEY DEFAULT gen_random_uuid()` | Unique identifier for this delegation hop |
| `parent_delegation_id` | `UUID NULL REFERENCES delegations(delegation_id) ON DELETE RESTRICT` | Parent hop (`NULL` for root human token) |
| `root_delegation_id` | `UUID NOT NULL` | Root delegation ID of the tree |
| `child_identity` | `TEXT NOT NULL` | Actor/client identity receiving this hop |
| `subject` | `TEXT NOT NULL` | JWT `sub` claim |
| `issuer` | `TEXT NOT NULL` | JWT `iss` claim |
| `audience` | `TEXT NOT NULL` | JWT `aud` claim |
| `token_jti` | `TEXT NOT NULL UNIQUE` | JWT `jti` claim |
| `token_fingerprint_sha256` | `CHAR(64) NOT NULL` | SHA-256 hex digest of raw token |
| `scope` | `TEXT NOT NULL DEFAULT ''` | OAuth scope string |
| `dpop_jkt` | `TEXT NULL` | Optional DPoP JWK thumbprint |
| `act_chain` | `JSONB NOT NULL DEFAULT '[]'::jsonb` | Ordered actor chain list |
| `issued_at` | `TIMESTAMPTZ NOT NULL` | Token issue timestamp |
| `expires_at` | `TIMESTAMPTZ NOT NULL` | Token expiration timestamp |
| `status` | `TEXT NOT NULL DEFAULT 'ACTIVE'` | `CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED'))` |
| `revoked_at` | `TIMESTAMPTZ NULL` | Timestamp when marked `REVOKED` |
| `revocation_reason` | `TEXT NULL` | Reason string |
| `correlation_id` | `TEXT NOT NULL` | Experiment/trace correlation ID |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | Row creation timestamp |
| `updated_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | Row update timestamp |

**Check Constraints**:
- `chk_delegations_fingerprint_hex`: `token_fingerprint_sha256 ~ '^[0-9a-fA-F]{64}$'`
- `chk_delegations_expiry_after_issue`: `expires_at > issued_at`
- `chk_delegations_revoked_at_consistency`: `(status = 'REVOKED' AND revoked_at IS NOT NULL) OR (status <> 'REVOKED')`

**Indexes**:
- `idx_delegations_parent_id` on `(parent_delegation_id)`
- `idx_delegations_root_id` on `(root_delegation_id)`
- `idx_delegations_status_expires` on `(status, expires_at)`
- `idx_delegations_correlation_id` on `(correlation_id)`
- `idx_delegations_child_identity` on `(child_identity)`

---

### 2.2 `revocation_events` (Control & Signaling Plane Log)

| Column | Type / Constraints | Description |
| :--- | :--- | :--- |
| `seq` | `BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE` | Monotonic sequence number for SSE ordering |
| `event_id` | `UUID PRIMARY KEY` | Unique event UUID |
| `event_type` | `TEXT NOT NULL` | `CHECK` in `('DELEGATION_REVOKED', 'BRANCH_PRUNED', 'DPOP_DOWNGRADE_REVOKED', 'TOKEN_TRANSPLANTATION_REVOKED')` |
| `root_delegation_id` | `UUID NOT NULL` | Root delegation ID of affected tree |
| `target_delegation_id` | `UUID NOT NULL` | Target node where pruning started |
| `include_target` | `BOOLEAN NOT NULL DEFAULT TRUE` | Whether target node itself was revoked |
| `revoked_delegation_ids` | `JSONB NOT NULL DEFAULT '[]'::jsonb` | List of revoked `delegation_id` UUIDs |
| `revoked_jtis` | `JSONB NOT NULL DEFAULT '[]'::jsonb` | List of revoked `token_jti` strings |
| `preserved_sibling_count` | `INTEGER NOT NULL DEFAULT 0 CHECK (preserved_sibling_count >= 0)` | Count of active siblings in same `root_delegation_id` |
| `reason` | `TEXT NOT NULL` | Revocation reason |
| `initiated_by` | `TEXT NOT NULL` | Caller/analyst identifier |
| `correlation_id` | `TEXT NOT NULL` | Correlation ID |
| `t0_committed_ns` | `BIGINT NOT NULL CHECK (t0_committed_ns >= 0)` | Nanosecond wall-clock timestamp at commit |
| `t1_generated_ns` | `BIGINT NULL CHECK (t1_generated_ns IS NULL OR t1_generated_ns >= 0)` | Nanosecond timestamp when CAEP event generated |
| `idempotency_key` | `TEXT NULL UNIQUE` | Optional caller idempotency key |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | Row creation timestamp |

**Indexes**:
- `idx_revocation_events_root_id` on `(root_delegation_id)`
- `idx_revocation_events_target_id` on `(target_delegation_id)`
- `idx_revocation_events_correlation_id` on `(correlation_id)`

---

### 2.3 `gateway_audit_log` (Defined in DDL; Not Written at Runtime by `mcp-gateway`)

| Column | Type / Constraints | Description |
| :--- | :--- | :--- |
| `audit_id` | `UUID PRIMARY KEY DEFAULT gen_random_uuid()` | Audit row UUID |
| `correlation_id` | `TEXT NOT NULL` | Correlation ID |
| `delegation_id` | `UUID NULL` | Effective delegation ID |
| `token_jti` | `TEXT NOT NULL` | Token `jti` |
| `child_identity` | `TEXT NULL` | Caller identity |
| `tool_name` | `TEXT NOT NULL` | Requested MCP tool |
| `enforcement_mode` | `TEXT NOT NULL` | `'broker_sse' \| 'rfc7662_introspect' \| 'none'` |
| `decision` | `TEXT NOT NULL` | `'ALLOW' \| 'DENY_REVOKED' \| 'DENY_EXPIRED' \| 'DENY_DPOP' \| 'DENY_INVALID' \| 'FAIL_CLOSED_503'` |
| `http_status` | `INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599)` | HTTP response status |
| `dpop_jkt` | `TEXT NULL` | Optional DPoP thumbprint |
| `filter_seq` | `BIGINT NULL` | Gateway `head_seq` |
| `t4_enforced_ns` | `BIGINT NOT NULL CHECK (t4_enforced_ns >= 0)` | Enforcement timestamp (ns) |
| `gateway_overhead_ns` | `BIGINT NOT NULL CHECK (gateway_overhead_ns >= 0)` | Gateway processing overhead (ns) |
| `created_at` | `TIMESTAMPTZ NOT NULL DEFAULT NOW()` | Row creation timestamp |

*Implementation Note*: While `delegation_schema.sql` creates `gateway_audit_log`, `mcp-gateway` does not connect to PostgreSQL; instead, it returns `t4_enforced_ns`, `gateway_overhead_ns`, and `decision` directly in `ToolCallResponse` JSON.

---

### 2.4 `resource_access_log` (Defined in DDL; `mock-mcp-server` Uses `AuditStore`)

`delegation_schema.sql` defines `resource_access_log` with `access_id`, `correlation_id`, `token_jti`, `delegation_id`, `child_identity`, `tool_name`, `via_gateway`, `http_status`, `t_resource_ns`, and `created_at`.

*Implementation Note*: At runtime, `mock-mcp-server` does not connect to PostgreSQL; it records `ResourceAccessLogEntry` records in [`AuditStore`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/audit_store.py) (in-memory thread-safe list plus optional JSONL file via `AUDIT_LOG_PATH`).
