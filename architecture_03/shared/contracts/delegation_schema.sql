-- =============================================================================
-- Architecture 03: Lineage-Indexed CAEP/SSF Cascading Delegation Revocation Broker
-- PostgreSQL 16 Schema Contract (Stage 7 Frozen Contract)
-- =============================================================================
-- Invariants:
--   1. NO raw bearer tokens are ever stored. Only `token_jti` and
--      `token_fingerprint_sha256` (SHA-256 hex digest of token) are persisted.
--   2. `revocation_events` provides an idempotent event log (`event_id` UNIQUE)
--      with monotonic `seq` and nanosecond timestamps (`t0_committed_ns`,
--      `t1_generated_ns`) for sub-second propagation measurement.
--   3. `gateway_audit_log` (enforcement plane) and `resource_access_log`
--      (protected resource plane) are strictly separated to verify Milestone 5
--      (zero post-sync leaked calls reaching mock-mcp-server).
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. Delegations DAG Table
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS delegations (
    delegation_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_delegation_id     UUID NULL REFERENCES delegations(delegation_id) ON DELETE RESTRICT,
    root_delegation_id       UUID NOT NULL,
    child_identity           TEXT NOT NULL,
    subject                  TEXT NOT NULL,
    issuer                   TEXT NOT NULL,
    audience                 TEXT NOT NULL,
    token_jti                TEXT NOT NULL UNIQUE,
    token_fingerprint_sha256 CHAR(64) NOT NULL,
    scope                    TEXT NOT NULL DEFAULT '',
    dpop_jkt                 TEXT NULL,
    act_chain                JSONB NOT NULL DEFAULT '[]'::jsonb,
    issued_at                TIMESTAMPTZ NOT NULL,
    expires_at               TIMESTAMPTZ NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'ACTIVE'
                             CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
    revoked_at               TIMESTAMPTZ NULL,
    revocation_reason        TEXT NULL,
    correlation_id           TEXT NOT NULL,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_delegations_fingerprint_hex
        CHECK (token_fingerprint_sha256 ~ '^[0-9a-fA-F]{64}$'),
    CONSTRAINT chk_delegations_expiry_after_issue
        CHECK (expires_at > issued_at),
    CONSTRAINT chk_delegations_revoked_at_consistency
        CHECK ((status = 'REVOKED' AND revoked_at IS NOT NULL) OR (status <> 'REVOKED'))
);

CREATE INDEX IF NOT EXISTS idx_delegations_parent_id
    ON delegations (parent_delegation_id);

CREATE INDEX IF NOT EXISTS idx_delegations_root_id
    ON delegations (root_delegation_id);

CREATE INDEX IF NOT EXISTS idx_delegations_status_expires
    ON delegations (status, expires_at);

CREATE INDEX IF NOT EXISTS idx_delegations_correlation_id
    ON delegations (correlation_id);

CREATE INDEX IF NOT EXISTS idx_delegations_child_identity
    ON delegations (child_identity);

-- -----------------------------------------------------------------------------
-- 2. Idempotent Revocation Events Log (Control & Signaling Plane)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revocation_events (
    seq                      BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    event_id                 UUID PRIMARY KEY,
    event_type               TEXT NOT NULL
                             CHECK (event_type IN (
                                 'DELEGATION_REVOKED',
                                 'BRANCH_PRUNED',
                                 'DPOP_DOWNGRADE_REVOKED',
                                 'TOKEN_TRANSPLANTATION_REVOKED'
                             )),
    root_delegation_id       UUID NOT NULL,
    target_delegation_id     UUID NOT NULL,
    include_target           BOOLEAN NOT NULL DEFAULT TRUE,
    revoked_delegation_ids   JSONB NOT NULL DEFAULT '[]'::jsonb,
    revoked_jtis             JSONB NOT NULL DEFAULT '[]'::jsonb,
    preserved_sibling_count  INTEGER NOT NULL DEFAULT 0 CHECK (preserved_sibling_count >= 0),
    reason                   TEXT NOT NULL,
    initiated_by             TEXT NOT NULL,
    correlation_id           TEXT NOT NULL,
    t0_committed_ns          BIGINT NOT NULL CHECK (t0_committed_ns >= 0),
    t1_generated_ns          BIGINT NULL CHECK (t1_generated_ns IS NULL OR t1_generated_ns >= 0),
    idempotency_key          TEXT NULL UNIQUE,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_revocation_events_root_id
    ON revocation_events (root_delegation_id);

CREATE INDEX IF NOT EXISTS idx_revocation_events_target_id
    ON revocation_events (target_delegation_id);

CREATE INDEX IF NOT EXISTS idx_revocation_events_correlation_id
    ON revocation_events (correlation_id);

-- -----------------------------------------------------------------------------
-- 3. Gateway Audit Log (Inline Enforcement Plane — mcp-gateway)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS gateway_audit_log (
    audit_id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_id           TEXT NOT NULL,
    delegation_id            UUID NULL,
    token_jti                TEXT NOT NULL,
    child_identity           TEXT NULL,
    tool_name                TEXT NOT NULL,
    enforcement_mode         TEXT NOT NULL
                             CHECK (enforcement_mode IN ('broker_sse', 'rfc7662_introspect', 'none')),
    decision                 TEXT NOT NULL
                             CHECK (decision IN ('ALLOW', 'DENY_REVOKED', 'DENY_EXPIRED', 'DENY_DPOP', 'DENY_INVALID', 'FAIL_CLOSED_503')),
    http_status              INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    dpop_jkt                 TEXT NULL,
    filter_seq               BIGINT NULL,
    t4_enforced_ns           BIGINT NOT NULL CHECK (t4_enforced_ns >= 0),
    gateway_overhead_ns      BIGINT NOT NULL CHECK (gateway_overhead_ns >= 0),
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_gateway_audit_token_jti
    ON gateway_audit_log (token_jti);

CREATE INDEX IF NOT EXISTS idx_gateway_audit_correlation_id
    ON gateway_audit_log (correlation_id);

CREATE INDEX IF NOT EXISTS idx_gateway_audit_t4
    ON gateway_audit_log (t4_enforced_ns);

-- -----------------------------------------------------------------------------
-- 4. Independent Resource Access Log (Protected Resource Plane — mock-mcp-server)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS resource_access_log (
    access_id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    correlation_id           TEXT NOT NULL,
    token_jti                TEXT NOT NULL,
    delegation_id            UUID NULL,
    child_identity           TEXT NULL,
    tool_name                TEXT NOT NULL,
    via_gateway              BOOLEAN NOT NULL DEFAULT TRUE,
    http_status              INTEGER NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    t_resource_ns            BIGINT NOT NULL CHECK (t_resource_ns >= 0),
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_resource_access_token_jti
    ON resource_access_log (token_jti);

CREATE INDEX IF NOT EXISTS idx_resource_access_correlation_id
    ON resource_access_log (correlation_id);

CREATE INDEX IF NOT EXISTS idx_resource_access_t_resource
    ON resource_access_log (t_resource_ns);
