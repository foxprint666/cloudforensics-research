# Security Evaluation & Threat Model — Architecture 03 (Stage 8 Validation)

**Scope:** Architecture 03 (`revocation-broker`, `mcp-gateway`, `mock-mcp-server`, `keycloak` 26.2, `postgres` 16, `agent-simulator`)  
**Evidence Basis:** Source inspection of [`architecture_03/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/), [`infrastructure/compose/arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml), Stage 7.1 hardening assessments in [`research-project/07_1_hardening/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/), and revalidated Stage 7.1 experiment outputs in [`architecture_03/experiments/results/stage7_1_hardening/`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/).

> [!IMPORTANT]
> **Mediation Boundary Invariant:** Revocation in Architecture 03 is enforced **ONLY for gateway-mediated resources** (`mock-mcp-server` behind `mcp-gateway`). Unmediated external MCP servers or resource endpoints that do not require and validate gateway mediation cannot be protected by `mcp-gateway` or `RevocationFilterCache` and can still be invoked directly with an unexpired Bearer JWT.

---

## 1. Security Posture Classification (12 Security Areas & 6 Remaining Gaps)

Every item below is classified strictly as one of: `Implemented and tested`, `Partially implemented`, `Not implemented`, or `Out of scope`.

### 1.1 Evaluation of the 12 Security Areas

| # | Security Area | Classification | Code & Experiment Evidence |
| :---: | :--- | :--- | :--- |
| **1** | **Lineage-Indexed Subtree Revocation & Root Serialization** | `Implemented and tested` | [`PostgresBrokerRepository`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py#L250-L420) serializes mint/revoke operations via `FOR UPDATE` on `root_delegation_id`. Verified across `6,400 / 6,400` trials in [`exp_race_expanded.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_race_expanded.json) (`0` post-sync unauthorized accepted, `0` inconsistent records, `0` sibling rejections). |
| **2** | **No Raw Bearer Token Persistence** | `Implemented and tested` | [`delegation_schema.sql`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/contracts/delegation_schema.sql#L29-L44) and [`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L80-L85) store only `token_jti` and `token_fingerprint_sha256` (`^[0-9a-fA-F]{64}$` DB `CHECK` constraint). |
| **3** | **Gateway JWT Signature & Claim Validation** | `Partially implemented` | [`jwks_client.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L22-L217) verifies RS*/ES* signatures via Keycloak JWKS, `exp`, `jti`, `iss`, and `aud`. However, default [`config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L50-L59) allows broad `aud` (`mcp-gateway,agent-a..d`), [`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L262) falls back to caller-supplied `X-Delegation-Id` if `claims.delegation_id` is absent, and `ENFORCEMENT_MODE=none` is permitted. |
| **4** | **Fail-Closed Staleness Enforcement (`503`)** | `Implemented and tested` | [`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L207-L217) enforces `cache.is_stale(cfg.max_staleness_ms)` (`5000 ms`) before JWT validation/forwarding; [`sse_sync.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L125-L189) uses finite read timeouts (`max(5.0, sse_heartbeat_sec * 2.5)`) and checks `head_seq` in `HEARTBEAT` frames. Verified in [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json) (`4/4` scenarios passed, `0` resource hits while stale). |
| **5** | **Gateway Mediation & Bypass Prevention** | `Implemented and tested` | [`config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py#L67-L75) and [`mock-resource/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py#L39-L65) fail startup (`RuntimeError`) if `GATEWAY_SECRET` / `GATEWAY_INTERNAL_SECRETS` is empty and validate `X-Gateway-Secret` via `hmac.compare_digest`. Verified `7/7` in [`exp_gateway_bypass.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_gateway_bypass.json) (including `legacy_hardcoded_secret_rejected`). |
| **6** | **Broker Administrative API Authentication** | `Implemented and tested` | [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L83-L122) protects `/api/v1/delegations*` and `/api/v1/revocations/branch` with `Depends(require_broker_admin)` (`X-Broker-Admin-Key`, `hmac.compare_digest`, fail-closed `403` if unconfigured). Verified `9/9` in [`exp_broker_auth.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json). |
| **7** | **Resource Audit Log Access Control** | `Implemented and tested` | [`mock-resource/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py#L101-L122) protects `GET /api/v1/audit/logs` and `DELETE /api/v1/audit/logs` with `Depends(require_audit_admin)` (`X-Audit-Admin-Key`, `hmac.compare_digest`, fail-closed `403` if `MOCK_AUDIT_ADMIN_KEY` is unset). |
| **8** | **Bounded Revocation Cache & TTL Pruning** | `Implemented (unit-tested only)` | [`revocation_cache.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/revocation_cache.py#L22-L73) implements `prune_expired()` and enforces `max_entries = 100_000` with eviction on snapshot/delta updates (**unit-tested only**; no Stage 7.1 load experiment verifies behavior at `100_000` entries or proves eviction cannot drop an active revoked JTI prior to token `exp`). |
| **9** | **Network Resilience & Restart Recovery** | `Implemented and tested` | Verified `0.0%` error rate across `50/100/250/500 ms` latency and `1%/5%` drop via `AsyncFaultProxy`, `5.152 ms` SSE reconnect, `http_409` OOO rejection, and broker+gateway restart recovery in [`exp_network_resilience.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json). |
| **10** | **RFC 9449 DPoP Proof-of-Possession** | `Not implemented` | [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json#L113) sets `"dpop.bound.access.tokens": "false"`; [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L47-L53) accepts only `Authorization: Bearer` and never enforces `claims.dpop_jkt` or `DENY_DPOP` (confirmed in [`dpop_security_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md)). |
| **11** | **Revocation Stream Auth & Signed SETs (RFC 8417)** | `Not implemented` | [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L239-L301) exposes `/api/v1/events/stream` and `/api/v1/events/snapshot` without authentication; [`sse_sync.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L165-L210) parses unsigned JSON without JWS verification (confirmed in [`caep_ssf_protocol_compliance_matrix.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/caep_ssf_protocol_compliance_matrix.md)). |
| **12** | **Inter-Service TLS/mTLS & Secret Hygiene** | `Partially implemented` | `.env` is gitignored and `GATEWAY_SECRET` has no hardcoded fallback; however, all inter-service HTTP (`keycloak`, `revocation-broker`, `mcp-gateway`, `mock-mcp-server`) runs over plaintext HTTP, and [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml#L115-L240) retains dev fallback values for `KC_DB_PASSWORD`, `BROKER_ADMIN_KEY`, `GATEWAY_SECRET`, and `MOCK_AUDIT_ADMIN_KEY`. |

### 1.2 Evaluation of the 6 Remaining Gaps

| # | Remaining Gap | Classification | Impact & Evidence |
| :---: | :--- | :--- | :--- |
| **G1** | **No Runtime RFC 9449 DPoP Enforcement** | `Not implemented` | Stolen Bearer JWTs can be replayed from any host/process prior to revocation, and DPoP-to-Bearer downgrade is not blocked (`dpop_security_assessment.md`). |
| **G2** | **Unauthenticated SSE/Snapshot & Unsigned `CAEPStreamEvent`s** | `Not implemented` | Any host/container on `arch03_isolated_net` (or localhost `:8001`) can read revoked JTIs/delegation IDs; a MitM or spoofed broker can inject unsigned JSON revocation/heartbeat frames. |
| **G3** | **Plaintext HTTP & Static Unscoped Shared Secrets** | `Partially implemented` | `X-Gateway-Secret` and `X-Broker-Admin-Key` are static shared secrets without mTLS/SPIFFE workload identity or per-caller RBAC (`initiated_by` is self-asserted). |
| **G4** | **Permissive JWT Defaults & `delegation_id` Header Fallback** | `Partially implemented` | Default `KEYCLOAK_AUDIENCE` includes `agent-a..d`; if `claims.delegation_id` is absent, `mcp-gateway` trusts `X-Delegation-Id` / `payload.delegation_id`; `ENFORCEMENT_MODE=none` is allowed outside lab. |
| **G5** | **IdP Outage Status Code (`401` vs `503`) & Unchecked `idempotency_key` Params** | `Partially implemented` | [`jwks_client.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L96-L163) and [`main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L397-L401) map JWKS/introspect outages to `401 DENY_INVALID` instead of `503`; [`repository.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py#L383-L396) replays `idempotency_key` without verifying target parameter equivalence. |
| **G6** | **Unmediated External MCP Servers, Rate Limiting, & WAN `tc netem`** | `Out of scope` | External/unmediated MCP servers bypass `mcp-gateway` by definition (`Out of scope` for single-gateway lab). Kernel `tc netem` WAN testing and endpoint rate limiting remain future production work (`Not implemented` / `Out of scope` for Stage 7.1 local lab). |

---

## 2. Threat Model

### 2.1 Assets
1. **Protected MCP Resources & Tool Outputs (`mock-mcp-server`):** Confidential forensic records and tool execution capabilities (`get_status`, `read_mock_record`, `execute_mock_action`).
2. **Delegation Lineage Graph (`delegations` & `revocation_events` in PostgreSQL):** Authoritative parent-child DAG, monotonic `seq`, and revocation state.
3. **Gateway Revocation Filter State (`RevocationFilterCache`):** In-memory `revoked_jtis`, `revoked_delegation_ids`, `head_seq`, and `last_sync_ns` enforcing sub-millisecond `O(1)` decisions.
4. **Signing & Authentication Credentials:** Keycloak realm signing keys, client secrets (`agent-a..d`, `mcp-gateway`), `GATEWAY_SECRET`, `BROKER_ADMIN_KEY`, and `MOCK_AUDIT_ADMIN_KEY`.
5. **Forensic Audit Trails (`gateway_audit_log`, `resource_access_log`, `AuditStore`):** Plane-separated, key-protected enforcement-plane and resource-plane logs (protected via `X-Audit-Admin-Key`; no cryptographic hash-chaining or WORM signing is implemented).

### 2.2 Trust Boundaries & Architecture Diagram

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: Untrusted / Compromisable Agent Plane"]
        A["Agent A..D / External Caller"]
    end

    subgraph TB2["Trust Boundary 2: Identity Provider"]
        KC["Keycloak 26.2 (:8080)\nJWT Minting & RFC 8693 Exchange"]
    end

    subgraph TB3["Trust Boundary 3: Control & Signaling Plane"]
        RB["revocation-broker (:8001)\nX-Broker-Admin-Key"]
        PG["PostgreSQL 16\nFOR UPDATE Root Lock"]
        RB --> PG
    end

    subgraph TB4["Trust Boundary 4: Inline Enforcement Plane"]
        GW["mcp-gateway (:8002)\nJWT + RevocationFilterCache\n503 Fail-Closed"]
    end

    subgraph TB5["Trust Boundary 5: Protected Resource Plane"]
        MR["mock-mcp-server (:8003 internal)\nX-Gateway-Secret + X-Audit-Admin-Key"]
    end

    EXT["Unmediated External MCP Server\n(OUTSIDE REVOCATION BOUNDARY)"]

    A -->|"1. Token / Exchange (HTTP)"| KC
    A -->|"2. Register / Revoke (X-Broker-Admin-Key)"| RB
    A -->|"3. POST /mcp/tools/call (Bearer JWT)"| GW
    A -.->|"Direct Call (Unprotected)"| EXT
    KC -.->|"JWKS / Introspect (HTTP)"| GW
    RB -->|"4. Unsigned SSE + Snapshot (HTTP)"| GW
    GW -->|"5. Forward (X-Gateway-Secret, HTTP)"| MR
```

### 2.3 Actors, Attack Surfaces, & Adversarial Capabilities
- **Legitimate Actors:** Root/sub-orchestrator agents (`agent-a`, `agent-b`), sibling worker (`agent-d`), incident responder / revocation operator, inline gateway (`mcp-gateway`), protected resource (`mock-mcp-server`).
- **Adversaries:**
  1. *Compromised Leaf/Sub-Orchestrator Agent (`agent-c` / `agent-b`):* Holds valid JWTs and potentially `BROKER_ADMIN_KEY` if co-located in `agent-simulator`; attempts post-revocation tool calls or late child-token minting.
  2. *Token Thief / External Replay Attacker:* Captures an active Bearer JWT from logs, memory, or network traffic and replays it against `mcp-gateway` or unmediated MCP servers.
  3. *Network / Peer-Container Attacker (on `arch03_isolated_net` or localhost):* Attempts direct bypass of `mock-mcp-server:8003`, unauthenticated reads of `revocation-broker:8001/api/v1/events/snapshot`, or MitM injection of forged SSE/heartbeat frames over plaintext HTTP.
  4. *Malicious Operator / Compromised Key Holder:* Possesses `BROKER_ADMIN_KEY` or `GATEWAY_SECRET` and attempts unauthorized revocations, log tampering, or direct resource access.
- **Attack Surfaces:** `POST /mcp/tools/call` (`:8002`), `POST /mcp/tools/call` (`:8003`), `GET/DELETE /api/v1/audit/logs` (`:8003`), `POST /api/v1/delegations` & `POST /api/v1/revocations/branch` (`:8001`), `GET /api/v1/events/stream` & `/snapshot` (`:8001`), and Keycloak token/exchange endpoints (`:8080`).

### 2.4 Explicit Assumptions
1. Single-host isolated Docker bridge (`arch03_isolated_net`) prevents external network sniffing, though peer containers share the bridge.
2. Protected MCP resources are deployed behind `mcp-gateway` with no direct external ingress (`expose: ["8003"]` only).
3. Clocks across containers on the single host are synchronized (shared kernel clock), making `t0..t4` nanosecond measurements and `MAX_STALENESS_MS=5000` consistent.

---

## 3. Analysis of the 10 Required Threat Scenarios

| # | Threat Scenario | Current Mitigation & Behavior | Observed Evidence | Residual Risk & Required Hardening |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Revoked Token Reuse** | `mcp-gateway` checks `RevocationFilterCache.is_revoked(jti, delegation_id, ancestors)` in `O(1)` before forwarding and returns `401 DENY_REVOKED`. | `0` post-sync unauthorized accepted across `6,400` trials (`exp_race_expanded.json`); `401` on Agent B/C after sync (`exp_fail_closed_503.json`). | **Bounded propagation window:** Tokens used *during* the ~`16 ms` SSE propagation window (`in_window_allowed`) can succeed before `t3_updated_ns`. **Unmediated external servers** are not protected. |
| **2** | **Gateway Bypass** | `mock-mcp-server` has no host port (`expose: ["8003"]`) and rejects missing, wrong, stale, rotation-mismatched, or legacy hardcoded `X-Gateway-Secret` headers with `403`. | `7/7` checks passed in `exp_gateway_bypass.json`; startup raises `RuntimeError` if `GATEWAY_SECRET` is unset. | An insider or compromised peer container possessing `GATEWAY_SECRET` can forge `X-Token-Jti` / `X-Delegation-Id` headers directly to `:8003`. Production requires **mTLS (SPIFFE/SPIRE)** + `NetworkPolicy`. |
| **3** | **Delegation Replay** | `PostgresBrokerRepository` locks `root_delegation_id` (`FOR UPDATE`), rejects `create_delegation` if parent is `REVOKED` (`409`), and enforces `UNIQUE(token_jti)` and `UNIQUE(delegation_id)`. | `0` inconsistent records and `0` post-sync leaks in `6,400` race trials (`exp_race_expanded.json`). | **Stolen Bearer JWT replay** prior to revocation is *not* blocked because RFC 9449 DPoP is unimplemented (`SEC-02`). Also, `idempotency_key` replay in `revoke_branch` does not check target parameter equivalence (`SEC-09`). |
| **4** | **Forged / Replayed Revocation Events** | Monotonic `seq` (`IDENTITY`) causes `RevocationFilterCache` to ignore duplicate/older `seq <= head_seq` idempotently and resync snapshot on `seq > head_seq + 1`. | Duplicate idempotent replay and `http_409` OOO rejection verified in `exp_network_resilience.json`. | **High residual risk:** `/api/v1/events/stream` and `/snapshot` are unauthenticated, and `CAEPStreamEvent` frames are **unsigned JSON** (`SEC-03`). A MitM on plaintext HTTP can forge revocation or `HEARTBEAT` frames. Requires RFC 8417 JWS SETs + mTLS. |
| **5** | **Broker Unavailable** | If `revocation-broker` stops or crashes, `SSESyncWorker` read timeout (`max(5.0, 2.5 * heartbeat)`) fires, `last_sync_ns` ages past `MAX_STALENESS_MS=5000`, and `mcp-gateway` returns `503 FAIL_CLOSED_503` (`0` resource hits). | `exp_fail_closed_503.json` Scenario B (`503`, `0` mock resource hits) and `exp_network_resilience.json` broker restart recovery. | Up to `5000 ms` (`MAX_STALENESS_MS`) after broker loss, cached tokens remain accepted until staleness triggers. In `rfc7662_introspect` mode, broker failure also returns `503` (`broker_check_failed`). |
| **6** | **Gateway Disconnect** | When `mcp-gateway` loses network connectivity to `revocation-broker`, `sse_connected` flips to `False` after read timeout, `stale` becomes `True` after `5000 ms`, and all tool calls fail closed with `503`—even if revocations occur during the disconnect. | `exp_fail_closed_503.json` Scenario D: `503` while disconnected (`0` resource hits), `401` for revoked Agent B and `200` for healthy Agent D immediately upon reconnect. | Same `MAX_STALENESS_MS` (`5000 ms`) bounded window applies before `503` engages. |
| **7** | **Stale Restart** | On `mcp-gateway` restart, `RevocationFilterCache.initialized` starts `False` (`is_stale() == True` -> `503`), and `SSESyncWorker` fetches `/api/v1/events/snapshot` before marking `initialized = True` and `stale = False`. | `gateway_restart_recovery_and_bypass_block` in `exp_gateway_bypass.json` and `service_restarts` in `exp_network_resilience.json` (`401` revoked B, `200` healthy D). | None for correctness; brief `503` window during cold start until initial snapshot completes. |
| **8** | **Malicious Sibling** | Subtree revocation (`_RECURSIVE_DESCENDANTS_SQL`) revokes only the target node and its descendants (`agent-b -> agent-c`), preserving sibling branches (`agent-d`). `is_revoked()` checks `jti`, `delegation_id`, and `ancestors`. | `0` legitimate sibling rejections across `6,400` trials (`exp_race_expanded.json`); Agent D returns `200` in all recovery tests. | If a malicious sibling (`agent-d`) steals `agent-c`'s token *before* revocation, or if `agent-d` is compromised independently, it must be revoked separately. Without DPoP, sibling-to-sibling token theft is not cryptographically blocked. |
| **9** | **Compromised Admin Key** | `BROKER_ADMIN_KEY` is validated via `hmac.compare_digest` (`exp_broker_auth.json` `9/9`), and `MOCK_AUDIT_ADMIN_KEY` separately protects `/api/v1/audit/logs`. | `exp_broker_auth.json` (`401`/`403` on missing/invalid key). | **High residual risk:** `BROKER_ADMIN_KEY` is a **single static, unscoped shared secret** (`SEC-05`). Compromise grants full delegation registration and arbitrary branch revocation with self-asserted `initiated_by`. Requires scoped JWT/mTLS RBAC. |
| **10** | **Multi-Gateway Inconsistent State** | Each `mcp-gateway` instance maintains an independent `RevocationFilterCache` synced from the same PostgreSQL-backed `revocation-broker` (`seq` + snapshot). | Single-gateway tested in lab; monotonic `seq` + snapshot ensures eventual convergence across subscribers. | **In-flight skew:** Two gateways may briefly have different `head_seq` values (or one may be `stale` while another is live), and `SSEBroadcaster` is in-memory per broker instance (single-broker topology). Multi-broker / multi-gateway deployments require shared pub/sub or consistent `seq` watermarks. |
