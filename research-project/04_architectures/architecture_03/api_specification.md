# API & Event Specifications

## H. API & Event Specifications

All Broker, Gateway, and SSF/CAEP interfaces use JSON over HTTPS (TLS 1.3 in production; `http://localhost` in isolated Docker Compose dev).

### 1. Endpoint Summary

| Plane | Method & Path | Producer / Consumer | Purpose |
| :--- | :--- | :--- | :--- |
| **Lineage Ingest** | `POST /api/v1/events/keycloak` | Keycloak Event SPI $\rightarrow$ Broker | Ingests `MINT`, `TOKEN_EXCHANGE`, and `REVOKE_GRANT` events with `jti`, `parent_jti`, `root_jti`, `cnf.jkt`. |
| **Branch Revocation** | `POST /api/v1/revocations/branch` | Analyst / Correlator $\rightarrow$ Broker | Triggers BFS subtree pruning from `target_jti` (or `root_jti` + `azp`). |
| **Gateway Filter Sync** | `GET /api/v1/filter/stream?since_seq={n}` | Broker $\rightarrow$ Inline MCP Gateways | Persistent **SSE** stream pushing `RevocationFilterDelta` frames and 2 s heartbeats. |
| **Gateway Snapshot** | `GET /api/v1/filter/snapshot` | Inline MCP Gateway $\rightarrow$ Broker | Full active `jti` tombstone snapshot on gateway cold start or seq gap. |
| **SSF Discovery** | `GET /.well-known/ssf-configuration` | SSF Receivers $\rightarrow$ Broker | OpenID SSF 1.0 Transmitter metadata & JWKS URI. |
| **SSF Stream Mgmt** | `POST /ssf/streams`, `POST /ssf/verify` | SSF Receivers $\rightarrow$ Broker | Stream registration (RFC 8935 Push / RFC 8936 Poll) & Verification Events. |
| **SSF Poll** | `POST /ssf/poll` | SSF Receivers $\rightarrow$ Broker | RFC 8936 Poll endpoint returning pending signed `DelegationRevocationSET` JWTs. |

---

### 2. JSON Schema: `LineageNodeEvent` (Keycloak Event SPI $\rightarrow$ Broker)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch03.forensics.local/schemas/lineage-node-event.json",
  "title": "LineageNodeEvent",
  "type": "object",
  "required": ["event_id", "event_type", "timestamp_ms", "jti", "root_jti", "sub", "azp", "exp"],
  "properties": {
    "event_id": { "type": "string", "format": "uuid" },
    "event_type": { "type": "string", "enum": ["MINT", "TOKEN_EXCHANGE", "REVOKE_GRANT"] },
    "timestamp_ms": { "type": "integer", "minimum": 0 },
    "jti": { "type": "string", "minLength": 8 },
    "parent_jti": { "type": ["string", "null"] },
    "root_jti": { "type": "string", "minLength": 8 },
    "sub": { "type": "string" },
    "azp": { "type": "string", "description": "Authorized party / agent client_id" },
    "act_chain": {
      "type": "array",
      "items": { "type": "string" },
      "description": "Ordered actor subjects from root to current hop"
    },
    "scope": { "type": "string" },
    "dpop_jkt": { "type": ["string", "null"], "description": "RFC 9449 JWK thumbprint (cnf.jkt)" },
    "exp": { "type": "integer", "description": "Unix epoch seconds" },
    "source_ip": { "type": "string" }
  },
  "additionalProperties": false
}
```

### 3. JSON Schema: `RevocationCommandRequest` & `RevocationCommandResponse`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch03.forensics.local/schemas/revocation-command.json",
  "title": "RevocationCommandRequest",
  "type": "object",
  "required": ["target_jti", "reason", "initiated_by"],
  "properties": {
    "target_jti": { "type": "string", "minLength": 8 },
    "include_target": { "type": "boolean", "default": true },
    "reason": {
      "type": "string",
      "enum": ["prompt_injection", "token_transplantation", "dpop_downgrade", "manual_incident_response"]
    },
    "initiated_by": { "type": "string" }
  },
  "additionalProperties": false
}
```

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch03.forensics.local/schemas/revocation-response.json",
  "title": "RevocationCommandResponse",
  "type": "object",
  "required": ["revocation_id", "seq", "pruned_jtis", "preserved_sibling_count", "emitted_at_ms"],
  "properties": {
    "revocation_id": { "type": "string", "format": "uuid" },
    "seq": { "type": "integer", "minimum": 1 },
    "pruned_jtis": { "type": "array", "items": { "type": "string" } },
    "preserved_sibling_count": { "type": "integer", "minimum": 0 },
    "emitted_at_ms": { "type": "integer" }
  }
}
```

### 4. JSON Schema: `RevocationFilterDelta` (Broker $\rightarrow$ Inline MCP Gateway SSE)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch03.forensics.local/schemas/revocation-filter-delta.json",
  "title": "RevocationFilterDelta",
  "type": "object",
  "required": ["seq", "frame_type", "published_at_ms", "entries"],
  "properties": {
    "seq": { "type": "integer", "minimum": 1 },
    "frame_type": { "type": "string", "enum": ["DELTA", "SNAPSHOT", "HEARTBEAT"] },
    "published_at_ms": { "type": "integer" },
    "entries": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["jti", "exp"],
        "properties": {
          "jti": { "type": "string" },
          "exp": { "type": "integer", "description": "Tombstone eviction timestamp (epoch seconds)" },
          "reason": { "type": "string" }
        }
      }
    }
  },
  "additionalProperties": false
}
```

### 5. JSON Schema: `DelegationRevocationSET` (RFC 8417 + `draft-nandakumar-oauth-delegation-revocation-01`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://arch03.forensics.local/schemas/delegation-revocation-set.json",
  "title": "DelegationRevocationSET",
  "type": "object",
  "required": ["iss", "jti", "iat", "sub_id", "events"],
  "properties": {
    "iss": { "type": "string", "format": "uri" },
    "jti": { "type": "string", "format": "uuid" },
    "iat": { "type": "integer" },
    "sub_id": {
      "type": "object",
      "required": ["format", "id"],
      "properties": {
        "format": { "type": "string", "const": "jwt_id" },
        "id": { "type": "string", "description": "Target compromised jti" }
      }
    },
    "events": {
      "type": "object",
      "required": ["https://schemas.openid.net/secevent/caep/event-type/delegation-revoked"],
      "properties": {
        "https://schemas.openid.net/secevent/caep/event-type/delegation-revoked": {
          "type": "object",
          "required": ["event_timestamp", "root_jti", "revoked_jtis", "initiating_entity"],
          "properties": {
            "event_timestamp": { "type": "integer" },
            "root_jti": { "type": "string" },
            "revoked_jtis": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
            "initiating_entity": { "type": "string", "enum": ["policy", "admin", "user", "correlator"] },
            "reason_admin": {
              "type": "object",
              "properties": { "en": { "type": "string" } }
            }
          }
        }
      }
    }
  }
}
```
