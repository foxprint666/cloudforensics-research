# CAEP / SSF Protocol Boundary Review & Compliance Matrix (Stage 7.1)

**Work Package:** G — CAEP/SSF Protocol Boundary Review  
**Scope:** Architecture 03 (`revocation-broker` and `mcp-gateway`)  
**Status:** Honest Protocol Boundary Assessment (Local Experimental SSE Adapter vs. IETF / OpenID Standards)

---

## 1. Executive Summary

Architecture 03 implements a **SET-aligned local experimental SSE adapter** (`CAEPStreamEvent` over Server-Sent Events) for sub-50ms delegation-branch revocation propagation between `revocation-broker` (`:8001`) and `mcp-gateway` (`:8002`). As explicitly documented in [`architecture_03/shared/models/events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L160-L165) and [`revocation_protocol.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_prototype/architecture_03/revocation_protocol.md#L49-L57), this adapter is **not** a full, wire-compliant implementation of RFC 8417, RFC 8935, RFC 8936, OpenID Shared Signals Framework (SSF) 1.0, or OpenID Continuous Access Evaluation Profile (CAEP) 1.0.

Specifically:
- **Wire format:** `revocation-broker` emits unsigned JSON (`CAEPStreamEvent`) inside SSE `data:` frames rather than signed JWT Security Event Tokens (SETs) per RFC 8417.
- **Transport:** `revocation-broker` uses HTTP Server-Sent Events (`GET /api/v1/events/stream`) plus a point-in-time snapshot endpoint (`GET /api/v1/events/snapshot`), rather than RFC 8935 HTTP POST push or RFC 8936 HTTP POST poll SET delivery.
- **Control plane:** No SSF Transmitter Metadata (`/.well-known/ssf-configuration`), stream management API (`/ssf/streams`), stream status, or verification event endpoints exist.
- **Event taxonomy:** Custom `CAEPStreamEventType` enum values (`DELEGATION_REVOKED`, `BRANCH_PRUNED`, `DPOP_DOWNGRADE_REVOKED`, `TOKEN_TRANSPLANTATION_REVOKED`) are used rather than registered CAEP 1.0 event URIs (`https://schemas.openid.net/secevent/caep/event-type/...`).

---

## 2. Authoritative Specifications Evaluated

| Standard | Title | Official Specification URL |
| :--- | :--- | :--- |
| **RFC 8417** | Security Event Token (SET) | https://datatracker.ietf.org/doc/html/rfc8417 |
| **RFC 8935** | Push-Based Security Event Token (SET) Delivery Using HTTP | https://datatracker.ietf.org/doc/html/rfc8935 |
| **RFC 8936** | Poll-Based Security Event Token (SET) Delivery Using HTTP | https://datatracker.ietf.org/doc/html/rfc8936 |
| **OpenID SSF 1.0** | OpenID Shared Signals Framework Specification 1.0 (Final) | https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html |
| **OpenID CAEP 1.0** | OpenID Continuous Access Evaluation Profile 1.0 (Final) | https://openid.net/specs/openid-caep-1_0-final.html |

> **Note:** [`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L163) also references `draft-nandakumar-oauth-delegation-revocation-01` as conceptual inspiration for delegation-subtree revocation semantics. That document is an expired/experimental IETF draft, not a finalized standard, and Architecture 03 adapts its concepts into a local JSON schema rather than implementing it verbatim.

---

## 3. Capability Compliance Matrix

| Capability | Implemented | Standard compliant | Remaining work |
| :--- | :--- | :--- | :--- |
| **Event structure** | `CAEPStreamEvent` Pydantic model with `event_id` (UUID), `seq` (int), `event_type` (`CAEPStreamEventType`), `root_delegation_id`, `revoked_delegation_ids`, `revoked_jtis`, `t0_committed_ns`, `t1_generated_ns`, `reason`. | **No** (Experimental adapter only). Lacks RFC 8417 JWT wrapper (`iss`, `iat`, `jti`, `events` object, `sub_id` per SSF 1.0) and uses custom enum strings instead of CAEP 1.0 `https://schemas.openid.net/secevent/caep/event-type/*` URIs. | Wrap revocation payloads in JWS-signed RFC 8417 SET JWTs (`typ: "secevent+jwt"`), map `revoked_jtis`/`revoked_delegation_ids` to SSF `sub_id` formats and CAEP 1.0 event URIs (e.g., `token-claims-change`, `session-revoked`, or a registered custom extension URI), and include `iss`, `aud`, `iat`, `jti`, and `toe`. |
| **Event delivery** | Unidirectional HTTP SSE push via `GET /api/v1/events/stream` (`text/event-stream`, `event: caep_revocation`, `id: <seq>`) backed by in-memory `SSEBroadcaster` (`asyncio.Queue`, `max_queue_size=1024`), plus `GET /api/v1/events/snapshot` and `event: heartbeat` every `SSE_HEARTBEAT_SEC` (2s). | **No**. Neither RFC 8935 (HTTP `POST` of `application/secevent+jwt` to a receiver's push endpoint) nor RFC 8936 (HTTP `POST` poll requests with `maxEvents`, `returnImmediately`, `ack`, `setErrs`) is implemented. SSE is a non-standard transport for SSF/CAEP. | Implement an SSF 1.0 / RFC 8936 poll endpoint (`POST /ssf/poll` accepting `ack`/`setErrs`/`maxEvents`/`returnImmediately`) and/or RFC 8935 push delivery (`POST` of `application/secevent+jwt` to registered receiver URLs), while optionally retaining SSE as a low-latency internal fast path. |
| **Stream management** | None. Single implicit global broadcast stream; no transmitter discovery, no receiver registration, no stream IDs, no subject add/remove, and no stream status/verification endpoints. | **No**. Missing OpenID SSF 1.0 `/.well-known/ssf-configuration`, Stream Configuration (`POST/GET/PATCH/DELETE /ssf/stream`), Stream Status (`GET/POST /ssf/status`), Subject Management (`/ssf/subjects:add`, `/ssf/subjects:remove`), and Stream Verification (`/ssf/verification`). | Add `/.well-known/ssf-configuration` discovery metadata, authenticated `/ssf/stream` CRUD endpoints for transmitter/receiver negotiation (`delivery_method`, `events_requested`, `events_delivered`), `/ssf/status` (`enabled`/`paused`/`disabled`), and `/ssf/verification` challenge-response support. |
| **Receiver behavior** | `SSESyncWorker` in `mcp-gateway` fetches `GET /api/v1/events/snapshot` on startup/reconnect, opens `GET /api/v1/events/stream`, parses `CAEPStreamEvent` and `GatewayDeltaSync` JSON, updates `RevocationFilterCache`, and fails closed (`503 FAIL_CLOSED_503`) if `now_ns - last_sync_ns > MAX_STALENESS_MS`. | **No**. Receiver does not send RFC 8936 `ack` arrays or `setErrs` error objects (`invalid_request`, `authentication_failed`, `access_denied`, etc.), does not handle RFC 8935 HTTP `202 Accepted` / `400 Bad Request` SET error responses, and does not perform SSF verification event acknowledgement. | Implement an SSF-compliant receiver client that acknowledges processed SET `jti` values via RFC 8936 `ack` (or returns HTTP `202`/`400` with RFC 8935 error codes on push), processes SSF verification events, and enforces `max_staleness_ms` fail-closed semantics on top of verified SETs. |
| **Replay handling** | Broker assigns monotonic PostgreSQL `IDENTITY` `seq` to `revocation_events` and supports `Last-Event-ID` header / `last_event_id` query param on `GET /api/v1/events/stream` to replay `seq > last_seq`. Gateway tracks `head_seq` and ignores `seq <= head_seq` idempotently. | **Partial (Conceptually aligned, wire-incompatible)**. SSE `Last-Event-ID` replay + monotonic `seq` deduplication prevents missed events on reconnect, but does not implement RFC 8936 `ack`-based cursoring, `jti` replay cache, or `moreAvailable` pagination. | Maintain a bounded SET `jti` replay-prevention cache at the gateway (per RFC 8417/8936), implement `ack`-driven server-side retention in `revocation_events` (deleting/archiving only acknowledged SETs per receiver stream), and support `moreAvailable` batching. |
| **Event validation** | Gateway parses JSON (`json.loads`), checks dict keys (`"revoked_jtis" in payload and "seq" in payload`), or validates `GatewayDeltaSync` via Pydantic v2. **No cryptographic signature, `iss`, `aud`, or `iat` verification** on stream events. | **No**. RFC 8417 §4 and SSF 1.0 require JWS signature verification against the Transmitter's `jwks_uri`, validation of `typ: "secevent+jwt"`, `iss`, `aud`, `iat`, `jti` uniqueness, and rejection of unsigned (`alg: "none"`) SETs. | Sign all emitted SETs at `revocation-broker` using an asymmetric keypair published at a broker JWKS endpoint, and verify JWS signature, `typ="secevent+jwt"`, `iss`, `aud`, `iat`, and `jti` in `mcp-gateway` before mutating `RevocationFilterCache`. |
| **Recovery** | On connect/reconnect or sequence gap (`seq > head_seq + 1` or heartbeat `seq > head_seq`), `SSESyncWorker` calls `GET /api/v1/events/snapshot` (`EventsSnapshotResponse`) to atomically replace `revoked_jtis`, `revoked_delegation_ids`, and `head_seq`. Exponential backoff (`0.25s` to `5.0s`) + fail-closed `503` when stale. | **Partial (Operationally robust, non-standard)**. Snapshot resync + fail-closed staleness guard provides strong recovery guarantees exceeding basic RFC 8936 polling, but `GET /api/v1/events/snapshot` is a custom endpoint not defined in SSF 1.0, RFC 8935, or RFC 8936. | Retain snapshot resync for O(1) cold-start/gap recovery as a documented Architecture 03 extension, while adding SSF 1.0 `status` (`paused` -> `enabled` recovery) and RFC 8936 unacknowledged-SET redelivery for standards-interoperable receivers. |

---

## 4. Detailed Protocol Boundary Analysis

### 4.1 Event Structure (RFC 8417 & OpenID CAEP 1.0)
- **Implemented:** [`CAEPStreamEvent`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L160-L177) serializes a flat JSON object containing `event_id`, `seq`, `event_type`, `root_delegation_id`, `revoked_delegation_ids`, `revoked_jtis`, `t0_committed_ns`, `t1_generated_ns`, and `reason`.
- **Standard Requirement:** RFC 8417 defines a SET as a JSON Web Token (JWT) with `typ: "secevent+jwt"`, standard claims (`iss`, `iat`, `jti`, optional `aud`, `toe`), and an `events` JSON object keyed by event type URIs. OpenID CAEP 1.0 defines standard event URIs (such as `https://schemas.openid.net/secevent/caep/event-type/session-revoked` and `token-claims-change`) and requires an SSF `sub_id` claim (`format`, e.g., `jwt_id` or `opaque`, or `complex` subject) identifying the affected subject.
- **Gap:** Architecture 03's `CAEPStreamEvent` is an unsigned domain DTO, not a SET JWT. Without JWS signing, any party able to inject frames onto the internal transport or spoof the broker endpoint could forge revocation or heartbeat frames.

### 4.2 Event Delivery (RFC 8935 & RFC 8936)
- **Implemented:** [`stream_events`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L174-L226) exposes `GET /api/v1/events/stream` (`text/event-stream`), pushing `CAEPStreamEvent` frames via [`SSEBroadcaster`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/sse.py#L30-L65).
- **Standard Requirement:**
  - **RFC 8935 (Push):** The Transmitter initiates an HTTP `POST` with `Content-Type: application/secevent+jwt` to the Receiver's configured endpoint; the Receiver validates the SET synchronously and returns `202 Accepted` (or `400 Bad Request` with `err` and `description`).
  - **RFC 8936 (Poll):** The Receiver initiates an HTTP `POST` to the Transmitter's poll endpoint with JSON `{ "ack": [...], "setErrs": {...}, "maxEvents": N, "returnImmediately": true|false }`; the Transmitter returns `{ "sets": { "<jti>": "<SET_JWT>" }, "moreAvailable": bool }`.
- **Architectural Trade-off:** SSE push was deliberately chosen in Architecture 03 to achieve sub-50ms end-to-end propagation (`median = 15.9962 ms`, `p95 = 22.8652 ms` in `benchmark_propagation.json`) without per-poll round-trip latency or receiver-side public HTTP listener exposure. However, because SSE is not an RFC 8935/8936 delivery profile, external SSF-compliant receivers (e.g., third-party IdPs or SaaS RPs) cannot consume `/api/v1/events/stream` without an adapter.

### 4.3 Stream Management & Discovery (OpenID SSF 1.0)
- **Implemented:** None. The gateway is statically configured via `BROKER_SSE_URL` and `BROKER_SNAPSHOT_URL`.
- **Standard Requirement:** OpenID SSF 1.0 §7 requires Transmitters to publish `/.well-known/ssf-configuration` (advertising `issuer`, `jwks_uri`, `delivery_methods_supported`, `configuration_endpoint`, `status_endpoint`, `verification_endpoint`) and provide authenticated stream management endpoints so Receivers can negotiate delivery methods, filter subjects, pause/resume streams, and request verification events.

### 4.4 Receiver Behavior, Validation, & Replay Handling
- **Implemented:** [`SSESyncWorker`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/sse_sync.py#L24-L190) and [`RevocationFilterCache`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/revocation_cache.py#L17-L165) handle stream parsing, sequence-gap detection (`seq > head_seq + 1`), duplicate suppression (`seq <= head_seq`), and fail-closed staleness enforcement (`503 FAIL_CLOSED_503`).
- **Gap:**
  1. **No authentication on `/api/v1/events/stream` or `/api/v1/events/snapshot`:** In [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py#L174-L235), both endpoints are unauthenticated, and the gateway sends no `Authorization` header or client certificate.
  2. **No cryptographic verification of events:** `SSESyncWorker._handle_sse_data()` trusts any valid JSON matching `CAEPStreamEvent` or `GatewayDeltaSync`.
  3. **Slow-consumer queue drop:** `SSEBroadcaster.publish()` drops the oldest queued item when `max_queue_size=1024` is reached, relying on the gateway's sequence-gap detector (`seq > head_seq + 1`) to trigger a full snapshot resync. If a burst drops *only* the latest item or if no subsequent event arrives before `MAX_STALENESS_MS`, the gateway relies on heartbeats or subsequent deltas to detect the gap.

### 4.5 Recovery
- **Implemented:** Snapshot resync (`GET /api/v1/events/snapshot`) on startup, reconnect, and sequence-gap detection, combined with exponential backoff (`0.25s` to `5.0s`) and fail-closed `503 GATEWAY_STATE_STALE` when `now_ns - last_sync_ns > MAX_STALENESS_MS`.
- **Assessment:** Operationally, this recovery model is **stronger** than baseline RFC 8936 polling for inline enforcement because it bounds the maximum staleness window (`MAX_STALENESS_MS`) and recovers from arbitrary missed deltas in a single `O(R)` snapshot fetch. For full SSF 1.0 compliance, this snapshot mechanism should be retained alongside RFC 8936 `ack`-based redelivery and SSF `/ssf/status` stream-health signaling.
