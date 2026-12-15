# RFC 9449 DPoP Security Assessment & Hardening Design (Stage 7.1)

**Work Package:** H — DPoP Security Assessment  
**Specification:** [RFC 9449 — OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)  
**Scope:** Architecture 03 (`identity-provider` Keycloak 26.2, `agent-simulator`, `mcp-gateway`, `revocation-broker`)

---

## 1. Executive Summary & What the Current Bearer-Token Prototype CANNOT Defend Against

Architecture 03 currently operates in **unconstrained Bearer-token mode**. Although data-model placeholders exist—specifically `dpop_jkt` in [`DelegationCreateRequest`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L87), `cnf.jkt` extraction in [`verify_bearer_jwt()`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/jwks_client.py#L204-L216), and `EnforcementDecision.DENY_DPOP` / `RevocationReason.DPOP_DOWNGRADE` in [`events.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py#L30-L45)—**no DPoP cryptographic binding or proof verification is enforced anywhere in the pipeline**:
- [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json#L113) sets `"dpop.bound.access.tokens": "false"` on `agent-a`, `agent-b`, `agent-c`, and `agent-d`.
- [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L47-L53) only parses `Authorization: Bearer <token>`, ignoring `Authorization: DPoP <token>` and any `DPoP` HTTP header.
- [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L219-L291) never checks `claims.dpop_jkt` and never returns `DENY_DPOP`.

### Explicit Limitations: What the Current Prototype CANNOT Defend Against
Because tokens are pure bearer credentials (`Authorization: Bearer`), **until RFC 9449 DPoP is enforced**, the current prototype **CANNOT** defend against:
1. **Stolen-Token Replay (Token Transplantation) Prior to Revocation:** If an attacker exfiltrates an active access token from an agent's memory, logs, network trace, or a compromised sibling/downstream service, the attacker can replay that exact JWT directly against `mcp-gateway` (`POST /mcp/tools/call`) from any host and any process until the token expires or is explicitly revoked.
2. **Cross-Method / Cross-Endpoint Token Misuse:** A stolen bearer token with `aud: "mcp-gateway"` can be replayed against any gateway endpoint or HTTP method without proving possession of a client key bound to that request's `htm` and `htu`.
3. **DPoP-to-Bearer Downgrade Attacks:** Because Keycloak clients have `dpop.bound.access.tokens: "false"` and `mcp-gateway` accepts `Authorization: Bearer` unconditionally (even if `cnf.jkt` were present in the token), an attacker or misconfigured client can strip the `DPoP` header and present the token as a standard Bearer token without triggering `DENY_DPOP`.
4. **Unauthorized Token Exchange Using a Leaked Subject Token:** Without DPoP proof verification on the token-exchange path, an attacker holding a leaked intermediate delegation token can present it as `subject_token` to mint new downstream delegation tokens (subject only to client credentials).

> **Key Distinction:** Architecture 03's sub-50ms SSE revocation (`revocation-broker` -> `mcp-gateway`) **contains** blast radius *after* compromise is detected and a branch revocation is triggered, whereas RFC 9449 DPoP **prevents** stolen-token replay *before* revocation even occurs. The two controls are complementary, not interchangeable.

---

## 2. Assessment Across All 11 RFC 9449 Dimensions

| # | Dimension | RFC 9449 Requirement | Current Arch 03 State | Gap & Security Risk |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Key generation** | Asymmetric keypair (`ES256` / `RS256` / `EdDSA`) generated per client/agent instance; private key never leaves the agent; JWK public key embedded in proof header (`jwk`, no private components `d`, `p`, `q`, etc.). | Not implemented. Agents authenticate only with static `client_secret`s in `realm-arch03.json`. | No per-agent ephemeral or hardware-backed proof-of-possession key exists. |
| 2 | **Public-key binding (`cnf.jkt`)** | Authorization Server computes RFC 7638 JWK SHA-256 thumbprint (`jkt`) of the proof's `jwk` and embeds `{"cnf": {"jkt": "<base64url>"}}` in the issued access token (and introspection response). | `jwks_client.py` reads `payload.get("cnf", {}).get("jkt")` into `VerifiedTokenClaims.dpop_jkt`, and `events.py` has `dpop_jkt` on `DelegationCreateRequest`/`DelegationRecord`, but Keycloak issues tokens without `cnf.jkt` (`dpop.bound.access.tokens: "false"`). | `dpop_jkt` is always `None` at runtime and never verified even if present. |
| 3 | **DPoP proof validation** | Resource Server parses `DPoP` HTTP header as a compact JWS: `typ: "dpop+jwt"`, allowed asymmetric `alg` (never `none` or symmetric `HS*`), embedded `jwk` (public only), valid signature over header+payload. | Not implemented. `DPoP` header is ignored by `mcp-gateway`. | Any caller possessing the JWT string can impersonate the legitimate agent. |
| 4 | **HTTP method (`htm`)** | DPoP proof `htm` claim MUST match the HTTP method of the received request (e.g., `"POST"` for `POST /mcp/tools/call`). | Not implemented. | Prevents cross-method replay (e.g., using a `GET` proof for a `POST` tool invocation) once enforced. |
| 5 | **URI (`htu`)** | DPoP proof `htu` claim MUST match the target HTTP URI without query or fragment components (RFC 9449 §4.2, §4.3), normalized for scheme/host/port/path. | Not implemented. | Without `htu` binding, a proof captured on one endpoint or service could be replayed to another. |
| 6 | **Proof timestamp (`iat`)** | DPoP proof `iat` MUST be within an acceptable clock-skew window of current server time (typically `±60s` to `±300s`). | Not implemented. | Without `iat` freshness checks, captured DPoP proofs remain valid indefinitely. |
| 7 | **Replay detection (`jti`)** | DPoP proof `jti` MUST be unique within the `iat` acceptance window; Resource Server tracks seen `jti` values (e.g., Redis/in-memory TTL cache keyed by `(jti, jkt)` or `jti`). | Not implemented for DPoP proofs (only access-token `jti` is checked against `RevocationFilterCache`). | Even with `htm`/`htu`/`iat`, an attacker intercepting a single `DPoP` header could replay the exact request within the `iat` window without `jti` single-use tracking. |
| 8 | **Nonce handling** | Server MAY issue `DPoP-Nonce` response header (with `401` `use_dpop_nonce` or `200`) to bind proofs to server-generated freshness and defeat pre-computed proofs. | Not implemented. | Optional in RFC 9449 §8, but strongly recommended for high-value MCP tool calls to prevent pre-signed proof generation. |
| 9 | **Token binding (`ath`)** | When presenting an access token to a Resource Server, DPoP proof MUST include `ath`: base64url(SHA-256(ASCII(access_token))) (RFC 9449 §4.2). | Not implemented. | Without `ath`, a valid DPoP proof for one token could be paired with a different token bound to the same key. |
| 10 | **Gateway enforcement** | Resource Server MUST require `Authorization: DPoP <token>` (rejecting `Bearer` when `cnf.jkt` is present or DPoP is mandatory), validate proof, verify `RFC7638(proof.jwk) == token.cnf.jkt`, and fail with `401` (`DENY_DPOP`) + `WWW-Authenticate: DPoP`. | `gateway/app/main.py` requires `Authorization: Bearer` and returns `401 DENY_INVALID` (`missing_bearer_token`) if `DPoP` scheme is used! | **Active blocker:** Sending a compliant `Authorization: DPoP <token>` request to `mcp-gateway` currently fails! |
| 11 | **Keycloak 26.2 compatibility** | Keycloak 26.2 supports RFC 9449 via client attribute `dpop.bound.access.tokens: "true"` for Token, UserInfo, and Standard Token Exchange V2 endpoints, enforcing `cnf.jkt` matching on `subject_token` during exchange. | `realm-arch03.json` sets `"dpop.bound.access.tokens": "false"` on `agent-a..d` and omits it on `mcp-gateway`. | Enabling DPoP in Keycloak requires coordinated agent-side `DPoP` proof generation on every `/token` and token-exchange call, plus `azp` alignment. |

---

## 3. Detailed Threat Analysis

### 3.1 Threat T1: Access Token Exfiltration & Replay (Token Transplantation)
- **Attack Vector:** An adversary compromises a downstream tool log, proxy buffer, or sidecar and extracts Agent C's JWT (`jti = ...`, `aud = "mcp-gateway"`).
- **Current Impact:** Complete bypass of agent identity. The adversary calls `POST /mcp/tools/call` from an external host with `Authorization: Bearer <stolen_jwt>`. `mcp-gateway` validates signature, `iss`, `aud`, `exp`, and `RevocationFilterCache`—all pass until an operator or anomaly detector triggers `POST /api/v1/revocations/branch`.
- **DPoP Mitigation:** With `cnf.jkt` + `DPoP` proof (`htm`, `htu`, `iat`, `jti`, `ath`), the stolen JWT is useless without Agent C's in-memory private key.

### 3.2 Threat T2: DPoP-to-Bearer Downgrade
- **Attack Vector:** If `mcp-gateway` supports both `Bearer` and `DPoP` schemes during a migration window, an attacker strips the `DPoP` header and rewrites `Authorization: DPoP <jwt>` to `Authorization: Bearer <jwt>`.
- **Current Impact:** `mcp-gateway` accepts `Bearer` unconditionally and never inspects `claims.dpop_jkt`.
- **DPoP Mitigation:** If `claims.dpop_jkt is not None` (or `REQUIRE_DPOP=true`), `mcp-gateway` **must** reject `Authorization: Bearer` with `401 DENY_DPOP` (`dpop_downgrade_rejected`) and optionally trigger a `RevocationReason.DPOP_DOWNGRADE` branch revocation event.

### 3.3 Threat T3: In-Flight Request Replay (Within `iat` Window)
- **Attack Vector:** An attacker on a compromised TLS-terminating proxy captures both `Authorization: DPoP <jwt>` and `DPoP: <proof>` for `POST /mcp/tools/call` and replays the pair within the `iat` clock-skew window (e.g., 60s).
- **Mitigation:** Single-use `jti` replay cache in `mcp-gateway` (keyed by `sha256(jti + ":" + jkt)` with TTL = `DPOP_MAX_AGE_SEC + DPOP_CLOCK_SKEW_SEC`) plus optional `DPoP-Nonce` rotation.

### 3.4 Threat T4: Token-Exchange Hijacking Across Delegation Hops
- **Attack Vector:** Agent B's delegation token is leaked; an attacker attempts RFC 8693 Token Exchange at Keycloak to mint a fresh child token for Agent C.
- **Keycloak 26.2 Mitigation:** When `dpop.bound.access.tokens` is `"true"` in Keycloak 26.2, Standard Token Exchange V2 requires the requester to present a `DPoP` proof whose JWK thumbprint matches `cnf.jkt` of the `subject_token` (and requires `azp` consistency), binding the entire delegation lineage to proof-of-possession.

---

## 4. Implementation Design for Stage 7.1+ Hardening

### 4.1 Keycloak 26.2 Configuration (`realm-arch03.json`)
1. Enable `"dpop.bound.access.tokens": "true"` on `agent-a`, `agent-b`, `agent-c`, and `agent-d` (or stage via a dedicated `REQUIRE_DPOP` realm profile so non-DPoP baseline benchmarks remain reproducible).
2. Ensure all agents use `ES256` (P-256) keypairs generated in-memory at agent startup, sending a fresh `DPoP` header (`htm="POST"`, `htu="<keycloak_token_endpoint>"`, `iat`, `jti`) on initial token acquisition and every RFC 8693 Token Exchange hop.
3. Register the agent's computed `jkt` in `DelegationCreateRequest.dpop_jkt` when calling `revocation-broker` (`POST /api/v1/delegations`), enabling cross-check against `claims.dpop_jkt`.

### 4.2 Gateway Verification Pipeline (`mcp-gateway`)
Update [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py) and add a dedicated `gateway/app/dpop.py` verifier executing in this exact order on `POST /mcp/tools/call`:

1. **Scheme Extraction:** Parse `Authorization` header for `DPoP <token>` (or `Bearer <token>` only when `REQUIRE_DPOP=false` AND `claims.dpop_jkt is None`).
2. **Staleness & Revocation Pre-Checks:** Retain fail-closed `cache.is_stale(cfg.max_staleness_ms)` (`503 FAIL_CLOSED_503`) first, followed by `verify_bearer_jwt()`.
3. **Downgrade Guard:** If `claims.dpop_jkt is not None` and the request used `Authorization: Bearer`, immediately reject with `401 DENY_DPOP` (`error="dpop_downgrade_detected"`). If `REQUIRE_DPOP=true` and `claims.dpop_jkt is None`, reject with `401 DENY_DPOP` (`error="unconstrained_bearer_rejected"`).
4. **DPoP Proof Validation (`verify_dpop_proof`):**
   - Require `DPoP` HTTP header (missing -> `401 DENY_DPOP`, `error="missing_dpop_proof"`).
   - Parse JWS header: enforce `typ == "dpop+jwt"`, `alg in {"ES256", "ES384", "RS256", "EdDSA"}` (reject `"none"` and `HS*`), and presence of public `jwk` without private key fields (`d`, `p`, `q`, `dp`, `dq`, `qi`).
   - Verify JWS signature using the embedded `jwk`.
   - Compute `jkt = base64url(SHA256(canonical_jwk_json))` per RFC 7638 and assert constant-time equality with `claims.dpop_jkt`.
   - Validate `htm == request.method` (e.g., `"POST"`).
   - Validate `htu` matches canonicalized `scheme://host[:port]/mcp/tools/call` (strip query/fragment).
   - Validate `iat` within `[now - DPOP_MAX_AGE_SEC, now + DPOP_CLOCK_SKEW_SEC]` (e.g., `60s` / `10s`).
   - Validate `ath == base64url(SHA256(access_token.encode("ascii")))`.
   - Check and record `(jti, jkt)` in a bounded TTL replay cache (`DPoPReplayCache`); duplicate `jti` -> `401 DENY_DPOP` (`error="dpop_proof_replay"`).
   - (Optional/Hardened) If `DPOP_NONCE_REQUIRED=true`, verify `nonce` against HMAC-signed rotating server nonces and return `401` with `DPoP-Nonce` header on mismatch/expiry.
5. **Audit & Upstream Forwarding:** Include `dpop_jkt` in gateway telemetry and forward only after `cache.is_revoked(...)` passes.
