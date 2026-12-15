# E1 Design Specification: RFC 9449 DPoP & JWS-Signed RFC 8417 SETs

**Stage:** 9 — Targeted Experimental Validation (E1)  
**Scope:** Architecture 03 (`agent-simulator`, `mcp-gateway`, `revocation-broker`, `identity-provider`)  
**Specifications:** RFC 9449 (DPoP), RFC 7638 (JWK Thumbprint), RFC 8417 (SET), OpenID CAEP 1.0  
**Toggle Architecture:** `REQUIRE_DPOP=true|false`, `REQUIRE_SIGNED_SET=true|false` (enabling clean 4-way Part D benchmarking)

---

## 1. Part A: RFC 9449 DPoP (Demonstrating Proof of Possession)

### 1.1 Overview & Design Goals
Currently, Architecture 03 operates in unconstrained Bearer mode (`Authorization: Bearer <jwt>`). While `mcp-gateway` extracts `cnf.jkt` into `VerifiedTokenClaims.dpop_jkt` (`architecture_03/gateway/app/jwks_client.py`) and `events.py` defines `EnforcementDecision.DENY_DPOP`, `RevocationReason.DPOP_DOWNGRADE`, and `DelegationCreateRequest.dpop_jkt`, no proof-of-possession generation or verification is performed.

Part A adds end-to-end RFC 9449 DPoP binding across `agent-simulator`, `identity-provider` (Keycloak 26.2), and `mcp-gateway`, gated by `REQUIRE_DPOP` so baseline vs. hardened modes can be benchmarked without code changes.

### 1.2 `agent-simulator`: Ephemeral EC P-256 Key Management & Proof Construction
Create a dedicated module `architecture_03/agent-simulator/app/dpop.py`:

1. **Keypair Generation (`DPoPKeyPair`):**
   - Generate an ephemeral EC P-256 (`SECP256R1`) private/public keypair in memory per agent identity (`agent-a`, `agent-b`, `agent-c`, `agent-d`) at simulator/orchestrator startup using `cryptography.hazmat.primitives.asymmetric.ec`.
   - Export the **public-only** JWK dictionary:
     ```json
     {
       "kty": "EC",
       "crv": "P-256",
       "x": "<base64url-32-bytes>",
       "y": "<base64url-32-bytes>"
     }
     ```
     Private component `d` is never serialized into any JWK or HTTP header.
   - Compute the RFC 7638 JWK SHA-256 thumbprint (`jkt`):
     - Canonical JSON of `{"crv":"P-256","kty":"EC","x":"...","y":"..."}` with keys sorted lexicographically and no whitespace (`separators=(",", ":")`).
     - `jkt = base64url_nopad(sha256(canonical_json.encode("utf-8")))`.

2. **DPoP Proof Construction (`DPoPKeyPair.build_proof(...)`):**
   - JWS Protected Header:
     ```json
     {
       "typ": "dpop+jwt",
       "alg": "ES256",
       "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." }
     }
     ```
   - JWS Payload Claims:
     - `jti`: `str(uuid4())` (unique per HTTP request)
     - `htm`: uppercase HTTP method (e.g., `"POST"`)
     - `htu`: canonical target URI without query string or fragment (e.g., `"http://keycloak:8080/realms/arch03/protocol/openid-connect/token"` or `"http://mcp-gateway:8002/mcp/tools/call"`)
     - `iat`: `int(time.time())`
     - `ath` (included whenever `access_token` is provided): `base64url_nopad(sha256(access_token.encode("ascii")))`
   - Sign with `ES256` using the agent's in-memory EC P-256 private key.

3. **Keycloak Token Acquisition & Token Exchange (`keycloak_client.py` & `orchestrator.py`):**
   - `SimulatorConfig` adds `use_dpop: bool = os.getenv("USE_DPOP", "false").lower() in ("1", "true", "yes")`.
   - `MultiAgentOrchestrator` generates one ephemeral EC P-256 `DPoPKeyPair` per client (`agent-a`, `agent-b`, `agent-c`, `agent-d`) at initialization.
   - **Exact DPoP Key Mapping per Hop:**
     - `human_tok`: `KeycloakClient.authenticate_human(client_id="agent-a", dpop_key=agent_keys["agent-a"])` -> `human_tok` is bound to `agent_keys["agent-a"].jkt`.
     - `agent_a_tok`: `exchange_token(acting_client_id="agent-a", subject_token=human_tok, dpop_key=agent_keys["agent-a"])` -> bound to `agent_keys["agent-a"].jkt`.
     - `agent_b_tok`: `exchange_token(acting_client_id="agent-a", subject_token=agent_a_tok, dpop_key=agent_keys["agent-a"])` -> bound to `agent_keys["agent-a"].jkt`.
     - `agent_d_tok`: `exchange_token(acting_client_id="agent-a", subject_token=agent_a_tok, dpop_key=agent_keys["agent-a"])` -> bound to `agent_keys["agent-a"].jkt`.
     - `agent_c_tok`: `exchange_token(acting_client_id="agent-b", subject_token=agent_b_tok, dpop_key=node_b.dpop_key)` -> `orchestrator` passes `subject_node.dpop_key` (`agent_keys["agent-a"]`) on the exchange request so the `DPoP` proof `jkt` always matches `subject_token.cnf.jkt` (required by Keycloak 26.2 Standard Token Exchange V2), and stores the resulting `dpop_key` on `DelegationNode.dpop_key`.
     - `GatewayClient.call_tool(..., dpop_key=node.dpop_key)` signs `POST /mcp/tools/call` proofs with `node.dpop_key`.
     - `DelegationCreateRequest.dpop_jkt` in `orchestrator._register_hop()` is populated with `token.cnf_jkt or dpop_key.jkt` when `use_dpop=True` (otherwise `None`).
   - **Keycloak 26.2 Realm Configuration (`realm-arch03.json`):**
     - `dpop.bound.access.tokens` on `agent-a`, `agent-b`, `agent-c`, `agent-d` is set to `"true"` when testing Keycloak-native DPoP binding (or controlled via realm import / test toggle so `REQUIRE_DPOP=false` baseline runs remain reproducible).

4. **Gateway Tool Call (`gateway_client.py`):**
   - `GatewayClient.call_tool(..., dpop_key: DPoPKeyPair | None = None)`:
     - When `dpop_key` is provided (or `use_dpop=True`):
       - Build DPoP proof for `htm="POST"`, `htu=f"{self._gateway_url}/mcp/tools/call"`, `access_token=raw_token` (computes `ath`).
       - Send `Authorization: DPoP <raw_token>` and `DPoP: <proof>`.
     - When `dpop_key` is `None` (`use_dpop=False`):
       - Send `Authorization: Bearer <raw_token>` (legacy baseline).

---

### 1.3 `mcp-gateway`: DPoP Verification Pipeline & Replay Cache
Create `architecture_03/gateway/app/dpop.py` and integrate into `gateway/app/config.py` and `gateway/app/main.py`.

1. **Configuration (`GatewaySettings` in `gateway/app/config.py`):**
   - `require_dpop: bool` (`REQUIRE_DPOP`, default `false` for backward compatibility, `true` in hardened/E1 DPoP modes).
   - `dpop_max_age_sec: int` (`DPOP_MAX_AGE_SEC`, default `60`).
   - `dpop_clock_skew_sec: int` (`DPOP_CLOCK_SKEW_SEC`, default `10`).
   - `dpop_replay_cache_max_entries: int` (`DPOP_REPLAY_CACHE_MAX_ENTRIES`, default `100_000`).
   - `dpop_expected_htu: str | None` (`DPOP_EXPECTED_HTU`, optional override for reverse-proxy/Docker-DNS normalization; otherwise derived from `request.url` stripped of query/fragment).

2. **Scheme Extraction (`_extract_auth_token(authorization)` in `gateway/app/main.py`):**
   - Parse `Authorization: <scheme> <token>` -> `(scheme.lower(), token)`.
   - Supported schemes: `"bearer"` and `"dpop"`. Missing/malformed header -> `401 DENY_INVALID` (`error="missing_authorization_token"`).

3. **Ordered Verification Pipeline on `POST /mcp/tools/call`:**
   1. **Fail-closed staleness check** (`BROKER_SSE` mode): if `cache.is_stale(cfg.max_staleness_ms)` -> `503 FAIL_CLOSED_503` (`GATEWAY_STATE_STALE`).
   2. **Access Token JWT Verification (`verify_bearer_jwt`):**
      - Validates signature (Keycloak JWKS), `iss`, `aud`, `exp`, `jti`, and extracts `claims.dpop_jkt` (`cnf.jkt`).
   3. **DPoP Enforcement & Downgrade Guard:**
      - If `scheme == "bearer"`:
        - If `claims.dpop_jkt is not None`: reject with `401 DENY_DPOP` (`error="dpop_downgrade_detected"`). (A DPoP-bound token MUST NOT be accepted as Bearer even if `REQUIRE_DPOP=false`!)
        - If `cfg.require_dpop` is `True`: reject with `401 DENY_DPOP` (`error="unconstrained_bearer_rejected"`).
      - If `scheme == "dpop"`:
        - If `claims.dpop_jkt is None`: reject with `401 DENY_DPOP` (`error="token_missing_cnf_jkt"`).
        - Run `verify_dpop_proof(...)` (below).
      - *(Note: If `cfg.require_dpop=False` and `scheme == "bearer"` and `claims.dpop_jkt is None`, DPoP verification is skipped — this is the clean baseline mode.)*
   4. **DPoP Proof Validation (`verify_dpop_proof` in `gateway/app/dpop.py`):**
      - Require `DPoP` HTTP header; if missing/empty -> `401 DENY_DPOP` (`error="missing_dpop_proof"`).
      - Parse unverified JWS header (`jwt.get_unverified_header(proof)`):
        - Reject if `typ != "dpop+jwt"` -> `401 DENY_DPOP` (`error="invalid_dpop_typ"`).
        - Reject if `alg` not in `{"ES256", "ES384", "ES512", "RS256", "EdDSA"}` (explicitly blocking `"none"` and `"HS*"`) -> `401 DENY_DPOP` (`error="disallowed_dpop_alg"`).
        - Require `jwk` dict in header; reject if missing or if any private key parameter (`{"d", "p", "q", "dp", "dq", "qi", "oth"}`) is present -> `401 DENY_DPOP` (`error="invalid_dpop_jwk"`).
      - Construct public key from `jwk` via `jwt.PyJWK.from_dict(jwk_dict).key` and verify JWS signature using `[alg]`. Signature failure -> `401 DENY_DPOP` (`error="invalid_dpop_signature"`).
      - Compute `computed_jkt = compute_jwk_thumbprint(jwk_dict)` per RFC 7638:
        - Extract **only** the RFC 7638 required members for the key type `kty` (ignoring optional fields like `alg`, `use`, `kid`):
          - `EC`: `("crv", "kty", "x", "y")`
          - `RSA`: `("e", "kty", "n")`
          - `OKP`: `("crv", "kty", "x")`
        - Reject unsupported `kty` or missing required members (`401 DENY_DPOP`, `error="invalid_dpop_jwk"`).
        - Serialize extracted members as canonical JSON (sorted keys, `separators=(",", ":")`) and compute `base64url_nopad(sha256(canonical_json))`.
        - Assert `hmac.compare_digest(computed_jkt, claims.dpop_jkt)`; mismatch -> `401 DENY_DPOP` (`error="dpop_jkt_mismatch"`).
      - Validate required payload claims (`htm`, `htu`, `iat`, `jti`, `ath`) with strict type checks:
        - `jti`: must satisfy `isinstance(jti, str) and len(jti) > 0` -> `401 DENY_DPOP` (`error="invalid_dpop_jti"`).
        - `iat`: must satisfy `isinstance(iat, (int, float)) and not isinstance(iat, bool)` and `now - dpop_max_age_sec <= iat <= now + dpop_clock_skew_sec` -> `401 DENY_DPOP` (`error="dpop_iat_out_of_window"`).
        - `htm`: must match `request.method.upper()` -> `401 DENY_DPOP` (`error="dpop_htm_mismatch"`).
        - `htu`: canonicalize both proof `htu` and target URL (lowercase scheme/host, strip default port `:80`/`:443`, strip `?query` and `#fragment`); mismatch -> `401 DENY_DPOP` (`error="dpop_htu_mismatch"`).
        - `ath`: compute `expected_ath = base64url_nopad(sha256(token.encode("ascii")))`; assert `isinstance(ath, str) and hmac.compare_digest(ath, expected_ath)` -> `401 DENY_DPOP` (`error="dpop_ath_mismatch"`).
      - **Replay Cache (`DPoPReplayCache`):**
        - Key: `sha256(f"{jti}:{computed_jkt}".encode("utf-8")).hexdigest()`.
        - Evict expired entries (`exp <= now`) lazily/bounded by `dpop_replay_cache_max_entries`.
        - If key already exists and not expired -> `401 DENY_DPOP` (`error="dpop_proof_replay"`).
        - Otherwise record key with `expires_at = iat + dpop_max_age_sec + dpop_clock_skew_sec`.
      - On any `DENY_DPOP`, include `WWW-Authenticate: DPoP error="invalid_dpop_proof"` header on the `401` response.
   5. **Delegation ID cross-check & Revocation Filter check (`cache.is_revoked(...)`):** unchanged, executed after DPoP validation.

---

## 2. Part B: JWS-Signed RFC 8417 SETs (Security Event Tokens)

### 2.1 Overview & Design Goals
Currently, `revocation-broker` emits unsigned JSON (`CAEPStreamEvent`) over `GET /api/v1/events/stream`, and `mcp-gateway` `SSESyncWorker` trusts any JSON frame matching `CAEPStreamEvent` without cryptographic verification.

Part B adds RFC 8417 JWS-signed Security Event Tokens (`typ="secevent+jwt"`) signed by `revocation-broker` with ES256, a `/.well-known/jwks.json` endpoint supporting active + rotated keys, and full JWS + claim + `jti` replay verification in `mcp-gateway` `SSESyncWorker`, gated by `REQUIRE_SIGNED_SET`.

### 2.2 `revocation-broker`: Key Management, Rotation, JWKS, and SET Signing
Create `architecture_03/revocation-broker/app/set_signer.py` and update `revocation-broker/requirements.txt` (add `PyJWT[crypto]>=2.10.0,<3.0.0`).

1. **Keyring & Key Rotation (`SETKeyRing`):**
   - Manages an `active` ES256 (EC P-256) signing keypair (`kid`, private key, public JWK) plus a list of `retained` (previous/rotated) public JWKs so in-flight or replayed SETs signed with a recently rotated key continue to verify.
   - Startup loading:
     - Load from `SET_SIGNING_PRIVATE_KEY_PEM` / `SET_SIGNING_KID` if configured, or auto-generate an ephemeral EC P-256 keypair with `kid = f"broker-es256-{uuid4().hex[:8]}"`.
     - Optional `SET_PREVIOUS_JWKS_JSON` to seed retained public keys.
   - Runtime rotation method `rotate_key(new_kid: str | None = None) -> str`:
     - Moves current active public JWK to `retained` (bounded, e.g. last 5 keys), generates a new active EC P-256 keypair with a fresh `kid`, and returns the new `kid`.
   - Admin endpoint `POST /api/v1/keys/rotate` (protected by `require_broker_admin`) triggers `rotate_key()` and returns `{"active_kid": ..., "retained_kids": [...]}` so key rotation can be exercised cleanly in tests.

2. **JWKS Discovery Endpoint (`GET /.well-known/jwks.json`):**
   - Public (unauthenticated, standard OIDC/SSF discovery) endpoint returning RFC 7517 JWKS:
     ```json
     {
       "keys": [
         {
           "kty": "EC",
           "crv": "P-256",
           "x": "...",
           "y": "...",
           "kid": "broker-es256-...",
           "use": "sig",
           "alg": "ES256"
         }
       ]
     }
     ```
   - Includes the active key followed by all retained (rotated) public keys.

3. **RFC 8417 SET Construction (`sign_revocation_set(event: CAEPStreamEvent) -> str`):**
   - Configuration (`Settings` in `revocation-broker/app/config.py`):
     - `require_signed_set: bool` (`REQUIRE_SIGNED_SET`, default `false`).
     - `set_issuer: str` (`SET_ISSUER`, default `"http://revocation-broker:8001"`).
     - `set_audience: str` (`SET_AUDIENCE`, default `"mcp-gateway"`).
     - `set_ttl_sec: int` (`SET_TTL_SEC`, default `300`).
   - Protected Header:
     ```json
     {
       "typ": "secevent+jwt",
       "alg": "ES256",
       "kid": "<active_kid>"
     }
     ```
   - Payload Claims (RFC 8417 + OpenID CAEP 1.0 aligned):
     ```json
     {
       "iss": "http://revocation-broker:8001",
       "aud": "mcp-gateway",
       "iat": 1734000000,
       "exp": 1734000300,
       "jti": "<str(event.event_id)>",
       "toe": 1734000000,
       "events": {
         "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
           "initiating_entity": "policy",
           "reason_admin": { "en": "<event.reason>" },
           "event_timestamp": 1734000000,
           "seq": 1,
           "event_type": "BRANCH_PRUNED",
           "root_delegation_id": "<uuid>",
           "revoked_delegation_ids": ["<uuid>", ...],
           "revoked_jtis": ["<jti>", ...],
           "t0_committed_ns": 0,
           "t1_generated_ns": 0
         }
       },
       "sub_id": {
         "format": "opaque",
         "id": "<str(event.root_delegation_id)>"
       }
     }
     ```
   - **Signed Heartbeats (`sign_heartbeat_set(head_seq: int, server_time_ns: int) -> str`):**
     - When `REQUIRE_SIGNED_SET=true`, `revocation-broker` also signs heartbeats as `typ="secevent+jwt"` SETs (`alg="ES256"`, `kid=<active_kid>`, `iss`, `aud`, `iat`, `exp`, `jti=str(uuid4())`) with event URI `"https://schemas.openid.net/secevent/ssf/event-type/verification"` carrying `{"head_seq": head_seq, "server_time_ns": server_time_ns}` so injected unsigned heartbeats cannot defeat the gateway's `503 FAIL_CLOSED_503` staleness guard or spoof `head_seq` to trigger snapshot DoS.
   - **SSE Wire Format (`sse.py`):**
     - When `REQUIRE_SIGNED_SET=false`:
       - Revocations: `event: caep_revocation\ndata: <CAEPStreamEvent JSON>\n\n`
       - Heartbeats: `event: heartbeat\ndata: {"type": "HEARTBEAT", "head_seq": ..., "server_time_ns": ...}\n\n`
     - When `REQUIRE_SIGNED_SET=true`:
       - Revocations: `event: caep_set\ndata: <compact JWS string>\n\n`
       - Heartbeats: `event: heartbeat_set\ndata: <compact JWS string>\n\n`

---

### 2.3 `mcp-gateway`: SET Verification, Replay Cache, and Key Rotation in `SSESyncWorker`
Create `architecture_03/gateway/app/set_verifier.py` and integrate into `gateway/app/config.py`, `gateway/app/sse_sync.py`, and `gateway/app/main.py`.

1. **Configuration (`GatewaySettings`):**
   - `require_signed_set: bool` (`REQUIRE_SIGNED_SET`, default `false`).
   - `broker_jwks_url: str` (`BROKER_JWKS_URL`, default `f"{broker_base}/ .well-known/jwks.json"` -> `"http://revocation-broker:8001/.well-known/jwks.json"`).
   - `set_allowed_issuers: tuple[str, ...]` (`SET_ALLOWED_ISSUERS`, default `"http://revocation-broker:8001,http://127.0.0.1:8001,http://localhost:8001"`).
   - `set_expected_audience: str` (`SET_EXPECTED_AUDIENCE`, default `"mcp-gateway"`).
   - `set_max_age_sec: int` (`SET_MAX_AGE_SEC`, default `300`).
   - `set_clock_skew_sec: int` (`SET_CLOCK_SKEW_SEC`, default `10`).

2. **SET Verification (`SETVerifier`):**
   - Uses a dedicated `JWKSClient(cfg.broker_jwks_url, http_client, cache_ttl_sec=cfg.jwks_cache_ttl_sec, min_refresh_interval_sec=1.0)`:
     - On an unknown `kid` (e.g., after `revocation-broker` rotates its key), `JWKSClient.get_signing_key(kid)` automatically refreshes `/.well-known/jwks.json` once `min_refresh_interval_sec` has elapsed, enabling zero-downtime key rotation.
   - `verify_set(raw_jwt: str) -> VerifiedSETEvent`:
     1. Parse header (`jwt.get_unverified_header`):
        - Enforce `typ == "secevent+jwt"`.
        - Enforce `alg in {"ES256", "ES384", "ES512", "RS256"}` (reject `"none"` and `"HS*"`).
        - Require `isinstance(kid, str) and len(kid) > 0`.
     2. Fetch signing key from broker `JWKSClient` by `kid`.
     3. Decode & verify JWS signature, `iss in set_allowed_issuers`, `aud == set_expected_audience`, `exp` (if present, not expired), and required claims `["iss", "aud", "iat", "jti", "events"]`.
     4. Strict claim type & freshness checks:
        - Enforce `isinstance(jti, str) and len(jti) > 0`.
        - Enforce `isinstance(iat, (int, float)) and not isinstance(iat, bool)` and `now - set_max_age_sec <= iat <= now + set_clock_skew_sec`.
     5. Validate `jti` uniqueness in bounded `SETReplayCache` (TTL = `set_max_age_sec + set_clock_skew_sec`): duplicate `jti` raises `SETValidationError("set_jti_replay")` and is **rejected before mutating `RevocationFilterCache`**.
     6. Extract either:
        - Revocation event from `payload["events"]["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]` (`seq`, `revoked_jtis`, `revoked_delegation_ids`), OR
        - Signed heartbeat event from `payload["events"]["https://schemas.openid.net/secevent/ssf/event-type/verification"]` (`head_seq`, `server_time_ns`).

3. **`SSESyncWorker` Enforcement (`gateway/app/sse_sync.py`):**
   - When `REQUIRE_SIGNED_SET=true`:
     - Unsigned JSON `CAEPStreamEvent`, `GatewayDeltaSync`, and unsigned `HEARTBEAT` frames on the SSE stream MUST be **rejected** (logged at warning level; `RevocationFilterCache` NOT mutated; `head_seq` and `last_sync_ns` NOT updated; no `fetch_snapshot()` triggered).
     - SSE `:` comment keepalive lines MUST NOT update `last_sync_ns` when `REQUIRE_SIGNED_SET=true` (preventing injected comments from defeating `503 FAIL_CLOSED_503`).
     - Only compact JWS SETs (`eyJ...`) that pass `SETVerifier.verify_set()` may mutate `RevocationFilterCache.apply_caep_delta(...)` (for revocation SETs) or update `last_sync_ns` / trigger gap resync (for signed heartbeat SETs).
   - When `REQUIRE_SIGNED_SET=false`:
     - Accepts unsigned JSON `CAEPStreamEvent`, `GatewayDeltaSync`, and `HEARTBEAT` frames (legacy baseline) and also verifies signed SETs if received.

---

## 3. Security & Validation Test Matrix

### 3.1 Part A: 10 DPoP Security Tests (`test_e1_dpop.py`)
All tests run against `mcp-gateway` with `REQUIRE_DPOP=true` (except T10/downgrade checks):

| # | Test Name | Attack / Condition | Expected HTTP | Expected Decision | Expected `error` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| D1 | `test_dpop_valid_proof_allows` | Valid `Authorization: DPoP <jwt>` (`cnf.jkt` matches) + valid `DPoP` proof (`typ=dpop+jwt`, `ES256`, `htm=POST`, `htu`, `iat`, `jti`, `ath`) | `200` | `ALLOW` | `None` |
| D2 | `test_dpop_missing_proof_header` | `Authorization: DPoP <jwt>` without `DPoP` header | `401` | `DENY_DPOP` | `missing_dpop_proof` |
| D3 | `test_dpop_bearer_downgrade_with_cnf` | DPoP-bound token (`cnf.jkt` present) sent as `Authorization: Bearer <jwt>` | `401` | `DENY_DPOP` | `dpop_downgrade_detected` |
| D4 | `test_dpop_unconstrained_bearer_rejected` | Unconstrained token (no `cnf.jkt`) sent as `Bearer` when `REQUIRE_DPOP=true` | `401` | `DENY_DPOP` | `unconstrained_bearer_rejected` |
| D5 | `test_dpop_wrong_jwk_thumbprint` | Valid `DPoP` proof signed by Attacker's EC key (`jkt_attacker != token.cnf.jkt`) | `401` | `DENY_DPOP` | `dpop_jkt_mismatch` |
| D6 | `test_dpop_alg_none_and_hs256_rejected` | `DPoP` proof with `alg="none"` or `alg="HS256"` or `typ="JWT"` | `401` | `DENY_DPOP` | `disallowed_dpop_alg` / `invalid_dpop_typ` |
| D7 | `test_dpop_private_key_in_jwk_rejected` | `DPoP` proof header `jwk` contains private field `"d"` | `401` | `DENY_DPOP` | `invalid_dpop_jwk` |
| D8 | `test_dpop_htm_and_htu_mismatch` | `DPoP` proof with `htm="GET"` or wrong `htu` path (`/other/endpoint`) | `401` | `DENY_DPOP` | `dpop_htm_mismatch` / `dpop_htu_mismatch` |
| D9 | `test_dpop_stale_iat_and_ath_mismatch` | `DPoP` proof with `iat = now - 300` (expired) or `ath` for a different token | `401` | `DENY_DPOP` | `dpop_iat_out_of_window` / `dpop_ath_mismatch` |
| D10 | `test_dpop_proof_replay_rejected` | Exact same `Authorization: DPoP <jwt>` + `DPoP: <proof>` sent twice (same `jti`, `jkt`) | `200` then `401` | `ALLOW` then `DENY_DPOP` | `dpop_proof_replay` |

---

### 3.2 Part B: 10 Signed SET Security Tests (`test_e1_signed_set.py`)
All tests run against `revocation-broker` + `mcp-gateway` `SSESyncWorker` with `REQUIRE_SIGNED_SET=true`:

| # | Test Name | Attack / Condition | Expected Outcome |
| :--- | :--- | :--- | :--- |
| S1 | `test_set_valid_signed_event_applied` | Valid ES256-signed SET (`typ=secevent+jwt`, `iss`, `aud`, `iat`, `jti`, `kid`) | Verified; `RevocationFilterCache` adds `revoked_jtis` and advances `head_seq` |
| S2 | `test_set_unsigned_frames_rejected` | Unsigned `CAEPStreamEvent` JSON, unsigned `HEARTBEAT` JSON, or `:` keepalive comment injected on SSE stream when `REQUIRE_SIGNED_SET=true` | All rejected/ignored; `RevocationFilterCache`, `head_seq`, and `last_sync_ns` unchanged (and no snapshot DoS) |
| S3 | `test_set_alg_none_and_hs256_rejected` | Forged SET with `alg="none"` or `alg="HS256"` | Rejected (`disallowed_set_alg`); cache unchanged |
| S4 | `test_set_invalid_typ_rejected` | JWS with `typ="JWT"` instead of `"secevent+jwt"` | Rejected (`invalid_set_typ`); cache unchanged |
| S5 | `test_set_tampered_payload_signature_rejected` | Valid JWS with 1 character modified in `revoked_jtis` payload | Rejected (`invalid_set_signature`); cache unchanged |
| S6 | `test_set_wrong_issuer_rejected` | Validly signed SET with `iss="https://evil-broker.example"` | Rejected (`invalid_set_issuer`); cache unchanged |
| S7 | `test_set_wrong_audience_rejected` | Validly signed SET with `aud="wrong-service"` | Rejected (`invalid_set_audience`); cache unchanged |
| S8 | `test_set_stale_iat_or_expired_rejected` | SET with `iat = now - 600` or `exp = now - 10` | Rejected (`set_iat_out_of_window` / `set_expired`); cache unchanged |
| S9 | `test_set_jti_replay_rejected` | Same signed SET (`jti`) delivered twice | First applied; second rejected (`set_jti_replay`) |
| S10 | `test_set_key_rotation_and_unknown_kid` | Broker rotates key (`POST /api/v1/keys/rotate`); gateway refreshes `/.well-known/jwks.json` and accepts new `kid`, accepts retained old `kid`, and rejects unknown `kid` | New & retained `kid` accepted; unknown `kid` rejected (`unknown_signing_kid`) |

---

### 3.3 Part C: Combined DPoP + Signed SET + Branch Revocation Tests (`test_e1_combined.py`)
1. **End-to-End Compromised Branch Revocation with DPoP + Signed SET:**
   - Build 5-node tree (`alice -> agent-a -> agent-b -> agent-c`, sibling `agent-d`) with per-agent DPoP keys.
   - Verify `agent-c` and `agent-d` both succeed (`200 ALLOW`) with valid `Authorization: DPoP` + `DPoP` proofs.
   - Revoke `agent-b` branch (`POST /api/v1/revocations/branch`); broker emits JWS-signed SET; gateway `SSESyncWorker` verifies SET and updates `RevocationFilterCache`.
   - `agent-c` (even with a fresh, cryptographically valid DPoP proof) -> `401 DENY_REVOKED` (`delegation_branch_revoked`).
   - `agent-d` (healthy sibling with valid DPoP proof) -> `200 ALLOW`.
2. **Stolen-Token Transplantation Blocked Pre-Revocation:**
   - Attacker steals `agent-c`'s active `raw_token` before revocation and attempts `Authorization: Bearer <token>` -> `401 DENY_DPOP` (`dpop_downgrade_detected`), and with attacker's own EC key -> `401 DENY_DPOP` (`dpop_jkt_mismatch`).

---

### 3.4 Part D: 4-Mode Benchmark Design
Benchmark runner (`research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/run_e1_benchmark.py`) executes **N = 30** (configurable) iterations per mode across the 4 combinations:

| Mode ID | `REQUIRE_DPOP` | `REQUIRE_SIGNED_SET` | Description |
| :--- | :---: | :---: | :--- |
| `M1_baseline` | `false` | `false` | Unconstrained Bearer + Unsigned SSE JSON (Stage 7 baseline) |
| `M2_dpop_only` | `true` | `false` | RFC 9449 DPoP Enforcement + Unsigned SSE JSON |
| `M3_signed_set_only` | `false` | `true` | Unconstrained Bearer + JWS-Signed RFC 8417 SETs |
| `M4_dpop_plus_set` | `true` | `true` | Full E1 Hardened (DPoP + JWS-Signed SETs) |

**Measured Metrics (per mode, reporting mean, median/p50, p95, p99, IQR):**
1. **Gateway Per-Call Enforcement Overhead (`gateway_overhead_ns` -> ms):** Measures ES256 DPoP proof verification + thumbprint + `ath` + replay-cache overhead on `POST /mcp/tools/call`.
2. **Client End-to-End Tool Call RTT (`client_rtt_ns` -> ms):** Includes client-side ES256 DPoP proof generation + gateway verification + upstream call.
3. **Revocation Propagation Latency (`t3_updated_ns - t0_committed_ns` -> ms):** Measures broker ES256 SET signing + SSE delivery + gateway `JWKSClient`/`SETVerifier` verification overhead.
4. **Statistical Comparison:** Pairwise Mann-Whitney U / Wilcoxon signed-rank test comparing `M1_baseline` vs `M2`, `M3`, and `M4` to quantify exact cryptographic overhead.
