# Stage 10.1 Remaining Limitations (`11_remaining_limitations.md`)

**Branch:** `stage-10-1-remediation`  
**Status:** Verified against `09_independent_review.md` and `01_security_fixes.md`–`06_e4_multi_token_comparison.md`.

---

## 1. Cryptographic & Identity-Provider Boundaries
1. **Gateway-Integrated DPoP vs. Live Keycloak Issuance (B1 & B3):** Live testing against `quay.io/keycloak/keycloak:26.2` (`realm-arch03`) confirmed that even with `dpop.bound.access.tokens="true"` and valid `DPoP` headers, Keycloak's `password`, `client_credentials`, and `token-exchange` grants returned `typ: "Bearer"` without `cnf.jkt`. Consequently, **B1** (`dpop_only`, `dpop_and_signed_set`) and **B3** used an in-network RS256 JWKS issuer (`http://b1-sim:18080/jwks.json` / synthetic JWKS) to exercise full gateway-side RFC 9449 DPoP verification.
2. **Process-Local `SETReplayCache`:** While **B3** moved `DPoPReplayCache` to shared Redis (`SET NX EX` with fail-closed `503`), `SETReplayCache` remains process-local per gateway replica (`SET`s are signed by the broker and delivered over SSE).
3. **Static Shared Secrets on Internal HTTP:** `X-Broker-Admin-Key`, `X-Broker-Subscriber-Key`, and `X-Gateway-Secret` operate over plaintext HTTP inside `arch03_isolated_net`. Multi-host/production deployment requires TLS/mTLS (e.g., SPIFFE/SPIRE).
4. **Experimental CAEP/SSF Adapter:** `revocation-broker` emits RFC 8417 JWS-signed SETs over an authenticated SSE stream (`/api/v1/events/stream`, `/snapshot`), not full RFC 8935/8936 external push/poll federation.
5. **Mediation Boundary Invariant:** Stateless JWTs remain valid until `exp` on any unmediated external MCP/resource server that does not route through `mcp-gateway`.

---

## 2. Infrastructure, Network & Scale Boundaries
1. **Single-Host Docker Compose Topology (B1–B4):** All containers—including **B2** `tc netem` and **B3** Nginx + 2 gateways + Redis—ran on a single Windows 11 / WSL2 Docker Desktop host. Multi-AZ/WAN clock skew, physical NIC contention, and cross-datacenter Postgres replication are not empirically tested.
2. **B2 `docker pause`/`unpause` Socket Behavior:** Unpausing `arch03-revocation-broker` resumed the existing `ESTAB` SSE TCP socket without a TCP reset; actual SSE reconnect + `Last-Event-ID` frame replay is demonstrated in **B3** Scenario 3 (`2` frames replayed) and unit tests (`test_security_a1_a2.py`).
3. **Multi-Token Cardinality Ceiling (`K <= 500` in B4):** B4 evaluated `K in {1, 50, 500}` active tokens; behavior at `10,000+` concurrent tokens or `max_entries = 100,000` cache eviction is not live-benchmarked.

---

## 3. Testing & Workspace Hygiene Notes
1. **Cross-Service `app` Namespace Collision in `pytest`:** `revocation-broker`, `gateway`, `mock-resource`, and `agent-simulator` each use top-level package `app`, requiring per-service `pytest` invocations (with `test_gateway.py` ordered before `test_e1_*`). All `82` tests pass cleanly under that invocation.
2. **Mocked Offline SQL Tests:** `test_postgres_sql.py` validates SQL statements and `FOR UPDATE` ordering against `_FakePool`; live PostgreSQL 16 execution is covered by Compose runs.
3. **Untracked Scratch Files:** Intermediate `b4_cell_*.json` files remain untracked in `architecture_03/experiments/results/` alongside the archived `research-project/10_1_remediation/07_raw_results/` deliverables.
