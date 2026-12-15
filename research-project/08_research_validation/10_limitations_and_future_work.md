# Stage 8 Limitations & Future Work

**Scope:** Architecture 03 (`OQ-03.3`, Stage 7.1 commit `e7814ef`, validated on `stage-8-research-validation`).  
**Purpose:** Explicitly separate **Demonstrated Findings** (backed by verified Stage 7.1 artifacts) from **Unvalidated Claims / Hypotheses** (not yet tested or outside current prototype scope).

---

## 1. Demonstrated Findings vs. Unvalidated Claims / Hypotheses

| Topic | Demonstrated Finding (Verified in Stage 7.1) | Unvalidated Claim / Hypothesis (Do NOT Overclaim) |
| :--- | :--- | :--- |
| **Mint-vs-Revoke Race Elimination** | `0 / 6,400` post-sync unauthorized accepts, `0` inconsistent records, and `509 / 8,212` (`6.2%`) active in-window denials across 12 cells (`c ∈ {1,5,10,25}`) on a single PostgreSQL + broker instance (`exp_race_expanded.json`). | That true failure probability is literally `0` (95% Clopper-Pearson upper bound is `0.0468%`, optimistic due to shared-host correlation), or that a single `FOR UPDATE` root lock scales without contention on deep/wide multi-tenant trees across distributed Postgres shards. |
| **Fail-Closed `503` Staleness** | `4/4` deterministic scenarios passed (`exp_fail_closed_503.json`), including `503` with `0` upstream `mock-mcp-server` hits when `revocation-broker` was paused `> 5000 ms` and `401`/`200` recovery on unpause. | That `MAX_STALENESS_MS = 5000 ms` is optimal across workloads, or that `0` stale-window leaks occur *during* the `0–5000 ms` grace period before `503` triggers (tokens remain accepted until `last_sync_ns` ages past `5000 ms`). |
| **RFC 7662 vs. SSE Speedup** | `1.48x–2.93x` throughput speedup, `1.41x–5.51x` p50 RTT speedup, `0.85x–2.86x` p99 RTT speedup, and `9.09x–821.30x` gateway-local p99 speedup across `32,000` reqs/mode (`exp_rfc7662_rebenchmark_comparison.json`, `0.0` errors). | That the Stage 7 `352x` headline represents end-to-end user speedup (retired), or that this speedup ratio holds once per-request RFC 9449 DPoP signature verification and JWS-signed SET verification are enabled. |
| **Network Resilience** | `0.0%` HTTP errors across `180` `AsyncFaultProxy` requests (`50/100/250/500 ms` delay, `1%/5%` drop), `5.152 ms` SSE reconnect, `http_409` OOO rejection, and broker+gateway restart recovery (`exp_network_resilience.json`). | That `AsyncFaultProxy` (user-space TCP delay/drop, `N=30`/condition) generalizes to kernel-level WAN packet jitter, asymmetric routing, TCP retransmissions, or `tc netem` bufferbloat. |
| **Token Binding & Event Auth** | `jwks_client.py` extracts `cnf.jkt` and `events.py` defines `DENY_DPOP`; `CAEPStreamEvent` carries `seq` and `t0..t4` timestamps. | That stolen Bearer JWTs are protected prior to revocation (DPoP is **unimplemented** at runtime, `SEC-02`) or that SSE frames are tamper-proof (events are **unsigned JSON** over plaintext HTTP, `SEC-03`). |
| **Mediation & Multi-Gateway** | `7/7` `X-Gateway-Secret` bypass checks and `9/9` `X-Broker-Admin-Key` checks passed (`exp_gateway_bypass.json`, `exp_broker_auth.json`) on a single-gateway Compose stack. | That static shared secrets resist insider/peer-container compromise in multi-host clouds, that multiple `mcp-gateway` replicas maintain bounded cross-replica skew, or that unmediated external MCP servers are protected. |

---

## 2. Methodological & Infrastructure Limitations

1. **Single-Host WSL2 Docker Bridge:** All containers run on one Windows 11 host (`~1.15 GiB` active RAM). Latencies reflect local loopback/IPC scheduling rather than cross-AZ or WAN RTTs.
2. **Data Persistence Truncation:** `exp_race_expanded.json` persists only 50 `trial_samples` per cell (`600 / 6,400`, `9.38%`), and `exp_rfc7662_rebenchmark` omits the `32,000` individual per-request latencies per mode (persisting 60 `raw_repetitions` summaries instead).
3. **Missing Runtime Hardware & Image Telemetry:** CPU model, host RAM pressure during runs, and Docker image SHA-256 digests were not logged in the Stage 7.1 JSONs ([`09_reproducibility_checklist.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/08_research_validation/09_reproducibility_checklist.md)).
4. **Permissive Lab Defaults:** `KEYCLOAK_AUDIENCE` defaults to `mcp-gateway,agent-a..d`, `mcp-gateway` falls back to `X-Delegation-Id` if `claims.delegation_id` is absent, `ENFORCEMENT_MODE=none` is allowed, and `arch03.compose.yaml` retains dev fallback secrets.

---

## 3. Prioritized Future Work

| Priority | Work Item | Gap Addressed | Expected Outcome |
| :---: | :--- | :--- | :--- |
| **P0** | **Implement Runtime RFC 9449 DPoP** | `G1` / `SEC-02` | Enable `"dpop.bound.access.tokens": "true"` in Keycloak 26.2; verify `DPoP` JWS (`htm`, `htu`, `iat`, `jti` replay cache, `ath`, `cnf.jkt`) in `mcp-gateway` and measure per-request latency impact. |
| **P0** | **Sign SETs (RFC 8417) & Authenticate SSE** | `G2` / `SEC-03` | Emit JWS-signed `typ: "secevent+jwt"` payloads and require mTLS/JWT auth on `/api/v1/events/stream` and `/snapshot`. |
| **P1** | **Multi-Host / `tc netem` & Multi-Gateway Eval** | Single-host & `#10` skew | Run `tc netem` WAN emulation on Linux and benchmark `N >= 2` `mcp-gateway` replicas to measure cross-gateway `head_seq` skew and `MAX_STALENESS_MS` sensitivity. |
| **P1** | **mTLS / SPIFFE Workload Identity** | `G3` / `SEC-01` | Replace static `X-Gateway-Secret` and `BROKER_ADMIN_KEY` with SPIFFE/SPIRE mTLS + scoped RBAC and `NetworkPolicy`. |
| **P2** | **Strict Claim Defaults & `503` on IdP Outage** | `G4`, `G5` | Tighten `KEYCLOAK_AUDIENCE` to `mcp-gateway`, remove `X-Delegation-Id` fallback, map JWKS/introspect outages to `503`, and validate `idempotency_key` parameter equivalence. |
