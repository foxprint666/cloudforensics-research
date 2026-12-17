# Publication Table Inventory (`07_table_inventory.md`)

**Baseline Commit:** `46496ed`  
**Verified Statistics Source:** [`verified_statistics.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/scripts/verified_statistics.json) & [`08_statistical_review.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_2_manuscript/08_statistical_review.md)

---

## Table 1: Related-Work Comparison Matrix

| System / Specification / Work | Category | Multi-Hop Delegation | Subtree Pruning | Sender-Constrained (DPoP) | Push Revocation & Convergence | Mint-vs-Revoke Serialization | Honest Scope / Remaining Gap vs. Arch 03 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **OAuth 2.0 + RFC 7009 / 7662** [1], [2], [6] | IETF Standards | Partial (`RFC 8693` `act`) | No | Optional (`RFC 9449`) | No (polling / TTL) | No | Stateless JWTs survive `RFC 7009` until `exp`; `RFC 7662` TTL caches collapse under token churn (`B4`). |
| **OpenID SSF 1.0 / CAEP 1.0** [13], [14] | OpenID Final Specs | No | No | Orthogonal | Event format (`RFC 8417`) | No | Defines stream/event semantics, not PostgreSQL lineage indexing or gateway fail-closed `503` leases. |
| **MCP Authorization Spec** [15] | Protocol Spec | No | No | Optional | No | No | Focuses on discovery, PKCE, and audience binding; omits multi-hop delegation revocation. |
| **`draft-nandakumar-...-01`** [16] | Active IETF I-D | Yes (SETs) | Conceptual | Orthogonal | Conceptual | No | No reference implementation, concurrency control, or empirical latency/memory evaluation. |
| **`draft-watts-...-closure-04`** [17] | Active IETF I-D | Yes | Closure model | Orthogonal | Admission fencing | No | Formalizes end-to-end closure (`UNKNOWN`/`PARTIAL`/`CLOSED`); Arch 03 enforces gateway admission fencing only. |
| **Keycloak 26.2** [33] | Open-Source IdP | `RFC 8693` | No | Partial | No (stateless JWTs) | No | `realm-arch03` returned `Bearer` without `cnf.jkt` in `B1`; downstream JWTs survive until `exp`. |
| **Entra Workload CAE** [31] | Commercial IdP | Limited | No | Managed | Push (proprietary) | N/A | Excludes unmanaged/third-party MCP servers; single-ecosystem. |
| **AWS IAM/STS & GCP WIF** [23] | Commercial Cloud IAM | `SourceIdentity` / WIF | No | Cloud SigV4 / OIDC | No | No | Issued STS tokens cannot be individually pruned per sub-branch prior to `exp`. |
| **OPA + Envoy `ext_authz`** [34] | CNCF Policy / Proxy | Custom Rego | No | Custom | Bundle polling | No | General-purpose L7 policy engine; lacks built-in `FOR UPDATE` lineage broker, signed SETs, and Redis DPoP cache. |
| **SPIFFE / SPIRE** [30] | Workload Identity | Node/pod SVID | No | mTLS SVID | SVID rotation | No | Establishes workload identity, not human-to-agent OAuth delegation DAG pruning. |
| **Macaroons / Eclipse Biscuit** [19], [32] | Capability Tokens | Caveat chaining | Revocation IDs | No | External check | No | Non-OAuth token formats; not natively accepted by standard OAuth 2.1 / MCP / Keycloak stacks. |
| **South et al. / Agentic JWT** [25], [26] | AI Agent Preprints | Yes | No | `A-JWT` PoP | No | No | Focuses on conceptual delegation or mint-time integrity (`agent_checksum`), not post-mint DAG pruning. |
| **Zhu & Wang / Liu et al.** [28], [29] | Agent Revocation | Yes | Root quiescence / `C0–C5` | Orthogonal | Formal / Gateway | No | Formalizes async quiescence [28] and `C0–C5` outcome contracts [29]; Arch 03 adds `FOR UPDATE` locking, Redis DPoP, `tc netem`, and `K=500` cache benchmarks. |
| **Architecture 03 (This Work)** | Mediated Gateway + Broker | Yes (`RFC 8693`) | **Yes (PostgreSQL CTE)** | **Yes (synthetic JWKS in B1/B3)** | **Yes (ES256 SET over SSE)** | **Yes (`FOR UPDATE`)** | Scoped to mediated MCP gateways on single-host Docker; admission-time only; experimental `RFC 8417` SET/SSE adapter. |

---

## Table 2: Architecture 03 System Components & Resource Limits

| Component | Container / Service Name | Base Image / Runtime | CPU / RAM Limit | Internal / Exposed Port(s) | Primary Responsibilities |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Identity Provider** | `arch03-keycloak` | `quay.io/keycloak/keycloak:26.2` | `1.50` / `1280M` (`-Xms512m -Xmx896m`) | `127.0.0.1:8080`, `9000` | Issues RS256 OAuth 2.0 / `RFC 8693` tokens (`realm-arch03`) and serves `RFC 7662` introspection (`B1` baseline/SET, `B4`). |
| **Revocation Broker** | `arch03-revocation-broker` | `python:3.12-slim` (FastAPI/Uvicorn) | `0.50` / `384M` | `127.0.0.1:8001` | Indexes delegation trees, runs `FOR UPDATE` atomic subtree revocations, signs ES256 `application/secevent+jwt` SETs, and streams SSE + `/snapshot`. |
| **Lineage Datastore** | `arch03-postgres` | `postgres:16-alpine` | `0.50` / `384M` | `5432` (internal) | Stores `delegations` (root, parent, status, `expires_at`) and monotonic `revocation_events` (`seq`, `idempotency_key`). |
| **MCP Gateway (Replica 1)** | `arch03-mcp-gateway` | `python:3.12-slim` (FastAPI/Uvicorn) | `0.50` / `384M` | `127.0.0.1:8002` | Enforces JWT/DPoP (`cnf.jkt`, `ath`), checks local `RevocationFilterCache`, verifies ES256 SETs, fails closed (`503`) on staleness/Redis outage. |
| **MCP Gateway (Replica 2, B3)** | `arch03-mcp-gateway-2` | `python:3.12-slim` (FastAPI/Uvicorn) | `0.50` / `384M` | `127.0.0.1:8004` | Second gateway replica in `B3` sharing `RedisDPoPReplayCache` and consuming independent SSE stream from `revocation-broker`. |
| **Shared DPoP Cache (B3)** | `arch03-redis` | `redis:7.0-alpine` | `0.25` / `128M` | `6379` (internal) | Atomic cross-replica DPoP `jti` replay protection via `SET dpop:jti:<sha256(jti:jkt)> 1 EX <ttl> NX`. |
| **L7 Load Balancer (B3)** | `arch03-lb` | `nginx:1.27-alpine` | `0.25` / `96M` | `127.0.0.1:8088` | Round-robins requests across `mcp-gateway:8002` and `mcp-gateway-2:8004`; excludes `http_503` from `proxy_next_upstream`. |
| **Mock MCP Resource** | `arch03-mock-mcp-server` | `python:3.12-slim` (FastAPI/Uvicorn) | `0.50` / `256M` | `8003` (`127.0.0.1:8003` in `B3`) | Simulates upstream MCP tool server; enforces `X-Gateway-Secret` (`403 Forbidden` on direct bypass) and records audit counts. |
| **Agent Simulator** | `arch03-agent-simulator` | `python:3.12-slim` (`httpx`, `PyJWT`) | `0.50` / `256M` | — | Executes multi-agent workloads (`B1`–`B4`), serves synthetic JWKS (`:18080`) for `B1`/`B3` DPoP modes, and collects nanosecond telemetry. |

---

## Table 3: Threat Model, Defenses, and Explicit Security Boundaries

| Threat Vector | Attack Mechanism | Architectural Defense | Code / Verification Basis | Residual Risk / Boundary |
| :--- | :--- | :--- | :--- | :--- |
| **T1: Compromised Delegated Agent** | Attacker steals or misuses a valid delegated JWT (`Agent B` / `Agent C`). | `POST /api/v1/revocations/branch` revokes target + CTE descendants; gateway blocks `jti`, `delegation_id`, or `ancestors` (`401 delegation_branch_revoked`) while preserving siblings. | `repository.py`, `B2` (`810/810`), `B3` S8, `B4` (`0/9` SSE stale trials). | Admission-time only; in-flight upstream tool calls are not cancelled. Holds below `100k` cache entries (`L14`). |
| **T2: Token Transplantation & Replay** | Stolen bearer JWT replayed from another client or replayed DPoP proof across replicas. | `verify_dpop_proof_async` checks `cnf.jkt`, `htm`/`htu`/`iat`/`ath`, rejects `Bearer` downgrade (`401 dpop_downgrade_detected`), and enforces Redis `SET EX NX` (`401 dpop_proof_replay`). | `dpop.py`, `B1` (`N=4,000`), `B3` S2 (GW1 `200`, GW2 `401`). | `B1`/`B3` used synthetic JWKS `cnf.jkt` tokens (`L1`); volatile single-node Redis has `70 s` restart replay window & `128M` OOM DoS risk (`L16`). |
| **T3: Concurrent Mint-vs-Revoke Race (`A3`)** | Compromised parent mints a child delegation concurrently with branch revocation. | Root-row + parent-row `SELECT ... FOR UPDATE` serialization; `create_delegation` rejects `REVOKED`/`EXPIRED` parents (`409 Conflict`). | `repository.py`, `test_postgres_sql.py`, `Exp A` (`0/6,400` post-sync). | Unmediated IdP minting and `X-Delegation-Id`/body fallback when JWT lacks `delegation_id` (`L13`). |
| **T4: Control-Plane Event Injection / Tampering (`A1`)** | Unauthorized subscriber or forged revocation/snapshot injection. | `X-Broker-Subscriber-Key` (`hmac.compare_digest`), ES256 JWS-signed SETs (`typ="secevent+jwt"`), `kid`/`iss`/`aud`/`iat`/`exp` checks, and `SETReplayCache` (`jti`). | `set_signer.py`, `set_verifier.py`, `B1`, `B3`, `test_e1_signed_set.py`. | Internal HTTP plaintext on `arch03_isolated_net`; requires mTLS in production (`L5`). |
| **T5: SSE Partition / Broker or Redis Outage** | Network partition, silent broker hang, or Redis unavailability causing stale/unverified accepts. | `is_stale(5000 ms)` fails closed (`503 GATEWAY_STATE_STALE`); Redis outage fails closed (`503 DPOP_REPLAY_STORE_UNAVAILABLE`); `nginx` propagates `503`. | `main.py`, `B3` S5 (`4/4` `503`), S6 (`10/10` `503`), S7 (`5/5` `503`). | `[0, 5000 ms]` grace window (`L8`); `time.time_ns()` wall-clock sensitivity; `nginx` passive checks route 50% to partitioned GW2 (`L16`). |
| **T6: Out-of-Order / Gap Replay Manipulation (`A2`)** | Replayed or out-of-order SSE frames rolling back `Last-Event-ID`. | Monotonic `_advance_last_event_id(seq)` (`max(current, seq)`); `seq > head_seq + 1` triggers `/snapshot` resync; `apply_snapshot` ignores `seq < head_seq`. | `sse_sync.py`, `revocation_cache.py`, `B3` S3 (`Last-Event-ID` replayed `2` frames). | `SERIAL` multi-tree commit-order visibility anomaly (`L15`); `SETReplayCache` & `RevocationFilterCache` (`100k`) are local (`L14`). |
| **T7: Direct Resource Bypass** | Agent bypasses `mcp-gateway` and calls upstream MCP server directly. | `mock-resource` enforces `X-Gateway-Secret` (`403 Forbidden` without secret). | `mock-resource/app/main.py`, `exp_gateway_bypass.json`. | Unmediated external SaaS/MCP servers remain outside the trust boundary (`L3`); static secret over HTTP (`L5`). |

---

## Table 4: Experimental Configurations & Environment Matrix

| Experiment | Deployment Topology | Token Issuer | Enforcement & Security Flags | Fault / Load Mechanism | Timing & Measurement Basis |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **E4 / B4** (`b4_multi_token_raw.json`) | Single-host Docker (`arch03_isolated_net`), 1 GW, 1 Broker, Keycloak, Postgres | Live Keycloak 26.2 (`realm-arch03`, $K \in \{1, 50, 500\}$) | 4 modes: `sse_local`, `rfc7662_introspect`, `rfc7662_cached_1000ms`, `rfc7662_cached_5000ms` (process-local TTL cache) | Round-robin across $K$ tokens; concurrent branch revocations | `time.perf_counter_ns()`; Docker `stats` CPU/RSS |
| **B1** (`b1_live_crypto_raw.json`) | Single-host Docker (`arch03_isolated_net`), 1 GW, 1 Broker, Postgres | Keycloak (`baseline`, `signed_set_only`); Synthetic JWKS (`dpop_only`, `dpop_and_signed_set`) | `REQUIRE_DPOP` $\in \{\text{false}, \text{true}\}$; `REQUIRE_SIGNED_SET` $\in \{\text{false}, \text{true}\}$ | Sequential (`concurrency=1`) calls + live revocations | `time.perf_counter_ns()` (`X-Gateway-Overhead-Ns`) |
| **B2** (`b2_netem_raw.json`) | Single-host Docker (`arch03_isolated_net`), `e2-netem` override (`CAP_NET_ADMIN`) | Live Keycloak 26.2 (`realm-arch03`) | `sse_local`, `REQUIRE_SIGNED_SET=true` | `tc netem` (`prio` + `u32` filter on `:8001`); `docker pause/unpause` | `time.perf_counter_ns()`; `ss -ti` SSE-port retransmits |
| **B3** (`b3_distributed_raw.json`) | Single-host Docker (`arch03_b3_edge` + `arch03_isolated_net`), `nginx-lb`, 2 GWs, Redis 7, Broker | Synthetic JWKS (`host.docker.internal:18080`, `cnf.jkt`) | `REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=true`, `REDIS_URL=redis://redis:6379/0` | Container restarts, `docker network disconnect`, Redis stop | `time.perf_counter_ns()`; `5 ms` concurrent GW poll |
| **Stage 8 Exp A** (`exp_race_expanded.json`) | Single-host Docker (`arch03_isolated_net`) | Live Keycloak 26.2 | `sse_local`, `FOR UPDATE` root-row locking | Concurrent mint + revoke + tool-call stress across 12 cells | Monotonic event timestamps; post-sync audit counts |
| **Stage 8 Exp C** (`exp_rebenchmark_*.json`) | Single-host Docker (`arch03_isolated_net`) | Live Keycloak 26.2 | `sse_local` vs. `rfc7662_introspect` across 12 workload configs | Sequential/concurrent request sweeps (`60` reps/mode) | `time.perf_counter_ns()`; geometric mean & $df=4$ CIs |

---

## Table 5: Experiment Sample Sizes & Statistical Scope

| Experiment | Factors / Cells | Measured Requests ($N$) | Independent Repetitions / Trials ($n$) | Degrees of Freedom ($df$) / Critical Value | Statistical Estimators Applied |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **E4 / B4** (Throughput & Latency) | `4` modes $\times$ `3` $K$ values (`12` cells) | `18,000` (`1,500`/cell, `500`/rep) | $n = 3$ reps/cell | $df = 2$, $t_{0.975,2} = 4.3027$ | Rep mean/SD/95% Student-$t$ CI; pooled RTT/GW p50/p95/p99 |
| **E4 / B4** (Revocation Trials) | `4` modes $\times$ `3` $K$ values (`12` cells) | — (`36` rev trials) | $n = 3$ trials/cell (`9`/mode) | $df = 2$, $t_{0.975,2} = 4.3027$ | Visibility delay mean/med/max + `[min, max]`; Clopper-Pearson (`0/9` SSE, clustered) |
| **B1** (Live Crypto) | `4` security modes | `4,000` (`1,000`/mode, `200`/rep) | $n = 5$ reps/mode (`200` revs) | $df = 4$, $t_{0.975,4} = 2.7764$ | Rep RPS/p50 mean $\pm$ 95% CI; pooled RTT/GW/Prop p50/p95/p99 |
| **B2** (`tc netem` + Recovery) | `8` netem conditions + `1` pause/unpause | — (`810` rev trials) | `100`/condition + `10` recovery | $df = 9$, $t_{0.975,9} = 2.2622$ (recovery) | Per-condition `2.95%` ($N=100$) & recovery `25.89%` ($N=10$) Clopper-Pearson bounds (clustered) |
| **B3** (Multi-GW Scenarios 1–8) | `8` live scenarios | `87+` scenario requests | S8: $n = 5$ rev trials | $df = 4$, $t_{0.975,4} = 2.7764$ | S8 convergence mean/SD/95% CI; Clopper-Pearson (`0/5`, clustered) |
| **Stage 8 Exp A** (Post-Sync Race) | `12` concurrency cells | `8,212` in-window calls | `6,400` post-sync trials | — (Clustered $N_{\text{eff}} \le 6,400$) | Clopper-Pearson 1-sided/2-sided 95% upper bound (`0.0468%` / `0.0576%`) |
| **Stage 8 Exp C** (Rebenchmark) | `12` workload configs $\times$ `2` modes | `64,000` (`32,000`/mode) | `60` reps/mode (`5`/config) | $df = 4$, $t_{0.975,4} = 2.7764$ | Cross-config geometric mean ratios (`2.10x` RPS, `2.65x` p50, `1.43x` p99) |

---

## Table 6: E4 (B4) Multi-Token Throughput & Latency Results ($K \in \{1, 50, 500\}$, $n=3$ Reps, $N=1,500$/Cell)

| Mode | $K$ | Per-Rep RPS (Rep 0 / 1 / 2) | RPS Mean | RPS SD | 95% Student-$t$ CI (RPS) | Pooled RTT p50 / p95 / p99 (ms) | Pooled GW p50 / p95 / p99 (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | 218.36 / 220.34 / 217.50 | **218.74** | 1.46 | [215.12, 222.35] | 26.03 / 101.97 / 169.60 | **0.18 / 0.30 / 0.53** |
| `sse_local` | 50 | 240.43 / 215.49 / 193.59 | **216.51** | 23.43 | [158.29, 274.72] | 27.02 / 103.97 / 183.42 | **0.18 / 0.33 / 0.59** |
| `sse_local` | 500 | 187.30 / 198.30 / 187.42 | **191.01** | 6.32 | [175.31, 206.70] | 37.85 / 110.39 / 190.33 | **0.20 / 0.39 / 0.63** |
| `rfc7662_introspect` | 1 | 86.27 / 94.43 / 101.62 | **94.11** | 7.68 | [75.03, 113.19] | 97.98 / 186.35 / 206.23 | 74.54 / 108.76 / 169.88 |
| `rfc7662_introspect` | 50 | 105.63 / 96.30 / 98.02 | **99.98** | 4.96 | [87.65, 112.31] | 96.56 / 170.10 / 208.17 | 72.85 / 100.72 / 175.35 |
| `rfc7662_introspect` | 500 | 99.53 / 100.44 / 103.68 | **101.22** | 2.18 | [95.80, 106.63] | 96.60 / 167.59 / 197.11 | 72.95 / 99.01 / 153.37 |
| `rfc7662_cached_1000ms` | 1 | 198.90 / 199.82 / 194.05 | **197.59** | 3.10 | [189.88, 205.30] | 30.88 / 113.23 / 194.39 | 0.18 / 0.32 / 82.86 |
| `rfc7662_cached_1000ms` | 50 | 146.67 / 160.56 / 146.26 | **151.16** | 8.14 | [130.94, 171.38] | 70.49 / 157.69 / 201.04 | 0.22 / 86.65 / 109.99 |
| `rfc7662_cached_1000ms` | 500 | 102.03 / 105.94 / 98.26 | **102.08** | 3.84 | [92.54, 111.61] | 96.52 / 167.79 / 203.54 | 72.14 / 99.46 / 167.20 |
| `rfc7662_cached_5000ms` | 1 | 201.96 / 198.91 / 181.00 | **193.95** | 11.33 | [165.82, 222.09] | 36.54 / 111.25 / 178.93 | 0.18 / 0.31 / 42.10 |
| `rfc7662_cached_5000ms` | 50 | 193.35 / 189.09 / 218.25 | **200.23** | 15.75 | [161.11, 239.35] | 30.97 / 107.40 / 171.11 | 0.18 / 0.37 / 74.04 |
| `rfc7662_cached_5000ms` | 500 | 105.46 / 178.79 / 111.75 | **132.00** | 40.64 | [31.04, 232.96] | 90.73 / 157.93 / 196.26 | 24.12 / 94.72 / 114.28 |

---

## Table 7: B1 Live-Stack Cryptographic Overhead Results ($N=1,000$/Mode, $n=5$ Reps, $df=4$, `concurrency=1`)

| Mode | Token Issuer | Pooled RPS ($N=1,000$) | Rep RPS Mean $\pm$ 95% CI | Rep RTT p50 Mean $\pm$ 95% CI (ms) | Pooled RTT p50 / p95 / p99 (ms) | Rep GW p50 Mean $\pm$ 95% CI (ms) | Pooled GW p50 / p95 / p99 (ms) | Pooled Prop p50 / p95 / p99 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline` | Keycloak 26.2 | 216.39 | 219.40 $\pm$ 35.78 | 3.99 $\pm$ 0.78 | 4.01 / 6.95 / 13.62 | 0.223 $\pm$ 0.027 | 0.222 / 0.390 / 0.473 | 9.39 / 12.59 / 13.48 |
| `dpop_only` | Synthetic JWKS | 179.28 | 179.77 $\pm$ 13.00 | 4.65 $\pm$ 0.36 | 4.68 / 11.44 / 15.92 | 0.559 $\pm$ 0.027 | 0.559 / 0.935 / 1.264 | 8.21 / 26.96 / 72.54 |
| `signed_set_only` | Keycloak 26.2 | 194.77 | 195.86 $\pm$ 20.07 | 4.46 $\pm$ 0.51 | 4.46 / 8.94 / 14.59 | 0.234 $\pm$ 0.013 | 0.234 / 0.393 / 0.512 | 8.86 / 12.12 / 14.94 |
| `dpop_and_signed_set` | Synthetic JWKS | 159.78 | 164.81 $\pm$ 39.70 | 5.23 $\pm$ 1.23 | 5.00 / 12.77 / 18.89 | 0.596 $\pm$ 0.072 | 0.587 / 1.132 / 1.589 | 8.33 / 10.64 / 12.59 |

*Note:* End-to-end RPS reflects `concurrency=1` ($1/\text{mean RTT}$) across heterogeneous issuers (Keycloak 26.2 vs. Synthetic JWKS); only gateway-local `X-Gateway-Overhead-Ns` isolates DPoP cost (`+0.336 ms` median).

---

## Table 8: B2 Kernel `tc netem` Network Fault Revalidation ($N=810$ Trials Total)

| Condition | Trials ($N$) | Total Prop Mean $\pm$ SD (ms) | Total Prop p50 / p95 / p99 / Max (ms) | SSE Converge p50 (ms) | SSE Retrans Delta (Broker / GW) | Agent C Denied (`401`) | Per-Condition Clopper-Pearson 1-Sided 95% Bound |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_0ms_0pct` | 100 | 21.92 $\pm$ 10.39 | 20.12 / 32.99 / 75.31 / 83.95 | 4.22 | 0 / 0 | 100 / 100 | `2.95%` |
| `delay_50ms` | 100 | 73.64 $\pm$ 5.44 | 74.37 / 81.03 / 86.80 / 89.63 | 59.95 | 0 / 0 | 100 / 100 | `2.95%` |
| `delay_100ms` | 100 | 126.16 $\pm$ 8.65 | 125.61 / 138.20 / 149.67 / 179.01 | 109.68 | 0 / 0 | 100 / 100 | `2.95%` |
| `delay_250ms` | 100 | 273.35 $\pm$ 9.71 | 272.41 / 282.69 / 324.08 / 337.73 | 258.05 | 1 / 0 | 100 / 100 | `2.95%` |
| `delay_500ms` | 100 | 522.30 $\pm$ 5.42 | 522.36 / 530.56 / 534.84 / 543.63 | 507.42 | 1 / 0 | 100 / 100 | `2.95%` |
| `jitter_100ms_25ms_normal` | 100 | 124.03 $\pm$ 25.20 | 123.18 / 166.32 / 177.44 / 194.14 | 108.51 | 0 / 0 | 100 / 100 | `2.95%` |
| `loss_1pct` | 100 | 20.39 $\pm$ 9.44 | 18.50 / 27.83 / 73.93 / 84.60 | 4.17 | 0 / 0 | 100 / 100 | `2.95%` |
| `loss_5pct` | 100 | 22.05 $\pm$ 31.34 | 17.36 / 23.19 / 237.22 / 242.14 | 3.98 | 2 / 0 | 100 / 100 | `2.95%` |
| **Pause/Unpause Recovery** | 10 | 21.31 $\pm$ 4.89 (95% CI [17.81, 24.82]) | min `16.13` / med `20.18` / max `31.45` | — | 0 / 0 | 10 / 10 | `25.89%` |

*Note:* `810/810` `Agent D` siblings allowed (`200 OK`). Pooled across all `800` `tc netem` trials (`0.3738%` 1-sided) or `810` total (`0.3692%`), bounds remain optimistic due to single-host trial clustering ($N_{\text{eff}} \le N$).

---

## Table 9: B3 Distributed Multi-Gateway & Redis DPoP Results (Single-Host Docker Deployment)

| Scenario | Test Objective | Observed Result | Upstream Audit Delta | Fail-Closed / Convergence Metric |
| :--- | :--- | :--- | :---: | :--- |
| **S1: Valid DPoP via L7 LB** | Round-robin routing across 2 GW replicas | `20 / 20` `200 OK` (`GW1: 10`, `GW2: 10`) | `20` | Synthetic JWKS `cnf.jkt` + ES256 DPoP verified |
| **S2: Cross-Replica DPoP Replay** | Replay same DPoP `jti` on GW1 then GW2 & LB | GW1 `200 OK`; GW2 `401`; LB `401` (`dpop_proof_replay`) | `1` | Shared Redis `SET EX NX` blocks cross-replica replay |
| **S3: Duplicate & OOO SETs** | Idempotent `idempotency_key` + `Last-Event-ID` replay | Both revokes `seq=21108`; GW1/GW2 `head_seq=21108`; C `401`, D `200` | — | `Last-Event-ID` replayed `2` missed frames on reconnect |
| **S4: GW Replica Restart Under Load** | Restart `mcp-gateway-2` during LB traffic | `44 / 44` `200 OK` (`0` non-`200` responses) | `44` | Restart-to-ready time: `2,737.36 ms` |
| **S5: Broker Restart (Staleness)** | Stop broker $> 5000\text{ ms}$, then restart | `4 / 4` `503 GATEWAY_STATE_STALE`; post-restart `4 / 4` `200 OK` | `0` (while stale) | Recovery time: `5,475.73 ms` |
| **S6: Redis Outage Fail-Closed** | Stop Redis with `REQUIRE_DPOP=true` | `10 / 10` `503 DPOP_REPLAY_STORE_UNAVAILABLE`; recovery `4 / 4` `200 OK` | `0` (during outage) | `nginx` excludes `http_503` from `proxy_next_upstream` |
| **S7: Network Partition (`GW2`)** | Disconnect `mcp-gateway-2` from `arch03_isolated_net` | Partitioned GW2 `5 / 5` `503`; Healthy GW1 `5 / 5` `200`; heal `4 / 4` `200` | `0` (GW2 partitioned) | Isolates partitioned replica; passive `nginx` still routes 50% to `GW2` |
| **S8: Continuous LB Revocation ($n=5$)** | Branch revoke under active LB traffic | `0` post-convergence unauthorized accepts (`0/5`); `0` sibling disruptions | — | Mean convergence `18.75 ms` (`SD=1.49`, 95% CI `[16.90, 20.60] ms`, med `18.674 ms`); max skew `< 5 ms` (poll-bounded); Clopper-Pearson `45.07%` 1-sided (clustered) |

---

## Table 10: E4 (B4) Cache Hit Ratio, Revocation Visibility, Stale Accepts, and Gateway Resources

| Mode | $K$ | Cache Hits / Misses | Hit Ratio (%) | Vis Delay Mean / Med / Max (ms) | Vis Delay 95% CI (ms) | Stale Accepts Total (Mean / Max) | Trial Stale Rate | GW CPU Mean / Max (%) | GW Mem Mean / Max (MiB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `sse_local` | 1 | 0 / 0 | — | **16.54 / 14.93 / 20.71** | [7.50, 25.58] | **0 (0.00 / 0)** | **0/3 (0%)** | 35.31 / 50.05 | 60.13 / 63.70 |
| `sse_local` | 50 | 0 / 0 | — | **33.38 / 31.41 / 50.30** | [-6.43, 73.20]* | **0 (0.00 / 0)** | **0/3 (0%)** | 30.57 / 50.21 | 59.37 / 59.78 |
| `sse_local` | 500 | 0 / 0 | — | **37.95 / 36.40 / 44.28** | [23.75, 52.15] | **0 (0.00 / 0)** | **0/3 (0%)** | 30.23 / 50.56 | 59.35 / 59.62 |
| `rfc7662_introspect` | 1 | 0 / 0 | 0.00% | 57.05 / 59.30 / 62.15 | [40.83, 73.27] | 0 (0.00 / 0) | 0/3 (0%) | 40.34 / 50.17 | 46.34 / 50.34 |
| `rfc7662_introspect` | 50 | 0 / 0 | 0.00% | 58.70 / 60.56 / 73.89 | [18.47, 98.93] | 0 (0.00 / 0) | 0/3 (0%) | 40.71 / 50.27 | 46.08 / 46.32 |
| `rfc7662_introspect` | 500 | 0 / 0 | 0.00% | 54.93 / 57.23 / 63.49 | [30.30, 79.56] | 0 (0.00 / 0) | 0/3 (0%) | 36.85 / 50.04 | 46.25 / 46.64 |
| `rfc7662_cached_1000ms` | 1 | 1,455 / 45 | 97.00% | 799.40 / 783.80 / 836.31 | [719.67, 879.13] | 24 (8.00 / 9) | 3/3 (100%) | 37.45 / 50.28 | 44.64 / 45.35 |
| `rfc7662_cached_1000ms` | 50 | 1,113 / 387 | 74.20% | 784.41 / 771.22 / 814.39 | [719.76, 849.06] | 23 (7.67 / 10) | 3/3 (100%) | 39.94 / 50.45 | 45.69 / 46.20 |
| `rfc7662_cached_1000ms` | 500 | 50 / 1,450 | **3.33%** | 873.05 / 874.74 / 889.90 | [828.95, 917.15] | 32 (10.67 / 11) | 3/3 (100%) | 36.54 / 49.96 | 46.19 / 46.95 |
| `rfc7662_cached_5000ms` | 1 | 1,490 / 10 | 99.33% | 4,837.67 / 4,829.62 / 4,897.66 | [4,697.58, 4,977.76] | 173 (57.67 / 60) | 3/3 (100%) | 43.98 / 51.76 | 45.32 / 46.95 |
| `rfc7662_cached_5000ms` | 50 | 1,450 / 50 | 96.67% | 4,817.62 / 4,836.74 / 4,837.55 | [4,733.61, 4,901.64] | 188 (62.67 / 65) | 3/3 (100%) | 44.64 / 50.16 | 45.66 / 46.03 |
| `rfc7662_cached_5000ms` | 500 | 550 / 950 | **36.67%** | 4,806.18 / 4,789.56 / 4,861.11 | [4,684.98, 4,927.38] | 186 (62.00 / 64) | 3/3 (100%) | 35.90 / 49.83 | 46.23 / 46.84 |

*\*Note:* For `sse_local` ($K=50$), the negative lower Student-$t$ bound (`-6.43 ms`) is a small-sample ($df=2$) Gaussian artifact; observed trial delays were `[18.45, 50.30] ms`. Across `0/9` `sse_local` trials, the clustered Clopper-Pearson 95% upper bound is `28.31%` (1-sided).

---

## Table 11: Limitations & Threats to Validity Register (`L1`–`L16`)

| ID | Category | Limitation / Threat to Validity | Severity | Primary Impact on Claims |
| :-: | :--- | :--- | :---: | :--- |
| **L1** | IdP / Crypto | **Synthetic JWKS `cnf.jkt` in B1/B3:** Live Keycloak 26.2 (`realm-arch03`) returned `Bearer` without `cnf.jkt`; `B1` mixed issuers across modes. | **High** | Real Keycloak end-to-end DPoP interoperability is **not** demonstrated; `B1` RPS is confounded by issuer differences. |
| **L2** | Infrastructure | **Single-Host Docker Topology:** All experiments (including B3) ran on one Windows 11 / WSL2 host. | **High** | Multi-host, multi-AZ, WAN clock skew, physical NIC contention, and cross-DC DB lag are **not** tested. |
| **L3** | Security Boundary | **Unmediated External MCP Servers:** Stateless JWTs remain valid until `exp` on unmediated servers. | **High** | Guarantees hold strictly within `mcp-gateway` + `X-Gateway-Secret` mediation. |
| **L4** | Execution Semantics | **Admission-Time Only:** In-flight upstream operations are not cancelled; broker `200` ACK $\neq$ global convergence. | **High** | Asynchronous tool calls already past admission continue until completion. |
| **L5** | Internal Transport | **Plaintext Internal HTTP & Static Secrets:** `X-Broker-*` and `X-Gateway-Secret` lack mTLS on `arch03_isolated_net`. | **High** | Production multi-host deployment requires mTLS / SPIFFE-SPIRE. |
| **L6** | Standards | **Experimental SET/SSE Adapter:** Uses signed `RFC 8417` SETs over SSE, not full `RFC 8935`/`8936` SSF 1.0 federation. | **Medium** | Must not claim full external SSF transmitter/receiver federation compliance. |
| **L7** | Distributed State | **Process-Local `SETReplayCache` & `RevocationFilterCache`:** Capped at `100,000` entries per replica. | **Medium** | Per-replica memory (`~59.4–60.1 MiB` in B4) and local eviction bounds apply. |
| **L8** | Consistency | **Bounded-Staleness Grace Window (`0–5000 ms`) & `time.time_ns()`:** `is_stale()` uses wall-clock time (`time.time_ns()`). | **Medium** | Bounded-staleness fail-closed semantics, not zero-window linearizability; sensitive to NTP/clock jumps. |
| **L9** | Fault Injection | **B2 `pause`/`unpause` Preserved `ESTAB` Socket:** Did not force TCP reset; reconnect shown in B3 S3 & unit tests. | **Medium** | B2 `pause/unpause` validates staleness `503` recovery; B3 S3 validates `Last-Event-ID` replay. |
| **L10** | Scale / Load | **B4 `K <= 500` Uniform Round-Robin, Cross-Rep Cache Coupling, & `concurrency=1` B1:** Skewed Zipfian loads and `10k+` tokens unmeasured. | **Medium** | Throughput and cache-churn claims are bounded to `K <= 500` uniform round-robin and sequential B1 load. |
| **L11** | Precision | **Post-Sync `0.0468%` Bound & `5 ms` Poll Skew:** Exp A `7,703/8,212` in-window allowed pre-sync; B3 S8 `< 5 ms` poll-bounded. | **Low–Med** | Prevents overclaiming `0%` in-window leakage or sub-millisecond clock sync. |
| **L12** | Hygiene | **Superseded Stage 9 E1/E2 & Mocked SQL Unit Tests:** Stage 9 E1/E2 superseded by B1/B2; `pytest` runs per-service. | **Low** | Manuscript cites Stage 10.1 B1–B4 as authoritative. |
| **L13** | Auth / Lineage | **Unmediated IdP Minting & `X-Delegation-Id` Fallback:** Gateway falls back to untrusted `X-Delegation-Id`/body if JWT lacks `delegation_id`. | **High** | Descendant pruning requires cryptographically bound `delegation_id`/`ancestors` in signed JWTs. |
| **L14** | Cache Safety | **`RevocationFilterCache` `set.pop()` Overflow & $O(N)$ Prune:** `_jti_expirations` cleared/omitted on snapshot/delta; `>100k` entries trigger `set.pop()`. | **High** | Silent un-revocation possible above `100k` entries; `0` stale accepts bounded to `<100k` entries. |
| **L15** | Concurrency | **`SERIAL` Multi-Tree `seq` Visibility & Commit-vs-Publish Split:** Uncommitted `seq=10` vs. committed `seq=11` on different trees can skip `seq=10`; queue drops on `maxsize=1024`. | **High** | Requires commit-order sequencing / transactional outbox for multi-tree `>1` concurrent revocations. |
| **L16** | HA / Routing | **Volatile Single-Node Redis (`70 s` / `128M` OOM) & `nginx` `503` Passive-Check Tension:** Single Redis SPOF; `nginx` keeps routing 50% to partitioned `GW2`. | **Medium** | Production HA requires Redis Sentinel/Cluster, per-`jkt` rate limits, and active `/health/ready` draining. |

---

## Table 12: Summary Claim-to-Evidence Mapping

| Claim Group | Core Claim Summary | Authoritative Dataset(s) | Verification Status | Detailed Ledger Reference |
| :--- | :--- | :--- | :--- | :--- |
| **C1–C4 (E4 Centerpiece)** | `sse_local` sustains `191.01 RPS` at `K=500` with `0/9` stale trials (`16.54–37.95 ms` vis delay), while `rfc7662_cached` suffers hit-ratio collapse (`97.00% -> 3.33%`) or `4.8 s` stale windows (`547` stale accepts). | `b4_multi_token_raw.json` (`18,000` reqs, `36` rev trials) | **Independently recalculated** | `C1`–`C4` in `03_claim_ledger.md` |
| **C5–C6 (B1 Crypto)** | `REQUIRE_SIGNED_SET=true` adds `~0.01 ms` hot-path p50 overhead; `REQUIRE_DPOP=true` adds `+0.336 ms` gateway-local p50 (`0.223 -> 0.559 ms`) using synthetic JWKS `cnf.jkt` tokens (`concurrency=1`). | `b1_live_crypto_raw.json` (`4,000` reqs, `200` revs) | **Independently recalculated** | `C5`–`C6` in `03_claim_ledger.md` |
| **C7 (B2 Network)** | `0/810` unauthorized accepts across `tc netem` (`0–500 ms`, `1–5%` loss) + pause/unpause; per-condition Clopper-Pearson `2.95%` ($N=100$) / pooled `0.3692%` (clustered). | `b2_netem_raw.json` (`810` trials) | **Independently recalculated** | `C7` in `03_claim_ledger.md` |
| **C8–C10 (B3 Multi-GW)** | Shared Redis blocks cross-replica DPoP replay; broker/Redis/partition faults fail closed (`503`); `18.674 ms` median convergence (`n=5`, `< 5 ms` poll-bounded skew) on single-host Docker. | `b3_distributed_raw.json` (`8` scenarios) | **Independently recalculated** | `C8`–`C10` in `03_claim_ledger.md` |
| **C11–C12 (Exp A / C)** | `0/6,400` post-sync leaks (`0.0468%` 1-sided bound, clustered; `7,703/8,212` in-window allowed pre-sync); `2.10x` geometric mean throughput gain over uncached `rfc7662` (`32,000` reqs/mode). | `exp_race_expanded.json`, `exp_rebenchmark_*.json` | **Independently recalculated** | `C11`–`C12` in `03_claim_ledger.md` |
| **C13–C16 (Boundaries)** | Real Keycloak DPoP issuance, multi-host/WAN scaling, async in-flight tool cancellation, and `>100k` cache eviction are **not demonstrated**. | `13_limitations_register.md` (`L1`–`L16`) | **Not demonstrated** / **Hypothesized** | `C13`–`C16` in `03_claim_ledger.md` |
