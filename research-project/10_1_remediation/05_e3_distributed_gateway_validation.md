# Stage 10.1 Experiment B3: Load-Balanced Multi-Gateway & Distributed Replay Protection

**Status:** `PASS`  
**Runner Script:** [`architecture_03/experiments/workloads/b3_distributed_validation.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/b3_distributed_validation.py)  
**Raw Results:** [`research-project/10_1_remediation/07_raw_results/b3_distributed_raw.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b3_distributed_raw.json)  
**Summary JSON:** [`research-project/10_1_remediation/07_raw_results/b3_distributed_summary.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b3_distributed_summary.json)

---

## 1. Remediation Objectives (Addressing Stage 9 E3 Gaps)

Stage 9 E3 evaluated 2 direct-polled gateways without an L7 load balancer, with `REQUIRE_DPOP=false`, an in-memory-only DPoP replay cache, and an artificial `6.2 s` pre-revoke sleep. Experiment B3 remediates these gaps:

1. **Distributed Redis DPoP Replay Protection (`RedisDPoPReplayCache`):** Implemented in [`architecture_03/gateway/app/dpop.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/dpop.py) and wired via `REDIS_URL` and `REDIS_TIMEOUT_SEC` in [`architecture_03/gateway/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/config.py) and [`architecture_03/gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py).
   - Uses atomic `SET dpop:jti:<sha256(jti:jkt)> 1 EX <ttl> NX` via `redis.asyncio` when `REDIS_URL` is configured, while preserving in-memory `DPoPReplayCache` when `REDIS_URL` is empty.
   - **Fail-Closed Safety:** When `REQUIRE_DPOP=true` and `REDIS_URL` is configured, any Redis connection/timeout error raises `DPoPReplayStoreUnavailableError` and returns HTTP `503` (`FAIL_CLOSED_503`, `DPOP_REPLAY_STORE_UNAVAILABLE`) with zero upstream `mock-mcp-server` calls — never falling back to local memory. `/health/ready` also checks `redis.ping()` and returns `503` during Redis outage.
2. **L7 Load-Balanced Multi-Gateway Compose Topology:**
   - Compose override: [`infrastructure/compose/arch03.b3.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.b3.compose.yaml)
   - Nginx L7 LB config: [`infrastructure/compose/nginx.b3.conf`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/nginx.b3.conf)
   - Deploys `nginx-lb` (`:8088`, round-robin upstream across `mcp-gateway:8002` and `mcp-gateway-2:8004`, `proxy_next_upstream error timeout invalid_header http_502 http_504` — intentionally excluding `http_503` so fail-closed responses propagate directly, and emitting `X-Upstream-Addr`), `redis` (`redis:7.0-alpine`), `revocation-broker` (`REQUIRE_SIGNED_SET=true`), `postgres`, `keycloak`, and `mock-mcp-server`.
   - Both gateway replicas run with `ENFORCEMENT_MODE=broker_sse`, `REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=true`, `REDIS_URL=redis://redis:6379/0`, `REDIS_TIMEOUT_SEC=1.0`, `MAX_STALENESS_MS=5000`, `SSE_HEARTBEAT_SEC=2`.

---

## 2. Exact Commands & Unit Test Verification

### Gateway Unit Tests (with B3 Redis DPoP Tests)
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py architecture_03/gateway/tests/test_security_a1_a2.py architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py architecture_03/gateway/tests/test_b3_redis_dpop.py -v
```
- **Result:** **43 passed, 0 failed, 0 skipped** (includes 3 new tests in [`architecture_03/gateway/tests/test_b3_redis_dpop.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/tests/test_b3_redis_dpop.py) verifying cross-instance replay rejection via shared Redis `SET EX NX`, fail-closed `503` with zero upstream calls on Redis outage + recovery, and `REDIS_URL`/`REDIS_TIMEOUT_SEC` env parsing).

### Live Docker Stack Lifecycle
```powershell
docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.b3.compose.yaml up -d --build --wait
.venv\Scripts\python.exe architecture_03/experiments/workloads/b3_distributed_validation.py
docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.b3.compose.yaml down
```

---

## 3. Live Docker Experimental Results (All 8 Required Scenarios)

| Scenario | Key Metric(s) | Observed Result |
| :--- | :--- | :--- |
| **1. Valid DPoP via L7 LB** | `200 OK` / Total; Upstream split | **`20 / 20` `200 OK`** (`172.19.0.3:8002`: `10`, `172.19.0.2:8004`: `10`) |
| **2. Cross-Replica DPoP Replay** | GW1 initial -> GW2 replay -> LB replay; Audit delta | GW1: **`200 ALLOW`**, GW2: **`401 DENY_DPOP` (`dpop_proof_replay`)**, LB: **`401`**, Audit delta: **`1`** |
| **3. Duplicate & OOO SET Events** | Idempotent revoke seq; GW head_seq; Agent C/D; `Last-Event-ID` | Both revokes returned `seq=21108`; GW1/GW2 `head_seq=21108`; Agent C **`401`**, Agent D **`200`**; `Last-Event-ID` replayed `2` frames |
| **4. Gateway Replica Restart Under Traffic** | `mcp-gateway-2` restart + ready time; `200` / `non-200` | **`2,737.36 ms`** restart; **`44 / 44` `200 OK`**, **`0` non-`200`s** (`172.19.0.3:8002`: `37`, `172.19.0.2:8004`: `5`, `2` failovers) |
| **5. Broker Restart (Staleness & Recovery)** | Stale `503`s; Audit delta; Recovery time; Post-recovery `200`s | **`4 / 4` `503` (`GATEWAY_STATE_STALE`)**, Audit delta **`0`**, `/health/ready` `503`/`503`; Recovered in **`5,475.73 ms`** (`4 / 4` `200 OK`) |
| **6. Redis Outage (`docker pause arch03-redis`)** | Outage `503`s; Audit delta; `/health/ready`; Recovery | **`10 / 10` `503` (`DPOP_REPLAY_STORE_UNAVAILABLE`)**, Audit delta **`0`**, `/health/ready` `503`/`503`; Unpaused -> **`4 / 4` `200 OK`** |
| **7. Network Partition (`mcp-gateway-2`)** | Partitioned GW2 `503`s; GW2 audit delta; Healthy GW1 `200`s; Heal | GW2: **`5 / 5` `503` (`GATEWAY_STATE_STALE`)**, GW2 audit delta **`0`**; GW1: **`5 / 5` `200 ALLOW`**; Reconnected -> GW2 **`4 / 4` `200 OK`** |
| **8. Revocation Under Continuous LB Traffic ($N = 5$)** | Max cross-GW skew; Median convergence; Unauth accepts; Sibling | Max skew **`0.0 ms`** (within `5 ms` poll), Median convergence **`18.674 ms`**, Post-convergence unauth accepts **`0`**, Sibling disruptions **`0`** |

### Scenario 8 Per-Trial Breakdown (Continuous L7 LB Traffic, No Pre-Revoke Sleep)

| Trial | Revoke Seq | Cross-GW Skew (ms) | Convergence Window (ms) | Post-Conv Unauth Accepts | Sibling (Agent D) `200` | Upstream Split (`:8002` / `:8004`) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 0 | 21109 | 0.0 | 20.913 | 0 | 29 / 29 | 30 / 31 |
| 1 | 21110 | 0.0 | 18.880 | 0 | 29 / 29 | 29 / 29 |
| 2 | 21111 | 0.0 | 18.552 | 0 | 29 / 29 | 30 / 30 |
| 3 | 21112 | 0.0 | 16.716 | 0 | 30 / 30 | 31 / 30 |
| 4 | 21113 | 0.0 | 18.674 | 0 | 30 / 30 | 30 / 31 |

---

## 4. Key Findings & Limitations

1. **Atomic Cross-Replica DPoP Replay Protection:** Sharing Redis (`SET dpop:jti:<hash> 1 EX <ttl> NX`) across `mcp-gateway` and `mcp-gateway-2` prevented cross-replica DPoP replay (`401 dpop_proof_replay`) with `0` unauthorized mock-resource invocations, while `nginx-lb` distributed valid DPoP requests evenly (`10` / `10`) across both replicas.
2. **Fail-Closed Availability Boundaries:** Both Redis outage (`docker pause arch03-redis`) and broker outage (`docker compose stop revocation-broker` > `MAX_STALENESS_MS`) caused both replicas to fail closed (`503`) with `0` upstream `mock-mcp-server` calls, and both recovered automatically without manual intervention.
3. **Zero-Downtime Replica Restart & Partition Isolation:** Restarting `mcp-gateway-2` under continuous L7 LB traffic yielded `44/44` `200 OK` (`0` client errors) via Nginx `proxy_next_upstream` failover. Disconnecting `mcp-gateway-2` from `arch03_isolated_net` isolated its failure (`5/5` `503` fail-closed) while healthy `mcp-gateway` continued serving `5/5` `200 OK`.
4. **Limitations:**
   - Consistent with B1, live Keycloak 26.2 (`realm-arch03`) did not emit `cnf.jkt` on `password`/`client_credentials`/`token-exchange` grants, so B3 used an in-run RS256 JWKS issuer (`host.docker.internal:18080/jwks.json`) to mint `cnf.jkt`-bound JWTs verified cryptographically by both live gateway replicas.
   - Single-host Docker Compose deployment (`arch03_isolated_net` + `arch03_b3_edge`); cross-gateway skew was measured via concurrent `5 ms` status polling, so sub-`5 ms` skew rounds to `0.0 ms`.
