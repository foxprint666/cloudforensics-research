# Stage 10.1 Experiment B1: Live-Stack Cryptographic Benchmark (`E1` Remediation)

**Date:** 2026-12-16  
**Branch:** `stage-10-1-remediation`  
**Environment:** Live `arch03-lab` Docker Compose stack (`postgres:16-alpine`, `keycloak:26.2`, `revocation-broker`, `mock-mcp-server`, `mcp-gateway`, `agent-simulator`) on `arch03_isolated_net` (Linux containers)  
**Measurement Clock:** `time.perf_counter_ns()` (sub-microsecond resolution on both client and gateway; replaces `time.monotonic_ns()` per A4)  
**Workload:** `N = 200` tool calls × `5` repetitions (`1,000` calls per mode, `4,000` total) + `10` live revocations × `5` repetitions (`50` revocations per mode, `200` total) + live security sanity checks  
**Raw Data:**
- [b1_live_crypto_raw.json](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b1_live_crypto_raw.json) (per-request `ns` measurements + per-rep stats)
- [b1_live_crypto_summary.json](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/07_raw_results/b1_live_crypto_summary.json)

---

## 1. Honest Scope & Token Issuance Disclosure

- **`baseline` (`REQUIRE_DPOP=false`, `REQUIRE_SIGNED_SET=false`) & `signed_set_only` (`REQUIRE_DPOP=false`, `REQUIRE_SIGNED_SET=true`):**
  - Uses **live Keycloak 26.2** (`http://keycloak:8080/realms/arch03/protocol/openid-connect/token`) RS256 access tokens obtained via `password` + `token-exchange` (`MultiAgentOrchestrator.build_delegation_tree`).
- **`dpop_only` (`REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=false`) & `dpop_and_signed_set` (`REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=true`):**
  - Uses **gateway-integrated DPoP (`cnf.jkt` prototype)** rather than live Keycloak-issued `cnf.jkt` tokens.
  - **Empirical reason:** Live testing against `quay.io/keycloak/keycloak:26.2` (`realm-arch03`) confirmed that even after setting `dpop.bound.access.tokens = "true"` on `agent-a`..`agent-d` via the Keycloak Admin REST API and sending a valid `DPoP` proof header, Keycloak's `password`, `client_credentials`, and `token-exchange` grants returned `typ: "Bearer"` without `cnf.jkt`, which `mcp-gateway` rightly rejects with `401 token_missing_cnf_jkt`.
  - To benchmark live `mcp-gateway` DPoP enforcement inside Docker, an in-network RS256 JWKS issuer (`http://b1-sim:18080/jwks.json`, `KEYCLOAK_JWKS_URL`) issued RS256 JWTs containing `cnf.jkt` matching the client's ephemeral EC P-256 `DPoPKeyPair`. All gateway-side verification (RS256 JWT signature, `cnf.jkt` check, ES256 DPoP proof signature, `htm`/`htu`/`iat`/`ath` validation, replay cache, and upstream `mock-mcp-server` forwarding) and all broker-side ES256 SET signing/verification executed live inside the Docker containers.

---

## 2. Exact Commands Executed

1. **Stack build & startup:**
   ```powershell
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments build
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml up -d
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments run -d --name b1-sim --no-deps agent-simulator python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode baseline --out /tmp/unused.json --serve-jwks
   ```
2. **Per-mode execution (inside `b1-sim` on `arch03_isolated_net`):**
   - `baseline`:
     ```powershell
     docker exec b1-sim python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode baseline --reps 5 --n 200 --revocations-per-rep 10 --out /results/b1_baseline.json
     ```
   - `dpop_only` (`REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=false`, `KEYCLOAK_JWKS_URL=http://b1-sim:18080/jwks.json`):
     ```powershell
     docker exec b1-sim python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode dpop_only --reps 5 --n 200 --revocations-per-rep 10 --out /results/b1_dpop_only.json
     ```
   - `signed_set_only` (`REQUIRE_DPOP=false`, `REQUIRE_SIGNED_SET=true`, `KEYCLOAK_JWKS_URL=http://keycloak:8080/realms/arch03/protocol/openid-connect/certs`):
     ```powershell
     docker exec b1-sim python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode signed_set_only --reps 5 --n 200 --revocations-per-rep 10 --out /results/b1_signed_set_only.json
     ```
   - `dpop_and_signed_set` (`REQUIRE_DPOP=true`, `REQUIRE_SIGNED_SET=true`, `KEYCLOAK_JWKS_URL=http://b1-sim:18080/jwks.json`):
     ```powershell
     docker exec b1-sim python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode dpop_and_signed_set --reps 5 --n 200 --revocations-per-rep 10 --out /results/b1_dpop_and_signed_set.json
     ```
3. **Teardown:**
   ```powershell
   docker rm -f b1-sim
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml down
   ```

---

## 3. Pooled Results (`N = 1,000` Tool Calls, `50` Revocations per Mode)

### 3.1 Tool-Call Latency, Gateway Overhead, Throughput & Error Rate

| Mode | `REQUIRE_DPOP` | `REQUIRE_SIGNED_SET` | Errors | Throughput (RPS) | Gateway Overhead Mean (Std) [ms] | Gateway Overhead p50 / p95 / p99 [ms] | Client RTT Mean (Std) [ms] | Client RTT p50 / p95 / p99 [ms] |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline` | `false` | `false` | 0 / 1000 (0.0%) | 216.386 | 0.241 (0.068) | 0.222 / 0.390 / 0.473 | 4.546 (2.999) | 4.012 / 6.946 / 13.617 |
| `dpop_only` | `true` | `false` | 0 / 1000 (0.0%) | 179.283 | 0.631 (0.546) | 0.559 / 0.935 / 1.264 | 5.284 (2.494) | 4.675 / 11.437 / 15.920 |
| `signed_set_only` | `false` | `true` | 0 / 1000 (0.0%) | 194.770 | 0.257 (0.078) | 0.234 / 0.393 / 0.512 | 5.051 (2.755) | 4.458 / 8.943 / 14.587 |
| `dpop_and_signed_set` | `true` | `true` | 0 / 1000 (0.0%) | 159.778 | 0.680 (0.490) | 0.587 / 1.132 / 1.589 | 5.931 (3.068) | 5.002 / 12.771 / 18.892 |

**Key Observations:**
- **DPoP verification cost (`mcp-gateway` hot path):** Enabling `REQUIRE_DPOP=true` adds **+0.337 ms** (`+337 µs`) to median gateway overhead (`0.222 ms` → `0.559 ms`) for ES256 proof verification, RFC 7638 thumbprint matching, `ath` SHA-256 check, and replay-cache insertion.
- **Client-side + gateway-side DPoP RTT cost:** Total client-observed RTT increases by **+0.663 ms** at p50 (`4.012 ms` → `4.675 ms`), reflecting both client-side ES256 DPoP proof signing and gateway-side verification.
- **Signed SET hot-path impact:** Enabling `REQUIRE_SIGNED_SET=true` adds negligible hot-path gateway overhead (**+0.012 ms** at p50, `0.222 ms` → `0.234 ms`) because ES256 SET signing/verification occurs asynchronously on the SSE control plane.

### 3.2 Live Revocation Propagation & SET Signing/Verification (`N = 50` per Mode)

| Mode | `REQUIRE_SIGNED_SET` | Broker ACK Mean (Std) [ms] | Broker ACK p50 / p95 / p99 [ms] | E2E Propagation Mean (Std) [ms] | E2E Propagation p50 / p95 / p99 [ms] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `baseline` | `false` | 8.018 (1.432) | 7.668 / 10.609 / 11.872 | 9.609 (1.561) | 9.386 / 12.588 / 13.477 |
| `dpop_only` | `false` | 10.055 (13.232) | 6.875 / 24.927 / 70.786 | 11.513 (13.319) | 8.210 / 26.961 / 72.542 |
| `signed_set_only` | `true` | 7.685 (1.854) | 7.268 / 10.346 / 13.219 | 9.387 (1.992) | 8.856 / 12.116 / 14.938 |
| `dpop_and_signed_set` | `true` | 6.901 (1.246) | 6.813 / 9.091 / 11.038 | 8.542 (1.315) | 8.327 / 10.642 / 12.588 |

**Key Observation:** In the live Docker stack, sub-millisecond ES256 SET signing (`revocation-broker`) and verification (`mcp-gateway`) are completely dominated by PostgreSQL commit + HTTP/SSE transport latency (`~7–9 ms` p50).

---

## 4. Per-Repetition Summary (`N = 200` Calls, `10` Revocations per Rep)

| Mode | Rep | Throughput (RPS) | Gateway p50 [ms] | Client RTT p50 [ms] | E2E Revocation Prop p50 [ms] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `baseline` | 1 | 243.125 | 0.213 | 3.662 | 11.400 |
| `baseline` | 2 | 199.884 | 0.237 | 4.390 | 8.244 |
| `baseline` | 3 | 254.167 | 0.193 | 3.195 | 8.823 |
| `baseline` | 4 | 185.607 | 0.249 | 4.809 | 10.086 |
| `baseline` | 5 | 214.192 | 0.224 | 3.898 | 9.226 |
| `dpop_only` | 1 | 185.134 | 0.549 | 4.526 | 7.815 |
| `dpop_only` | 2 | 166.675 | 0.552 | 4.981 | 9.483 |
| `dpop_only` | 3 | 194.095 | 0.547 | 4.421 | 8.560 |
| `dpop_only` | 4 | 174.123 | 0.598 | 4.935 | 7.908 |
| `dpop_only` | 5 | 178.813 | 0.548 | 4.377 | 7.905 |
| `signed_set_only` | 1 | 174.914 | 0.242 | 4.914 | 11.537 |
| `signed_set_only` | 2 | 200.723 | 0.222 | 4.040 | 8.240 |
| `signed_set_only` | 3 | 183.494 | 0.247 | 4.886 | 10.277 |
| `signed_set_only` | 4 | 213.578 | 0.226 | 4.159 | 7.612 |
| `signed_set_only` | 5 | 206.596 | 0.233 | 4.313 | 8.322 |
| `dpop_and_signed_set` | 1 | 125.962 | 0.670 | 6.653 | 8.566 |
| `dpop_and_signed_set` | 2 | 140.742 | 0.624 | 5.690 | 9.278 |
| `dpop_and_signed_set` | 3 | 177.966 | 0.567 | 4.734 | 8.120 |
| `dpop_and_signed_set` | 4 | 172.530 | 0.600 | 5.012 | 7.806 |
| `dpop_and_signed_set` | 5 | 206.859 | 0.517 | 4.045 | 7.805 |

---

## 5. Live-Stack Security Sanity Checks

| Check | `baseline` | `dpop_only` | `signed_set_only` | `dpop_and_signed_set` |
| :--- | :---: | :---: | :---: | :---: |
| Forged HS256 JWT rejected (`401`) | PASS | PASS | PASS | PASS |
| Direct `mock-mcp-server` bypass rejected (`403`) | PASS | PASS | PASS | PASS |
| Unauthenticated broker `/events/snapshot` rejected (A1) | PASS | PASS | PASS | PASS |
| DPoP downgrade (`Bearer` with `cnf.jkt`) rejected (`401 dpop_downgrade_detected`) | N/A | PASS | N/A | PASS |
| Wrong DPoP signing key rejected (`401`) | N/A | PASS | N/A | PASS |
| DPoP proof `jti` replay rejected (`401`) | N/A | PASS | N/A | PASS |
| Broker `/events/snapshot` returns `application/secevent+jwt` + `/.well-known/jwks.json` | N/A | N/A | PASS | PASS |

---

## 6. Limitations

1. **Gateway-integrated DPoP vs. Keycloak-issued `cnf.jkt`:** As disclosed in Section 1, Keycloak 26.2 (`realm-arch03`) did not emit `cnf.jkt` on `password`/`client_credentials`/`token-exchange` grants even with `dpop.bound.access.tokens=true`; `dpop_only` and `dpop_and_signed_set` therefore used an in-network RS256 JWKS issuer to exercise live gateway DPoP verification.
2. **Sequential single-client load:** `agent-simulator` issued requests sequentially (`concurrency=1`); multi-worker concurrency throughput is outside B1 scope.
3. **Single-host Docker bridge:** All containers ran on one host (`arch03_isolated_net`); cross-host network jitter is not modeled here (see B2).
