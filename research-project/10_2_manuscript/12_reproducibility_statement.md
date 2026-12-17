# Stage 10.2 Evidence Freeze & Reproducibility Statement

**Document:** `research-project/10_2_manuscript/12_reproducibility_statement.md`  
**Audit Date:** 2026-12-17  
**Branch:** `stage-10-2-manuscript`  
**Base / HEAD Commit:** `46496ed4ef3556db38e19af660ab8989368bfca3` (`46496ed`)  
**Auditor:** `s102-evidence-auditor`  

---

## 1. Frozen Evidence Inventory

### 1.1 Git Branch & Immutable Ancestor Commits

Verified via `git branch -vv`, `git merge-base --is-ancestor`, and `git show --stat --oneline`:

| Stage | Branch / Ref | Commit Hash | Ancestor of `HEAD` | Commit Message |
| :--- | :--- | :--- | :---: | :--- |
| **Stage 7** | `master`, `origin/master` | `ca84363` | Yes (`True`) | `Stage 7: Complete Architecture 03 PoC, live benchmarks, and research deliverables` |
| **Stage 7.1** | `stage-7-1-hardening`, `origin/stage-7-1-hardening` | `e7814ef` | Yes (`True`) | `Stage 7.1: Security hardening, experimental revalidation, and reviews` |
| **Stage 8** | `stage-8-research-validation`, `origin/stage-8-research-validation` | `a0dc1f2` | Yes (`True`) | `Stage 8: Complete research validation, independent reviews, and tracking updates` |
| **Stage 9** | `stage-9-targeted-validation`, `origin/stage-9-targeted-validation` | `97a40ef` | Yes (`True`) | `Stage 9: Targeted experimental validation (E1-E4), figures, and reviews` |
| **Stage 10.1** | `stage-10-1-remediation`, `stage-10-2-manuscript` (`HEAD`) | `46496ed` | `HEAD` (`True`) | `Stage 10.1: Targeted remediation (A1-A6), experimental revalidation (B1-B4), and independent review` |

- **Historical Raw Data Integrity:** Verified via `git log` and `git show --stat` across `ca84363..46496ed`. Zero historical `.json` or `.csv` raw datasets were modified after their respective stage commits. Commit `46496ed` only stripped the UTF-8 BOM (`\xef\xbb\xbf`) from the first line of `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt` and `research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt`.

### 1.2 SHA-256 Manifest Verification

All four `SHA256SUMS.txt` manifests were verified on `2026-12-17` against raw file bytes using Python `hashlib.sha256`:

| Stage | Manifest Path | Entries Verified | Mismatches | Missing |
| :--- | :--- | :---: | :---: | :---: |
| **Stage 7 Baseline** | [`architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt) | **10 / 10** | 0 | 0 |
| **Stage 7.1 Hardening** | [`architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt) | **16 / 16** | 0 | 0 |
| **Stage 9 (E1–E4)** | [`research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt) | **11 / 11** | 0 | 0 |
| **Stage 10.1 (B1–B4)** | [`research-project/10_1_remediation/08_SHA256SUMS.txt`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/10_1_remediation/08_SHA256SUMS.txt) | **9 / 9** | 0 | 0 |
| **Total** | — | **46 / 46** | **0** | **0** |

### 1.3 Raw Dataset Paths & Exact File Sizes

#### Stage 7 Baseline (`architecture_03/experiments/results/stage7_baseline/`)
| File | Size (bytes) |
| :--- | ---: |
| `benchmark_mode_rfc7662_introspect.json` | 567 |
| `benchmark_mode_sse_local.json` | 545 |
| `benchmark_propagation.json` | 27,342 |
| `benchmark_propagation_trials.csv` | 7,448 |
| `benchmark_race_100.json` | 43,130 |
| `benchmark_race_100_trials.csv` | 13,949 |
| `benchmark_rfc7662_vs_sse.csv` | 259 |
| `benchmark_rfc7662_vs_sse.json` | 1,304 |
| `e2e_milestone5.json` | 2,417 |
| `test_failure_security.json` | 1,212 |
| `SHA256SUMS.txt` | 949 |

#### Stage 7.1 Hardening (`architecture_03/experiments/results/stage7_1_hardening/`)
| File | Size (bytes) |
| :--- | ---: |
| `exp_broker_auth.csv` / `exp_broker_auth.json` | 432 / 1,343 |
| `exp_fail_closed_503.csv` / `exp_fail_closed_503.json` | 235 / 1,982 |
| `exp_gateway_bypass.csv` / `exp_gateway_bypass.json` | 344 / 1,082 |
| `exp_network_resilience.csv` / `exp_network_resilience.json` | 449 / 3,421 |
| `exp_race_expanded.csv` / `exp_race_expanded.json` | 1,250 / 500,294 |
| `exp_rebenchmark_rfc7662_introspect.csv` / `.json` | 1,363 / 68,821 |
| `exp_rebenchmark_sse_local.csv` / `.json` | 1,199 / 67,401 |
| `exp_rfc7662_rebenchmark_comparison.csv` / `.json` | 1,047 / 4,754 |
| `SHA256SUMS.txt` | 1,512 |

#### Stage 9 Targeted Validation (`research-project/09_targeted_experimental_validation/09_raw_results/`)
| File | Size (bytes) |
| :--- | ---: |
| `e1_benchmark_results.json` | 4,213 |
| `e2_netem_results.csv` / `e2_netem_results.json` | 1,625 / 62,013 |
| `e3_multigw_results.csv` / `e3_multigw_results.json` | 1,222 / 7,985 |
| `e3_tree_scaling_results.csv` / `e3_tree_scaling_results.json` | 486 / 1,757 |
| `e4_cached_introspection_comparison.csv` / `.json` | 710 / 275,265 |
| `e4_staleness_sweep.csv` / `e4_staleness_sweep.json` | 662 / 2,680 |
| `SHA256SUMS.txt` | 1,025 |

#### Stage 10.1 Remediation (`research-project/10_1_remediation/07_raw_results/`)
| File | Size (bytes) |
| :--- | ---: |
| `b1_live_crypto_raw.json` / `b1_live_crypto_summary.json` | 226,001 / 39,182 |
| `b2_netem_raw.json` / `b2_netem_summary.json` | 397,068 / 16,240 |
| `b3_distributed_raw.json` / `b3_distributed_summary.json` | 17,305 / 826 |
| `b4_multi_token_raw.json` / `b4_multi_token_summary.json` / `.csv` | 693,138 / 10,420 / 2,597 |
| `08_SHA256SUMS.txt` *(in `research-project/10_1_remediation/`)* | 952 |

---

## 2. Evidence Discrepancy Register (Stages 7–10.1)

All discrepancies across Stages 7–10.1 were audited; none affect raw data integrity, and all methodological/scoping issues were remediated in Stage 10.1 (`A1`–`A6`, `B1`–`B4`):

| ID | Affected Stage(s) | Discrepancy / Limitation | Resolution & Manuscript Rule |
| :--- | :--- | :--- | :--- |
| **DISC-01** | Stage 9 (`E1`) vs. Stage 10.1 (`B1`) | Stage 9 `e1_benchmark_results.json` used `time.monotonic_ns()` (~15.6 ms Windows tick quantization) and offline `TestClient`. | **Superseded by `B1`** (`b1_live_crypto_raw.json`), which uses `time.perf_counter_ns()` (sub-microsecond) on the live Docker stack. Manuscript must cite `B1` for cryptographic overhead, not `E1`. |
| **DISC-02** | Stage 9 (`E2`) vs. Stage 10.1 (`B2`) | Stage 9 `e2_netem_results.json` had `n=5` propagation trials (invalid `p95`/`p99`) and container-wide `TcpRetransSegs`. | **Superseded by `B2`** (`b2_netem_raw.json`), which runs `N=100` trials per condition (`800` total) with `prio`+`u32` link-isolated `tc netem` and SSE-port-isolated `ss -ti`. |
| **DISC-03** | Stage 9 (`E3`) vs. Stage 10.1 (`B3`) | Stage 9 `e3_multigw_results.json` used direct-polled gateways without an L7 LB, `REQUIRE_DPOP=false`, in-memory replay cache, and a `6.2 s` pre-revoke sleep. | **Superseded by `B3`** (`b3_distributed_raw.json`), which uses `nginx-lb` (`:8088`), `redis:7.0-alpine` (`SET EX NX` fail-closed `503`), `REQUIRE_DPOP=true`, and `REQUIRE_SIGNED_SET=true`. |
| **DISC-04** | Stage 9 (`E4`) vs. Stage 10.1 (`B4`) | Stage 9 `e4_cached_introspection_comparison.json` used `K=1` single-token cache (`tree.agent_d`), yielding an upper-bound hit ratio (`97.23%–99.45%`). | **Scoped & extended by `B4`** (`b4_multi_token_raw.json`), which evaluates `K in {1, 50, 500}` across `18,000` live requests. |
| **DISC-05** | Stage 10.1 (`B1`, `B3`) | `quay.io/keycloak/keycloak:26.2` (`realm-arch03`) returned `typ: "Bearer"` without `cnf.jkt` even with `dpop.bound.access.tokens="true"`. | **Disclosed limitation:** `B1` (`dpop_only`, `dpop_and_signed_set`) and `B3` used an in-network RS256 JWKS issuer (`cnf.jkt` tokens) to exercise live `mcp-gateway` DPoP enforcement. |
| **DISC-06** | Stage 8 (`Exp A`) | `0.0468%` Clopper-Pearson upper bound (`N_eff <= 6,400`) applies strictly to **single-host, post-sync** steady state (`7,703 / 8,212` in-window calls succeeded prior to SSE sync). | Manuscript must state the post-sync, single-host scope and distinguish broker ACK from global convergence. |
| **DISC-07** | Stage 7–9 Checksums | Earlier audit notes referenced a non-existent commit `61d69c5`, `stage7_1_hardening/` lacked `SHA256SUMS.txt`, and two manifests had UTF-8 BOMs. | Resolved in Stage 10.1 (`A5`): `61d69c5` removed, `stage7_1_hardening/SHA256SUMS.txt` created, BOMs stripped (`46/46` verified). |
| **DISC-08** | Offline `pytest` Suite | Cross-service `app` package collision across `architecture_03/*` and `test_gateway.py` import-order sensitivity when run after `test_e1_*`. | Must run `pytest` per-service, with `test_gateway.py` listed first in `gateway/tests`. |

---

## 3. Exact Software, Container, and Hardware Environment Inventory

### 3.1 Host Hardware & Virtualization
- **OS:** Microsoft Windows 11 Home Single Language (`10.0.26300`, 64-bit) with WSL2 backend
- **CPU:** 13th Gen Intel(R) Core(TM) i7-13700HX (`16` cores, `24` logical processors)
- **Physical RAM:** `15.71 GiB`
- **Container Engine:** Docker `29.7.2` (build `a7dcaa6`), Docker Compose `v5.4.0`

### 3.2 Python Virtual Environment (`.venv`) & `pyproject.toml`
- **Python Version:** `Python 3.12.13` (`requires-python = ">=3.12,<3.13"` in [`pyproject.toml`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/pyproject.toml))
- **Exact Installed Packages (`.venv` via `importlib.metadata`):**
  - Web / HTTP: `fastapi==0.165.2`, `starlette==1.10.0`, `uvicorn==0.56.0`, `httpx==0.29.0`, `httpcore==1.0.9`, `h11==0.16.0`, `anyio==4.16.0`
  - Validation / Crypto / Auth: `pydantic==2.14.4`, `pydantic_core==2.50.5`, `cryptography==51.0.1`, `PyJWT==2.15.1`, `cffi==2.1.1`
  - Datastores: `psycopg==3.3.9`, `psycopg-binary==3.3.9`, `psycopg-pool==3.3.3`, `redis==5.3.1`
  - Testing / Telemetry / Plotting: `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `opentelemetry-api==1.46.1`, `matplotlib==3.11.2`, `numpy==2.5.5`

### 3.3 Service `requirements.txt` & Dockerfiles (`architecture_03/`)
All four Python service images build from `FROM python:3.12-slim`:

| Service | Dockerfile | `requirements.txt` Constraints |
| :--- | :--- | :--- |
| `revocation-broker` | [`architecture_03/revocation-broker/Dockerfile`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/Dockerfile) | `fastapi>=0.115.0,<1.0.0`, `pydantic>=2.10.0,<3.0.0`, `uvicorn[standard]>=0.32.0,<1.0.0`, `psycopg[binary]>=3.2.0,<4.0.0`, `psycopg-pool>=3.2.0,<4.0.0`, `httpx>=0.28.0,<1.0.0`, `PyJWT[crypto]>=2.10.0,<3.0.0` |
| `mcp-gateway` | [`architecture_03/gateway/Dockerfile`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/Dockerfile) | `fastapi>=0.115.0,<1.0.0`, `uvicorn[standard]>=0.30.0,<1.0.0`, `pydantic>=2.10.0,<3.0.0`, `httpx>=0.28.0,<1.0.0`, `PyJWT[crypto]>=2.10.0,<3.0.0`, `redis>=5.0.0,<6.0.0` |
| `mock-mcp-server` | [`architecture_03/mock-resource/Dockerfile`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/Dockerfile) | `fastapi>=0.115.0,<1.0.0`, `uvicorn[standard]>=0.30.0,<1.0.0`, `pydantic>=2.10.0,<3.0.0`, `httpx>=0.28.0,<1.0.0` |
| `agent-simulator` | [`architecture_03/agent-simulator/Dockerfile`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/agent-simulator/Dockerfile) | `httpx>=0.28.0,<1.0.0`, `pydantic>=2.10.0,<3.0.0`, `pyjwt[crypto]>=2.9.0,<3.0.0` |

### 3.4 Docker Compose Infrastructure Images & Resource Limits
From [`infrastructure/compose/arch03.compose.yaml`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml) and [`infrastructure/compose/arch03.b3.compose.yaml`](file:///C:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.b3.compose.yaml):

| Service | Container Name | Image | CPU / Memory Limit | Port(s) |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` | `arch03-postgres` | `postgres:16-alpine` | `0.50` / `384M` | `5432` (internal) |
| `keycloak` | `arch03-keycloak` | `quay.io/keycloak/keycloak:26.2` | `1.50` / `1280M` (`-Xms512m -Xmx896m`) | `127.0.0.1:8080`, `127.0.0.1:9000` |
| `revocation-broker` | `arch03-revocation-broker` | `arch03-revocation-broker:local` (`python:3.12-slim`) | `0.50` / `384M` | `127.0.0.1:8001` |
| `mcp-gateway` | `arch03-mcp-gateway` | `arch03-mcp-gateway:local` (`python:3.12-slim`) | `0.50` / `384M` | `127.0.0.1:8002` |
| `mcp-gateway-2` *(B3)* | `arch03-mcp-gateway-2` | `arch03-mcp-gateway:local` (`python:3.12-slim`) | `0.50` / `384M` | `127.0.0.1:8004` |
| `mock-mcp-server` | `arch03-mock-mcp-server` | `arch03-mock-mcp-server:local` (`python:3.12-slim`) | `0.50` / `256M` | `8003` (`127.0.0.1:8003` in B3) |
| `agent-simulator` | `arch03-agent-simulator` | `arch03-agent-simulator:local` (`python:3.12-slim`) | `0.50` / `256M` | — |
| `redis` *(B3)* | `arch03-redis` | `redis:7.0-alpine` | `0.25` / `128M` | `6379` (internal) |
| `nginx-lb` *(B3)* | `arch03-lb` | `nginx:1.27-alpine` | `0.25` / `96M` | `127.0.0.1:8088` |

---

## 4. Step-by-Step Reproducibility Instructions

### 4.1 Offline Unit & Security Test Suite (`82 / 82` Verified on `2026-12-17`)
Run each service in a separate `pytest` invocation (to avoid top-level `app` namespace collisions), and list `test_gateway.py` first in `gateway/tests`:

```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py architecture_03/gateway/tests/test_b3_redis_dpop.py architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py architecture_03/gateway/tests/test_security_a1_a2.py -q
.venv\Scripts\python.exe -m pytest architecture_03/revocation-broker/tests -q
.venv\Scripts\python.exe -m pytest architecture_03/mock-resource/tests -q
.venv\Scripts\python.exe -m pytest architecture_03/agent-simulator/tests -q
```
*Expected:* `43 passed` (gateway) + `25 passed` (revocation-broker) + `7 passed` (mock-resource) + `7 passed` (agent-simulator) = **`82 passed, 0 failed`**.

### 4.2 Checksum Verification
Verify all 46 raw evidence files across all four manifests:
```powershell
.venv\Scripts\python.exe -c "import hashlib, pathlib; manifests=['architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt','architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt','research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt','research-project/10_1_remediation/08_SHA256SUMS.txt']; [print(m, sum(hashlib.sha256((pathlib.Path(m).parent/l.split(None,1)[1]).read_bytes()).hexdigest()==l.split(None,1)[0] for l in pathlib.Path(m).read_text().splitlines() if l.strip()), '/', len([l for l in pathlib.Path(m).read_text().splitlines() if l.strip()])) for m in manifests]"
```

### 4.3 Live Docker Workloads (`B1`–`B4`)

Ensure `.env` is configured from `.env.example` before starting any Compose stack.

1. **B1 — Live-Stack Cryptographic Benchmark (`b1_live_crypto_benchmark.py`):**
   ```powershell
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments build
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml up -d
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments run -d --name b1-sim --no-deps agent-simulator python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode baseline --out /tmp/unused.json --serve-jwks
   docker exec b1-sim python -m architecture_03.experiments.workloads.b1_live_crypto_benchmark --mode baseline --reps 5 --n 200 --revocations-per-rep 10 --out /results/b1_baseline.json
   # Repeat for --mode dpop_only, signed_set_only, dpop_and_signed_set (with matching gateway env flags)
   docker rm -f b1-sim
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml down
   ```

2. **B2 — Kernel `tc netem` Network Fault Revalidation (`b2_netem_revalidation.py`):**
   ```powershell
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml up -d --build --wait
   .venv\Scripts\python.exe architecture_03/experiments/workloads/b2_netem_revalidation.py
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml down
   ```

3. **B3 — Load-Balanced Multi-Gateway & Distributed Redis DPoP (`b3_distributed_validation.py`):**
   ```powershell
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.b3.compose.yaml up -d --build --wait
   .venv\Scripts\python.exe architecture_03/experiments/workloads/b3_distributed_validation.py
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.b3.compose.yaml down
   ```

4. **B4 — Multi-Token E4 Comparison (`b4_multi_token_benchmark.py`):**
   ```powershell
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments up -d --build --wait
   # Run b4_multi_token_benchmark.py inside arch03-agent-simulator across K in {1, 50, 500} and the 4 enforcement modes
   docker compose --env-file .env -f infrastructure/compose/arch03.compose.yaml --profile experiments down
   ```
