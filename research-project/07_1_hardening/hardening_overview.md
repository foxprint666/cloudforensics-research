# Stage 7.1 Hardening Overview & Baseline Preservation

## 1. Git & Branch Metadata

- **Baseline Commit**: `ca84363` (`Stage 7: Complete Architecture 03 PoC, live benchmarks, and research deliverables`)
- **Hardening Branch**: `stage-7-1-hardening` (branched from `ca84363`)
- **Preservation Directories**:
  - `architecture_03/experiments/results/stage7_baseline/` (immutable copies of all 10 Stage 7 `.json` and `.csv` outputs + `SHA256SUMS.txt`)
  - `architecture_03/experiments/results/stage7_1_hardening/` (for Stage 7.1 experiment outputs)
  - `architecture_03/experiments/reports/stage7_1/` (for Stage 7.1 reports)
  - `research-project/07_1_hardening/` (for Stage 7.1 research & hardening documentation)

## 2. Environment Versions

| Component | Version |
| :--- | :--- |
| **Host OS** | Microsoft Windows NT 10.0.26300.0 (Windows 11, Build 26300.9974) |
| **WSL2** | `2.6.3.0` (Kernel `6.6.87.2-1`, WSLg `1.0.71`) |
| **Docker** | `29.7.2` (build `a7dcaa6`) |
| **Docker Compose** | `v5.4.0` |
| **Host Python** | `3.14.3` |

## 3. Docker Image Versions & Digests

| Repository | Tag | Image ID | Digest (`sha256`) |
| :--- | :--- | :--- | :--- |
| `arch03-revocation-broker` | `local` | `b357013a215f` | `sha256:b357013a215f62e01f50ba4ad8ec789d2dc115e36def43fd14101a683b3e5f55` |
| `arch03-mcp-gateway` | `local` | `df59beb192a2` | `sha256:df59beb192a2b07c734871f3f1f2060f746db126bf89ffa13045d3e4` |
| `arch03-mock-mcp-server` | `local` | `c662de848e1d` | `sha256:c662de848e1d35383c99e98b2d166a3fe0618ca1048a826d4ebef89284ea81a5c9` |
| `arch03-agent-simulator` | `local` | `27a2478f4f13` | `sha256:27a2478f4f1319eb1bf675922a2f6ef0c96041548c01054292e1aa063571b3cd` |
| `quay.io/keycloak/keycloak` | `26.2` | `4883630ef9db` | `sha256:4883630ef9db14031cde3e60700c9a9a8eaf1b5c24db1589d6a2d43de38ba2a9` |
| `postgres` | `16-alpine` | `57c72fd2a128` | `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777` |
| `python` | `3.12-slim` | `5b5fe805d367` | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` |

## 4. Compose & Service Configuration (`infrastructure/compose/arch03.compose.yaml`)

- **Compose Project Name**: `arch03-lab`
- **Network**: `arch03_isolated_net` (`bridge` driver)
- **Volumes**: `arch03_pg_data`, `arch03_broker_data`, `arch03_experiment_results`
- **Services & Resource Caps** (Total container memory limit: `2,944 MiB` / `~2.88 GiB`):
  - `postgres` (`postgres:16-alpine`): `0.50` CPU, `384M` RAM limit (`128M` reservation)
  - `keycloak` (`quay.io/keycloak/keycloak:26.2`): `1.50` CPU, `1280M` RAM limit (`640M` reservation), `JAVA_OPTS_APPEND="-Xms512m -Xmx896m -XX:+UseG1GC"`, ports `127.0.0.1:8080`, `127.0.0.1:9000`
  - `revocation-broker` (`arch03-revocation-broker:local`): `0.50` CPU, `384M` RAM limit (`64M` reservation), `SSE_HEARTBEAT_SEC=2`, `BROKER_DB_PATH=/data/broker_lineage.db`, port `127.0.0.1:8001`
  - `mcp-gateway` (`arch03-mcp-gateway:local`): `0.50` CPU, `384M` RAM limit (`64M` reservation), `ENFORCEMENT_MODE=${ENFORCEMENT_MODE:-broker_sse}`, port `127.0.0.1:8002`
  - `mock-mcp-server` (`arch03-mock-mcp-server:local`): `0.50` CPU, `256M` RAM limit (`48M` reservation), internal port `8003`
  - `agent-simulator` (`arch03-agent-simulator:local`, profile `experiments`): `0.50` CPU, `256M` RAM limit (`48M` reservation), `RANDOM_SEED=${RANDOM_SEED:-42}`

## 5. Stage 7 Baseline SHA-256 Hashes

Recorded in `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt`:

```text
b758e71cb89ac95d120ca55408553f1bfcb4deeb934ef2b1375de705a892f9e8  benchmark_mode_rfc7662_introspect.json
c99c25ebfaf1edb5a074d444b1c69fc209b52806390ea525d1523d17b52e5b7f  benchmark_mode_sse_local.json
3421b4705ce516522c2696a7f74f7fe8565d05c6be4955030101197e3a32b3ff  benchmark_propagation.json
f452f516a14e483242d66d697199151fe0f24ec142e166fbab9f8b7fd919ed70  benchmark_propagation_trials.csv
73855e2b78a1fc46457f9f5f299b5c1f1c565221465b90286712b699dfe02dfa  benchmark_race_100.json
1d8fa8babb3d01367d9091e79d7b7feb75ea4401e8d390ae201014d3e40f7a48  benchmark_race_100_trials.csv
56cbd5ba502116522c26995090207dc252001e0e40f487f61766eecdb933dee818  benchmark_rfc7662_vs_sse.csv
845ec5159f3e9d143b60eaed92dbebd36bb980dcd21f317a5f6c0d4aeda9567f  benchmark_rfc7662_vs_sse.json
2abc0252a1562a8252eb461dbdf6c83344cc4561618304dafb416bf7fb556348  e2e_milestone5.json
9d6e6d45f45eea3465319d24702f3fa5649fd44d6136fcaddc5eced54c84adf5  test_failure_security.json
```
