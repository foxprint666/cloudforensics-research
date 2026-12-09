# Resource Budget & Monitoring Plan (Stage 6)

**Host Baseline:** [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md)  
**Target Workstation:** Windows 11 Home (`10.0.26200`), Intel Core i7-13700HX (16C/24T), **15.71 GiB RAM (3.07 GiB free at inspection)**, **277.48 GB free SSD** (`C:`), WSL2 `2.6.3.0` + Docker Desktop `29.7.2`.

---

## 1. Memory Budget Analysis (15.71 GiB Host Ceiling)

At inspection, Windows 11 + active desktop applications consumed **~12.64 GiB**, leaving only **3.07 GiB** free. Therefore, **closing heavy host applications (browsers, extra IDE windows) is a mandatory pre-flight step** before starting Docker Desktop and the Architecture 03 stack.

| Workload Layer | Memory Allocation | Notes |
| :--- | :---: | :--- |
| **Windows 11 OS + Minimal Terminal/Editor** | ~6.5–8.0 GiB | Achievable after closing browser tabs and background desktop apps |
| **WSL2 `docker-desktop` Linux VM Overhead** | ~0.8–1.2 GiB | Base Linux kernel + Docker daemon inside WSL2 |
| **Arch 03 `postgres` (`postgres:16-alpine`)** | 384 MiB limit (128 MiB res.) | Lightweight relational store for Keycloak |
| **Arch 03 `keycloak` (`26.2`)** | 1,280 MiB limit (640 MiB res.) | `JAVA_OPTS_APPEND="-Xms512m -Xmx896m"` leaves ~384 MiB native/metaspace headroom |
| **Arch 03 `revocation-broker` (`python:3.12-slim`)** | 384 MiB limit (64 MiB res.) | In-memory DAG (<50 MB at $10^5$ `jti`s) + SQLite WAL + FastAPI/SSE |
| **Arch 03 `mcp-gateway` (`python:3.12-slim`)** | 384 MiB limit (64 MiB res.) | Local $O(1)$ `jti` `set` + JWKS cache + `httpx` proxy |
| **Arch 03 `mock-mcp-server` (`python:3.12-slim`)** | 256 MiB limit (48 MiB res.) | Lightweight mock MCP tool endpoints |
| **Arch 03 `agent-simulator` (`--profile experiments`)** | 256 MiB limit (48 MiB res.) | On-demand `asyncio` load generator (20–50 RPS/branch) |
| **Total Arch 03 Container Limits** | **2,944 MiB (~2.88 GiB)** | Combined with WSL2 VM (~1.0 GiB) = **~3.9 GiB** (fits within `5GB–6GB` `.wslconfig` cap) |

### Mutual Exclusion Rule (Arch 03 vs. Arch 02)
- **Never** run Architecture 03 (`~3.9 GiB` WSL2 total) concurrently with Architecture 02 (`~3.75 GB` `ingest-stitch` or `~4.85 GB` `workbench`). Always run `docker compose down` before switching stacks.

---

## 2. CPU & Disk Budget

- **CPU:** The i7-13700HX provides **16 physical cores / 24 logical processors**. Arch 03 container CPU limits sum to **4.00 vCPU** (`keycloak`: 1.50, others: 0.50 each), leaving >80% host CPU headroom.
- **Disk (`277.48 GB` free on `C:`):**
  - Base Docker images (`keycloak:26.2`, `postgres:16-alpine`, `python:3.12-slim`, `maven:3.9-eclipse-temurin-21` builder): **~2.5–3.5 GB**.
  - Arch 03 persistent volumes (`arch03_pg_data`, `arch03_broker_data`, `arch03_experiment_results`): **< 2 GB**.
  - **Maintenance Rule:** Run `docker image prune -f` and `docker builder prune -f` after Stage 7 SPI builds to prevent dangling layers from eroding disk headroom.

---

## 3. Pre-Flight & Runtime Monitoring Protocol

### A. Pre-Flight Host Check (Before `docker compose up -d`)
Verify at least **5.0 GiB** of free physical RAM on Windows before starting the stack:
```powershell
Get-CimInstance Win32_OperatingSystem | Select-Object @{N='FreeGiB';E={[math]::Round($_.FreePhysicalMemory/1MB,2)}}, @{N='TotalGiB';E={[math]::Round($_.TotalVisibleMemorySize/1MB,2)}}
```

### B. Container & JVM Health Monitoring (During Lab Runs)
1. **Live Container Memory/CPU:**
   ```powershell
   docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
   ```
2. **Keycloak Readiness & Metrics:** Poll `http://127.0.0.1:9000/health/ready` and `http://127.0.0.1:9000/metrics` to confirm JVM heap usage stays below `-Xmx896m` without GC thrashing.
3. **Fail-Fast Thresholds:**
   - If `arch03-keycloak` memory exceeds **90%** of `1280M` (`> 1,152 MiB`) or triggers container restart (`OOMKilled: true` in `docker inspect`), abort the benchmark run and close additional host applications before retrying.
   - If host `FreeGiB` drops below **1.0 GiB** during a benchmark run, pause `agent-simulator` to prevent Windows pagefile thrashing from distorting `L_prop` latency measurements.
