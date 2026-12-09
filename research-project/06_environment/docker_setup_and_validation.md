# Docker Setup & Validation

> **Purpose:** Document the Docker Desktop / Compose v5.4.0 status, the minimal Stage 6 healthcheck-test Compose stack, and exact verification commands.

---

## 1. Observed Docker Status

| Component | Observed Value / Status | Notes |
| :--- | :--- | :--- |
| **Docker CLI** | `29.7.2` (build `a7dcaa6`) | Installed; Buildx `v0.36.1-desktop.1`, Compose `v5.4.0` |
| **Docker Windows Service** | `com.docker.service`: `Stopped` (`StartType: Manual`) | Requires interactive/elevated start |
| **WSL2 Distro** | `docker-desktop`: `Stopped` (WSL2) | Will initialize with `6GB` RAM / `3GB` swap from `.wslconfig` on start |
| **Docker Daemon (`docker info`)** | **BLOCKED (Daemon Not Running)** | `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.` |
| **Automated Launch Attempt** | `Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"` | Launched without error, but no `Docker Desktop` process remained running after 60s (requires interactive user UAC/GUI session or service start) |

---

## 2. Minimal Healthcheck-Test Stack

Created [`infrastructure/docker/healthcheck-test/compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/docker/healthcheck-test/compose.yaml):
- **Image:** `alpine:3.21` (`s6-healthcheck-probe`)
- **Isolated Bridge Network:** `probe_net` (`driver: bridge`)
- **Named Volume:** `probe_data` mounted at `/var/lib/probe`
- **Healthcheck:** `grep -q healthy /var/lib/probe/status.txt` (`interval: 5s`, `timeout: 3s`, `retries: 3`, `start_period: 2s`)
- **Memory Limit:** `64M` (`67108864` bytes)

### Offline Schema Validation (Passed)
```powershell
docker compose -f infrastructure/docker/healthcheck-test/compose.yaml config
```
- **Result:** Exit code `0` — Compose YAML syntax, volume, bridge network, healthcheck, and memory limit validated cleanly.

### Live Execution Status
- **Status:** **PENDING USER INTERACTIVE DOCKER START** (blocked in headless/non-elevated session because `com.docker.service` is stopped and Docker Desktop did not stay running after `Start-Process`).
- **Pull / Runtime Compatibility:** Exact `alpine:3.21` pull speed and live container startup under the new `6GB` `.wslconfig` remain `UNKNOWN` until the user starts Docker Desktop interactively.

---

## 3. Exact Verification Commands (Run After Starting Docker Desktop)

1. Start Docker Desktop from the Windows Start Menu (approve any UAC prompt / sign-in if prompted) and wait until the whale icon is steady.
2. Verify daemon & WSL2 memory cap:
   ```powershell
   docker info
   wsl -l -v
   ```
3. Run the healthcheck test and tear down cleanly:
   ```powershell
   docker compose -f infrastructure/docker/healthcheck-test/compose.yaml up -d --wait
   docker compose -f infrastructure/docker/healthcheck-test/compose.yaml ps
   docker compose -f infrastructure/docker/healthcheck-test/compose.yaml down -v
   ```
   Expected `ps` state: `s6-healthcheck-probe` shows `(healthy)`.
