# Setup & Recovery Guide (Clean-Machine Reproducibility)

> **Purpose:** Step-by-step instructions to reproduce the Stage 6 local development environment from a clean Windows 11 workstation and recover from common WSL2, Docker, or Python environment failures.

---

## 1. Clean-Machine Setup Procedure

1. **Configure WSL2 Memory Limits (`%USERPROFILE%\.wslconfig`):**
   Create `%USERPROFILE%\.wslconfig` (UTF-8 without BOM):
   ```ini
   [wsl2]
   memory=6GB
   swap=3GB
   localhostForwarding=true
   ```
2. **Start Docker Desktop:**
   Launch Docker Desktop interactively (approve UAC if prompted) and verify:
   ```powershell
   docker info
   docker compose -f infrastructure/docker/healthcheck-test/compose.yaml up -d --wait
   docker compose -f infrastructure/docker/healthcheck-test/compose.yaml down -v
   ```
3. **Provision Python 3.12 Workspace via `uv`:**
   From the repository root:
   ```powershell
   uv python install 3.12
   uv python pin 3.12
   uv venv --python 3.12
   uv sync
   .\.venv\Scripts\python.exe --version
   ```
4. **Create Local `.env` from Template:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Replace all `replace-with-*` placeholders in `.env` with local dev-only values (`.env` is gitignored).
5. **Node.js Commands (PowerShell `Restricted` Policy):**
   Always use `npm.cmd` and `npx.cmd` instead of `npm` / `npx` in Windows PowerShell.

---

## 2. Recovery Procedures

| Failure Mode | Symptom | Recovery Steps |
| :--- | :--- | :--- |
| **Docker daemon unreachable** | `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.` | Start Docker Desktop from Start Menu (or `Start-Service com.docker.service` in elevated PowerShell), then wait 15–30s and re-run `docker info`. |
| **WSL2 memory bloat / host lag** | Host RAM exhausted (`<1 GB` free) or `vmmemWSL` consuming excessive RAM | Verify `%USERPROFILE%\.wslconfig` has `memory=6GB`, then run `wsl --shutdown` and restart Docker Desktop. |
| **Stale Compose containers / volumes** | Port conflicts or corrupted local DB state | Run `docker compose -f <file> down -v --remove-orphans` and prune unused images with `docker image prune -f`. |
| **Corrupted `.venv` or wrong Python version** | `python --version` shows `3.14.3` or import errors | Run `uv venv --python 3.12 --clear` followed by `uv sync`. Always invoke `.\.venv\Scripts\python.exe` or `uv run python`. |
| **PowerShell blocks `npm` / `npx`** | `cannot be loaded because running scripts is disabled on this system` | Use `npm.cmd` / `npx.cmd` instead of `.ps1` shims; do not weaken system-wide `ExecutionPolicy`. |
