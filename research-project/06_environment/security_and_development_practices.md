# Security & Development Practices

> **Purpose:** Establish baseline secret hygiene, dependency isolation, least-privilege container defaults, and PowerShell-safe execution practices for Stage 6 and downstream prototype work.

---

## 1. Secret & Artifact Hygiene (`.gitignore` & `.env.example`)

- **Root [`.gitignore`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/.gitignore):**
  - Excludes secret/credential files: `.env`, `.env.local`, `.env.*.local`, `*.pem`, `*.key`, `*.crt`.
  - Excludes Python & tool caches: `.venv/`, `venv/`, `__pycache__/`, `*.py[cod]`, `.pytest_cache/`, `.ruff_cache/`, `.mypy_cache/`, `.coverage`, `htmlcov/`.
  - Excludes Node artifacts: `node_modules/`, `npm-debug.log*`.
  - Excludes local data/logs/DBs: `data/`, `logs/`, `*.log`, `*.sqlite`, `*.sqlite3`, `*.duckdb`.
  - Excludes OS/editor metadata: `.DS_Store`, `Thumbs.db`, `.vscode/`, `.idea/`.
- **Root [`.env.example`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/.env.example):**
  - Contains **synthetic placeholders only** (e.g., `dev_db_placeholder`, `replace-with-local-dev-password`).
  - Never commit real API keys, tokens, or passwords to `.env.example` or any tracked file.

---

## 2. Dependency & Toolchain Isolation

- **Python:** Always use the workspace `.venv` (`Python 3.12.13`) managed via `uv` and locked in `uv.lock`. Do not install packages into global Python `3.14.3`.
- **Node.js:** Install packages locally per project (`devDependencies`) and invoke via `npm.cmd` / `npx.cmd`. Avoid `npm install -g`.
- **PowerShell Execution Policy:** Keep Windows PowerShell at its default `Restricted` policy rather than weakening machine-wide policy; invoke `.cmd` / `.exe` binaries directly or run scripts inside WSL2/Docker.

---

## 3. Container & Network Safety Defaults

- **Bridge Network Isolation:** Compose stacks must declare explicit project bridge networks (e.g., `probe_net` in [`compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/docker/healthcheck-test/compose.yaml)) instead of attaching unrelated services to the default bridge or `host` network.
- **Resource Limits:** Always set explicit `deploy.resources.limits.memory` caps on containers so a single runaway container cannot exhaust the `6GB` WSL2 VM ceiling.
- **Healthchecks & Clean Teardown:** Include explicit `healthcheck` definitions and clean up test volumes with `docker compose down -v`.
- **Local-Only Binding:** Bind development service ports to `127.0.0.1` (`localhost`) rather than `0.0.0.0` where feasible to avoid exposing unhardened local services on LAN interfaces.
