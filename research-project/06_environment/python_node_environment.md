# Python & Node.js Local Environment

> **Purpose:** Document the workspace-isolated Python 3.12 environment managed by `uv` and the non-global Node.js / `npm.cmd` workflow under Windows 11 PowerShell's `Restricted` execution policy.

---

## 1. Python 3.12 Setup via `uv`

Global system Python is `3.14.3`, which triggers C-extension build failures on Windows for several ecosystem packages (`TDR-10`). To isolate the workspace without modifying global Python:

1. **Install & Pin Python 3.12:**
   ```powershell
   uv python install 3.12
   uv python pin 3.12
   ```
   - Observed result: `CPython 3.12.13` pinned in `.python-version`.
2. **Create Workspace Virtual Environment (`.venv`):**
   ```powershell
   uv venv --python 3.12
   ```
   - Created `.venv` at workspace root (`.\.venv\Scripts\python.exe --version` -> `Python 3.12.13`).
3. **Minimal Dependency Lock & Compatibility Check:**
   - Root [`pyproject.toml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/pyproject.toml) pins `requires-python = ">=3.12,<3.13"` with base validation dependencies (`fastapi`, `pydantic`, `httpx`) and `package = false` (no Arch 03 business logic).
   - `uv lock` and `uv sync` resolved and installed 15 packages cleanly into `.venv`:
     - `fastapi==0.165.2`
     - `pydantic==2.14.4` (`pydantic-core==2.50.5`)
     - `httpx==0.29.0`
   - Verification command:
     ```powershell
     .\.venv\Scripts\python.exe -c "import fastapi, pydantic, httpx; print('OK:', fastapi.__version__, pydantic.__version__, httpx.__version__)"
     # Output: OK: 0.165.2 2.14.4 0.29.0
     ```

### Daily Python Workflow (Without Global Installs)
- Add a dependency: `uv add <package>`
- Run a script in `.venv`: `uv run python <script.py>` or `.\.venv\Scripts\python.exe <script.py>`
- Sync from lockfile: `uv sync`
- Never use `pip install` against global Python `3.14.3`.

---

## 2. Node.js & `npm.cmd` Workflow (No Global Installs)

- **Observed Versions:**
  - `node -v` -> `v24.13.0`
  - `npm.cmd -v` -> `11.6.2`
- **PowerShell `Restricted` Policy Workaround:**
  - Windows PowerShell has all execution policy scopes `Undefined` (effective `Restricted`), which blocks `npm.ps1` and `npx.ps1`.
  - Always invoke `npm.cmd` and `npx.cmd` in PowerShell (or run inside `cmd.exe` / WSL2 / Docker).
- **Local-Only Package Workflow (No `npm install -g`):**
  - Initialize/install project-local tools in `package.json` (`devDependencies`) and run via `npx.cmd <tool>` or `npm.cmd exec -- <tool>`.
  - Node-based MCP or UI tooling compatibility with Node `v24.13.0` for future prototypes is `UNKNOWN` until specific packages are selected in Stage 7.
