# Developer Environment Inventory

> **Scope**: Non-invasive inspection of the local development machine and software toolchain for Stage 5 (Establish the Actual Development Environment). Personal paths, usernames, and unrelated system details are omitted.

## 1. Hardware Specifications

| Component | Observed Value | Notes |
|---|---|---|
| **CPU** | 13th Gen Intel(R) Core(TM) i7-13700HX | 16 physical cores / 24 logical processors; 2100 MHz base clock |
| **Installed RAM** | 15.71 GiB (16,478,072 KB) | ~16 GB class |
| **Available RAM (at inspection)** | 3.07 GiB (3,223,112 KB) | ~12.64 GiB in use by host OS and active applications |
| **Discrete GPU** | NVIDIA GeForce RTX 5050 Laptop GPU | 8,151 MiB (~8 GB) VRAM (`nvidia-smi`); 7,910 MiB free; driver 610.74 |
| **Integrated GPU** | Intel(R) UHD Graphics | WMI driver `32.0.101.7088` |
| **Active Storage (`C:`)** | 951.65 GB total / 277.48 GB free | ~29.2% free headroom |

## 2. Operating System & Virtualization

| Layer | Status / Version | Notes |
|---|---|---|
| **OS** | Microsoft Windows 11 Home Single Language | Version `10.0.26200` (Build `26200`) |
| **PowerShell Execution Policy** | `Restricted` | Blocks `.ps1` shims (e.g., `npm.ps1`); `.cmd` / `.exe` invocations work |
| **WSL2** | Installed — WSL `2.6.3.0`, Kernel `6.6.87.2-1`, WSLg `1.0.71` | Default version: `2` |
| **WSL Distributions** | `docker-desktop` (WSL2, `Stopped`) | No general-purpose Linux distribution (e.g., Ubuntu) installed |
| **Docker CLI** | `29.7.2` (build `a7dcaa6`) | Installed |
| **Docker Compose** | `v5.4.0` | Installed |
| **Docker Daemon** | **Not running** | Docker Desktop / `docker-desktop` WSL2 distro is currently stopped |

## 3. Language Runtimes & Package Managers

| Tool | Status / Version | Notes |
|---|---|---|
| **Python** | `3.14.3` (`python`, `python3`, `py`) | `pip 25.3` installed |
| **uv** | `0.10.11` | Installed |
| **Node.js** | `v24.13.0` | Installed |
| **npm** | `11.6.2` | Functional via `npm.cmd` (or `cmd.exe`); `npm.ps1` blocked under `Restricted` PowerShell policy |
| **Go** | Not installed | — |

## 4. Cloud, Kubernetes, Data & CLI Tooling

| Tool | Status / Version | Notes |
|---|---|---|
| **git** | `2.54.0.windows.1` | Installed |
| **kubectl** | Client `v1.36.1` (Kustomize `v5.8.1`) | Installed; no local cluster tool (`kind`/`k3d`) present |
| **kind** | Not installed | — |
| **k3d** | Not installed | — |
| **opa** | Not installed | — |
| **duckdb** | Not installed | — |
| **sqlite3** | Not installed | (Python stdlib `sqlite3` may still be used via Python) |
| **terraform** | Not installed | — |
| **helm** | Not installed | — |
| **az / aws / gcloud** | Not installed | — |
| **rg (ripgrep)** | Not installed | — |

---

## Resource Constraints

1. **RAM Ceiling (~15.7 GiB total, ~3.1 GiB free at inspection)**: This is the primary hardware bottleneck. Running Docker Desktop (WSL2 VM), a local Kubernetes cluster (`kind`/`k3d`), an IDE, and heavy data/ML workloads simultaneously will quickly exhaust physical memory and trigger swap/OOM pressure. Containerized services and local test stacks must be kept lean and memory-capped.
2. **GPU / VRAM Availability (8,151 MiB / ~8 GB VRAM, RTX 5050 Laptop)**: Sufficient for small-to-medium local inference, embeddings, or quantized models (~4–7B), but unsuitable for large unquantized LLMs or heavy concurrent GPU workloads.
3. **WSL2 / Docker Readiness (Installed, Currently Stopped)**: WSL2 (`2.6.3.0`) and Docker (`29.7.2` + Compose `v5.4.0`) are installed, but the Docker daemon is not running and no general-purpose Linux distro (e.g., Ubuntu) is provisioned. Starting Docker Desktop is required before any container builds or `kind`/`k3d` usage, and PowerShell's `Restricted` execution policy blocks `.ps1` wrappers like `npm.ps1` unless bypassed or run via `.cmd`.
4. **Disk Headroom (277.48 GB free on `C:`)**: Comfortable for source code, Python/Node dependencies, and moderate container images/datasets, though large VM images or multi-gigabyte forensic corpora will require periodic image/cache pruning.
