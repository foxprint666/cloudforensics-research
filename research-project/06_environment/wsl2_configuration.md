# WSL2 Configuration (`%USERPROFILE%\.wslconfig`)

> **Purpose:** Safely cap WSL2 VM memory and swap on the `15.71 GiB` host workstation so Docker Desktop and containerized workloads cannot starve Windows 11 or trigger host OOM.

---

## 1. Pre-Configuration State

- **WSL2 Version:** `2.6.3.0` (Kernel `6.6.87.2-1`, WSLg `1.0.71`, default version `2`)
- **Distributions:** `docker-desktop` (WSL2, initially `Stopped`)
- **Existing `%USERPROFILE%\.wslconfig`:** Not present prior to Stage 6 (`NO_WSLCONFIG`).

---

## 2. Applied `.wslconfig` Settings

Written to `%USERPROFILE%\.wslconfig` (UTF-8 without BOM):

```ini
[wsl2]
memory=6GB
swap=3GB
localhostForwarding=true
```

### Setting-by-Setting Rationale

| Setting | Value | Explanation |
| :--- | :--- | :--- |
| `memory` | `6GB` | Caps the WSL2 utility VM at `6 GB` out of `15.71 GiB` total host RAM (~38% of physical RAM). Leaves ~`9.7 GiB` for Windows 11, IDE, and browser processes while providing sufficient headroom for Arch 03 MVRD (`~3.5–4.5 GiB`). **Never** allocate all 16 GB to WSL2. |
| `swap` | `3GB` | Allocates a `3 GB` swap file for the WSL2 VM (`9 GB` total virtual commit ceiling) to absorb transient container build or JVM/database startup spikes without immediate OOM kills. |
| `processors` | *(omitted)* | Automatic CPU allocation: omitting `processors` lets WSL2 dynamically use all `24` logical processors (`16` physical cores) of the i7-13700HX as needed. |
| `localhostForwarding` | `true` | Ensures ports bound to `localhost` inside WSL2/Docker containers are reachable from Windows host tools (`curl`, `httpx`, browser) at `127.0.0.1`. |

---

## 3. Applying & Verifying Changes

- Because `docker-desktop` was `Stopped` when `.wslconfig` was written, starting Docker Desktop initializes the WSL2 VM with the new limits automatically.
- If `.wslconfig` is edited while WSL2 is already running, apply changes with:
  ```powershell
  wsl --shutdown
  ```
  and then restart Docker Desktop.
- **Note on `UNKNOWN`:** Exact memory reclamation behavior under sustained multi-container load (`autoMemoryReclaim` tuning) is `UNKNOWN` until Stage 7 prototype stress testing.
