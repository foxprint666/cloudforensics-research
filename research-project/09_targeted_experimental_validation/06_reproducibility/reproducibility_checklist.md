# Stage 9 Reproducibility Checklist (`09_targeted_experimental_validation`)

## 1. Git Lineage & Branch State
- **Stage 9 Working Branch:** `stage-9-targeted-validation`
- **Base Commit (`HEAD` at Stage 9 start):** `a0dc1f29bd134051074b8ec2e5586c2fafcb510f` (`Stage 8: Complete research validation, independent reviews, and tracking updates`)
- **Ancestor & Stage 9 Milestones:**
  - `ca84363` — `Stage 7: Complete Architecture 03 PoC, live benchmarks, and research deliverables`
  - `e7814ef` — `Stage 7.1: Security hardening, experimental revalidation, and reviews`
  - `a0dc1f2` — `Stage 8: Complete research validation, independent reviews, and tracking updates`
  - `97a40ef` — `Stage 9: Targeted experimental validation (E1-E4), figures, and reviews`

---

## 2. Host Hardware, WSL2 Limits & Software Versions

| Component | Observed Value |
| :--- | :--- |
| **Host OS** | Windows 11 + WSL2 |
| **WSL2 Kernel** | `6.6.87.2-microsoft-standard-WSL2` (`tc netem` / `sch_netem` supported) |
| **Total Host RAM** | `16,478,072 KB` (~`15.71 GiB`) |
| **Pre-Run Free RAM** | `4,789,532 KB` (~`4.57 GiB`; strict single-stack serialization enforced) |
| **Docker Engine** | `Docker version 29.7.2, build a7dcaa6` |
| **Python Runtime** | `Python 3.12.13` (`.venv\Scripts\python.exe`) |
| **Figure / Analysis Packages** | `matplotlib==3.11.2`, `numpy==2.5.5` |

---

## 3. Raw Experimental Artifacts & SHA-256 Checksums

Manifest file: [`SHA256SUMS.txt`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt) (UTF-8 without BOM, 11 entries, `1,025 B`; normalized in Stage 10.1 A5)

| File | Size (B) | SHA-256 |
| :--- | :---: | :--- |
| `e1_benchmark_results.json` | 4,213 | `3686eecb73488abb5b17c51462af006cde05bb19149a43604657b1632d12db89` |
| `e2_netem_results.csv` | 1,625 | `d470117648310ae48d19fa3fa26f31f450b22fdee33bbd9e54c8e0da73dc9585` |
| `e2_netem_results.json` | 62,013 | `72fe52205c2659c6b6d4eb6b06f322154701944e102c992575ea86a40cce514f` |
| `e3_multigw_results.csv` | 1,222 | `75fbddf6a1500372ed7ef70cd3ae4572c752630a11a1ad9eb739420907820ec6` |
| `e3_multigw_results.json` | 7,985 | `47c8cc3593c79c9dec40bad79c85bc5c5b799257999e7658db4f4990d9e06747` |
| `e3_tree_scaling_results.csv` | 486 | `a75756be844d3027f17d4d606e02abd401220771853fcdab9c4586a07196e364` |
| `e3_tree_scaling_results.json` | 1,757 | `86c65e12966c517c59220f88bbc7b22948caa95ad1af6979c4057435feb2b318` |
| `e4_cached_introspection_comparison.csv` | 710 | `d2cf5b076bb8f02e55813d57d92ed4c997ec19cbf0456fa47d092762750e7c1f` |
| `e4_cached_introspection_comparison.json` | 275,265 | `c79be03d2913b0e53f57f9fb1c1655b5428f58c79634fd69a928705d7d3f6042` |
| `e4_staleness_sweep.csv` | 662 | `9efe27b94d7824eb0b4b523b70674db81bffe37d24833721b700f5f7fbeab2c8` |
| `e4_staleness_sweep.json` | 2,680 | `368fec63e76eabed772290b020c39a2b25af1c7152e521cd78c301388e012ebc` |

---

## 4. Exact Configurations & Reproduction Commands

### 4.1 E1: RFC 9449 DPoP & JWS-Signed RFC 8417 SETs (In-Process ASGI)
- **Toggles:** `REQUIRE_DPOP` (`False`/`True`), `REQUIRE_SIGNED_SET` (`False`/`True`)
- **Security Suite (21 tests):**
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/test_e1_combined.py -v
```
- **4-Mode Benchmark (`N = 30`/mode):**
```powershell
.venv\Scripts\python.exe research-project/09_targeted_experimental_validation/01_e1_dpop_signed_set/run_e1_benchmark.py
```

### 4.2 E2: Kernel `tc netem` WAN Fault Injection (Serialized Compose Stack)
- **Compose Files:** `infrastructure/compose/arch03.compose.yaml` + [`infrastructure/compose/arch03.e2-netem.override.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.e2-netem.override.yaml) (`CAP_NET_ADMIN`, `iproute2`, `MAX_STALENESS_MS=5000`, `SSE_HEARTBEAT_SEC=2.0`)
- **Runner (`10` scenarios, `N=100` delay/jitter, `N=500` packet-loss, `5` revocation trials + `1` SSE pause/unpause per scenario):**
```powershell
docker compose -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml up -d --build
.venv\Scripts\python.exe research-project/09_targeted_experimental_validation/02_e2_tc_netem/run_e2_netem.py
docker compose -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e2-netem.override.yaml down
```

### 4.3 E3: Multi-Gateway Consistency & Tree Scaling (Serialized Compose Stack)
- **Compose Files:** `infrastructure/compose/arch03.compose.yaml` + [`infrastructure/compose/arch03.e3-multigw.override.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.e3-multigw.override.yaml) (`arch03-mcp-gateway` on `:8002`, `arch03-mcp-gateway-2` on `:8004`)
- **Runner (`25` skew trials, GW1 restart, GW2 `tc` `u32` isolation > `5000 ms`, `8` tree/contention cases):**
```powershell
docker compose -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e3-multigw.override.yaml up -d --build
.venv\Scripts\python.exe research-project/09_targeted_experimental_validation/03_e3_multi_gateway/run_e3_multigw.py
docker compose -f infrastructure/compose/arch03.compose.yaml -f infrastructure/compose/arch03.e3-multigw.override.yaml down
```

### 4.4 E4: `MAX_STALENESS_MS` Sweep & Cached RFC 7662 Comparison
- **Gateway Unit Tests (`IntrospectTTLCache`, `16/16`):**
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py -v
```
- **Runner (Part A sweep `{500, 1000, 2000, 3000, 5000}` ms + mismatch `500 ms / 2.0 s`; Part B/C `10 reps x 200 reqs` across `sse_local`, `rfc7662_introspect`, `rfc7662_cached_1000ms`, `rfc7662_cached_5000ms` inside `agent-simulator`):**
```powershell
.venv\Scripts\python.exe research-project/09_targeted_experimental_validation/04_e4_staleness_cached_introspection/run_e4_experiments.py
```

### 4.5 Stage 9 Figures
```powershell
.venv\Scripts\python.exe research-project/09_targeted_experimental_validation/08_figures/generate_stage9_figures.py
```

---

## 5. Verification Checklist
- [x] Full untruncated raw latency vectors persisted in `09_raw_results/e2_netem_results.json` and `09_raw_results/e4_cached_introspection_comparison.json`.
- [x] `09_raw_results/e1_benchmark_results.json` included alongside E2–E4 datasets in `09_raw_results/SHA256SUMS.txt`.
- [x] All 4 Stage 9 figures in `08_figures/` generated deterministically from verified `09_raw_results/*.json` without hardcoded overrides.
- [x] Host hardware, WSL2 kernel, Docker/Python versions, compose overrides, and residual security boundaries documented.
