# Stage 8 Reproducibility Checklist

## 1. Git Lineage & Branch State
- **Base Stage 7.1 Commit:** `e7814ef` (`Stage 7.1: Security hardening, experimental revalidation, and reviews`) on branch `stage-7-1-hardening`.
- **Stage 8 Validation Branch:** `stage-8-research-validation` (branched cleanly from `e7814ef`).
- **Immutability Guarantee:** No files in `architecture_03/` or `architecture_03/experiments/results/` were modified during Stage 8.

## 2. Execution Environment
- **OS / Platform:** `Windows-11-10.0.26300-SP0`
- **Python Runtime:** `3.12.13` (`.venv/Scripts/python.exe`)
- **Stage 8 Analysis Dependencies:** `matplotlib==3.11.2`, `numpy==2.5.5`, `pillow==13.0.0` (installed into `.venv` via `uv pip install --python .venv/Scripts/python.exe matplotlib` without modifying `pyproject.toml` or `uv.lock`).

## 3. Immutable Raw Artifact SHA-256 Checksums

### Stage 7.1 Hardening Results (`architecture_03/experiments/results/stage7_1_hardening/`)
Verified against [SHA256SUMS.txt](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt) (UTF-8 without BOM, 16 entries; added in Stage 10.1):
| File | Size (B) | SHA-256 |
| :--- | :---: | :--- |
| `exp_broker_auth.csv` | 432 | `f317c3bd269bfcc72bd69f8c7e8dd5f58bbb70f0dc50bf440ef2f3800a4f1096` |
| `exp_broker_auth.json` | 1,343 | `f047bbccb39c337b9f5baafec5cd3d321d218b6d679cf87c5aeeed1822dcc04f` |
| `exp_fail_closed_503.csv` | 235 | `7535a781f2ba4b8f1237e9c0e2a7ac1d8ace33b6a6b5ffb04dd1580ede70c271` |
| `exp_fail_closed_503.json` | 1,982 | `e6b80e3b47ba5d6fa785ab733d2d218ffc2872a2e0a4137ab0c2fab6f8d77eb5` |
| `exp_gateway_bypass.csv` | 344 | `21d73ecc1ac463f3619f59a57ecdf2a0c2cd05625b82ab5441a90b83a23657d8` |
| `exp_gateway_bypass.json` | 1,082 | `2f1218e73bfa016931a7d3d31868df2f5803e5114ae355f58ff66719943a7374` |
| `exp_network_resilience.csv` | 449 | `48f5dec4a8362d66e06c2a5c90ed360d72faa1bc02f1376683398ded13da1925` |
| `exp_network_resilience.json` | 3,421 | `305a1b8d64743446344e67e41785e8114c076c9d26e7de7c78b49df1cc95a693` |
| `exp_race_expanded.csv` | 1,250 | `16d536519e01b96b321a829439401787b3c5388abd416052b1a8294394017e49e` |
| `exp_race_expanded.json` | 500,294 | `07b809b7b4cbdbbfea4eab7d8bc1b6dff2e0b1173232e0681ddaf17121aab504` |
| `exp_rebenchmark_rfc7662_introspect.csv` | 1,363 | `ad7c94d667f2652a22cbc8790f1dbf4338aea5f8abc78092bbf29061ef87f5f5` |
| `exp_rebenchmark_rfc7662_introspect.json` | 68,821 | `2e4da9139051d6597e70c44c27e22cba65ec8d4fe4f9ef7b3cf233a44f12a1b0` |
| `exp_rebenchmark_sse_local.csv` | 1,199 | `5032929889b8e2d3340e0b17d9463d019f50571f2f0701fcc6abb1549373e7ea` |
| `exp_rebenchmark_sse_local.json` | 67,401 | `4ba70debcf67245faf2d2e345faa86f2f9223c497cb853f410e60ab5339575d7` |
| `exp_rfc7662_rebenchmark_comparison.csv` | 1,047 | `1e0e61b038cbe9cee77d2d21f05705c0b0d86cce47de4865550a3aafbe49709c` |
| `exp_rfc7662_rebenchmark_comparison.json` | 4,754 | `05c7e0ea8656027b01bf771408ce3a5259d6671124d3da987bce1084fc787ee4` |

### Stage 7 Baseline Results (`architecture_03/experiments/results/stage7_baseline/`)
Verified against [SHA256SUMS.txt](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt) (UTF-8 without BOM, 10 entries; normalized in Stage 10.1 from the prior BOM/CRLF manifest): all 10 baseline files match their recorded hashes.

---

## 4. Seeds & Reproduction Commands

### Random Seeds
- Default `RANDOM_SEED = 42` (`architecture_03/agent-simulator/app/config.py`).
- **Exp A (`exp_race_expanded.py`):** Per-trial PRNG `random.Random(42 + trial_id)` for jittered timing offsets `U(-50.0, 50.0)` ms.
- **Exp C (`exp_rfc7662_rebenchmark.py`):** Configuration order shuffled with `random.Random(42)`.
- **Exp D (`exp_network_resilience.py`):** `AsyncFaultProxy` seeded with `42` (latency) and `42 + loss_pct` (packet loss).

### Stage 8 Analysis & Figure Reproduction Commands
```powershell
.venv/Scripts/python.exe research-project/08_research_validation/analysis_scripts/recalculate_all.py
.venv/Scripts/python.exe research-project/08_research_validation/analysis_scripts/generate_figures.py
```

### Stage 7.1 Experiment Execution Commands (Reference)
```powershell
python -m architecture_03.experiments.workloads.stage7_1.exp_race_expanded --trials 100 500 1000 --concurrency 1 5 10 25
python -m architecture_03.experiments.workloads.stage7_1.exp_fail_closed_503 --max-staleness-ms 5000
python -m architecture_03.experiments.workloads.stage7_1.exp_rfc7662_rebenchmark --requests 100 500 1000 --concurrency 1 5 10 25 --repetitions 5 --warmup 20
python -m architecture_03.experiments.workloads.stage7_1.exp_network_resilience --calls 30
```

---

## 5. Missing Metadata & Limitations Checklist
- [x] **Exp A Raw Trial Truncation:** Only 50 `trial_samples` per config (600 / 6,400) are persisted in JSON; aggregate counters cover all 6,400 trials.
- [x] **Exp C Per-Request Latency Vectors:** Individual request latencies (32,000/mode) are not persisted; per-repetition summary stats (`raw_repetitions`, 60/mode) are persisted.
- [x] **Host Hardware Telemetry:** CPU model, RAM, and Docker daemon resource limits were not logged in the Stage 7.1 JSON payloads.
- [x] **Container Image Digests:** `docker inspect` image digests for `revocation-broker`, `mcp-gateway`, `mock-mcp-server`, and `postgres` were not recorded in the Stage 7.1 result JSONs.
- [x] **Packet-Loss Mechanism:** `tc netem` was unavailable in slim containers; `AsyncFaultProxy` TCP connection-drop simulation was used and explicitly recorded.
