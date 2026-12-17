# Stage 10.1 Remediation Matrix — Provenance, Checksums & Claim Scoping (A5 & A6)

**Branch:** `stage-10-1-remediation`  
**Owner:** `s101-provenance`  
**Scope:** Category A Fixes **A5** (Provenance & Checksums) and **A6** (Statistical & Scope Claims). No raw JSON/CSV result files were modified.

---

## 1. Remediation Summary Table

| ID | Category | Issue / Finding | Remediation Applied | Files Updated | Verification Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A5.1** | Provenance | Phantom commit `61d69c5` referenced in prior audit notes without Git support. | Verified Git history via `git show --stat --oneline ca84363 e7814ef a0dc1f2 97a40ef` and `git show 61d69c5` (`fatal: ambiguous argument '61d69c5': unknown revision or path not in the working tree`). Confirmed `0` occurrences of `61d69c5` in Stage 8/9 markdown files and recorded Stage 9 commit `97a40ef` alongside `a0dc1f2` in Stage 9 provenance docs. | `research-project/09_targeted_experimental_validation/06_reproducibility/reproducibility_checklist.md`, `research-project/09_targeted_experimental_validation/STAGE_9_FINAL_REPORT.md` | Verified via `git show` |
| **A5.2** | Checksums | `stage7_baseline/SHA256SUMS.txt` and `09_raw_results/SHA256SUMS.txt` contained UTF-8 BOM (`\xef\xbb\xbf`) and CRLF line endings; `stage7_1_hardening/` lacked a `SHA256SUMS.txt` manifest. | Rewrote `stage7_baseline/SHA256SUMS.txt` (10 entries, 949 B) and `09_raw_results/SHA256SUMS.txt` (11 entries, 1,025 B) as **UTF-8 without BOM** (`\n` LF), excluding `SHA256SUMS.txt` itself. Created `stage7_1_hardening/SHA256SUMS.txt` (16 entries, 1,512 B, UTF-8 without BOM) covering all raw JSON/CSV files in `stage7_1_hardening/`. | `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt`, `architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt`, `research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt`, `01_evidence_inventory.md`, `09_reproducibility_checklist.md`, `reproducibility_checklist.md` | `10/10`, `16/16`, `11/11` verified (`BOM=False`) |
| **A6.1** | Statistical Scope | E2 propagation `p95`/`p99` claims (`Prop p99 (ms)`) were reported from `n=5` trials per scenario. | Removed `Prop p99 (ms)` values from Table 2 in `e2_network_fault_report.md` and marked E2 propagation `p95`/`p99` as **underpowered/superseded pending Stage 10.1 B2** in both `e2_network_fault_report.md` and `STAGE_9_FINAL_REPORT.md`. | `research-project/09_targeted_experimental_validation/02_e2_tc_netem/e2_network_fault_report.md`, `research-project/09_targeted_experimental_validation/STAGE_9_FINAL_REPORT.md` | Inspected & verified |
| **A6.2** | Statistical Scope | Stage 8 Exp A `0.0468%` Clopper-Pearson upper bound could be misread as a multi-host or in-window guarantee. | Labeled the `0.0468%` Clopper-Pearson bound explicitly as a **single-host, post-sync** estimate with non-independence limitations (`N_eff <= 6,400`), noting `7,703 / 8,212` in-window calls were allowed prior to SSE sync convergence. | `research-project/08_research_validation/02_experimental_analysis.md`, `research-project/08_research_validation/STAGE_8_FINAL_REPORT.md` | Inspected & verified |
| **A6.3** | Experimental Scope | E4 `rfc7662_cached` benchmark did not prominently disclose its single-token cache configuration. | Explicitly disclosed E4's **single-token (`tree.agent_d`)** cache configuration (upper-bound hit ratio; pending Stage 10.1 **B4** multi-token cache evaluation). | `research-project/09_targeted_experimental_validation/04_e4_staleness_cached_introspection/e4_staleness_and_cached_report.md`, `research-project/09_targeted_experimental_validation/STAGE_9_FINAL_REPORT.md` | Inspected & verified |
| **A6.4** | Measurement Scope | Historical E1 `gateway_overhead_ms` suffered from `time.monotonic_ns()` ~15.6 ms Windows tick quantization. | Marked historical E1 `gateway_overhead_ms` explicitly as **superseded** without altering raw `e1_benchmark_results.json`. | `research-project/09_targeted_experimental_validation/STAGE_9_FINAL_REPORT.md` | Inspected & verified (`e1_benchmark_results.json` untouched) |
| **A6.5** | Metric & Boundary Distinction | Gateway-local overhead vs. end-to-end client RTT, and broker ACK vs. global convergence/in-flight closure. | Added explicit scoping statements across Stage 8 and Stage 9 reports strictly distinguishing gateway-local `gw_overhead_ms` from end-to-end client RTT, and clarifying that **broker revocation ACK does not equal global gateway convergence or in-flight request closure**. | `02_experimental_analysis.md`, `03_performance_comparison.md`, `STAGE_8_FINAL_REPORT.md`, `e2_network_fault_report.md`, `e4_staleness_and_cached_report.md`, `STAGE_9_FINAL_REPORT.md` | Inspected & verified |

---

## 2. Git Provenance Verification (A5)

```powershell
git show --stat --oneline ca84363 e7814ef a0dc1f2 97a40ef
```

Verified ancestor commits on branch `stage-10-1-remediation`:
- `ca84363` — `Stage 7: Complete Architecture 03 PoC, live benchmarks, and research deliverables`
- `e7814ef` — `Stage 7.1: Security hardening, experimental revalidation, and reviews`
- `a0dc1f2` — `Stage 8: Complete research validation, independent reviews, and tracking updates`
- `97a40ef` — `Stage 9: Targeted experimental validation (E1-E4), figures, and reviews`

Phantom commit check:
```powershell
git show 61d69c5 2>&1
# fatal: ambiguous argument '61d69c5': unknown revision or path not in the working tree.
```

---

## 3. SHA-256 Manifest Verification (A5)

Exact verification command run after writing all three UTF-8 (no BOM) `SHA256SUMS.txt` manifests:

```powershell
python -c "
import hashlib, pathlib
for m in [
    'architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt',
    'architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt',
    'research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt',
]:
    mp = pathlib.Path(m)
    raw = mp.read_bytes()
    assert not raw.startswith(b'\xef\xbb\xbf'), f'BOM found in {m}'
    lines = [l for l in raw.decode('utf-8').splitlines() if l.strip()]
    ok = 0
    for line in lines:
        expected, fname = line.split('  ', 1)
        assert fname != 'SHA256SUMS.txt', f'Self-reference in {m}'
        actual = hashlib.sha256((mp.parent / fname).read_bytes()).hexdigest()
        assert actual == expected, f'Mismatch {m}/{fname}: {actual} != {expected}'
        ok += 1
    print(f'PASS {m}: {ok}/{len(lines)} verified, BOM=False, bytes={len(raw)}')
"
```

Observed output:
```text
PASS architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt: 10/10 verified, BOM=False, bytes=949
PASS architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt: 16/16 verified, BOM=False, bytes=1512
PASS research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt: 11/11 verified, BOM=False, bytes=1025
```
