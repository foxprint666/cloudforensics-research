# Stage 10.1 Phase 2 Regression Gate Results

**Reviewer:** `s101-challenger` (Independent Adversarial Reviewer)  
**Branch:** `stage-10-1-remediation` (HEAD `97a40ef`)  
**Gate Verdict:** **PASS** (all 79 offline unit & security tests pass under clean `app` namespace boundaries; all 3 `SHA256SUMS.txt` manifests verified 100%; no immutable historical raw results altered; `.env` verified gitignored).

---

## 1. Git Diff, Provenance, and Secrets Hygiene Audit (A1–A6)

- **Immutable Baseline Commits Verified (`git cat-file -e`):**
  - `ca84363` (`Stage 7: Complete Architecture 03 PoC, live benchmarks, and research deliverables`) — present
  - `e7814ef` (`Stage 7.1: Security hardening, experimental revalidation, and reviews`) — present
  - `a0dc1f2` (`Stage 8: Complete research validation, independent reviews, and tracking updates`) — present
  - `97a40ef` (`Stage 9: Targeted experimental validation (E1-E4), figures, and reviews`) — present
- **Secrets Hygiene (`git check-ignore -v .env architecture_03/.env`):**
  - `.gitignore:2:.env` ignores both `.env` and `architecture_03/.env`.
  - `.env.example` adds only synthetic placeholder `BROKER_SUBSCRIBER_KEY=replace-with-local-broker-subscriber-key`.
- **Historical Raw Data Integrity (`git status -s`):**
  - Zero historical `.json`, `.csv`, `.jsonl`, `.svg`, or `.png` result files were modified in `stage7_baseline/`, `stage7_1_hardening/`, or `09_raw_results/`. Only `SHA256SUMS.txt` manifests were updated/created.
- **Code & Config Inspection (A1–A4):**
  - **A1:** `architecture_03/revocation-broker/app/main.py` enforces fail-closed `require_broker_subscriber` (`X-Broker-Subscriber-Key` or `X-Broker-Admin-Key`) on `/api/v1/events/stream` and `/api/v1/events/snapshot`, and signs `/snapshot` as `application/secevent+jwt` (`events.snapshot`) via `SETKeyRing.sign_snapshot_set` when `require_signed_set=true`. `gateway` (`sse_sync.py`, `set_verifier.py`, `config.py`), `agent-simulator/app/broker_client.py`, and `infrastructure/compose/arch03.compose.yaml` are updated consistently.
  - **A2:** `sse_sync.py` prevents `_last_event_id` rollback via `_advance_last_event_id` (`max(current, seq)`), and `revocation_cache.py` ignores stale snapshots where `head_seq < self.head_seq`.
  - **A3:** `PostgresBrokerRepository.create_delegation` and `FakeBrokerRepository.create_delegation` reject `EXPIRED` and `expires_at <= now_utc` parents with `ParentDelegationExpiredError` (HTTP `409`).
  - **A4:** All 5 `time.monotonic_ns()` calls in `architecture_03/gateway/app/main.py` were replaced with `time.perf_counter_ns()`. PowerShell `Select-String -Pattern "monotonic"` across `gateway/`, `revocation-broker/`, `mock-resource/`, and `agent-simulator/` confirmed zero `time.monotonic_ns()` calls remain (only `jwks_client.py` uses `time.monotonic()` for its 300s JWKS cache TTL, and `repository.py` has a comment).

---

## 2. Checksum Manifest Verification (A5)

Verified with Python `hashlib.sha256` against raw file bytes:

| Manifest | Size (bytes) | UTF-8 BOM | Self-Listed | Entries Matched | Mismatches |
|---|---:|:---:|:---:|:---:|---|
| `architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt` | 949 | No | No | 10 / 10 | None |
| `architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt` | 1512 | No | No | 16 / 16 | None |
| `research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt` | 1025 | No | No | 11 / 11 | None |

---

## 3. Regression Test Suite (`pytest`)

All commands were executed with `.venv\Scripts\python.exe -m pytest` on `2026-12-16`:

| Scope | Command | Result |
|---|---|---|
| Gateway (all 4 files, `test_gateway.py` first) | `.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py architecture_03/gateway/tests/test_security_a1_a2.py architecture_03/gateway/tests/test_e1_dpop.py architecture_03/gateway/tests/test_e1_signed_set.py -v` | **40 passed** (1.96s) |
| Revocation Broker | `.venv\Scripts\python.exe -m pytest architecture_03/revocation-broker/tests -v` | **25 passed** (0.76s) |
| Mock Resource | `.venv\Scripts\python.exe -m pytest architecture_03/mock-resource/tests -v` | **7 passed** (0.60s) |
| Agent Simulator | `.venv\Scripts\python.exe -m pytest architecture_03/agent-simulator/tests -v` | **7 passed** (0.34s) |
| **Total Offline Unit & Security Tests** | *(per-service / clean `app` namespace)* | **79 passed, 0 failed, 0 skipped** |

### Test Isolation & Live-Docker Scope Notes
1. **Cross-service `app` package collision (pre-existing):** Running `.venv\Scripts\python.exe -m pytest architecture_03/ -v` in a single process fails during collection of `architecture_03/revocation-broker/tests/conftest.py` (`ModuleNotFoundError: No module named 'app.config'`) because multiple services define a top-level `app` package.
2. **Gateway test ordering dependency (pre-existing):** Running `architecture_03/gateway/tests` in default alphabetical order (`test_e1_dpop.py`, `test_e1_signed_set.py` before `test_gateway.py`) causes 5 tests in `test_gateway.py` to fail with `401 Unauthorized` because `test_gateway.py` imports `mock-resource`'s `app.main.create_app` without first clearing `sys.modules["app"]` (so `app` still resolves to `gateway/app` loaded by earlier test files). Running `test_gateway.py` alone (16/16) or before `test_e1_*` (40/40) passes cleanly.
3. **Live Docker workloads:** `architecture_03/experiments/workloads/test_failure_security.py` collects `0` pytest items; it is a live Docker workload script to be exercised during Phase 3 (B1–B4).
