# Cloud Forensics R&D: Lineage-Aware, Event-Driven Cascading Revocation of Delegated AI-Agent Authority

An independent, reproducible cybersecurity systems research initiative investigating **transactional delegation-lineage revocation** and **event-driven gateway enforcement** for delegated AI-agent authority chains.

> **Research Status:** Stage 10.3 Complete (`READY WITH MINOR LATEX POLISH` for **ACM SACMAT 2027 Cycle 2**).  
> **Primary Prototype:** Architecture 03 — *Lineage-Aware, Event-Driven Cascading Delegation Revocation Broker*.

---

## 1. Research Overview & Narrative

Modern AI-agent workflows delegate OAuth/OIDC authority across multi-hop chains (`Human → Agent A → Agent B → Agent C → MCP Gateway → Protected Resource`) alongside independent sibling branches (`Agent D`). When a downstream agent is compromised:

1. **Ordinary JWT expiration** leaves stolen or delegated authority active until `exp`.
2. **Per-request OAuth 2.0 introspection (RFC 7662)** adds synchronous IdP round-trips on every tool call.
3. **TTL-cached introspection** couples throughput to cache hit ratios and introduces a `[0, TTL]` stale-acceptance window that degrades sharply as active token cardinality ($K$) grows.

This repository implements and empirically evaluates an architecture combining:
- **PostgreSQL-backed transactional delegation lineage** (`SELECT ... FOR UPDATE` root-row serialization, recursive CTE subtree discovery, `REPEATABLE READ` snapshots, and `409` rejection of expired/revoked parents).
- **Event-driven SSE synchronization** using `RFC 8417`-aligned signed Security Event Tokens (`ES256 JWS`), monotonic sequence tracking (`_advance_last_event_id`), and gap-triggered `/snapshot` resynchronization.
- **Bounded-staleness fail-closed gateway enforcement** (`MAX_STALENESS_MS=5000` → HTTP `503 GATEWAY_STATE_STALE` with zero upstream resource calls).
- **Distributed DPoP replay protection** (`RFC 9449` proof verification backed by atomic Redis `SET ... EX ... NX`, failing closed with HTTP `503` on Redis outage).

---

## 2. Research Lifecycle & Immutable Git History (Stages 0–10.3)

All completed experimental stages are preserved as immutable Git commits and branches:

| Stage | Description | Branch | Commit |
|---|---|---|---|
| **Stages 0–6** | Problem discovery, competitor analysis, novelty gap analysis, architecture redesign, single-developer feasibility, and local lab prep | `master` (ancestors) | — |
| **Stage 7** | Initial Architecture 03 PoC, delegation broker, MCP gateway, and baseline benchmarks | `master` (baseline) | `ca84363` |
| **Stage 7.1** | Hardening, live HTTP `503` fail-closed verification, expanded concurrency trials, and revalidation | `stage-7-1-hardening` | `e7814ef` |
| **Stage 8** | Experimental analysis, statistical validation (`6,400` concurrency trials, `32,000` reqs/mode), and contribution audit | `stage-8-research-validation` | `a0dc1f2` |
| **Stage 9** | Targeted validation (`E1` DPoP/SET, `E2` `tc netem`, `E3` multi-gateway, `E4` cached introspection) | `stage-9-targeted-validation` | `97a40ef` |
| **Stage 10.1** | Category A security/timing/provenance fixes (`A1`–`A6`) and Category B live-Docker revalidation (`B1`–`B4`) | `stage-10-1-remediation` | `46496ed` |
| **Stage 10.2** | Full 15-section manuscript draft, `10` 300-DPI figures, `12` tables, `5` adversarial peer reviews, and author response matrix | `stage-10-2-manuscript` | `d1ced35` |
| **Stage 10.3** | Final submission gate: E4/B1 reconciliation, independent re-review, 43-reference audit, and compiled double-blind ACM `sigconf` PDF | `stage-10-2-manuscript` | `c01beb2` |

---

## 3. System Architecture (`architecture_03/`)

```
Human ──► Keycloak 26.2 (OIDC/OAuth)
              │
              ▼
          Agent A ──┬──► Agent B ──► Agent C   [Compromised Branch → REVOKED]
                    │
                    └──► Agent D               [Independent Sibling → PRESERVED]
                              │
                              ▼
                     Nginx L7 LB (:8088)
                      ├──► mcp-gateway-1 (:8002) ──┐
                      └──► mcp-gateway-2 (:8004) ──┼──► Redis 7.0 (DPoP Replay Cache)
                              │                    │
                              │ SSE + /snapshot    ▼
                              │ (Signed SETs)   mock-mcp-server (:8003) [X-Gateway-Secret]
                              ▼
                   revocation-broker (:8001) ◄──► PostgreSQL 16 (Delegations + Events)
```

- **Broker (`architecture_03/revocation-broker/`):** Python 3.12 + FastAPI + `psycopg 3.3.9`. Exposes `/api/v1/delegations`, `/api/v1/revocations/branch`, `/api/v1/events/stream`, and `/api/v1/events/snapshot` (authenticated via `X-Broker-Subscriber-Key` / `X-Broker-Admin-Key`).
- **Gateway (`architecture_03/gateway/`):** Inline MCP tool-call enforcement (`POST /mcp/tools/call`) supporting `sse_local` (`broker_sse`), `rfc7662_introspect`, and `rfc7662_cached` modes, ES256 JWS SET verification, and `DPoP` (`RedisDPoPReplayCache` / in-memory fallback).
- **Mock Resource (`architecture_03/mock-resource/`):** Enforces `X-Gateway-Secret` (`403 Forbidden` on direct bypass) and maintains an independent upstream audit log.
- **Agent Simulator (`architecture_03/agent-simulator/`):** Deterministic multi-agent workload driver and benchmarking harness (`time.perf_counter_ns()`).

---

## 4. Key Empirical Findings

### A. E4 / B4 Multi-Token Consistency-vs-Performance Trade-Off (`18,000` live requests, `36` revocation trials, `K ∈ {1, 50, 500}`)
- **`sse_local`:** Sustained **`218.74` / `216.51` / `191.01` RPS** across $K = 1 / 50 / 500$ (`0.18–0.20 ms` gateway p50, `16.54–37.95 ms` mean revocation visibility delay, **`0/9` stale-accept trials**, `~59.35–60.13 MiB` gateway RAM).
- **`rfc7662_introspect` (uncached):** `94.11–101.22 RPS`, `72.85–74.54 ms` gateway p50, `54.93–58.70 ms` mean visibility delay, **`0/9` stale-accept trials**.
- **`rfc7662_cached_1000ms`:** Cache hit ratio collapsed **`97.00% → 74.20% → 3.33%`** (`50 / 1,500` hits at $K=500$); throughput fell **`197.59 → 102.08 RPS`** with **`79` cumulative stale accepts** across `9` trials (`7.67–10.67` mean/trial).
- **`rfc7662_cached_5000ms`:** Cache hit ratio fell **`99.33% → 96.67% → 36.67%`** (`550 / 1,500` hits at $K=500$); throughput fell **`193.95 → 132.00 RPS`** with **`547` cumulative stale accepts** across `9` trials (`57.67–62.67` mean/trial).

### B. Supporting Experiments (Stage 10.1 B1–B3 & Stage 8 Exp A)
- **B1 Live-Stack Cryptographic Overhead (`4,000` requests, `concurrency=1`):** Gateway p50 moved from `0.2221 ms` (`baseline`) → `0.2339 ms` (`signed_set_only`) → `0.5588 ms` (`dpop_only`) → `0.5873 ms` (`dpop_and_signed_set`). *(Note: `baseline`/`signed_set_only` used Keycloak 26.2 tokens while DPoP modes used synthetic RS256 JWKS `cnf.jkt` tokens due to Keycloak 26.2 omitting `cnf.jkt`; end-to-end RPS is therefore confounded across issuers.)*
- **B2 Kernel `tc netem` (`800` netem trials + `10` pause/unpause trials):** `0` unauthorized accepts, `0` false `503`s on sibling `Agent D`, and SSE-port-isolated `ss -ti` TCP retransmit tracking.
- **B3 Single-Host Multi-Gateway + Redis (`8` scenarios):** `20/20` even LB split across 2 replicas, cross-replica DPoP replay rejected (`401 dpop_proof_replay`), Redis/broker/partition outages failed closed (`503`), `0.0 ms` cross-gateway skew (`18.674 ms` median convergence), and `0` sibling disruptions.
- **Stage 8 Exp A (`6,400` concurrency trials):** `0` post-synchronization unauthorized accepts (`0.0468%` 1-sided 95% Clopper-Pearson upper bound, single-host clustered) and `509/8,212` (`6.20%`) in-window denials.

---

## 5. Exact Reproduction & Verification Process

### Prerequisites
- **Python:** `3.12.13` managed via `uv` (`pyproject.toml`, `uv.lock`)
- **Containers:** Docker Engine (`29.7.2`) + Docker Compose (`v5.4.0`), WSL2 Linux kernel with `sch_netem` (`iproute2`)
- **Environment:** Copy `.env.example` to `.env` (`.env` is gitignored and must never be committed).

### Step 1: Verify SHA-256 Evidence Provenance (`46/46` files)
```powershell
.venv\Scripts\python.exe -c "import hashlib, pathlib; [print(m, sum(hashlib.sha256((pathlib.Path(m).parent/f).read_bytes()).hexdigest()==h for h,f in [l.split('  ',1) for l in pathlib.Path(m).read_text('utf-8').splitlines() if l])) for m in ['architecture_03/experiments/results/stage7_baseline/SHA256SUMS.txt','architecture_03/experiments/results/stage7_1_hardening/SHA256SUMS.txt','research-project/09_targeted_experimental_validation/09_raw_results/SHA256SUMS.txt','research-project/10_1_remediation/08_SHA256SUMS.txt']]"
```

### Step 2: Run Offline Unit & Security Tests (`82/82` passed)
Run per-service to keep each service's `app` package namespace isolated:
```powershell
.venv\Scripts\python.exe -m pytest architecture_03/gateway/tests/test_gateway.py architecture_03/gateway/tests/ -v
.venv\Scripts\python.exe -m pytest architecture_03/revocation-broker/tests/ -v
.venv\Scripts\python.exe -m pytest architecture_03/mock-resource/tests/ -v
.venv\Scripts\python.exe -m pytest architecture_03/agent-simulator/tests/ -v
```

### Step 3: Run Live Docker Experiments (`B1`–`B4`)
Start the isolated lab stack (or the B3 multi-gateway + Nginx + Redis stack) and execute workloads from inside the `agent-simulator` Linux container:
```powershell
docker compose -f architecture_03/infrastructure/compose/arch03.compose.yaml --env-file .env up -d --build
# Run B1 / B2 / B4 workloads inside arch03-agent-simulator, then tear down:
docker compose -f architecture_03/infrastructure/compose/arch03.compose.yaml down

# For B3 (2 gateways + Nginx LB + Redis):
docker compose -f architecture_03/infrastructure/compose/arch03.b3.compose.yaml --env-file .env up -d --build
docker compose -f architecture_03/infrastructure/compose/arch03.b3.compose.yaml down
```

### Step 4: Recalculate Manuscript Statistics & Regenerate Figures
```powershell
.venv\Scripts\python.exe research-project/10_2_manuscript/scripts/verify_all_statistics.py
.venv\Scripts\python.exe research-project/10_2_manuscript/scripts/generate_figures.py
```

### Step 5: Compile Anonymized ACM SACMAT 2027 LaTeX PDF
```powershell
docker run --rm -v "${PWD}/research-project/10_3_submission_gate/latex_sacmat2027:/workdir" -w /workdir texlive/texlive:latest-medium bash -c "pdflatex -interaction=nonstopmode main.tex && bibtex main && pdflatex -interaction=nonstopmode main.tex && pdflatex -interaction=nonstopmode main.tex"
```

---

## 6. Known Limitations & Scope Boundaries

1. **DPoP Issuance Boundary:** `B1` and `B3` validated gateway DPoP enforcement using synthetic RS256 JWKS `cnf.jkt` tokens; live Keycloak 26.2 (`realm-arch03`) omitted `cnf.jkt`, so end-to-end Keycloak-to-gateway DPoP interoperability is **not** demonstrated.
2. **Single-Host Multi-Gateway Topology:** `B3` ran two gateway replicas, Nginx, Redis, and the broker on a single-host Docker bridge, not across physical hosts, availability zones, or WAN links.
3. **Admission-Time Revocation Only:** HTTP `200` broker ACK indicates durable PostgreSQL commit + SSE broadcast enqueue, not global gateway convergence or cancellation of already in-flight resource calls.
4. **Prototype Guards:** `RevocationFilterCache` `100k`-entry cap (`set.pop()`), `time.time_ns()` wall-clock sensitivity in `is_stale()`, untrusted `X-Delegation-Id` fallback, `SERIAL` multi-tree visibility, and volatile single-node Redis are explicitly documented as `L1`–`L16` in `research-project/10_2_manuscript/13_limitations_register.md`.

---

## 7. Repository Structure

```text
├── architecture_03/                 # Primary PoC: broker, gateway, mock-resource, simulator, compose, workloads
├── architecture_02/                 # Secondary architecture prep (deferred per Stage 5/6)
├── infrastructure/                  # Host/Docker healthcheck & lab setup templates
├── research-project/
│   ├── 01_problem_discovery/ ... 09_targeted_experimental_validation/
│   ├── 10_1_remediation/            # Stage 10.1 A1–A6 fixes, B1–B4 raw JSONs, SHA256SUMS, final report
│   ├── 10_2_manuscript/             # Stage 10.2 draft, 10 figures, 12 tables, 5 peer reviews, stats scripts
│   └── 10_3_submission_gate/        # Stage 10.3 audits, anonymized ACM sigconf LaTeX + compiled main.pdf
├── .env.example                     # Safe environment template (copy to .env; never commit .env)
├── pyproject.toml & uv.lock         # Pinned Python 3.12 dependencies
└── README.md
```
