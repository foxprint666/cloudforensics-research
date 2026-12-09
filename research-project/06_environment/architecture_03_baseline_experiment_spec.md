# Architecture 03 Baseline Experiment Specification (Stage 6)

**Primary Research Question (`OQ-03.3`):** *Can a lineage-indexed CAEP/SSF revocation broker paired with an inline SSE-synced MCP gateway terminate already-minted stateless downstream JWTs (`exp = 900 s`) across a compromised multi-hop agent branch within `< 1,000 ms` propagation latency, with `0.0%` sibling-agent disruption and lower per-request gateway overhead than synchronous RFC 7662 token introspection?*  
**Stage 6 Boundary:** Experimental protocol, measurement definitions, and falsification criteria **only**. No benchmark runner or application code is implemented in Stage 6.

---

## A. Successful Revocation Definition (Multi-Stage Observability)

To eliminate the Stage 3 conflation between **notification delivery** and **authorization enforcement**, every revocation trial MUST record five distinct, ordered milestones. A revocation is classified as **successful** only when Milestone 5 is verified at the protected resource boundary:

| Milestone | Stage | Plane | Observable Artifact / Timestamp | What It Proves (and Does Not Prove) |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Decision Committed** | Control (`revocation-broker`) | `T_commit`: Broker marks target `jti_B` and BFS descendants `{jti_C}` as `REVOKED` in memory and commits to SQLite WAL. | Proves lineage graph pruning; does **not** enforce at any resource. |
| **2** | **SET Generated** | Signaling (`revocation-broker`) | `T_set_gen`: Broker constructs and signs `ES256` JWS `DelegationRevocationSET` (RFC 8417). | Proves standards-compliant event creation; does **not** prove delivery or enforcement. |
| **3** | **Notification Delivered** | Signaling (SSF Receiver) | `T_set_ack`: External/mock SSF receiver returns `HTTP 202 Accepted` (RFC 8935 Push) or retrieves via `POST /ssf/poll` (RFC 8936) and verifies JWS. | Proves federated signaling; does **not** block stateless JWTs at non-SSF MCP servers. |
| **4** | **Gateway State Updated** | Enforcement (`mcp-gateway`) | `T_sync`: Gateway ingests SSE `RevocationFilterDelta(seq=N)` and inserts `{jti_B, jti_C}` into its local $O(1)$ `set`. | Proves filter synchronization; does **not** prove in-flight/subsequent resource calls were blocked. |
| **5** | **Protected Resource Rejects Token** | **Actual Enforcement** (`mcp-gateway` $\rightarrow$ `mock-mcp-server`) | `T_401`: `Agent C` (`T_C`) receives `HTTP 401` (`delegation_branch_revoked`) from `mcp-gateway`, **AND** `mock-mcp-server` invocation counter logs **0** requests bearing `jti_C` after `T_sync`. | **Mandatory proof of actual resource enforcement.** |

---

## B. Propagation Latency Specification

1. **Clock Source:** Because all containers share the WSL2 Linux kernel clock, all services record nanosecond timestamps via `time.time_ns()` (wall-clock correlation) alongside per-process `time.monotonic_ns()` for intra-service durations.
2. **Primary Metric (`L_prop` — End-to-End Enforcement Propagation Latency):**
   $$L_{\text{prop}} = T_{\text{401\_first}} - T_{\text{rev\_start}}$$
   where $T_{\text{rev\_start}}$ is the timestamp when `POST /api/v1/revocations/branch` is received by `revocation-broker`, and $T_{\text{401\_first}}$ is the timestamp of the **first** `HTTP 401` observed by `Agent C` on a continuous 20 RPS `tools/call` stream (cross-checked against `T_last_200`, the last `HTTP 200 OK` accepted before enforcement).
3. **Sub-Component Breakdown:**
   - **Broker Prune Time:** $T_{\text{commit}} - T_{\text{rev\_start}}$
   - **SSE Delivery + Filter Apply Time:** $T_{\text{sync}} - T_{\text{commit}}$
   - **Signaling Latency (Separate):** $T_{\text{set\_ack}} - T_{\text{rev\_start}}$
4. **Statistical Reporting:** Across $N \ge 30$ independent revocation trials per configuration, report **median (p50)**, **p95**, **p99**, **max**, and **count/percentage of failed or delayed events** ($> 1,000\text{ ms}$).
5. **Hypothesis Framing (`< 1,000 ms`):** The `< 1,000 ms` threshold is treated strictly as an **unproven research hypothesis** to be tested empirically—not an established result. Because localhost Docker bridge RTT (`< 5 ms`) flatters WAN conditions, experiments MUST be run both at **native local RTT** and with **injected synthetic SSE jitter** (`50 ms`, `150 ms`, `250 ms` uniform/log-normal delay). If p99 $L_{\text{prop}} \ge 1,000\text{ ms}$ under realistic conditions, the hypothesis is **falsified** (`RSK-03`).

---

## C. Sibling-Agent Isolation Specification

1. **Delegation Topology:**
   - **Root:** `Human` (`jti_0`, `exp = 900 s`)
   - **Orchestrator:** `Agent A` (`jti_A`, `parent_jti = jti_0`)
   - **Compromised Branch:** `Agent A` $\rightarrow$ `Agent B` (`jti_B`, `parent_jti = jti_A`) $\rightarrow$ `Agent C` (`jti_C`, `parent_jti = jti_B`)
   - **Healthy Sibling Branch:** `Agent A` $\rightarrow$ `Agent D` (`jti_D`, `parent_jti = jti_A`)
2. **Concurrent Workload:** `Agent C` and `Agent D` each sustain **20 RPS** continuous MCP `tools/call` requests through `mcp-gateway` to `mock-mcp-server`, while `Human` (`jti_0`) issues periodic session-health requests (1 RPS).
3. **Revocation Trigger & Isolation Assertions:** At $t = T_{\text{rev}}$, `POST /api/v1/revocations/branch` targets `jti_B` (`include_target: true`).
   - **Compromised Branch:** `jti_B` and `jti_C` transition to `HTTP 401` within $L_{\text{prop}}$; `mock-mcp-server` receives **0** post-sync calls from `Agent B` or `Agent C`.
   - **Sibling Branch (`Agent D`):** Must experience **0.0% collateral error rate** (`0` `HTTP 401`/`403`/`5xx` responses across $\ge 1,000$ concurrent requests before, during, and after `jti_B` revocation).
   - **Human Session (`jti_0`):** Must remain active (`HTTP 200 OK`) throughout the trial.

---

## D. Mandatory Failure Scenarios (10 Scenarios)

Stage 7 must implement and report outcomes for all 10 failure scenarios:

| # | Scenario | Fault Injection Mechanism | Expected Behavior & Pass Criterion |
| :---: | :--- | :--- | :--- |
| **1** | **Lost Notification** | Drop an SSE `RevocationFilterDelta` frame or drop an Event SPI webhook (`50%` packet/frame drop). | Gateway detects `seq` gap, fetches `GET /api/v1/filter/snapshot`, and converges; high-privilege routes fail-closed (`503`) during gap. |
| **2** | **Delayed Notification** | Inject `50–250 ms` (normal WAN) and `1,500 ms` (degraded WAN) delay on SSE stream. | Measure $L_{\text{prop}}$ degradation; `1,500 ms` case must cleanly flag hypothesis boundary breach (`> 1,000 ms`). |
| **3** | **Duplicate Notification** | Replay identical `LineageNodeEvent` (`event_id`) and duplicate SSE `RevocationFilterDelta(seq=N)`. | Idempotent handling in Broker DAG and Gateway `set`; zero duplicate errors or state corruption. |
| **4** | **Out-of-Order Notifications** | Deliver child `TOKEN_EXCHANGE` (`jti_C`) webhook *after* parent `REVOKE_GRANT` (`jti_B`), or out-of-order `seq`. | Broker tombstone check rejects/marks `jti_C` revoked immediately; Gateway ancestor check blocks `delegation_chain` containing `jti_B`. |
| **5** | **Gateway Restart** | `docker compose restart mcp-gateway` while `Agent C` and `Agent D` are active at 20 RPS. | Gateway refuses traffic (`503`) until `GET /api/v1/filter/snapshot` completes; resumes enforcing `jti_B/C` (`401`) and allowing `jti_D` (`200`). |
| **6** | **Broker Restart** | `docker compose restart revocation-broker` mid-run; trigger new revocation after restart. | Broker reloads active DAG + `revoked_jtis` + monotonic `seq` from SQLite WAL (`arch03_broker_data`); zero lost revocations. |
| **7** | **DB Interruption** | Pause/inject transient lock or connection error on `postgres` (Keycloak) or SQLite WAL during mint/revoke. | Broker/Gateway continue enforcing already-synced revocations in memory; error logged cleanly without crashing. |
| **8** | **Token Expiry During Revocation** | Issue short `exp` (e.g., `5 s`) token and trigger revocation at `t = 4.9 s`. | Expired token rejected by `exp` check (`401`); Broker TTL sweep evicts expired tombstone without memory leak. |
| **9** | **Concurrent Mint + Revoke** | Execute `Agent B -> Agent C` RFC 8693 exchange within $\pm 50\text{ ms}$ of `POST /revocations/branch(jti_B)` across **100 trials**. | **0** post-sync leaked tool calls reaching `mock-mcp-server` (enforced via Broker tombstone + Gateway ancestor `delegation_chain` check). |
| **10** | **Partial Gateway Coverage** | Route fraction $(1 - c)$ of `Agent C` calls directly to `mock-mcp-server` ($c \in \{100\%, 80\%, 50\%\}$). | Quantify residual exposure window (`exp = 900 s`) on unmediated paths vs. `60 s` short-TTL Baseline C (`RSK-03`). |

---

## E. Fair RFC 7662 Baseline Comparison Protocol

To ensure an unbiased comparison between **Proposed (`ENFORCEMENT_MODE=broker_sse`)**, **Baseline A (`ENFORCEMENT_MODE=none`, upstream `/revoke` only)**, **Baseline B (`ENFORCEMENT_MODE=rfc7662_introspect`, synchronous per-request `/introspect`)**, and **Baseline C (`ENFORCEMENT_MODE=none`, `exp=60s` short-TTL)**:

1. **Controlled Constants (Held Identical Across All Runs):**
   - **Hardware & Containers:** Same `arch03-lab` Compose stack (`infrastructure/compose/arch03.compose.yaml`) with identical CPU/RAM limits.
   - **Network:** Same `arch03_isolated_net` Docker bridge (and identical synthetic jitter profile when jitter is enabled).
   - **Token Types & Claims:** Identical `RS256`/`ES256` JWTs with `jti`, `parent_jti`, `root_jti`, `delegation_chain`, and DPoP `cnf.jkt` (`exp=900s` for Proposed/A/B; `exp=60s` for C).
   - **Workload:** Identical `Agent C` + `Agent D` 20 RPS `tools/call` streams to `mock-mcp-server`.
   - **Measurement:** Identical `time.monotonic_ns()` middleware timer inside `mcp-gateway` and `agent-simulator`.
2. **Strict Metric Separation:**
   - **Gateway Request Overhead** (p50, p95, p99, max in `ms` per `tools/call`) is measured **separately** from **End-to-End Revocation Propagation Latency** (`L_prop` in `ms`).
   - Baseline B (RFC 7662) is expected to have near-zero propagation lag for upstream-revoked tokens *if* Keycloak revokes the token, but pays synchronous IdP RTT on every request; Proposed (`broker_sse`) is evaluated on whether it achieves `< 2.0 ms` p99 gateway overhead ($\ge 5\times$ faster than Baseline B) while still achieving `< 1,000 ms` propagation latency.

---

## F. Experimental Repeatability & Data Contract

1. **Trial Counts:**
   - Latency & Isolation Benchmarks (Baselines A/B/C vs. Proposed): **$N = 30$ trials** per mode/jitter setting ($\ge 1,000$ sibling requests per trial).
   - Concurrent Mint-vs-Revoke Race (Scenario 9): **$N = 100$ trials**.
2. **Workload Profiles & Concurrency:** `asyncio` workers in `agent-simulator` running steady-state **20 RPS/branch** (40 RPS aggregate) and burst **50 RPS/branch** (100 RPS aggregate).
3. **Determinism:** Controlled via `RANDOM_SEED` (default `42`), deriving per-trial seeds (`seed + trial_id`) for jitter sampling and race timing offsets.
4. **Output Format & Storage:** Raw per-request and per-event telemetry written as structured **JSONL** (`events.jsonl`, `requests.jsonl`) and aggregated **Parquet** summary tables inside `arch03_experiment_results` (exported to `architecture_03/experiments/results/`).
5. **Clean Reproduction Procedure (Stage 7):**
   1. Start Docker Desktop with `.wslconfig` (`memory=5GB`–`6GB`), close heavy host apps.
   2. `docker compose -f infrastructure/compose/arch03.compose.yaml up -d` and wait for all `healthy` states.
   3. Run realm/client provisioning script (`scripts/`).
   4. Execute experiment manifest for each `ENFORCEMENT_MODE` (`broker_sse`, `rfc7662_introspect`, `none`) with `RANDOM_SEED=42`.
   5. Export JSONL/Parquet artifacts and run summary analysis script to compute p50/p95/p99/max and pass/fail verdicts.
