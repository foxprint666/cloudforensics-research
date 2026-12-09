# Stage 5 Single-Developer Feasibility Audit: Architecture 03 (Delegated Identity & Cascading Revocation)

**Audit Target:** Architecture 03 — *Federated Token-Lineage & Cascading Delegation Revocation Broker* (Stage 4 Primary Candidate, `TD-005`)  
**Target Environment:** Windows 11 Home (`10.0.26200`), 13th Gen Intel Core i7-13700HX (16C/24T), **15.71 GiB RAM (3.07 GiB free at inspection)**, 277.48 GB free disk, WSL2 (`2.6.3.0`) + Docker Desktop (`29.7.2`, currently stopped), Python `3.14.3`, Node `v24.13.0`, **no Go**, **no JDK/Maven**.  
**Audit Date:** 2026-12-07  
**Overall Verdict:** **FEASIBLE WITH CONSTRAINTS (GO — Priority 1)**, provided the stack is containerized in `python:3.12-slim` (dropping Go), the Keycloak Event SPI JAR is built via a multi-stage Maven Docker image, `.wslconfig` + JVM memory caps are enforced, and host applications are closed during test runs to reclaim RAM.

---

## 1. Executive Feasibility Summary & Critical Gaps

Stage 4 ([`README.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/README.md), [`limitations.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/04_architectures/architecture_03/limitations.md)) ranks Architecture 03 **#1 (14/15 prototype readiness)** and estimates a **2.5 GB RAM** footprint and **2–3 week** timeline. Challenging that design against [`developer_environment_inventory.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/05_feasibility/developer_environment_inventory.md) and upstream specifications reveals **five concrete engineering gaps** that must be managed:

1. **RAM Headroom Conflict (3.07 GiB Free vs. ~3.5–5.0 GiB Realistic Stack):** With Windows 11 + active host apps consuming ~12.64 GiB of the 15.71 GiB installed RAM, starting WSL2 Docker Desktop + Keycloak 26.2+ (JVM) + PostgreSQL + Python services will trigger pagefile thrashing unless host apps are closed and `.wslconfig` caps WSL2 memory at `5GB–6GB`.
2. **Missing Host Toolchains (`Go`, `JDK 21 / Maven`, `Python 3.14` Wheel Risk):** Stage 4 proposes "Python 3.12 or Go 1.23" for the Broker/Gateway and a ~150 LOC Java Event Listener SPI for Keycloak. Neither `go` nor `java`/`mvn` is installed on the host, and host Python is `3.14.3` (where C-extension wheels like `duckdb` or `cryptography` may lag). All services must be built and run inside Docker (`python:3.12-slim` + `maven:3.9-eclipse-temurin-21` builder).
3. **Keycloak 26.2+ DPoP + RFC 8693 Token Exchange `azp` Constraint:** In Keycloak 26.2+, Standard Token Exchange (V2) is enabled by default (making Stage 4's `--features=token-exchange-standard` flag obsolete), but exchanging a **DPoP-bound** `subject_token` requires the requester client's `client_id` to match the token's `azp` claim *and* sign the DPoP proof with the exact bound key pair. Multi-hop delegation (`Agent A -> Agent B -> Agent C`) requires careful client/exchange choreography so `Agent A` does not get blocked when `Agent B` attempts to exchange `T_A`.
4. **Immature Standards (`draft-nandakumar-oauth-delegation-revocation-01` & `draft-liu-oauth-chain-delegation`):** Both IETF drafts are early-stage specifications with no native Keycloak 26.2+ support. The Broker must implement SSF 1.0 discovery, RFC 8417 SET signing, and `delegation_chain` claims in custom application code/mappers.
5. **Partial Gateway Coverage Crossover (`OQ-03.3` / `RSK-03`):** Localhost Docker benchmarks (`<5 ms` RTT) will trivially pass `<1,000 ms` propagation, but any unmediated SaaS/MCP endpoint outside the Inline Gateway cannot be revoked by the broker—requiring explicit partial-coverage modeling against 60–120 s ultra-short JWT TTLs.

---

## 2. Technical Component & Constraint Assessment

### 2.1 `Keycloak 26.2+` Deployment & RAM Footprint
* **Stage 4 Assumption:** `quay.io/keycloak/keycloak:26.2` uses `~1 GB` RAM (`limitations.md` §N), leaving `1.5 GB` for all other services (`2.5 GB` total).
* **Reality Check:** Keycloak runs on Quarkus/JVM and dynamically sizes its heap using `-XX:InitialRAMPercentage=50` and `-XX:MaxRAMPercentage=70` of the container's memory limit. Official Keycloak sizing guidelines recommend **2 GB** for small production deployments (~1,250 MB baseline for realm data + 10k sessions + GC headroom), while **750 MB–1 GB** is the bare non-production floor below which Quarkus initialization and concurrent token exchanges risk GC thrashing or OOM kills.
* **Database & WSL2 Overhead:** Running Keycloak with embedded H2 is fragile under concurrent multi-agent token exchanges; adding a lightweight `postgres:16-alpine` container adds ~256–384 MB RAM. Including the `docker-desktop` WSL2 Linux VM (~0.8–1.2 GB base overhead), the realistic total memory footprint is **~3.5–5.0 GiB**—exceeding the **3.07 GiB** free RAM observed at inspection unless the developer closes browser/IDE workloads during benchmark runs and sets `mem_limit: 1280m` with `JAVA_OPTS_APPEND="-Xms512m -Xmx896m"` on Keycloak.

### 2.2 OAuth 2.0 / OIDC & RFC 8693 Token Exchange Implementation
* **Standard Token Exchange (V2) vs. Legacy (V1):** Starting in **Keycloak 26.2**, RFC 8693 Standard Token Exchange (V2) is officially supported and enabled by default via the Admin Console (*Clients -> Standard Token Exchange*), while Legacy V1 is deprecated. Stage 4's `--features=token-exchange-standard` CLI flag in `data_flow.md` §G is unnecessary in 26.2+.
* **DPoP (RFC 9449) + Token Exchange Friction:** Per Keycloak's official documentation, when a `subject_token` is DPoP-bound (`cnf.jkt`), the client executing the token exchange **must** match the `azp` claim of the `subject_token` and present a valid `DPoP` proof signed by the *same* key pair. Consequently, `Agent B` (`client_id=agent-b`) **cannot** directly exchange `T_A` (`azp=agent-a`) if `T_A` is DPoP-bound to `Agent A`'s key.
  * *Feasible Resolution:* Either (a) `Agent A` (acting as `azp=agent-a`) performs the RFC 8693 exchange with `audience=agent-b` and passes the newly minted `T_B` (or exchanges into a Bearer intermediate token that `Agent B` immediately binds to its own DPoP key), or (b) each hop uses confidential client credentials with `Agent A` requesting scoped downstream tokens for `Agent B`. This must be prototyped and verified in Phase 1 before building the Broker.

### 2.3 `CAEP` / `SSF` Compatibility & Security Event Token (SET) Handling
* **Standards Maturity:** OpenID **Shared Signals Framework (SSF) 1.0** and **CAEP 1.0** are finalized OpenID specifications, and **RFC 8417** (SET), **RFC 8935** (Push), and **RFC 8936** (Poll) are mature IETF RFCs. However, `draft-nandakumar-oauth-delegation-revocation-01` (*Security Events for Revocation of Agent Delegations*) is an active IETF Internet-Draft, not a finalized standard.
* **Implementation Reality:** Keycloak 26.2+ does **not** ship a native SSF/CAEP transmitter or `delegation-revoked` event type. The Python Revocation Broker must implement `/.well-known/ssf-configuration`, stream registration, `ES256` JWS SET signing (`python-jose` / `cryptography` / `jwcrypto`), 60 s Verification Events, and Push/Poll delivery (~350–450 LOC). This is straightforward for a solo developer using `FastAPI` + `cryptography`, provided no external commercial SSF receiver is required (a local mock SSF receiver container suffices).

### 2.4 Delegation Graph Storage & Token Lineage Tracking
* **DAG Storage:** An in-memory Python adjacency dictionary (`jti -> node`, `parent_jti -> [children]`) backed by stdlib `sqlite3` in **WAL mode** easily handles $10^5$ active tokens within `<50 MB` RAM (with a 60 s TTL eviction sweep). Note that `sqlite3` CLI is absent on the Windows host, but Python's built-in `sqlite3` module works natively inside the container.
* **Token Lineage Tracking:** Embedding `jti` (UUIDv7), `parent_jti`, `root_jti`, and `delegation_chain` (`draft-liu-oauth-chain-delegation`) requires either a custom Keycloak Protocol Mapper or reading the `act` / custom claims emitted by the Event Listener SPI (~150 LOC Java). Because `jdk`/`maven` is not installed on Windows, the SPI JAR must be compiled inside a `maven:3.9-eclipse-temurin-21` Docker build stage and mounted into `/opt/keycloak/providers/`.
* **Anti-Pattern Risk:** If `Agent A` caches a single exchanged token and reuses it across `Agent B` and `Agent D`, branch isolation fails completely (`limitations.md` §M.3). The Agent Simulator must enforce strict per-branch token minting.

### 2.5 MCP Server, Multi-Agent Simulation & Inline Gateway Enforcement
* **Runtime Selection:** Because **Go is not installed** on the workstation and **Python `3.14.3`** is very new (risking missing prebuilt Windows wheels for `duckdb` or `cryptography`), all runtime services (`revocation-broker`, `mcp-gateway`, `mock-mcp-servers`, `agent-simulator`, `correlator`) should be standardized on **`python:3.12-slim`** Docker containers.
* **MCP SDK Security:** The official `modelcontextprotocol/python-sdk` supports OAuth 2.1 / RFC 9728 resource server patterns. Care must be taken to pin `mcp` to a patched release (`>= 1.30.0` / `>= 2.2.0`) addressing `CVE-2026-115563` (malicious metadata issuer redirection).
* **Inline Gateway Enforcement:** A `FastAPI`/`Starlette` reverse proxy maintaining a persistent `httpx` SSE stream to the Broker can perform local JWT signature verification, DPoP `cnf.jkt` + `ath` validation, and $O(1)$ Python `set` lookup on `jti` and `delegation_chain` ancestors in **~0.5–1.5 ms p99** (well under the `<2.0 ms` target and `>= 5x` faster than synchronous RFC 7662 calls to Keycloak).

### 2.6 Downstream Stateless JWT Invalidation, Branch Revocation, Race Conditions & Partial Coverage
* **Stateless JWT Invalidation:** Works reliably **only** for traffic traversing the Inline MCP Gateway (or an SSF-native resource server). Any direct call from a compromised agent to an unmediated third-party SaaS API remains valid until `exp`.
* **Branch-Level Revocation:** BFS over `children[]` from `jti_B` cleanly isolates `{jti_B, jti_C}` while leaving `jti_D` and `jti_0` untouched (`0%` sibling disruption).
* **Mint-vs-Revoke Race Condition:** Checking `is_revoked(parent_jti)` on Event SPI `MINT` ingestion in the Broker, combined with the Gateway checking **all ancestors** in `delegation_chain` against its local filter, closes the race window even if `T_C` is minted milliseconds before `jti_B`'s Event SPI webhook arrives.
* **Partial Gateway Coverage:** If gateway coverage $c < 100\%$, an attacker holding `T_C` can pivot to unmediated endpoints for up to `exp` (15 min), whereas a 60–120 s ultra-short JWT TTL bounds exposure everywhere without gateway infrastructure.

---

## 3. Detailed Investigation of `OQ-03.3`

**Question:** *Can we build a realistic local testbed with multiple agents and resources, measure sub-second revocation reliably, and demonstrate sibling-agent isolation—while distinguishing notification delivery, token invalidation, and actual resource access enforcement?*

### 3.1 Testbed Realism & Measurement Reliability
* **Multi-Agent & Multi-Resource Topology:** Yes. A 6-container Docker Compose stack (`keycloak`, `postgres`, `revocation-broker`, `mcp-gateway`, `mock-mcp-servers` exposing distinct `fs_read` and `db_query` MCP tools, and `agent-simulator` running `asyncio` tasks for `Agent A`, `B`, `C`, and sibling `D` at 20 RPS each) accurately models multi-hop RFC 8693 delegation and concurrent tool execution.
* **Sub-Second Measurement Reliability:** Because all containers share the host Linux kernel clock inside WSL2, there is **zero NTP clock skew** between `revocation-broker` ($T_{\text{rev}}$) and `agent-simulator` / `mcp-gateway` ($T_{401}$). Timestamps via `time.monotonic_ns()` or synchronized `time.time_ns()` allow sub-millisecond measurement of `T_401 - T_rev`.
* **Localhost Bias Mitigation:** On a local Docker bridge network, SSE delivery takes `<5–20 ms`, which artificially flatters real-world WAN latency. To avoid cherry-picked results, the test harness must also inject **synthetic network jitter** (e.g., 50–250 ms delay on the SSE stream) and test **SSE socket drops** (`Test 4`) to verify `/snapshot` resync and fail-closed `HTTP 503` behavior.

### 3.2 Explicit Separation of the Three Planes
To prevent the Stage 3 conflation pitfall (*Notification $\neq$ Enforcement*), the testbed must instrument and log three distinct timestamps and outcomes for every revocation event:

| Plane | Mechanism in Testbed | Observable Evidence | What It Proves (and Does Not Prove) |
| :--- | :--- | :--- | :--- |
| **1. Notification Delivery** | Broker signs `ES256` CAEP/SSF SET (`delegation-revoked`) and sends via RFC 8935 Push (or queues for RFC 8936 Poll) to a mock external SSF receiver. | Receiver HTTP `202 Accepted` + valid SET JWS signature verification timestamp ($T_{\text{set}}$). | Proves federated signaling to SSF-aware peers; **does not** block stateless JWTs at non-SSF MCP servers. |
| **2. Token Invalidation** | Keycloak RFC 7009 `/revoke` (upstream) + Broker BFS subtree prune `{jti_B, jti_C}` + SSE `RevocationFilterDelta(seq=N)` applied to Gateway's local `jti` `set`. | Broker DAG state `REVOKED` + Gateway log `filter_updated(seq=N, added=[jti_B, jti_C])` timestamp ($T_{\text{sync}}$). | Proves state propagation; **does not** prove an in-flight or unmediated tool call was blocked. |
| **3. Actual Resource Access Enforcement** | Inline MCP Gateway intercepts `Agent C` (`T_C`) and `Agent D` (`T_D`) `tools/call` requests, checks JWT + DPoP + local `jti`/ancestor filter **before** proxying to `Mock MCP Server`. | `Agent C` receives `HTTP 401` (`delegation_branch_revoked`) at $T_{401}$ (`Mock MCP Server` receives **0** post-sync calls); `Agent D` continues receiving `HTTP 200 OK` (`0%` error rate). | **The only proof** that stateless downstream access was actually terminated without collateral sibling disruption. |

---

## 4. Realistic Resource & Cost Model

### 4.1 Hardware & Resource Envelope
| Tier | CPU | RAM (Total / Stack) | Disk | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Minimum Local (Current Machine, Tuned)** | 4 logical cores (of 24 available) | **15.71 GiB host** (~3.5–4.5 GiB WSL2 stack; **requires closing host browser/IDE tabs** to free RAM from 3.07 GiB baseline) | ~6–8 GB (Docker images + Postgres + DuckDB logs) | Use `.wslconfig` (`memory=5GB`, `swap=2GB`), `keycloak` `mem_limit: 1280m` (`-Xmx896m`), `python:3.12-slim` containers. |
| **Recommended Local** | 8 logical cores | **32 GiB host** (6–8 GiB free for WSL2 + IDE simultaneously) | 20 GB SSD | Allows running VS Code, browser, Docker Desktop, and 40+ RPS load tests concurrently without swap. |
| **Optional Cloud VM (AWS `us-east-1`)** | 2 vCPU (`t3.large`) | **8 GiB** | 30 GB gp3 EBS (~$2.40/mo) | `$0.0832/hr` (`~$60.74/mo` 24/7, or `~$10–$15` for intermittent 120–180 hrs of testing). `t3.medium` (4 GiB, `$0.0416/hr` / `~$30.37/mo`) is too tight for Keycloak + Postgres + full stack. |

### 4.2 Free Local Alternatives & Maintenance Burden
* **Cloud Cost:** **$0.00** for the entire `OQ-03.3` and `OQ-03.1` proving experiment using local Docker Compose (`Keycloak 26.2+`, `PostgreSQL 16`, `FastAPI`, `SQLite`, `DuckDB`, `modelcontextprotocol/python-sdk`—all open source). Cloud STS (`AssumeRoleWithWebIdentity`) logs for the `OQ-03.2` Correlator are simulated via static OCSF/CloudTrail JSON fixtures (`$0`).
* **Setup & Maintenance Burden:** **Low–Medium**.
  * *One-time setup:* Start Docker Desktop, configure `%USERPROFILE%\.wslconfig`, run multi-stage Maven Docker build for the Event SPI JAR, and script Keycloak realm/client provisioning via `kcadm.sh` or Admin REST API so the lab is 100% reproducible with `docker compose up --build`.
  * *Windows Gotcha:* PowerShell `ExecutionPolicy` is `Restricted` (blocking `.ps1` shims); run scripts via `cmd.exe`, Python, or inside Linux containers.

---

## 5. Working-Day Timeline (All 8 Phases)

Single-developer estimates assuming **6 productive engineering hours per working day** (no Go/JDK pre-installed; all containerized):

| Phase | Scope & Key Deliverables | Optimistic | Realistic | Conservative |
| :--- | :--- | :---: | :---: | :---: |
| **1. Environment & Keycloak 26.2+ Setup** | `.wslconfig` tuning, Docker Compose (`keycloak` + `postgres`), automated realm/client provisioning, **verify DPoP + RFC 8693 `azp` flow** | 1.5 d | **2.5 d** | 4.0 d |
| **2. Event SPI & Lineage Mapper** | Multi-stage Maven build for ~150 LOC Java Event Listener SPI (`TOKEN_EXCHANGE`, `REVOKE_GRANT`) + `delegation_chain` protocol mapper | 1.5 d | **2.5 d** | 4.0 d |
| **3. Revocation Broker DAG & Pruner** | `FastAPI` Broker, in-memory DAG + `sqlite3` WAL, 60 s TTL GC, BFS subtree pruner, mint-vs-revoke tombstone check | 2.0 d | **3.0 d** | 4.5 d |
| **4. CAEP/SSF SET & SSE Delta Stream** | `/.well-known/ssf-configuration`, `ES256` SET signer (RFC 8417), RFC 8935/8936 mock receiver, SSE `RevocationFilterDelta` + `/snapshot` | 2.0 d | **3.0 d** | 4.5 d |
| **5. Inline MCP Gateway & DPoP Guard** | `FastAPI` reverse proxy, JWT + JWKS cache, DPoP `cnf.jkt` + `ath` guard (no bearer fallback), $O(1)$ `jti`/ancestor filter, `503` fail-closed | 2.0 d | **3.0 d** | 4.5 d |
| **6. Multi-Agent Sim & Mock MCP Servers** | 2 Mock MCP servers (`python-sdk`), `Agent A -> B -> C` + sibling `D` simulator (`httpx` + `jwcrypto`) at 20 RPS | 1.5 d | **2.5 d** | 3.5 d |
| **7. Cross-Plane DuckDB Correlator** | `DuckDB` OCSF schema, ingest Event SPI + Gateway logs + synthetic CloudTrail/edge-`JA4` fixtures, DPoP downgrade & n-gram rules | 1.5 d | **2.5 d** | 4.0 d |
| **8. `OQ-03.3` Benchmarks & Writeup** | Run Baselines A/B/C vs. Proposed, Tests 1–4 (race, DPoP, SSE drop, partial-coverage crossover), plots & final report | 2.0 d | **3.0 d** | 4.5 d |
| **Total** | **End-to-End Single-Developer Delivery** | **14.0 d (~2.8 wks)** | **22.0 d (~4.4 wks)** | **33.5 d (~6.7 wks)** |

*(Note: Stage 4's `2–3 week` estimate aligns only with the **Optimistic** path; **4–4.5 weeks** is the realistic solo-developer expectation once Keycloak DPoP/SPI debugging and benchmark validation are factored in.)*

---

## 6. Minimum Viable Research Demonstration (MVRD)

If timeline or RAM constraints tighten, the following **Minimum Viable Research Demonstration** isolates and proves the core Category D contribution (`OQ-03.3`) in **~12–15 working days**:

* **Research Question:** Can a lineage-indexed CAEP/SSF revocation broker paired with an inline SSE-synced MCP gateway terminate already-minted stateless downstream JWTs (`exp = 900s`) across a compromised multi-hop agent branch in **$<1\text{ s}$** with **$0\%$ sibling-agent disruption** and **$\ge 5\times$ lower p99 latency** than per-request RFC 7662 introspection?
* **Working System (4 Core Containers):** `postgres:16-alpine` + `keycloak:26.2` (with Event SPI JAR) + `revocation-broker` (Python 3.12) + `mcp-gateway` (Python 3.12) + `agent-simulator` & `mock-mcp` (combined test runner process). *(Defers the DuckDB CloudTrail/edge-`JA4` Correlator to post-MVRD.)*
* **Test Scenario:** `Agent A` mints distinct RFC 8693 branch tokens for `Agent B -> Agent C` and sibling `Agent D`. `Agent C` and `Agent D` each sustain 20 RPS `tools/call` requests against `Mock MCP`. At $t = T_{\text{rev}}$, `POST /api/v1/revocations/branch` revokes `jti_B`.
* **Metrics & Baselines:**
  * *Metrics:* Revocation propagation latency ($T_{401} - T_{\text{rev}}$), sibling error rate (`Agent D`), gateway p99 overhead (ms), mint-vs-revoke race leakage (100 concurrent trials), and `Mock MCP` post-revocation call count.
  * *Baselines:* (A) Upstream Keycloak `/revoke` only (stateless `T_C` succeeds for 15 min); (B) Synchronous per-request RFC 7662 `/introspect` at Gateway; (C) 60 s ultra-short JWT TTL without broker.
* **Expected Evidence:** Time-series plot showing `Agent C` dropping from `200 OK` to `401` in `<200 ms` local (`<1,000 ms` with injected 200 ms SSE jitter), `0` post-sync tool calls reaching `Mock MCP`, `0.0%` errors on `Agent D`, and a p99 latency curve showing local $O(1)$ lookup (`<2 ms`) vs. RFC 7662 (`>10–25 ms`).
* **Explicit Limitations:** (1) Proves enforcement **only** for gateway-mediated MCP/API calls (unmediated third-party SaaS remains bounded by `exp`); (2) assumes orchestrators mint per-branch `jti`s rather than caching shared tokens; (3) localhost Docker clock alignment flatters WAN propagation unless synthetic jitter is injected.

---

## 7. References (Accessed 2026-12-07)

1. **Keycloak 26.2+ Standard Token Exchange (RFC 8693):** Keycloak Server Administration Guide — *Securing Applications and Services / Token Exchange*: https://www.keycloak.org/securing-apps/token-exchange (Accessed 2026-12-07).
2. **Keycloak DPoP (RFC 9449) & Token Exchange Constraints:** Keycloak Server Administration Guide — *Demonstrating Proof-of-Possession (DPoP)*: https://www.keycloak.org/docs/latest/securing_apps/#_dpop (Accessed 2026-12-07).
3. **Keycloak Container Memory & JVM Sizing:** Keycloak High Availability & Container Configuration Guide: https://www.keycloak.org/server/containers and https://www.keycloak.org/high-availability/concepts-memory-and-cpu-sizing (Accessed 2026-12-07).
4. **Keycloak Event Listener SPI:** Keycloak Server Developer Guide — *Events SPI*: https://www.keycloak.org/docs/latest/server_development/#_events (Accessed 2026-12-07).
5. **IETF Delegation Revocation Draft (`draft-nandakumar-oauth-delegation-revocation`):** *Security Events for Revocation of Agent Delegations*, IETF Datatracker: https://datatracker.ietf.org/doc/draft-nandakumar-oauth-delegation-revocation/ (Accessed 2026-12-07).
6. **IETF Delegation Chain Draft (`draft-liu-oauth-chain-delegation`):** *Delegation Chain for OAuth 2.0*, IETF Datatracker: https://datatracker.ietf.org/doc/draft-liu-oauth-chain-delegation/ (Accessed 2026-12-07).
7. **OpenID Shared Signals Framework (SSF) 1.0 Final Specification:** OpenID Foundation: https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html (Accessed 2026-12-07).
8. **OpenID Continuous Access Evaluation Profile (CAEP) 1.0 Final Specification:** OpenID Foundation: https://openid.net/specs/openid-caep-1_0-final.html (Accessed 2026-12-07).
9. **Model Context Protocol (MCP) Python SDK:** GitHub Repository (`modelcontextprotocol/python-sdk`): https://github.com/modelcontextprotocol/python-sdk (Accessed 2026-12-07).
10. **DuckDB Analytical Engine:** GitHub Repository (`duckdb/duckdb`): https://github.com/duckdb/duckdb (Accessed 2026-12-07).
11. **AWS EC2 On-Demand Pricing (`t3.medium` / `t3.large` `us-east-1`):** Amazon Web Services Pricing: https://aws.amazon.com/ec2/pricing/on-demand/ (Accessed 2026-12-07).
