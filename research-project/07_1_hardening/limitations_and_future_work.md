# Stage 7.1 Limitations & Future Work

**Scope:** Architecture 03 (`stage-7-1-hardening` branch)  
**Synthesized Sources:** [`hardening_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/hardening_overview.md), [`caep_ssf_protocol_compliance_matrix.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/caep_ssf_protocol_compliance_matrix.md), [`dpop_security_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md), [`gateway_bypass_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/gateway_bypass_assessment.md), [`broker_api_security.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/broker_api_security.md), [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json), [`exp_network_resilience.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json)

---

## 1. Environment & Experimental Methodology Limitations

### 1.1 Single-Host WSL2 Docker Bridge Topology
All Architecture 03 containers (`postgres`, `keycloak`, `revocation-broker`, `mcp-gateway`, `mock-mcp-server`, `agent-simulator`) execute on a single Windows 11 host (`Build 26300.9974`) under WSL2 (`2.6.3.0`, kernel `6.6.87.2-1`) over a single Docker bridge network (`arch03_isolated_net`), with total container memory limits of `2,944 MiB` (`~2.88 GiB`) as documented in [`hardening_overview.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/hardening_overview.md#L15-L46). Consequently, observed propagation latencies and throughput reflect single-host kernel loopback/IPC scheduling rather than multi-node, cross-AZ, or WAN network conditions.

### 1.2 `async_fault_proxy` vs. Kernel `tc netem`
In [`exp_network_resilience.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_network_resilience.json#L4-L115), all latency (`50/100/250/500 ms`) and packet-loss (`1%/5%`) experiments ran via `mechanism: "async_fault_proxy"` rather than kernel-level `tc netem`. An application-layer async proxy injects artificial HTTP request delays/drops, but **cannot** model kernel-level TCP retransmissions, SYN/ACK packet loss, head-of-line blocking, or socket buffer backpressure.

### 1.3 Scenario D `docker pause` Socket Resumption (`exp_fail_closed_503.json`)
In [`exp_fail_closed_503.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_fail_closed_503.json#L48-L56), Scenario D (`D_revoke_while_disconnected_then_restore`) recorded **`"passed": false`** (`agent_b_http_status_while_disconnected: 401`, `agent_d_http_status_while_disconnected: 200`, `rev_b_seq: 7061`). Because disconnecting a single-network container in Docker Desktop severs Postgres and host port-forwarding, `docker pause`/`unpause` was used on `revocation-broker`. However, unpausing resumed the existing SSE TCP socket and delivered `seq 7061` before the `while_disconnected` probe executed, preventing Scenario D from isolating a sustained disconnected-revocation window.

---

## 2. Protocol & Security Architecture Limitations

### 2.1 CAEP / SSF Experimental Adapter Gaps
As detailed in [`caep_ssf_protocol_compliance_matrix.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/caep_ssf_protocol_compliance_matrix.md), `revocation-broker` implements an **unsigned local JSON-over-SSE adapter** (`CAEPStreamEvent`), not wire-compliant RFC 8417, RFC 8935, RFC 8936, OpenID SSF 1.0, or OpenID CAEP 1.0:
- Stream frames are unsigned JSON (`text/event-stream`), lacking JWS-signed SET JWTs (`typ: "secevent+jwt"`), `iss`/`aud`/`iat`/`jti` verification, and SSF `sub_id` / CAEP event URIs.
- No `/.well-known/ssf-configuration` discovery or `/ssf/stream`, `/ssf/status`, `/ssf/verification` management endpoints exist.
- `/api/v1/events/stream` and `/api/v1/events/snapshot` are unauthenticated.

### 2.2 DPoP (RFC 9449) Unimplemented
As documented in [`dpop_security_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/dpop_security_assessment.md), Architecture 03 operates in **unconstrained Bearer-token mode**:
- `realm-arch03.json` sets `"dpop.bound.access.tokens": "false"` on `agent-a..d`.
- [`gateway/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py#L47-L53) accepts only `Authorization: Bearer <token>` and ignores `DPoP` headers and `claims.dpop_jkt`.
- Until DPoP is enforced, stolen-token replay (token transplantation) prior to revocation and DPoP-to-Bearer downgrade attacks are **not** mitigated.

### 2.3 Unmediated Resource Bypass & Shared-Secret Transport
As analyzed in [`gateway_bypass_assessment.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/gateway_bypass_assessment.md):
- `X-Gateway-Secret` is a static shared secret sent over plaintext HTTP on `arch03_isolated_net`; it provides no cryptographic caller identity and cannot defend against an insider or compromised peer container that already possesses the secret.
- External MCP/resource servers that do not enforce gateway mediation can still be called directly with a valid Bearer JWT.

### 2.4 Single-Admin-Key Scope & Persisted Artifact Discrepancy
As documented in [`broker_api_security.md`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/research-project/07_1_hardening/broker_api_security.md):
- `X-Broker-Admin-Key` is a single static key granting full create/read/revoke privileges without per-caller RBAC, key IDs (`kid`), or operator attribution.
- The persisted [`exp_broker_auth.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json) artifact (`timestamp_ns: 1796828581454393000`) records `passed: false` (`6/9` checks) due to a `BROKER_ADMIN_KEY` mismatch on the `valid_key` probes at that run's timestamp, and should be re-persisted with synchronized container environment variables.

---

## 3. Prioritized Future Work

| Priority | Work Item | Target Outcome |
| :---: | :--- | :--- |
| **P0** | **mTLS + Workload Identity** | Replace `X-Gateway-Secret` and plaintext HTTP with SPIFFE/SPIRE or mesh mTLS + `NetworkPolicy` ingress restrictions on `mock-mcp-server` and `revocation-broker`. |
| **P0** | **RFC 9449 DPoP Enforcement** | Enable `"dpop.bound.access.tokens": "true"` in Keycloak 26.2 and implement `gateway/app/dpop.py` (`htm`, `htu`, `iat`, `jti` replay cache, `ath`, `cnf.jkt` binding, `DENY_DPOP`). |
| **P1** | **RFC 8417 / SSF 1.0 Compliance** | Sign SETs (`typ: "secevent+jwt"`) with broker JWKS, authenticate `/api/v1/events/*`, and add `/.well-known/ssf-configuration`, `/ssf/poll` (RFC 8936), and `/ssf/status`. |
| **P1** | **Multi-Network Fault Isolation & `tc netem`** | Separate `revocation-broker`'s Postgres backend onto a private network so `docker network disconnect` can test Scenario D cleanly without killing DB access, and run kernel `tc netem` on a Linux testbed. |
| **P2** | **Scoped Broker Credentials & Re-Persistence** | Replace the single `BROKER_ADMIN_KEY` with scoped JWT/mTLS RBAC for broker management APIs and re-persist `exp_broker_auth.json` (`9/9`). |
