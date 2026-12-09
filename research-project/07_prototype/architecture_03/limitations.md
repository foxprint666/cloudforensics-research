# Architecture 03 Prototype Limitations & Scope Boundaries (Stage 7)

**Scope:** Honest accounting of architectural, protocol, environmental, and operational limitations observed in the Stage 7 Architecture 03 PoC.

---

## 1. Partial Gateway Coverage & Unmediated Resource Servers

- **Mediation Dependency:** Architecture 03 enforces revocation at `mcp-gateway` (`:8002`). If any downstream MCP server or API is exposed directly without `mcp-gateway` mediation—or if an agent holds a valid, non-expired `RS256` JWT (`exp = 900 s`) and reaches an unmediated resource server that only validates JWKS signatures locally—revocation is **not** enforced on that path until the token expires.
- **Lab-Specific Shared Secret:** In the Stage 7 PoC, `mock-mcp-server` (`:8003`, internal-only on `arch03_isolated_net`) rejects direct calls with `HTTP 403` using a static `X-Gateway-Secret` header. Production deployments require mTLS, network policy, or native resource-server introspection/CAEP integration rather than a static shared header.

---

## 2. CAEP/SSF Experimental Adapter Status

- **Local Experimental Adapter vs. Full Specification:** `revocation-broker` emits [`CAEPStreamEvent`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/shared/models/events.py) payloads over Server-Sent Events (`/api/v1/filter/stream`). This is a **SET-aligned local experimental adapter**, not a full production implementation of RFC 8417 (Security Event Token), RFC 8935 (SSF Push Delivery), or RFC 8936 (SSF Poll Delivery) with `ES256` JWS signing, transmitter metadata discovery, and multi-party relying-party federation.
- **Implication:** The PoC validates the *lineage indexing, cascading branch pruning, and SSE delta-sync enforcement* mechanics, but external SSF/CAEP interoperability remains unimplemented.

---

## 3. Local Simulation vs. Real Cloud Environment

- **Shared Kernel Clock & `< 5 ms` Bridge RTT:** All 6 containers (`postgres`, `keycloak`, `revocation-broker`, `mcp-gateway`, `mock-mcp-server`, `agent-simulator`) run on a single Windows 11 + WSL2 host over `arch03_isolated_net`. Local Docker bridge latency flatters WAN conditions; the `38.3123 ms` p99 `L_prop` measured in [`benchmark_propagation.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_propagation.json) reflects local IPC/bridge conditions rather than cross-region cloud WANs.
- **Synthetic Workload:** `agent-simulator` deterministically executes OIDC password grants, RFC 8693 token exchanges, and MCP `tools/call` loops. It does not model real LLM non-determinism, multi-tenant cloud IAM control planes, or high-fanout multi-gateway topologies.
- **Injected WAN Jitter Sweeps:** While the Stage 6 experiment specification defined synthetic jitter profiles (`50 ms`, `150 ms`, `250 ms`, `1,500 ms`), the Stage 7 live benchmark run in `results/` recorded native local bridge latency (`50` trials) without separate WAN-jitter sweep result files.

---

## 4. Windows / WSL2 Host Networking Note (`127.0.0.1:8080` & `wslrelay`)

- **Host-to-Container Port Forwarding:** Host-exposed ports in [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml) (`127.0.0.1:8080` for Keycloak, `127.0.0.1:8001` for `revocation-broker`, `127.0.0.1:8002` for `mcp-gateway`) rely on WSL2 `localhostForwarding=true` and `wslrelay` to forward Windows loopback traffic into the WSL2 VM.
- **Issuer & Network Split:** Container-to-container traffic uses internal Docker DNS (`http://keycloak:8080`, `http://revocation-broker:8001`, `http://mcp-gateway:8002`) on `arch03_isolated_net`. Host-side callers accessing `127.0.0.1:8080` depend on `wslrelay` remaining healthy and free of port conflicts on the Windows host, and `mcp-gateway` must allow the appropriate `iss` claim if tokens are minted via host loopback vs. container DNS.
