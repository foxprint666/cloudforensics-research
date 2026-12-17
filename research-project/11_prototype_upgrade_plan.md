# Prototype Upgrade: Real-World Readiness Gaps

**Status:** implementation started; distributed deployment validation remains open.
**Baseline:** Stage 10.1 findings and datasets remain unchanged. This document records work after that evidence was collected.

## Changes made in this upgrade

### Revocation index capacity now fails closed

The prior gateway cache evicted revoked JTIs and delegation IDs when it exceeded its 100,000-entry bound. An evicted revocation could make an unexpired credential admissible again. The cache now clears its incomplete index and marks itself saturated when capacity is exceeded. Gateway readiness and admission treat saturation as stale state and return the existing fail-closed `503 GATEWAY_STATE_STALE`. A complete snapshot at or below the configured limit restores service; deltas alone cannot.

`REVOCATION_CACHE_MAX_ENTRIES` now configures this bound (default `100000`). This is a safety correction, not a scale solution: under sustained overflow, the gateway remains unavailable until a bounded snapshot is possible. The gateway-local set and broker snapshot still need a scalable storage and pagination design.

### Keycloak DPoP runtime updated

The Compose image now pins Keycloak `26.8.3`, and the four agent clients that issue delegated tokens have DPoP-bound access tokens enabled in the realm export. Keycloak's official documentation identifies 26.4 as the release where DPoP moved from preview to full support. Documentation also specifies DPoP proof requirements for token exchange, so the live flow must be checked for key continuity and `cnf.jkt` on both initial and exchanged tokens. This workspace change does **not** establish interoperability until that live run passes.

Before comparing results with the historical Stage 10.1 reports, use a fresh disposable Keycloak database/realm. Do not import this DPoP-enabled realm into an environment used to reproduce the earlier baseline.

## Remaining gaps and concrete next work

### Physical hosts and WAN links

The existing B3 experiment covers two gateway replicas behind an L7 balancer, but all containers were on one WSL2/Docker host. A valid next evaluation needs at least two independent Linux hosts and a routed link. Record host/kernel/container versions, RTT and loss distributions, clock offset, CPU and NIC load, Redis/broker placement, and event-to-enforcement latency at each gateway. Repeat with a link partition, broker loss, Redis failover, and reconnect/replay. Report per-host samples and confidence intervals; do not label this as WAN validation until executed.

### In-flight tool work

Admission-time revocation cannot undo effects already committed by a tool. A safe extension needs a stable operation ID, a gateway operation registry, a revocation signal delivered to every gateway, and an upstream cancellation contract. The resource must acknowledge cancellation and expose whether the operation was cancelled before side effects, compensated, or completed. HTTP client cancellation alone is not proof that a remote tool stopped. Start with cooperative long-running mock tools and prove both gateway and resource state transitions before making claims for external MCP servers.

### Redis availability and revocation scale

Redis currently backs DPoP replay detection as a single endpoint; revocation state is still maintained in each gateway's local set. First define the required durability and failover semantics, then deploy a supported HA topology (for example, managed Redis or Redis Sentinel/Cluster with tested client failover). Validate duplicate replay rejection during failover and fail-closed behavior during ambiguity. For revocation state, consider a durable shared store plus bounded local hot set or a compact probabilistic filter with exact fallback; any approximate structure must have no false negatives. Measure memory, update lag, recovery time, and throughput at 100k, 1M, and larger active revocation cardinalities.

## Acceptance gates

1. Capacity overflow cannot produce an allow decision; a complete bounded snapshot restores service.
2. Live Keycloak token and token-exchange responses contain the expected `cnf.jkt`; missing DPoP proof, wrong key, and Bearer downgrade are rejected by the gateway.
3. WAN experiment runs on separate physical hosts and records propagation, failures, and recovery under impairments.
4. An in-flight cooperative operation receives cancellation after revocation and reports its side-effect outcome; tests include a revocation racing with commit.
5. Redis failover preserves global DPoP replay detection, and the chosen revocation store is measured above the current cardinality ceiling.

## Evidence and limits

Keycloak version choice follows the [official Keycloak 26.4 DPoP announcement](https://www.keycloak.org/2025/10/dpop-support-26-4), [DPoP guide](https://www.keycloak.org/securing-apps/dpop), and [26.8.3 release notes](https://www.keycloak.org/docs/latest/release_notes/). No Docker image pull, live Keycloak issuance, multi-host deployment, Redis failover, or in-flight cancellation experiment was run as part of this change. Existing Stage 7–10.1 reports and raw results were not edited.
