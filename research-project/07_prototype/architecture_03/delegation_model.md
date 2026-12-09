# Architecture 03: Delegation Model

## 1. 5-Actor Delegation Topology

Implemented in [`MultiAgentOrchestrator`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/agent-simulator/app/orchestrator.py#L49-L227) and backed by Keycloak realm [`realm-arch03.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/identity-provider/realm-arch03.json):

```
Human (alice, root_delegation_id = human_id, parent = NULL)
  └── agent-a (parent = human_id, aud = mcp-gateway)
        ├── agent-b (parent = agent_a_id, aud = agent-b)   <-- Target branch for pruning
        │     └── agent-c (parent = agent_b_id, aud = agent-c)
        └── agent-d (parent = agent_a_id, aud = agent-d)   <-- Healthy sibling branch
```

---

## 2. Token Issuance & RFC 8693 Token Exchange

1. **Root Human Token**: `KeycloakClient.authenticate_human()` obtains an initial OIDC access token via OAuth 2.0 `password` grant for user `alice` using client `agent-a` (`scope="openid"`).
2. **Downstream Hops**: `KeycloakClient.exchange_token()` executes RFC 8693 Standard Token Exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type=urn:ietf:params:oauth:token-type:access_token`) using the acting client's credentials (`client_id`, `client_secret`) and `audience=<target_audience>`:
   - `agent-a` exchanges `human_tok` for `audience="mcp-gateway"`.
   - `agent-a` exchanges `agent_a_tok` for `audience="agent-b"` (creating `agent-b`) and `audience="agent-d"` (creating sibling `agent-d`).
   - `agent-b` exchanges `agent_b_tok` for `audience="agent-c"` (creating leaf `agent-c`).
3. **Audience Mapping**: Keycloak client scope `arch03-delegation-audiences` attaches `oidc-audience-mapper` entries for `agent-b`, `agent-c`, `agent-d`, and `mcp-gateway` so exchanged tokens carry valid audiences accepted by `mcp-gateway`.

---

## 3. Lineage Graph Representation (`delegations` Table)

Each hop is registered with `revocation-broker` via `POST /api/v1/delegations` (`DelegationCreateRequest`):
- **Identifiers**: Each node has a unique `delegation_id` (UUID), `parent_delegation_id` (`NULL` for `alice`), and `root_delegation_id` (all nodes in the tree share `human_id`).
- **Actor Chain**: `act_chain` is stored as a JSONB array reflecting the delegation path (e.g., `["alice", "agent-a", "agent-b", "agent-c"]`).
- **Token Binding Without Raw Storage**: Raw JWTs are never persisted. Only `token_jti` (unique) and `token_fingerprint_sha256` (64-char hex SHA-256 digest of `raw_token`) are stored.
- **Lifecycle Status**: `ACTIVE`, `REVOKED`, or `EXPIRED` (enforced by SQL `CHECK` constraints, including `expires_at > issued_at` and `revoked_at IS NOT NULL` when `status = 'REVOKED'`).

---

## 4. Concurrency & Tree Linearization

In [`PostgresBrokerRepository`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/repository.py#L214-L298):
- Both `create_delegation()` and `revoke_branch()` acquire a row-level lock on the tree root (`SELECT delegation_id FROM delegations WHERE delegation_id = %s FOR UPDATE` on `root_delegation_id`) before locking the parent/target row.
- If a parent is already `REVOKED`, `create_delegation()` raises `ParentDelegationRevokedError` -> HTTP `409 Conflict`, preventing out-of-order child registration under a pruned branch.
- In [`benchmark_race_100.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/benchmark_race_100.json), across 100 concurrent mint-vs-revoke trials, this linearization produced `0` unauthorized acceptances, `0` legitimate rejections, `0` inconsistent records, and `0` failed revocations.
