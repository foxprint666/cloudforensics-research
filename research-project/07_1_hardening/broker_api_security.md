# Revocation Broker API Security Assessment (Stage 7.1)

**Work Package:** F — Broker Admin API Authentication  
**Scope:** [`revocation-broker/app/main.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/main.py), [`revocation-broker/app/config.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/app/config.py), [`test_admin_auth_and_lineage.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/revocation-broker/tests/test_admin_auth_and_lineage.py)  
**Evidence:** [`exp_broker_auth.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json), [`exp_broker_auth.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_broker_auth.py)  
**Timestamp (`timestamp_ns`):** `1797056643238126901` *(Post-Fix Revalidation)*  
**Overall Suite Status (`passed`):** **`true` (`9 / 9` checks passed)**

---

## 1. Executive Summary

Work Package F added administrative key authentication (`X-Broker-Admin-Key`) to all delegation-registry and revocation management endpoints on `revocation-broker` (`:8001`), using constant-time comparison (`hmac.compare_digest`), fail-closed startup behavior when `BROKER_ADMIN_KEY` is unconfigured, and safe structured failure logging that never records key material. Following environment synchronization, the revalidated live suite passed **9 / 9** checks (`"passed": true`).

---

## 2. Authentication Design & Endpoint Separation

- **Fail-closed unconfigured key:** Missing `BROKER_ADMIN_KEY` returns HTTP `403` (`reason=admin_key_not_configured`).
- **Missing header:** Missing `X-Broker-Admin-Key` returns HTTP `401` (`reason=missing_admin_key`).
- **Constant-time comparison:** Invalid key returns HTTP `403` (`reason=invalid_admin_key`) via `hmac.compare_digest`, logging only `client_ip`, `path`, and `reason` (never key values).
- **Endpoint separation:** `/`, `/healthz`, `/health/ready`, `/api/v1/events/stream`, and `/api/v1/events/snapshot` remain accessible to `mcp-gateway` without admin credentials; `/api/v1/delegations*` and `/api/v1/revocations/branch` require `Depends(require_broker_admin)`.

---

## 3. Post-Fix Verification Results (`9 / 9` Passed)

From [`exp_broker_auth.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_broker_auth.json) (`admin_key_configured: true`, `passed: true`):

| Check | HTTP Status | Expected | Passed |
| :--- | :---: | :---: | :---: |
| `create_delegation_missing_key` | `401` | `401/403` | **`true`** |
| `create_delegation_invalid_key` | `403` | `401/403` | **`true`** |
| `create_delegation_valid_key` | `201` | `200/201` | **`true`** |
| `get_delegation_missing_key` | `401` | `401/403` | **`true`** |
| `get_delegation_invalid_key` | `403` | `401/403` | **`true`** |
| `get_delegation_valid_key` | `200` | `200` | **`true`** |
| `revoke_branch_missing_key` | `401` | `401/403` | **`true`** |
| `revoke_branch_invalid_key` | `403` | `401/403` | **`true`** |
| `revoke_branch_valid_key` | `200` | `200` | **`true`** |

*(Resolved Historical Note: An earlier pre-fix run at `timestamp_ns: 1796828581454393000` recorded `6/9` due to a stale `BROKER_ADMIN_KEY` mismatch between `agent-simulator` and `revocation-broker`; resolved in the revalidated run above.)*

---

## 4. Remaining Security Gaps (Production Hardening)
1. **Single static admin key:** No per-caller `kid` or role separation (auditor vs. operator).
2. **Unauthenticated SSE/snapshot & plaintext HTTP:** `/api/v1/events/*` are unauthenticated on `arch03_isolated_net`; production requires TLS/mTLS.
