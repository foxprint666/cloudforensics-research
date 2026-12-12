# Gateway Bypass & Upstream Secret Verification Assessment (Stage 7.1)

**Work Package:** E — Gateway Bypass & Upstream Secret Verification  
**Scope:** [`mcp-gateway`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/gateway/app/main.py) (`:8002`), [`mock-mcp-server`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/mock-resource/app/main.py) (`:8003`), [`arch03.compose.yaml`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/infrastructure/compose/arch03.compose.yaml)  
**Evidence:** [`exp_gateway_bypass.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_gateway_bypass.json), [`exp_gateway_bypass.py`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/workloads/stage7_1/exp_gateway_bypass.py)  
**Timestamp (`timestamp_ns`):** `1797056667526247700` *(Post-Fix Revalidation)*  
**Overall Suite Status (`passed`):** **`true` (`7 / 7` checks passed)**

---

## 1. Executive Summary

Work Package E verified that `mock-mcp-server` (`POST /mcp/tools/call`) rejects unmediated direct requests—including missing, wrong, replayed, legacy hardcoded, and rotation-mismatched `X-Gateway-Secret` headers—with **HTTP `403 Forbidden`**, while allowing legitimate `mcp-gateway`-mediated calls (**HTTP `200 OK`**) both before and after a gateway container restart. Following removal of the legacy hardcoded fallback secret (`SEC-01` remediation), all **7 / 7** checks in [`exp_gateway_bypass.json`](file:///c:/Users/ASHLEY%20ALLEN/Downloads/cloud%20forensics/architecture_03/experiments/results/stage7_1_hardening/exp_gateway_bypass.json) passed (`"passed": true`).

---

## 2. Post-Fix Experimental Results (`7 / 7` Passed)

| Check | Probe Method | Observed HTTP Status | Expected | Result |
| :--- | :--- | :---: | :---: | :---: |
| `direct_missing_secret` | Direct `POST /mcp/tools/call` without `X-Gateway-Secret` | `403` | `403` | **PASS** |
| `direct_wrong_secret` | Peer-container `POST` with wrong secret | `403` | `403` | **PASS** |
| `cross_container_replayed_secret` | Peer-container `POST` with stale replayed secret | `403` | `403` | **PASS** |
| `legacy_hardcoded_secret_rejected` | Peer-container `POST` with legacy hardcoded fallback | `403` | `403` | **PASS** |
| `gateway_mediated_legit_call` | Agent D tool call via `mcp-gateway` (`:8002`) | `200` | `200` | **PASS** |
| `gateway_restart_recovery_and_bypass_block` | `docker restart arch03-mcp-gateway`, wait `stale == False`, legit + bypass probe | `200` (legit) / `403` (bypass) | `200` | **PASS** |
| `secret_rotation_mismatch_rejected` | Peer-container `POST` with unsynced rotated secret | `403` | `403` | **PASS** |

---

## 3. Security Boundary & Production mTLS Requirement

`X-Gateway-Secret` is acceptable **only** in this isolated single-host Docker Compose lab (`mock-mcp-server` uses `expose: ["8003"]` with no host port). It does not protect against a compromised insider holding the secret, plaintext sniffing on the Docker bridge, or external unmediated MCP servers. Production deployments require **mTLS with cryptographic workload identity (e.g., SPIFFE/SPIRE)**, Kubernetes `NetworkPolicy` ingress restrictions, and DPoP-bound tokens.
