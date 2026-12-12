"""
Work Package F: Broker Admin API Authentication Verification (Stage 7.1).

Verifies:
  1. POST /api/v1/delegations without X-Broker-Admin-Key -> 401/403
  2. POST /api/v1/delegations with invalid X-Broker-Admin-Key -> 401/403
  3. POST /api/v1/revocations/branch without X-Broker-Admin-Key -> 401/403
  4. POST /api/v1/revocations/branch with invalid X-Broker-Admin-Key -> 401/403
  5. GET /api/v1/delegations/{id} without/with invalid X-Broker-Admin-Key -> 401/403
  6. Valid X-Broker-Admin-Key succeeds (200/201) on all management endpoints.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import httpx

from architecture_03.experiments.workloads.stage7_1.common import (
    get_stage71_results_dir,
    write_csv,
    write_json,
)
from architecture_03.shared.models.events import (
    DelegationCreateRequest,
    RevocationReason,
    RevokeBranchRequest,
)
from app.config import SimulatorConfig


def _sample_delegation_req() -> DelegationCreateRequest:
    now = datetime.now(timezone.utc)
    did = uuid4()
    return DelegationCreateRequest(
        delegation_id=did,
        parent_delegation_id=None,
        root_delegation_id=did,
        child_identity="agent-auth-test",
        subject="alice",
        issuer="http://keycloak:8080/realms/arch03",
        audience="mcp-gateway",
        token_jti=f"jti-auth-{uuid4().hex[:12]}",
        token_fingerprint_sha256="a" * 64,
        scope="openid",
        act_chain=["alice", "agent-auth-test"],
        issued_at=now,
        expires_at=now + timedelta(minutes=15),
        correlation_id=f"wp-f-{uuid4().hex[:8]}",
    )


async def run_broker_auth_tests(results_dir: str | None = None) -> dict[str, Any]:
    cfg = SimulatorConfig()
    base = cfg.broker_url
    valid_key = cfg.broker_admin_key
    checks: list[dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=cfg.request_timeout_s) as client:
        req_model = _sample_delegation_req()
        payload = req_model.model_dump(mode="json")

        # 1. Missing key on POST /api/v1/delegations
        r_no_key = await client.post(f"{base}/api/v1/delegations", json=payload)
        checks.append({
            "check": "create_delegation_missing_key",
            "http_status": r_no_key.status_code,
            "expected": "401/403",
            "passed": r_no_key.status_code in (401, 403),
        })

        # 2. Invalid key on POST /api/v1/delegations
        r_bad_key = await client.post(
            f"{base}/api/v1/delegations",
            json=payload,
            headers={"X-Broker-Admin-Key": "invalid-admin-key-999"},
        )
        checks.append({
            "check": "create_delegation_invalid_key",
            "http_status": r_bad_key.status_code,
            "expected": "401/403",
            "passed": r_bad_key.status_code in (401, 403),
        })

        # 3. Valid key on POST /api/v1/delegations
        valid_headers = {"X-Broker-Admin-Key": valid_key} if valid_key else {}
        r_ok = await client.post(
            f"{base}/api/v1/delegations",
            json=payload,
            headers=valid_headers,
        )
        checks.append({
            "check": "create_delegation_valid_key",
            "http_status": r_ok.status_code,
            "expected": "200/201",
            "passed": r_ok.status_code in (200, 201),
        })

        # 4. GET /api/v1/delegations/{id} missing / invalid / valid
        r_get_no = await client.get(f"{base}/api/v1/delegations/{req_model.delegation_id}")
        checks.append({
            "check": "get_delegation_missing_key",
            "http_status": r_get_no.status_code,
            "expected": "401/403",
            "passed": r_get_no.status_code in (401, 403),
        })
        r_get_bad = await client.get(
            f"{base}/api/v1/delegations/{req_model.delegation_id}",
            headers={"X-Broker-Admin-Key": "invalid-admin-key-999"},
        )
        checks.append({
            "check": "get_delegation_invalid_key",
            "http_status": r_get_bad.status_code,
            "expected": "401/403",
            "passed": r_get_bad.status_code in (401, 403),
        })
        r_get_ok = await client.get(
            f"{base}/api/v1/delegations/{req_model.delegation_id}",
            headers=valid_headers,
        )
        checks.append({
            "check": "get_delegation_valid_key",
            "http_status": r_get_ok.status_code,
            "expected": "200",
            "passed": r_get_ok.status_code == 200,
        })

        # 5. POST /api/v1/revocations/branch missing / invalid / valid
        rev_req = RevokeBranchRequest(
            target_delegation_id=req_model.delegation_id,
            target_jti=req_model.token_jti,
            include_target=True,
            reason=RevocationReason.MANUAL_INCIDENT_RESPONSE,
            initiated_by="wp-f-auth-test",
            correlation_id=req_model.correlation_id,
            idempotency_key=f"wp-f-{req_model.delegation_id}",
        ).model_dump(mode="json")

        r_rev_no = await client.post(f"{base}/api/v1/revocations/branch", json=rev_req)
        checks.append({
            "check": "revoke_branch_missing_key",
            "http_status": r_rev_no.status_code,
            "expected": "401/403",
            "passed": r_rev_no.status_code in (401, 403),
        })
        r_rev_bad = await client.post(
            f"{base}/api/v1/revocations/branch",
            json=rev_req,
            headers={"X-Broker-Admin-Key": "invalid-admin-key-999"},
        )
        checks.append({
            "check": "revoke_branch_invalid_key",
            "http_status": r_rev_bad.status_code,
            "expected": "401/403",
            "passed": r_rev_bad.status_code in (401, 403),
        })
        r_rev_ok = await client.post(
            f"{base}/api/v1/revocations/branch",
            json=rev_req,
            headers=valid_headers,
        )
        checks.append({
            "check": "revoke_branch_valid_key",
            "http_status": r_rev_ok.status_code,
            "expected": "200",
            "passed": r_rev_ok.status_code == 200,
        })

    result = {
        "experiment": "wp_f_broker_auth",
        "admin_key_configured": bool(valid_key),
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
        "timestamp_ns": time.time_ns(),
    }
    out_dir = get_stage71_results_dir(results_dir)
    write_json(out_dir / "exp_broker_auth.json", result)
    write_csv(out_dir / "exp_broker_auth.csv", checks)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Work Package F: Broker Admin API Auth Tests")
    parser.add_argument("--results-dir", default=None)
    args = parser.parse_args()
    res = asyncio.run(run_broker_auth_tests(results_dir=args.results_dir))
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
