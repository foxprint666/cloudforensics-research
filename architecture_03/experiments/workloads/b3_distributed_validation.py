"""
Stage 10.1 Experiment B3: Load-Balanced Multi-Gateway & Distributed Replay Protection.

Runs against the live B3 Docker Compose stack (`arch03.compose.yaml` +
`arch03.b3.compose.yaml`):
  - L7 Nginx Load Balancer (`http://127.0.0.1:8088`)
  - `mcp-gateway` Replica 1 (`http://127.0.0.1:8002`, `REQUIRE_DPOP=true`,
    `REQUIRE_SIGNED_SET=true`, `REDIS_URL=redis://redis:6379/0`)
  - `mcp-gateway-2` Replica 2 (`http://127.0.0.1:8004`, same config)
  - `redis` (`arch03-redis`)
  - `revocation-broker` (`http://127.0.0.1:8001`, `REQUIRE_SIGNED_SET=true`)
  - `mock-mcp-server` (`http://127.0.0.1:8003`)

Scenarios:
  1. Valid DPoP requests routed through L7 LB across both replicas (N=20)
  2. Cross-replica DPoP replay rejection (Replica 1 -> 200, Replica 2 -> 401, LB -> 401)
  3. Duplicate and out-of-order SET events (idempotent revocation + Last-Event-ID replay)
  4. Gateway replica restart under continuous traffic
  5. Broker restart (staleness fail-closed 503 + /snapshot & SSE recovery + post-recovery revoke)
  6. Redis outage (pause -> fail-closed 503 with 0 resource calls; unpause -> recovery)
  7. Network partition (disconnect gw2 from arch03_isolated_net -> gw2 503, gw1 200; reconnect -> recovery)
  8. Revocation under continuous resource traffic through L7 LB (Agent C vs sibling Agent D,
     no artificial pre-revoke sleep; N=5 trials)

Outputs:
  - research-project/10_1_remediation/07_raw_results/b3_distributed_raw.json
  - research-project/10_1_remediation/07_raw_results/b3_distributed_summary.json
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

REPO_ROOT = Path(__file__).resolve().parents[3]
SIM_ROOT = REPO_ROOT / "architecture_03" / "agent-simulator"
for p in (str(REPO_ROOT), str(SIM_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.dpop import DPoPKeyPair  # noqa: E402
from architecture_03.shared.models.events import (  # noqa: E402
    DelegationCreateRequest,
    RevocationReason,
    RevokeBranchRequest,
)

RESULTS_DIR = REPO_ROOT / "research-project" / "10_1_remediation" / "07_raw_results"
LB_URL = "http://127.0.0.1:8088"
GW1_URL = "http://127.0.0.1:8002"
GW2_URL = "http://127.0.0.1:8004"
BROKER_URL = "http://127.0.0.1:8001"
MOCK_URL = "http://127.0.0.1:8003"
JWKS_PORT = 18080

COMPOSE_CMD_PREFIX = [
    "docker",
    "compose",
    "--env-file",
    ".env",
    "-f",
    "infrastructure/compose/arch03.compose.yaml",
    "-f",
    "infrastructure/compose/arch03.b3.compose.yaml",
]


def _load_dotenv_defaults() -> None:
    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def _run_cmd(args: list[str], timeout: int = 60) -> str:
    proc = subprocess.run(
        args,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return proc.stdout.strip()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _create_rsa_jwks(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    n_bytes = pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big")
    e_bytes = pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big")
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "use": "sig",
                "alg": "RS256",
                "n": _b64u(n_bytes),
                "e": _b64u(e_bytes),
            }
        ]
    }
    return priv, jwks


def _start_jwks_server(jwks: dict[str, Any]) -> ThreadingHTTPServer:
    body = json.dumps(jwks).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/jwks.json"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("0.0.0.0", JWKS_PORT), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def _mint_dpop_token(
    idp_key: rsa.RSAPrivateKey,
    *,
    kid: str,
    jti: str,
    azp: str,
    cnf_jkt: str,
    delegation_id: str | None = None,
    delegation_chain: list[str] | None = None,
    ttl_sec: int = 900,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "jti": jti,
        "sub": "alice",
        "azp": azp,
        "iss": "http://keycloak:8080/realms/arch03",
        "aud": "mcp-gateway",
        "iat": now,
        "exp": now + ttl_sec,
        "cnf": {"jkt": cnf_jkt},
    }
    if delegation_id is not None:
        payload["delegation_id"] = delegation_id
    if delegation_chain is not None:
        payload["delegation_chain"] = delegation_chain
    return jwt.encode(payload, idp_key, algorithm="RS256", headers={"kid": kid})


async def _get_audit_count(client: httpx.AsyncClient, audit_key: str) -> int:
    resp = await client.get(
        f"{MOCK_URL}/api/v1/audit/logs",
        headers={"X-Audit-Admin-Key": audit_key},
        timeout=5.0,
    )
    resp.raise_for_status()
    return int(resp.json()["total"])


async def _wait_ready(client: httpx.AsyncClient, url: str, timeout_sec: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            r = await client.get(f"{url}/health/ready", timeout=2.0)
            if r.status_code == 200:
                return
        except httpx.HTTPError:
            pass
        await asyncio.sleep(0.25)
    raise TimeoutError(f"Service at {url} did not become ready within {timeout_sec}s")


async def _call_tool(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    token: str,
    dpop_kp: DPoPKeyPair,
    htu: str,
    jti: str | None = None,
    host_header: str | None = None,
    tool_name: str = "read_mock_record",
    correlation_id: str | None = None,
) -> dict[str, Any]:
    proof = dpop_kp.build_proof(
        htm="POST",
        htu=htu,
        access_token=token,
        jti=jti or str(uuid4()),
    )
    headers: dict[str, str] = {
        "Authorization": f"DPoP {token}",
        "DPoP": proof,
    }
    if host_header:
        headers["Host"] = host_header
    cid = correlation_id or f"b3-{uuid4().hex[:10]}"
    t0 = time.perf_counter_ns()
    try:
        resp = await client.post(
            f"{base_url}/mcp/tools/call",
            json={"tool_name": tool_name, "arguments": {"record_id": "rec-1"}, "correlation_id": cid},
            headers=headers,
            timeout=5.0,
        )
        lat_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        return {
            "http_status": resp.status_code,
            "decision": body.get("decision"),
            "error": body.get("error"),
            "upstream_addr": resp.headers.get("X-Upstream-Addr"),
            "latency_ms": round(lat_ms, 3),
            "ts_ns": time.time_ns(),
        }
    except Exception as exc:
        lat_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return {
            "http_status": 0,
            "decision": "CLIENT_EXCEPTION",
            "error": type(exc).__name__,
            "upstream_addr": None,
            "latency_ms": round(lat_ms, 3),
            "ts_ns": time.time_ns(),
        }


async def _create_tree(
    client: httpx.AsyncClient,
    admin_key: str,
    tag: str,
    dpop_jkt: str | None = None,
) -> dict[str, Any]:
    headers = {"X-Broker-Admin-Key": admin_key}
    jti_a = f"jti-b3-{tag}-a-{uuid4().hex[:6]}"
    jti_b = f"jti-b3-{tag}-b-{uuid4().hex[:6]}"
    jti_c = f"jti-b3-{tag}-c-{uuid4().hex[:6]}"
    jti_d = f"jti-b3-{tag}-d-{uuid4().hex[:6]}"
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=900)

    async def reg(
        agent_id: str,
        jti: str,
        parent_id: UUID | None,
        root_id: UUID | None,
        act_chain: list[str],
    ) -> UUID:
        del_id = uuid4()
        req = DelegationCreateRequest(
            delegation_id=del_id,
            parent_delegation_id=parent_id,
            root_delegation_id=root_id or del_id,
            child_identity=agent_id,
            subject="alice",
            issuer="http://keycloak:8080/realms/arch03",
            audience="mcp-gateway",
            token_jti=jti,
            token_fingerprint_sha256=hashlib.sha256(jti.encode("utf-8")).hexdigest(),
            scope="mcp:read",
            dpop_jkt=dpop_jkt,
            act_chain=act_chain,
            issued_at=now,
            expires_at=exp,
            correlation_id=f"b3-tree-{tag}-{agent_id}",
        )
        r = await client.post(
            f"{BROKER_URL}/api/v1/delegations",
            json=req.model_dump(mode="json"),
            headers=headers,
            timeout=5.0,
        )
        r.raise_for_status()
        return del_id

    del_a = await reg("agent-a", jti_a, None, None, [])
    del_b = await reg("agent-b", jti_b, del_a, del_a, ["agent-a"])
    del_c = await reg("agent-c", jti_c, del_b, del_a, ["agent-a", "agent-b"])
    del_d = await reg("agent-d", jti_d, del_a, del_a, ["agent-a"])
    return {
        "del_a": str(del_a),
        "del_b": str(del_b),
        "del_c": str(del_c),
        "del_d": str(del_d),
        "jti_a": jti_a,
        "jti_b": jti_b,
        "jti_c": jti_c,
        "jti_d": jti_d,
    }


async def _revoke_node(
    client: httpx.AsyncClient,
    admin_key: str,
    delegation_id: str,
    reason: RevocationReason = RevocationReason.MANUAL_INCIDENT_RESPONSE,
) -> dict[str, Any]:
    req = RevokeBranchRequest(
        target_delegation_id=UUID(delegation_id),
        reason=reason,
        initiated_by="b3-validator",
        correlation_id=f"b3-rev-{uuid4().hex[:8]}",
    )
    r = await client.post(
        f"{BROKER_URL}/api/v1/revocations/branch",
        json=req.model_dump(mode="json"),
        headers={"X-Broker-Admin-Key": admin_key},
        timeout=5.0,
    )
    r.raise_for_status()
    return r.json()


async def main() -> None:
    _load_dotenv_defaults()
    admin_key = os.environ.get("BROKER_ADMIN_KEY", "arch03_dev_broker_admin_key")
    subscriber_key = os.environ.get("BROKER_SUBSCRIBER_KEY", admin_key)
    audit_key = os.environ.get("MOCK_AUDIT_ADMIN_KEY", "arch03_dev_mock_audit_admin_key")

    jwks_kid = f"b3-dpop-jwks-{uuid4().hex[:8]}"
    idp_key, jwks = _create_rsa_jwks(jwks_kid)
    jwks_server = _start_jwks_server(jwks)
    raw: dict[str, Any] = {
        "experiment": "B3_load_balanced_multi_gateway_distributed_dpop",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "topology": {
            "lb_url": LB_URL,
            "replicas": [GW1_URL, GW2_URL],
            "broker_url": BROKER_URL,
            "redis": "arch03-redis:6379",
            "require_dpop": True,
            "require_signed_set": True,
        },
        "scenarios": {},
    }

    try:
        async with httpx.AsyncClient(trust_env=False) as client:
            await _wait_ready(client, BROKER_URL, 30.0)
            await _wait_ready(client, GW1_URL, 30.0)
            await _wait_ready(client, GW2_URL, 30.0)
            await _wait_ready(client, LB_URL, 30.0)

            dpop_kp = DPoPKeyPair()
            lb_htu = f"{LB_URL}/mcp/tools/call"

            # ------------------------------------------------------------------
            # Scenario 1: Valid DPoP requests routed through L7 LB across both replicas
            # ------------------------------------------------------------------
            print("[B3] Scenario 1: L7 LB DPoP distribution across replicas (N=20)...")
            tok1 = _mint_dpop_token(idp_key, kid=jwks_kid, jti=f"jti-b3-s1-{uuid4().hex[:6]}", azp="agent-d", cnf_jkt=dpop_kp.jkt)
            s1_results = []
            for i in range(20):
                res = await _call_tool(client, base_url=LB_URL, token=tok1, dpop_kp=dpop_kp, htu=lb_htu, correlation_id=f"s1-{i}")
                s1_results.append(res)
            upstream_counts: dict[str, int] = {}
            for r in s1_results:
                ua = r["upstream_addr"] or "unknown"
                upstream_counts[ua] = upstream_counts.get(ua, 0) + 1
            raw["scenarios"]["1_lb_dpop_distribution"] = {
                "total": len(s1_results),
                "ok_200": sum(1 for r in s1_results if r["http_status"] == 200),
                "upstream_counts": upstream_counts,
                "results": s1_results,
            }

            # ------------------------------------------------------------------
            # Scenario 2: Cross-replica DPoP replay rejection
            # ------------------------------------------------------------------
            print("[B3] Scenario 2: Cross-replica DPoP replay rejection...")
            audit_before_s2 = await _get_audit_count(client, audit_key)
            shared_jti = f"dpop-replay-{uuid4().hex}"
            r_gw1 = await _call_tool(
                client,
                base_url=GW1_URL,
                token=tok1,
                dpop_kp=dpop_kp,
                htu=lb_htu,
                jti=shared_jti,
                host_header="127.0.0.1:8088",
                correlation_id="s2-gw1",
            )
            r_gw2_replay = await _call_tool(
                client,
                base_url=GW2_URL,
                token=tok1,
                dpop_kp=dpop_kp,
                htu=lb_htu,
                jti=shared_jti,
                host_header="127.0.0.1:8088",
                correlation_id="s2-gw2-replay",
            )
            r_lb_replay = await _call_tool(
                client,
                base_url=LB_URL,
                token=tok1,
                dpop_kp=dpop_kp,
                htu=lb_htu,
                jti=shared_jti,
                correlation_id="s2-lb-replay",
            )
            audit_after_s2 = await _get_audit_count(client, audit_key)
            raw["scenarios"]["2_cross_replica_dpop_replay"] = {
                "gw1_initial": r_gw1,
                "gw2_replay": r_gw2_replay,
                "lb_replay": r_lb_replay,
                "mock_resource_audit_delta": audit_after_s2 - audit_before_s2,
            }

            # ------------------------------------------------------------------
            # Scenario 3: Duplicate and out-of-order SET / revocation events
            # ------------------------------------------------------------------
            print("[B3] Scenario 3: Duplicate revocation & Last-Event-ID SET replay...")
            tree_s3 = await _create_tree(client, admin_key, "s3")
            tok_c3 = _mint_dpop_token(
                idp_key,
                kid=jwks_kid,
                jti=tree_s3["jti_c"],
                azp="agent-c",
                cnf_jkt=dpop_kp.jkt,
                delegation_id=tree_s3["del_c"],
                delegation_chain=[tree_s3["jti_a"], tree_s3["jti_b"]],
            )
            tok_d3 = _mint_dpop_token(
                idp_key,
                kid=jwks_kid,
                jti=tree_s3["jti_d"],
                azp="agent-d",
                cnf_jkt=dpop_kp.jkt,
                delegation_id=tree_s3["del_d"],
                delegation_chain=[tree_s3["jti_a"]],
            )
            rev_first = await _revoke_node(client, admin_key, tree_s3["del_b"])
            rev_dup = await _revoke_node(client, admin_key, tree_s3["del_b"])
            await asyncio.sleep(0.3)
            gw1_stat_s3 = (await client.get(f"{GW1_URL}/api/v1/gateway/status")).json()
            gw2_stat_s3 = (await client.get(f"{GW2_URL}/api/v1/gateway/status")).json()
            c3_check = await _call_tool(client, base_url=LB_URL, token=tok_c3, dpop_kp=dpop_kp, htu=lb_htu, correlation_id="s3-c")
            d3_check = await _call_tool(client, base_url=LB_URL, token=tok_d3, dpop_kp=dpop_kp, htu=lb_htu, correlation_id="s3-d")

            # Also verify broker SSE Last-Event-ID replay returns signed SETs
            replay_since = max(0, int(rev_first["seq"]) - 1)
            replayed_frames = 0
            async with client.stream(
                "GET",
                f"{BROKER_URL}/api/v1/events/stream",
                headers={"X-Broker-Subscriber-Key": subscriber_key, "Last-Event-ID": str(replay_since)},
                timeout=3.0,
            ) as sse_resp:
                async for line in sse_resp.aiter_lines():
                    if line.startswith("data:"):
                        replayed_frames += 1
                        if replayed_frames >= 2:
                            break
            raw["scenarios"]["3_duplicate_and_ooo_set"] = {
                "first_revoke_seq": rev_first["seq"],
                "duplicate_revoke_seq": rev_dup["seq"],
                "gw1_head_seq": gw1_stat_s3["head_seq"],
                "gw2_head_seq": gw2_stat_s3["head_seq"],
                "agent_c_status": c3_check["http_status"],
                "agent_d_status": d3_check["http_status"],
                "sse_last_event_id_replayed_frames": replayed_frames,
            }

            # ------------------------------------------------------------------
            # Scenario 4: Gateway replica restart under traffic
            # ------------------------------------------------------------------
            print("[B3] Scenario 4: Gateway replica restart under traffic...")
            s4_results: list[dict[str, Any]] = []
            stop_s4 = asyncio.Event()

            async def s4_traffic() -> None:
                idx = 0
                while not stop_s4.is_set():
                    res = await _call_tool(
                        client,
                        base_url=LB_URL,
                        token=tok1,
                        dpop_kp=dpop_kp,
                        htu=lb_htu,
                        correlation_id=f"s4-{idx}",
                    )
                    s4_results.append(res)
                    idx += 1
                    await asyncio.sleep(0.1)

            traffic_task = asyncio.create_task(s4_traffic())
            await asyncio.sleep(1.0)
            restart_t0 = time.perf_counter_ns()
            await asyncio.to_thread(_run_cmd, [*COMPOSE_CMD_PREFIX, "restart", "mcp-gateway-2"])
            await _wait_ready(client, GW2_URL, 30.0)
            restart_ms = (time.perf_counter_ns() - restart_t0) / 1_000_000.0
            await asyncio.sleep(1.5)
            stop_s4.set()
            await traffic_task

            s4_upstreams: dict[str, int] = {}
            for r in s4_results:
                ua = r["upstream_addr"] or "unknown"
                s4_upstreams[ua] = s4_upstreams.get(ua, 0) + 1
            raw["scenarios"]["4_gateway_replica_restart_under_traffic"] = {
                "restart_and_ready_ms": round(restart_ms, 2),
                "total_requests": len(s4_results),
                "ok_200": sum(1 for r in s4_results if r["http_status"] == 200),
                "non_200": sum(1 for r in s4_results if r["http_status"] != 200),
                "upstream_counts": s4_upstreams,
            }

            # ------------------------------------------------------------------
            # Scenario 5: Broker restart (staleness fail-closed & /snapshot + SSE recovery)
            # ------------------------------------------------------------------
            print("[B3] Scenario 5: Broker restart (staleness fail-closed & recovery)...")
            _run_cmd([*COMPOSE_CMD_PREFIX, "stop", "revocation-broker"])
            # Wait > MAX_STALENESS_MS (5000ms) for both gateways to go stale
            await asyncio.sleep(6.2)
            audit_before_s5 = await _get_audit_count(client, audit_key)
            s5_stale_calls = [
                await _call_tool(client, base_url=LB_URL, token=tok1, dpop_kp=dpop_kp, htu=lb_htu, correlation_id=f"s5-stale-{i}")
                for i in range(4)
            ]
            audit_after_s5 = await _get_audit_count(client, audit_key)
            gw1_stale = (await client.get(f"{GW1_URL}/health/ready")).status_code
            gw2_stale = (await client.get(f"{GW2_URL}/health/ready")).status_code

            recover_t0 = time.perf_counter_ns()
            _run_cmd([*COMPOSE_CMD_PREFIX, "start", "revocation-broker"])
            await _wait_ready(client, BROKER_URL, 30.0)
            await _wait_ready(client, GW1_URL, 30.0)
            await _wait_ready(client, GW2_URL, 30.0)
            broker_recover_ms = (time.perf_counter_ns() - recover_t0) / 1_000_000.0
            s5_recovered_calls = [
                await _call_tool(client, base_url=LB_URL, token=tok1, dpop_kp=dpop_kp, htu=lb_htu, correlation_id=f"s5-rec-{i}")
                for i in range(4)
            ]
            raw["scenarios"]["5_broker_restart_staleness_and_recovery"] = {
                "stale_calls": s5_stale_calls,
                "stale_503_count": sum(1 for r in s5_stale_calls if r["http_status"] == 503),
                "stale_audit_delta": audit_after_s5 - audit_before_s5,
                "gw1_ready_during_outage": gw1_stale,
                "gw2_ready_during_outage": gw2_stale,
                "broker_and_gateways_recover_ms": round(broker_recover_ms, 2),
                "recovered_200_count": sum(1 for r in s5_recovered_calls if r["http_status"] == 200),
                "recovered_calls": s5_recovered_calls,
            }

            # ------------------------------------------------------------------
            # Scenario 6: Redis outage (fail-closed 503, 0 resource calls; restore -> recovery)
            # ------------------------------------------------------------------
            print("[B3] Scenario 6: Redis outage fail-closed & recovery...")
            audit_before_s6 = await _get_audit_count(client, audit_key)
            _run_cmd(["docker", "pause", "arch03-redis"])
            await asyncio.sleep(0.3)
            s6_outage_calls = [
                await _call_tool(client, base_url=LB_URL, token=tok1, dpop_kp=dpop_kp, htu=lb_htu, correlation_id=f"s6-down-{i}")
                for i in range(10)
            ]
            audit_after_s6 = await _get_audit_count(client, audit_key)
            gw1_redis_down_ready = (await client.get(f"{GW1_URL}/health/ready")).status_code
            gw2_redis_down_ready = (await client.get(f"{GW2_URL}/health/ready")).status_code

            _run_cmd(["docker", "unpause", "arch03-redis"])
            await _wait_ready(client, GW1_URL, 15.0)
            await _wait_ready(client, GW2_URL, 15.0)
            s6_recover_calls = [
                await _call_tool(client, base_url=LB_URL, token=tok1, dpop_kp=dpop_kp, htu=lb_htu, correlation_id=f"s6-up-{i}")
                for i in range(4)
            ]
            raw["scenarios"]["6_redis_outage_fail_closed"] = {
                "outage_503_count": sum(1 for r in s6_outage_calls if r["http_status"] == 503),
                "outage_errors": sorted({str(r["error"]) for r in s6_outage_calls}),
                "mock_resource_audit_delta": audit_after_s6 - audit_before_s6,
                "gw1_ready_during_outage": gw1_redis_down_ready,
                "gw2_ready_during_outage": gw2_redis_down_ready,
                "recovered_200_count": sum(1 for r in s6_recover_calls if r["http_status"] == 200),
                "outage_calls": s6_outage_calls,
            }

            # ------------------------------------------------------------------
            # Scenario 7: Network partition (disconnect gw2 from arch03_isolated_net)
            # ------------------------------------------------------------------
            print("[B3] Scenario 7: Network partition on mcp-gateway-2...")
            _run_cmd(["docker", "network", "disconnect", "arch03_isolated_net", "arch03-mcp-gateway-2"])
            try:
                # Wait past MAX_STALENESS_MS (5000ms) so partitioned gw2 is also broker-stale
                await asyncio.sleep(5.5)
                audit_before_gw2_s7 = await _get_audit_count(client, audit_key)
                gw2_part_calls = [
                    await _call_tool(
                        client,
                        base_url=GW2_URL,
                        token=tok1,
                        dpop_kp=dpop_kp,
                        htu=lb_htu,
                        host_header="127.0.0.1:8088",
                        correlation_id=f"s7-gw2-{i}",
                    )
                    for i in range(5)
                ]
                audit_after_gw2_s7 = await _get_audit_count(client, audit_key)
                gw1_healthy_calls = [
                    await _call_tool(
                        client,
                        base_url=GW1_URL,
                        token=tok1,
                        dpop_kp=dpop_kp,
                        htu=lb_htu,
                        host_header="127.0.0.1:8088",
                        correlation_id=f"s7-gw1-{i}",
                    )
                    for i in range(5)
                ]
            finally:
                _run_cmd(["docker", "network", "connect", "arch03_isolated_net", "arch03-mcp-gateway-2"])

            await _wait_ready(client, GW2_URL, 20.0)
            gw2_healed_calls = [
                await _call_tool(
                    client,
                    base_url=GW2_URL,
                    token=tok1,
                    dpop_kp=dpop_kp,
                    htu=lb_htu,
                    host_header="127.0.0.1:8088",
                    correlation_id=f"s7-healed-{i}",
                )
                for i in range(4)
            ]
            raw["scenarios"]["7_network_partition_gw2"] = {
                "gw2_partitioned_503_count": sum(1 for r in gw2_part_calls if r["http_status"] == 503),
                "gw1_healthy_200_count": sum(1 for r in gw1_healthy_calls if r["http_status"] == 200),
                "mock_resource_audit_delta_gw2_partitioned": audit_after_gw2_s7 - audit_before_gw2_s7,
                "gw2_healed_200_count": sum(1 for r in gw2_healed_calls if r["http_status"] == 200),
                "gw2_partitioned_calls": gw2_part_calls,
                "gw1_healthy_calls": gw1_healthy_calls,
            }

            # ------------------------------------------------------------------
            # Scenario 8: Revocation under continuous resource traffic through L7 LB
            # (Agent C vs unaffected sibling Agent D, no artificial pre-revoke sleep)
            # ------------------------------------------------------------------
            print("[B3] Scenario 8: Revocation under continuous L7 LB traffic (N=5 trials)...")
            s8_trials: list[dict[str, Any]] = []
            for trial_idx in range(5):
                tree = await _create_tree(client, admin_key, f"s8-{trial_idx}")
                tok_c = _mint_dpop_token(
                    idp_key,
                    kid=jwks_kid,
                    jti=tree["jti_c"],
                    azp="agent-c",
                    cnf_jkt=dpop_kp.jkt,
                    delegation_id=tree["del_c"],
                    delegation_chain=[tree["jti_a"], tree["jti_b"]],
                )
                tok_d = _mint_dpop_token(
                    idp_key,
                    kid=jwks_kid,
                    jti=tree["jti_d"],
                    azp="agent-d",
                    cnf_jkt=dpop_kp.jkt,
                    delegation_id=tree["del_d"],
                    delegation_chain=[tree["jti_a"]],
                )

                events_c: list[dict[str, Any]] = []
                events_d: list[dict[str, Any]] = []
                stop_trial = asyncio.Event()

                async def traffic_worker(agent_label: str, tok: str, bucket: list[dict[str, Any]]) -> None:
                    i = 0
                    while not stop_trial.is_set():
                        res = await _call_tool(
                            client,
                            base_url=LB_URL,
                            token=tok,
                            dpop_kp=dpop_kp,
                            htu=lb_htu,
                            correlation_id=f"s8-t{trial_idx}-{agent_label}-{i}",
                        )
                        res["agent"] = agent_label
                        bucket.append(res)
                        i += 1
                        await asyncio.sleep(0.025)

                t_c = asyncio.create_task(traffic_worker("agent-c", tok_c, events_c))
                t_d = asyncio.create_task(traffic_worker("agent-d", tok_d, events_d))

                # Brief warm-up only until both agents have sent at least 1 request (no artificial 6.2s sleep)
                while len(events_c) < 2 or len(events_d) < 2:
                    await asyncio.sleep(0.01)

                t_revoke_start_ns = time.time_ns()
                rev_resp = await _revoke_node(client, admin_key, tree["del_b"])
                rev_seq = int(rev_resp["seq"])

                # Poll both replicas concurrently for head_seq >= rev_seq
                t_gw1_ns: int | None = None
                t_gw2_ns: int | None = None
                deadline = time.monotonic() + 5.0
                while (t_gw1_ns is None or t_gw2_ns is None) and time.monotonic() < deadline:
                    r1, r2 = await asyncio.gather(
                        client.get(f"{GW1_URL}/api/v1/gateway/status", timeout=2.0),
                        client.get(f"{GW2_URL}/api/v1/gateway/status", timeout=2.0),
                    )
                    now_ns = time.time_ns()
                    if t_gw1_ns is None and r1.json().get("head_seq", 0) >= rev_seq:
                        t_gw1_ns = now_ns
                    if t_gw2_ns is None and r2.json().get("head_seq", 0) >= rev_seq:
                        t_gw2_ns = now_ns
                    if t_gw1_ns is None or t_gw2_ns is None:
                        await asyncio.sleep(0.005)

                # Keep continuous traffic running 1.2s post-convergence
                await asyncio.sleep(1.2)
                stop_trial.set()
                await asyncio.gather(t_c, t_d)

                t_converge_all_ns = max(t_gw1_ns or t_revoke_start_ns, t_gw2_ns or t_revoke_start_ns)
                skew_ms = (
                    abs((t_gw1_ns or 0) - (t_gw2_ns or 0)) / 1_000_000.0
                    if (t_gw1_ns and t_gw2_ns)
                    else None
                )
                converge_ms = (t_converge_all_ns - t_revoke_start_ns) / 1_000_000.0
                post_conv_c_accepts = sum(
                    1
                    for e in events_c
                    if e["ts_ns"] > (t_converge_all_ns + 50_000_000) and e["http_status"] == 200
                )
                sibling_disruptions = sum(1 for e in events_d if e["http_status"] != 200)
                c_401s = sum(1 for e in events_c if e["http_status"] == 401)
                trial_upstreams: dict[str, int] = {}
                for e in events_c + events_d:
                    ua = e["upstream_addr"] or "unknown"
                    trial_upstreams[ua] = trial_upstreams.get(ua, 0) + 1

                s8_trials.append(
                    {
                        "trial": trial_idx,
                        "rev_seq": rev_seq,
                        "cross_gateway_skew_ms": round(skew_ms, 3) if skew_ms is not None else None,
                        "convergence_window_ms": round(converge_ms, 3),
                        "post_convergence_unauthorized_accepts": post_conv_c_accepts,
                        "sibling_disruptions": sibling_disruptions,
                        "agent_c_total": len(events_c),
                        "agent_c_401": c_401s,
                        "agent_d_total": len(events_d),
                        "agent_d_200": sum(1 for e in events_d if e["http_status"] == 200),
                        "upstream_counts": trial_upstreams,
                    }
                )

            raw["scenarios"]["8_revocation_under_continuous_traffic"] = {
                "trials": s8_trials,
                "max_skew_ms": max((t["cross_gateway_skew_ms"] or 0.0) for t in s8_trials),
                "median_convergence_ms": round(
                    statistics.median(t["convergence_window_ms"] for t in s8_trials), 3
                ),
                "total_post_convergence_unauthorized_accepts": sum(
                    t["post_convergence_unauthorized_accepts"] for t in s8_trials
                ),
                "total_sibling_disruptions": sum(t["sibling_disruptions"] for t in s8_trials),
            }
    finally:
        jwks_server.shutdown()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    raw_path = RESULTS_DIR / "b3_distributed_raw.json"
    summary_path = RESULTS_DIR / "b3_distributed_summary.json"
    raw_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    summary = {
        "experiment": raw["experiment"],
        "timestamp_utc": raw["timestamp_utc"],
        "s1_lb_ok_200": raw["scenarios"]["1_lb_dpop_distribution"]["ok_200"],
        "s1_upstream_counts": raw["scenarios"]["1_lb_dpop_distribution"]["upstream_counts"],
        "s2_gw1_status": raw["scenarios"]["2_cross_replica_dpop_replay"]["gw1_initial"]["http_status"],
        "s2_gw2_replay_status": raw["scenarios"]["2_cross_replica_dpop_replay"]["gw2_replay"]["http_status"],
        "s2_lb_replay_status": raw["scenarios"]["2_cross_replica_dpop_replay"]["lb_replay"]["http_status"],
        "s2_audit_delta": raw["scenarios"]["2_cross_replica_dpop_replay"]["mock_resource_audit_delta"],
        "s3_agent_c_status": raw["scenarios"]["3_duplicate_and_ooo_set"]["agent_c_status"],
        "s3_agent_d_status": raw["scenarios"]["3_duplicate_and_ooo_set"]["agent_d_status"],
        "s4_non_200": raw["scenarios"]["4_gateway_replica_restart_under_traffic"]["non_200"],
        "s4_ok_200": raw["scenarios"]["4_gateway_replica_restart_under_traffic"]["ok_200"],
        "s5_stale_503_count": raw["scenarios"]["5_broker_restart_staleness_and_recovery"]["stale_503_count"],
        "s5_stale_audit_delta": raw["scenarios"]["5_broker_restart_staleness_and_recovery"]["stale_audit_delta"],
        "s5_recovered_200_count": raw["scenarios"]["5_broker_restart_staleness_and_recovery"]["recovered_200_count"],
        "s6_outage_503_count": raw["scenarios"]["6_redis_outage_fail_closed"]["outage_503_count"],
        "s6_audit_delta": raw["scenarios"]["6_redis_outage_fail_closed"]["mock_resource_audit_delta"],
        "s6_recovered_200_count": raw["scenarios"]["6_redis_outage_fail_closed"]["recovered_200_count"],
        "s7_gw2_part_503": raw["scenarios"]["7_network_partition_gw2"]["gw2_partitioned_503_count"],
        "s7_gw1_healthy_200": raw["scenarios"]["7_network_partition_gw2"]["gw1_healthy_200_count"],
        "s7_gw2_healed_200": raw["scenarios"]["7_network_partition_gw2"]["gw2_healed_200_count"],
        "s8_max_skew_ms": raw["scenarios"]["8_revocation_under_continuous_traffic"]["max_skew_ms"],
        "s8_median_convergence_ms": raw["scenarios"]["8_revocation_under_continuous_traffic"]["median_convergence_ms"],
        "s8_post_conv_unauth_accepts": raw["scenarios"]["8_revocation_under_continuous_traffic"]["total_post_convergence_unauthorized_accepts"],
        "s8_sibling_disruptions": raw["scenarios"]["8_revocation_under_continuous_traffic"]["total_sibling_disruptions"],
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[B3] Done! Wrote {raw_path} and {summary_path}")


if __name__ == "__main__":
    asyncio.run(main())
