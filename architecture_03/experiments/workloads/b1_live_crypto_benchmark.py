"""
Stage 10.1 Experiment B1: Live-Stack 4-Mode Cryptographic Benchmark.

Runs inside the `agent-simulator` container on `arch03_isolated_net` against
live `mcp-gateway` (http://mcp-gateway:8002), `revocation-broker`
(http://revocation-broker:8001), `keycloak` (http://keycloak:8080), and
`mock-mcp-server` (http://mock-mcp-server:8003).

Modes:
  - baseline:            REQUIRE_DPOP=false, REQUIRE_SIGNED_SET=false
  - dpop_only:           REQUIRE_DPOP=true,  REQUIRE_SIGNED_SET=false
  - signed_set_only:     REQUIRE_DPOP=false, REQUIRE_SIGNED_SET=true
  - dpop_and_signed_set: REQUIRE_DPOP=true,  REQUIRE_SIGNED_SET=true

Note on DPoP token issuance:
  Empirically on live Keycloak 26.2 (`realm-arch03`), `password`,
  `client_credentials`, and `token-exchange` grants return `typ: Bearer`
  without `cnf.jkt` even when `dpop.bound.access.tokens=true` is set on the
  client. Therefore:
    - `baseline` and `signed_set_only` use live Keycloak 26.2 RS256 tokens.
    - `dpop_only` and `dpop_and_signed_set` use gateway-integrated DPoP
      (`cnf.jkt` in RS256 JWTs signed by an in-network RS256 JWKS issuer at
      `http://b1-sim:18080/jwks.json`, verified by live `mcp-gateway` via
      `KEYCLOAK_JWKS_URL`, with live ES256 DPoP proof verification + replay
      cache + live `mock-mcp-server` forwarding).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import math
import os
import statistics
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from architecture_03.experiments.workloads import _REPO_ROOT  # noqa: F401
from architecture_03.shared.models.events import (
    DelegationCreateRequest,
    RevocationReason,
    RevokeBranchRequest,
)
from app.config import SimulatorConfig
from app.dpop import DPoPKeyPair
from app.orchestrator import MultiAgentOrchestrator


KEY_PATH = Path("/tmp/b1_rs256_private.pem")
JWKS_PORT = 18080


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_or_create_rsa_key() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    if KEY_PATH.exists():
        priv = serialization.load_pem_private_key(KEY_PATH.read_bytes(), password=None)
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        KEY_PATH.write_bytes(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    pub_nums = priv.public_key().public_numbers()
    n_bytes = pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big")
    e_bytes = pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big")
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": "b1-dpop-jwks-1",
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


def _mint_dpop_bound_jwt(
    priv_key: rsa.RSAPrivateKey,
    *,
    jkt: str,
    jti: str | None = None,
    sub: str = "alice",
    iss: str = "http://keycloak:8080/realms/arch03",
    aud: str = "mcp-gateway",
    ttl_sec: int = 900,
) -> str:
    now = int(time.time())
    payload = {
        "jti": jti or str(uuid4()),
        "sub": sub,
        "iss": iss,
        "aud": aud,
        "iat": now - 5,
        "exp": now + ttl_sec,
        "azp": "agent-d",
        "scope": "openid arch03-delegation-audiences",
        "cnf": {"jkt": jkt},
    }
    return jwt.encode(
        payload,
        priv_key,
        algorithm="RS256",
        headers={"kid": "b1-dpop-jwks-1", "typ": "JWT"},
    )


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] + (k - f) * (sorted_vals[c] - sorted_vals[f]))


def _summarize(values_ms: list[float]) -> dict[str, Any]:
    s = sorted(values_ms)
    n = len(s)
    return {
        "n": n,
        "mean_ms": round(statistics.mean(s), 6) if n else 0.0,
        "median_ms": round(statistics.median(s), 6) if n else 0.0,
        "std_ms": round(statistics.stdev(s), 6) if n > 1 else 0.0,
        "min_ms": round(s[0], 6) if n else 0.0,
        "max_ms": round(s[-1], 6) if n else 0.0,
        "p50_ms": round(_percentile(s, 50.0), 6),
        "p95_ms": round(_percentile(s, 95.0), 6),
        "p99_ms": round(_percentile(s, 99.0), 6),
    }


async def _wait_for_gateway_seq(
    sim: MultiAgentOrchestrator, target_seq: int, timeout_s: float = 5.0
) -> int:
    deadline = time.perf_counter_ns() + int(timeout_s * 1_000_000_000)
    while time.perf_counter_ns() < deadline:
        data = await sim.gateway.get_status()
        if int(data.get("head_seq", 0)) >= target_seq:
            return time.perf_counter_ns()
        await asyncio.sleep(0.0005)
    raise TimeoutError(f"Gateway did not reach seq={target_seq} within {timeout_s}s")


async def run_mode(
    *,
    mode: str,
    require_dpop: bool,
    require_signed_set: bool,
    reps: int,
    n_requests: int,
    n_revocations_per_rep: int,
) -> dict[str, Any]:
    cfg = SimulatorConfig()
    priv_key, _ = _load_or_create_rsa_key()

    rep_results: list[dict[str, Any]] = []
    all_rtt_ms: list[float] = []
    all_gw_ms: list[float] = []
    all_rev_broker_ms: list[float] = []
    all_rev_prop_ms: list[float] = []

    async with MultiAgentOrchestrator(cfg) as sim:
        gw_health = await sim.gateway.healthz()
        br_health = await sim.broker.healthz()

        # Prepare token + optional DPoP key
        dpop_key: DPoPKeyPair | None = None
        if require_dpop:
            dpop_key = DPoPKeyPair()
            raw_token = _mint_dpop_bound_jwt(priv_key, jkt=dpop_key.jkt)
            token_source = "gateway_integrated_rs256_cnf_jkt"
        else:
            tree = await sim.build_delegation_tree(correlation_id=f"b1-{mode}-setup")
            raw_token = tree.agent_d.token.raw_token
            token_source = "live_keycloak_26_2_password_and_token_exchange"

        # Warmup (5 requests)
        for w in range(5):
            await sim.gateway.call_tool(
                raw_token=raw_token,
                tool_name="get_status",
                arguments={},
                correlation_id=f"b1-{mode}-warmup-{w}",
                dpop_key=dpop_key,
            )

        # Tool call repetitions
        for rep in range(1, reps + 1):
            rep_rtts_ns: list[int] = []
            rep_gws_ns: list[int] = []
            errors = 0

            rep_start_ns = time.perf_counter_ns()
            for i in range(n_requests):
                out = await sim.gateway.call_tool(
                    raw_token=raw_token,
                    tool_name="get_status",
                    arguments={},
                    correlation_id=f"b1-{mode}-r{rep}-{i}",
                    dpop_key=dpop_key,
                )
                rep_rtts_ns.append(out.client_rtt_ns)
                if out.response is not None:
                    rep_gws_ns.append(out.response.gateway_overhead_ns)
                if out.http_status != 200:
                    errors += 1
            rep_elapsed_ns = time.perf_counter_ns() - rep_start_ns

            # Revocation propagation & SET sign/verify benchmark for this rep
            rev_broker_ns: list[int] = []
            rev_prop_ns: list[int] = []
            for r_idx in range(n_revocations_per_rep):
                del_id = uuid4()
                now_dt = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                exp_dt = now_dt + __import__("datetime").timedelta(minutes=15)
                req = DelegationCreateRequest(
                    delegation_id=del_id,
                    parent_delegation_id=None,
                    root_delegation_id=del_id,
                    child_identity="agent-c",
                    subject="alice",
                    issuer="http://keycloak:8080/realms/arch03",
                    audience="mcp-gateway",
                    token_jti=f"b1-rev-{mode}-{rep}-{r_idx}-{uuid4()}",
                    token_fingerprint_sha256="0" * 64,
                    scope="openid",
                    act_chain=["alice", "agent-a", "agent-c"],
                    dpop_jkt=dpop_key.jkt if dpop_key else None,
                    issued_at=now_dt,
                    expires_at=exp_dt,
                    correlation_id=f"b1-rev-{mode}-r{rep}-{r_idx}",
                )
                await sim.broker.register_delegation(req)
                t0_ns = time.perf_counter_ns()
                rev_resp = await sim.broker.revoke_branch(
                    RevokeBranchRequest(
                        target_delegation_id=del_id,
                        reason=RevocationReason.MANUAL_INCIDENT_RESPONSE,
                        initiated_by="b1-benchmark",
                        correlation_id=f"b1-rev-{mode}-r{rep}-{r_idx}",
                        idempotency_key=f"b1-idem-{del_id}",
                    )
                )
                t_ack_ns = time.perf_counter_ns()
                t_gw_ns = await _wait_for_gateway_seq(sim, rev_resp.seq)
                rev_broker_ns.append(t_ack_ns - t0_ns)
                rev_prop_ns.append(t_gw_ns - t0_ns)

            rtt_ms = [x / 1_000_000.0 for x in rep_rtts_ns]
            gw_ms = [x / 1_000_000.0 for x in rep_gws_ns]
            rb_ms = [x / 1_000_000.0 for x in rev_broker_ns]
            rp_ms = [x / 1_000_000.0 for x in rev_prop_ns]

            all_rtt_ms.extend(rtt_ms)
            all_gw_ms.extend(gw_ms)
            all_rev_broker_ms.extend(rb_ms)
            all_rev_prop_ms.extend(rp_ms)

            elapsed_s = rep_elapsed_ns / 1_000_000_000.0
            rep_results.append(
                {
                    "rep": rep,
                    "n_requests": n_requests,
                    "errors": errors,
                    "error_rate": round(errors / n_requests, 6),
                    "elapsed_s": round(elapsed_s, 6),
                    "throughput_rps": round(n_requests / elapsed_s, 3) if elapsed_s > 0 else 0.0,
                    "client_rtt_ms": _summarize(rtt_ms),
                    "gateway_overhead_ms": _summarize(gw_ms),
                    "revocation_broker_ack_ms": _summarize(rb_ms),
                    "revocation_propagation_e2e_ms": _summarize(rp_ms),
                    "raw_client_rtt_ns": rep_rtts_ns,
                    "raw_gateway_overhead_ns": rep_gws_ns,
                    "raw_revocation_broker_ack_ns": rev_broker_ns,
                    "raw_revocation_propagation_e2e_ns": rev_prop_ns,
                }
            )

        # Live security sanity checks for this mode
        sec_checks: dict[str, Any] = {}
        # 1. Forged JWT
        forged = jwt.encode(
            {"jti": f"forged-{uuid4()}", "sub": "alice", "iss": "http://keycloak:8080/realms/arch03", "aud": "mcp-gateway", "iat": int(time.time()) - 5, "exp": int(time.time()) + 300},
            "wrong-secret",
            algorithm="HS256",
        )
        forged_out = await sim.gateway.call_tool(raw_token=forged, tool_name="get_status", arguments={}, correlation_id=f"sec-{mode}-forged")
        sec_checks["forged_jwt_rejected"] = forged_out.http_status == 401

        # 2. Direct mock-mcp-server bypass (expect 403)
        bypass_resp = await sim.gateway.direct_bypass_call(raw_token=raw_token, tool_name="get_status", correlation_id=f"sec-{mode}-bypass")
        sec_checks["direct_bypass_rejected_403"] = bypass_resp.status_code == 403

        # 3. Unauthenticated broker SSE/snapshot rejected (A1)
        unauth_snap = await sim._http.get(f"{cfg.broker_url}/api/v1/events/snapshot")
        sec_checks["broker_unauth_snapshot_rejected"] = unauth_snap.status_code in (401, 403)

        if require_dpop and dpop_key is not None:
            # 4. Downgrade: DPoP-bound token sent as Bearer -> 401 dpop_downgrade_detected
            down_out = await sim.gateway.call_tool(raw_token=raw_token, tool_name="get_status", arguments={}, correlation_id=f"sec-{mode}-downgrade", dpop_key=None)
            sec_checks["dpop_downgrade_rejected"] = (
                down_out.http_status == 401
                and down_out.response is not None
                and down_out.response.error == "dpop_downgrade_detected"
            )
            # 5. Wrong DPoP key -> 401
            wrong_kp = DPoPKeyPair()
            wrong_out = await sim.gateway.call_tool(raw_token=raw_token, tool_name="get_status", arguments={}, correlation_id=f"sec-{mode}-wrongkey", dpop_key=wrong_kp)
            sec_checks["dpop_wrong_key_rejected"] = wrong_out.http_status == 401
            # 6. DPoP proof replay -> 401
            proof = dpop_key.build_proof(htm="POST", htu=f"{cfg.gateway_url}/mcp/tools/call", access_token=raw_token)
            r1 = await sim._http.post(
                f"{cfg.gateway_url}/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": f"sec-{mode}-replay1"},
                headers={"Authorization": f"DPoP {raw_token}", "DPoP": proof},
            )
            r2 = await sim._http.post(
                f"{cfg.gateway_url}/mcp/tools/call",
                json={"tool_name": "get_status", "arguments": {}, "correlation_id": f"sec-{mode}-replay2"},
                headers={"Authorization": f"DPoP {raw_token}", "DPoP": proof},
            )
            sec_checks["dpop_replay_rejected"] = (r1.status_code == 200 and r2.status_code == 401)

        if require_signed_set:
            sub_key = os.environ.get("BROKER_SUBSCRIBER_KEY", "") or os.environ.get("BROKER_ADMIN_KEY", "")
            snap_r = await sim._http.get(
                f"{cfg.broker_url}/api/v1/events/snapshot",
                headers={"X-Broker-Subscriber-Key": sub_key},
            )
            jwks_r = await sim._http.get(f"{cfg.broker_url}/.well-known/jwks.json")
            sec_checks["signed_set_snapshot_secevent_jwt"] = (
                snap_r.status_code == 200
                and "application/secevent+jwt" in snap_r.headers.get("content-type", "")
                and jwks_r.status_code == 200
                and len(jwks_r.json().get("keys", [])) >= 1
            )

    total_reqs = sum(r["n_requests"] for r in rep_results)
    total_errs = sum(r["errors"] for r in rep_results)
    total_elapsed = sum(r["elapsed_s"] for r in rep_results)

    return {
        "mode": mode,
        "require_dpop": require_dpop,
        "require_signed_set": require_signed_set,
        "token_source": token_source,
        "gateway_health": gw_health,
        "broker_health": br_health,
        "pooled": {
            "total_requests": total_reqs,
            "total_errors": total_errs,
            "error_rate": round(total_errs / total_reqs, 6) if total_reqs else 0.0,
            "total_elapsed_s": round(total_elapsed, 6),
            "pooled_throughput_rps": round(total_reqs / total_elapsed, 3) if total_elapsed > 0 else 0.0,
            "client_rtt_ms": _summarize(all_rtt_ms),
            "gateway_overhead_ms": _summarize(all_gw_ms),
            "revocation_broker_ack_ms": _summarize(all_rev_broker_ms),
            "revocation_propagation_e2e_ms": _summarize(all_rev_prop_ms),
        },
        "repetitions": rep_results,
        "security_checks": sec_checks,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", required=True, choices=["baseline", "dpop_only", "signed_set_only", "dpop_and_signed_set"])
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--n", type=int, default=200)
    parser.add_argument("--revocations-per-rep", type=int, default=10)
    parser.add_argument("--out", required=True)
    parser.add_argument("--serve-jwks", action="store_true")
    args = parser.parse_args()

    if args.serve_jwks:
        _, jwks = _load_or_create_rsa_key()
        _start_jwks_server(jwks)
        print(f"Serving RS256 JWKS on 0.0.0.0:{JWKS_PORT}", flush=True)
        while True:
            time.sleep(3600)

    mode_flags = {
        "baseline": (False, False),
        "dpop_only": (True, False),
        "signed_set_only": (False, True),
        "dpop_and_signed_set": (True, True),
    }
    req_dpop, req_set = mode_flags[args.mode]
    res = asyncio.run(
        run_mode(
            mode=args.mode,
            require_dpop=req_dpop,
            require_signed_set=req_set,
            reps=args.reps,
            n_requests=args.n,
            n_revocations_per_rep=args.revocations_per_rep,
        )
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    p = res["pooled"]
    print(
        f"[{args.mode}] n={p['total_requests']} errs={p['total_errors']} "
        f"rps={p['pooled_throughput_rps']} "
        f"gw_p50={p['gateway_overhead_ms']['p50_ms']}ms gw_p95={p['gateway_overhead_ms']['p95_ms']}ms "
        f"rtt_p50={p['client_rtt_ms']['p50_ms']}ms rtt_p95={p['client_rtt_ms']['p95_ms']}ms "
        f"rev_prop_p50={p['revocation_propagation_e2e_ms']['p50_ms']}ms "
        f"sec={res['security_checks']}",
        flush=True,
    )


if __name__ == "__main__":
    main()
