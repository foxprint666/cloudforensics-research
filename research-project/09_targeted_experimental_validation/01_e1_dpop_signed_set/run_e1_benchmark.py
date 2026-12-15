"""
E1 Part D: 4-Mode Benchmark Runner (Baseline vs DPoP vs Signed SET vs Both).

Measures per-mode (N=30 iterations):
  1. Gateway per-call enforcement overhead (gateway_overhead_ns -> ms)
  2. Client end-to-end tool call RTT (ms)
  3. Broker-to-Gateway revocation event processing latency (sign + verify + cache update, ms)

Outputs:
  - e1_benchmark_results.json
  - e1_benchmark_report.md
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

os.environ.setdefault("GATEWAY_SECRET", "bench-gateway-secret")
os.environ.setdefault("MOCK_AUDIT_ADMIN_KEY", "bench-audit-admin-key")
os.environ.setdefault("BROKER_ADMIN_KEY", "bench-broker-admin-key")

OUT_DIR = Path(__file__).resolve().parent
REPO_ROOT = OUT_DIR.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
ARCH03_ROOT = REPO_ROOT / "architecture_03"
GATEWAY_ROOT = ARCH03_ROOT / "gateway"
BROKER_ROOT = ARCH03_ROOT / "revocation-broker"
MOCK_RESOURCE_ROOT = ARCH03_ROOT / "mock-resource"
SIM_ROOT = ARCH03_ROOT / "agent-simulator"


def _load_pkg_symbol(pkg_root: Path, module_path: str, symbol: str) -> Any:
    for mod_name in list(sys.modules):
        if mod_name == "app" or mod_name.startswith("app."):
            del sys.modules[mod_name]
    sys.path.insert(0, str(pkg_root))
    try:
        mod = __import__(module_path, fromlist=[symbol])
        return getattr(mod, symbol)
    finally:
        if str(pkg_root) in sys.path:
            sys.path.remove(str(pkg_root))


DPoPKeyPair = _load_pkg_symbol(SIM_ROOT, "app.dpop", "DPoPKeyPair")
create_mock_app = _load_pkg_symbol(MOCK_RESOURCE_ROOT, "app.main", "create_app")
CAEPStreamEvent = _load_pkg_symbol(BROKER_ROOT, "app.models", "CAEPStreamEvent")
CAEPStreamEventType = _load_pkg_symbol(BROKER_ROOT, "app.models", "CAEPStreamEventType")
SETKeyRing = _load_pkg_symbol(BROKER_ROOT, "app.set_signer", "SETKeyRing")
format_sse_event = _load_pkg_symbol(BROKER_ROOT, "app.sse", "format_sse_event")
format_sse_set_event = _load_pkg_symbol(BROKER_ROOT, "app.sse", "format_sse_set_event")

GatewaySettings = _load_pkg_symbol(GATEWAY_ROOT, "app.config", "GatewaySettings")
parse_enforcement_mode = _load_pkg_symbol(GATEWAY_ROOT, "app.config", "parse_enforcement_mode")
FilterFrameType = _load_pkg_symbol(GATEWAY_ROOT, "app.schemas", "FilterFrameType")
GatewayDeltaSync = _load_pkg_symbol(GATEWAY_ROOT, "app.schemas", "GatewayDeltaSync")
create_gateway_app = _load_pkg_symbol(GATEWAY_ROOT, "app.main", "create_app")

MODES = [
    ("M1_baseline", False, False),
    ("M2_dpop_only", True, False),
    ("M3_signed_set_only", False, True),
    ("M4_dpop_plus_set", True, True),
]
N_ITER = 30


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * p
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


def _summarize(vals: list[float]) -> dict[str, float]:
    s = sorted(vals)
    p50 = _percentile(s, 0.50)
    p25 = _percentile(s, 0.25)
    p75 = _percentile(s, 0.75)
    return {
        "n": len(s),
        "mean": round(statistics.mean(s), 4),
        "p50": round(p50, 4),
        "p95": round(_percentile(s, 0.95), 4),
        "p99": round(_percentile(s, 0.99), 4),
        "iqr": round(p75 - p25, 4),
        "min": round(s[0], 4),
        "max": round(s[-1], 4),
    }


def _mann_whitney_u_p(x: list[float], y: list[float]) -> float:
    """Two-sided Mann-Whitney U test (normal approximation with tie correction)."""
    n1, n2 = len(x), len(y)
    combined = [(v, 0) for v in x] + [(v, 1) for v in y]
    combined.sort(key=lambda t: t[0])
    ranks = [0.0] * len(combined)
    i = 0
    tie_sum = 0
    while i < len(combined):
        j = i + 1
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        t = j - i
        if t > 1:
            tie_sum += t**3 - t
        i = j
    r1 = sum(ranks[k] for k in range(len(combined)) if combined[k][1] == 0)
    u1 = r1 - n1 * (n1 + 1) / 2.0
    u2 = n1 * n2 - u1
    u = min(u1, u2)
    n = n1 + n2
    mu = n1 * n2 / 2.0
    sigma = math.sqrt((n1 * n2 / 12.0) * ((n + 1) - tie_sum / (n * (n - 1))))
    if sigma == 0:
        return 1.0
    z = (u - mu) / sigma
    return round(math.erfc(abs(z) / math.sqrt(2.0)), 6)


async def _run_mode(
    mode_name: str,
    require_dpop: bool,
    require_signed_set: bool,
    idp_priv: Any,
    idp_jwks: dict[str, Any],
) -> dict[str, Any]:
    keyring = SETKeyRing(issuer="http://revocation-broker:8001", audience="mcp-gateway")
    mock_app = create_mock_app()

    async def _broker_or_mock(request: httpx.Request) -> httpx.Response:
        if request.url.host == "revocation-broker" and request.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json=keyring.get_jwks())
        if request.url.host == "mock-mcp-server":
            return await httpx.ASGITransport(app=mock_app).handle_async_request(request)
        return httpx.Response(404)

    transport = httpx.MockTransport(_broker_or_mock)
    cfg = GatewaySettings(
        app_env="bench",
        log_level="WARNING",
        enforcement_mode=parse_enforcement_mode("sse_local"),
        keycloak_jwks_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/certs",
        keycloak_introspect_url="http://keycloak:8080/realms/arch03/protocol/openid-connect/token/introspect",
        keycloak_client_id="mcp-gateway",
        keycloak_client_secret="secret",
        keycloak_issuers=("http://keycloak:8080/realms/arch03",),
        keycloak_audiences=("mcp-gateway",),
        broker_base_url="http://revocation-broker:8001",
        broker_sse_url="http://revocation-broker:8001/api/v1/events/stream",
        broker_snapshot_url="http://revocation-broker:8001/api/v1/events/snapshot",
        upstream_mcp_url="http://mock-mcp-server:8003",
        gateway_secret="bench-gateway-secret",
        max_staleness_ms=60_000,
        jwks_cache_ttl_sec=300,
        broker_check_in_introspect=True,
        require_dpop=require_dpop,
        require_signed_set=require_signed_set,
        broker_jwks_url="http://revocation-broker:8001/.well-known/jwks.json",
        set_allowed_issuers=("http://revocation-broker:8001",),
        set_expected_audience="mcp-gateway",
    )
    gw_app = create_gateway_app(cfg, enable_background_sse=False, http_transport=transport)

    gateway_overheads_ms: list[float] = []
    client_rtts_ms: list[float] = []
    revocation_proc_ms: list[float] = []

    async with gw_app.router.lifespan_context(gw_app):
        gw_app.state.jwks_client.set_jwks_for_testing(idp_jwks)
        gw_app.state.cache.apply_snapshot(
            GatewayDeltaSync(
                seq=0,
                frame_type=FilterFrameType.SNAPSHOT,
                published_at_ns=time.time_ns(),
                entries=[],
            )
        )

        kp = DPoPKeyPair()
        now = int(time.time())
        claims: dict[str, Any] = {
            "jti": f"bench-tok-{uuid4().hex[:8]}",
            "sub": "alice",
            "azp": "agent-c",
            "iss": "http://keycloak:8080/realms/arch03",
            "aud": "mcp-gateway",
            "iat": now,
            "exp": now + 900,
        }
        if require_dpop:
            claims["cnf"] = {"jkt": kp.jkt}
        tok = jwt.encode(claims, idp_priv, algorithm="RS256", headers={"kid": "idp-1"})

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=gw_app), base_url="http://mcp-gateway:8002"
        ) as client:
            # Warmup (3 calls + 1 SET)
            for _ in range(3):
                hdrs = (
                    {
                        "Authorization": f"DPoP {tok}",
                        "DPoP": kp.build_proof(
                            htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok
                        ),
                    }
                    if require_dpop
                    else {"Authorization": f"Bearer {tok}"}
                )
                await client.post(
                    "/mcp/tools/call",
                    json={"tool_name": "get_status", "arguments": {}, "correlation_id": "warm"},
                    headers=hdrs,
                )

            # Tool call iterations
            for i in range(N_ITER):
                t0 = time.perf_counter_ns()
                if require_dpop:
                    proof = kp.build_proof(
                        htm="POST", htu="http://mcp-gateway:8002/mcp/tools/call", access_token=tok
                    )
                    hdrs = {"Authorization": f"DPoP {tok}", "DPoP": proof}
                else:
                    hdrs = {"Authorization": f"Bearer {tok}"}
                resp = await client.post(
                    "/mcp/tools/call",
                    json={"tool_name": "get_status", "arguments": {}, "correlation_id": f"b-{i}"},
                    headers=hdrs,
                )
                t1 = time.perf_counter_ns()
                assert resp.status_code == 200
                body = resp.json()
                gateway_overheads_ms.append(body["gateway_overhead_ns"] / 1e6)
                client_rtts_ms.append((t1 - t0) / 1e6)

            # Revocation event sign/format + gateway verify/apply iterations
            for seq in range(1, N_ITER + 1):
                ev = CAEPStreamEvent(
                    event_id=uuid4(),
                    seq=seq,
                    event_type=CAEPStreamEventType.BRANCH_PRUNED,
                    root_delegation_id=uuid4(),
                    revoked_delegation_ids=[uuid4()],
                    revoked_jtis=[f"rev-{seq}-{uuid4().hex[:6]}"],
                    t0_committed_ns=time.time_ns(),
                    t1_generated_ns=time.time_ns(),
                    reason="PROMPT_INJECTION",
                )
                t0 = time.perf_counter_ns()
                if require_signed_set:
                    frame = format_sse_set_event(ev, keyring)
                    data_line = frame.split("data: ", 1)[1].strip()
                else:
                    frame = format_sse_event(ev)
                    data_line = frame.split("data: ", 1)[1].strip()
                await gw_app.state.sse_worker._handle_sse_data(data_line)
                t1 = time.perf_counter_ns()
                revocation_proc_ms.append((t1 - t0) / 1e6)

    return {
        "mode": mode_name,
        "require_dpop": require_dpop,
        "require_signed_set": require_signed_set,
        "raw": {
            "gateway_overhead_ms": gateway_overheads_ms,
            "client_rtt_ms": client_rtts_ms,
            "revocation_proc_ms": revocation_proc_ms,
        },
        "summary": {
            "gateway_overhead_ms": _summarize(gateway_overheads_ms),
            "client_rtt_ms": _summarize(client_rtts_ms),
            "revocation_proc_ms": _summarize(revocation_proc_ms),
        },
    }


async def main() -> None:
    idp_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(idp_priv.public_key()))
    pub_jwk.update({"kid": "idp-1", "use": "sig", "alg": "RS256"})
    idp_jwks = {"keys": [pub_jwk]}

    results: dict[str, Any] = {}
    for mode_name, req_dpop, req_set in MODES:
        results[mode_name] = await _run_mode(mode_name, req_dpop, req_set, idp_priv, idp_jwks)

    base = results["M1_baseline"]["raw"]
    comparisons: dict[str, Any] = {}
    for mode_name in ("M2_dpop_only", "M3_signed_set_only", "M4_dpop_plus_set"):
        cur = results[mode_name]["raw"]
        comparisons[mode_name] = {
            "gateway_overhead_delta_p50_ms": round(
                results[mode_name]["summary"]["gateway_overhead_ms"]["p50"]
                - results["M1_baseline"]["summary"]["gateway_overhead_ms"]["p50"],
                4,
            ),
            "gateway_overhead_mwu_p": _mann_whitney_u_p(
                base["gateway_overhead_ms"], cur["gateway_overhead_ms"]
            ),
            "client_rtt_delta_p50_ms": round(
                results[mode_name]["summary"]["client_rtt_ms"]["p50"]
                - results["M1_baseline"]["summary"]["client_rtt_ms"]["p50"],
                4,
            ),
            "revocation_proc_delta_p50_ms": round(
                results[mode_name]["summary"]["revocation_proc_ms"]["p50"]
                - results["M1_baseline"]["summary"]["revocation_proc_ms"]["p50"],
                4,
            ),
            "revocation_proc_mwu_p": _mann_whitney_u_p(
                base["revocation_proc_ms"], cur["revocation_proc_ms"]
            ),
        }

    output = {
        "n_iterations_per_mode": N_ITER,
        "modes": {k: {"require_dpop": v["require_dpop"], "require_signed_set": v["require_signed_set"], "summary": v["summary"]} for k, v in results.items()},
        "comparisons_vs_baseline": comparisons,
    }
    json_path = OUT_DIR / "e1_benchmark_results.json"
    json_path.write_text(json.dumps(output, indent=2), encoding="utf-8")

    lines = [
        "# E1 Part D: 4-Mode Benchmark Report (DPoP & Signed SETs)",
        "",
        f"**Iterations per mode:** N = {N_ITER} (in-process ASGI `httpx` against `mcp-gateway`, `revocation-broker` `SETKeyRing`, and `mock-mcp-server`)",
        "",
        "| Mode | `REQUIRE_DPOP` | `REQUIRE_SIGNED_SET` | Gateway Overhead p50 (p95) [ms] | Client RTT p50 (p95) [ms] | Revocation Sign+Verify p50 (p95) [ms] |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mode_name, _, _ in MODES:
        m = output["modes"][mode_name]
        s = m["summary"]
        lines.append(
            f"| `{mode_name}` | `{m['require_dpop']}` | `{m['require_signed_set']}` | "
            f"{s['gateway_overhead_ms']['p50']} ({s['gateway_overhead_ms']['p95']}) | "
            f"{s['client_rtt_ms']['p50']} ({s['client_rtt_ms']['p95']}) | "
            f"{s['revocation_proc_ms']['p50']} ({s['revocation_proc_ms']['p95']}) |"
        )
    lines.extend([
        "",
        "## Pairwise Deltas vs. `M1_baseline` (Mann-Whitney U)",
        "",
        "| Mode | Gateway Overhead Δp50 (ms) | GW p-value | Client RTT Δp50 (ms) | Revocation Sign+Verify Δp50 (ms) | Rev p-value |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ])
    for mode_name, c in comparisons.items():
        lines.append(
            f"| `{mode_name}` | +{c['gateway_overhead_delta_p50_ms']} | {c['gateway_overhead_mwu_p']} | "
            f"+{c['client_rtt_delta_p50_ms']} | +{c['revocation_proc_delta_p50_ms']} | {c['revocation_proc_mwu_p']} |"
        )
    (OUT_DIR / "e1_benchmark_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {json_path} and e1_benchmark_report.md")


if __name__ == "__main__":
    asyncio.run(main())
