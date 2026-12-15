# E1 Part D: 4-Mode Benchmark Report (DPoP & Signed SETs)

**Iterations per mode:** N = 30 (in-process ASGI `httpx` against `mcp-gateway`, `revocation-broker` `SETKeyRing`, and `mock-mcp-server`)

| Mode | `REQUIRE_DPOP` | `REQUIRE_SIGNED_SET` | Gateway Overhead p50 (p95) [ms] | Client RTT p50 (p95) [ms] | Revocation Sign+Verify p50 (p95) [ms] |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `M1_baseline` | `False` | `False` | 0.0 (0.0) | 1.7778 (2.2729) | 0.0066 (0.015) |
| `M2_dpop_only` | `True` | `False` | 0.0 (0.0) | 2.3561 (3.1046) | 0.0065 (0.011) |
| `M3_signed_set_only` | `False` | `True` | 0.0 (0.0) | 1.8038 (2.2634) | 0.2381 (0.2811) |
| `M4_dpop_plus_set` | `True` | `True` | 0.0 (16.0) | 2.3013 (2.7157) | 0.2373 (0.2842) |

## Pairwise Deltas vs. `M1_baseline` (Mann-Whitney U)

| Mode | Gateway Overhead Δp50 (ms) | GW p-value | Client RTT Δp50 (ms) | Revocation Sign+Verify Δp50 (ms) | Rev p-value |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `M2_dpop_only` | +0.0 | 0.317311 | +0.5783 | +-0.0001 | 0.689397 |
| `M3_signed_set_only` | +0.0 | 0.317311 | +0.026 | +0.2315 | 0.0 |
| `M4_dpop_plus_set` | +0.0 | 0.07804 | +0.5235 | +0.2307 | 0.0 |
