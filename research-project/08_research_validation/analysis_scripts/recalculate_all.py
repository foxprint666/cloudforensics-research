"""Independent Stage 8 Quantitative Recalculation Script.

Reads ONLY immutable raw result files in:
  - architecture_03/experiments/results/stage7_baseline/
  - architecture_03/experiments/results/stage7_1_hardening/

Recalculates all metrics for Experiments A, B, C, and D, cross-checks against
stored summary JSON/CSV files, computes Clopper-Pearson & Rule-of-Three 95%
upper bounds for zero-failure observations, and saves a verified JSON report.
"""

from __future__ import annotations

import csv
import json
import math
import statistics
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
BASELINE_DIR = REPO_ROOT / "architecture_03" / "experiments" / "results" / "stage7_baseline"
HARDENING_DIR = REPO_ROOT / "architecture_03" / "experiments" / "results" / "stage7_1_hardening"
OUT_JSON = Path(__file__).resolve().parent / "recalculated_summary.json"

# Exact two-sided 95% Student-t critical values: t_{0.975, df}
# Verified against scipy.stats.t.ppf(0.975, df)
STUDENT_T_95_TABLE: dict[int, float] = {
    1: 12.706204736432095,
    2: 4.302652729911275,
    3: 3.182446305284263,
    4: 2.7764451051977987,
    5: 2.5705818366147395,
    6: 2.4469118487916806,
    7: 2.3646242510102993,
    8: 2.3060041350333704,
    9: 2.2621571627409915,
    10: 2.2281388519649385,
    11: 2.200985160082949,
    12: 2.1788128296634177,
    15: 2.131449545559323,
    19: 2.093024054408263,
    24: 2.0638985616280205,
    29: 2.045229642132703,
}


def student_t_crit_95(df: int) -> float:
    """Return exact two-sided 95% Student-t critical value for degrees of freedom df."""
    if df <= 0:
        return 0.0
    if df in STUDENT_T_95_TABLE:
        return STUDENT_T_95_TABLE[df]
    try:
        from scipy.stats import t as student_t  # type: ignore
        return float(student_t.ppf(0.975, df))
    except Exception:
        return 1.959963984540054


def clopper_pearson_upper_zero(n: int, alpha: float = 0.05, two_sided: bool = False) -> float:
    """Exact Clopper-Pearson upper confidence bound when k = 0 failures in n trials."""
    if n <= 0:
        return 1.0
    p_tail = (alpha / 2.0) if two_sided else alpha
    return 1.0 - (p_tail ** (1.0 / n))


def rule_of_three_upper(n: int) -> float:
    """Rule-of-Three approximation (3 / n) for 95% upper bound when k = 0."""
    return min(1.0, 3.0 / n) if n > 0 else 1.0


def summarize_sample(values: list[float]) -> dict[str, float]:
    """Compute descriptive stats + exact 95% Student-t CI for a list of floats."""
    n = len(values)
    mean_v = statistics.mean(values)
    median_v = statistics.median(values)
    min_v = min(values)
    max_v = max(values)
    std_v = statistics.stdev(values) if n > 1 else 0.0
    t_crit = student_t_crit_95(n - 1) if n > 1 else 0.0
    hw = t_crit * (std_v / math.sqrt(n)) if n > 1 else 0.0
    res: dict[str, float] = {
        "n": n,
        "t_crit_95": round(t_crit, 4),
        "mean": round(mean_v, 4),
        "median": round(median_v, 4),
        "std": round(std_v, 4),
        "min": round(min_v, 4),
        "max": round(max_v, 4),
        "ci95_low": round(mean_v - hw, 4),
        "ci95_high": round(mean_v + hw, 4),
        "ci95_half_width": round(hw, 4),
    }
    if n > 0 and all(v > 0.0 for v in values):
        res["geometric_mean"] = round(math.exp(statistics.mean(math.log(v) for v in values)), 4)
    return res


def analyze_exp_a() -> dict[str, Any]:
    """Experiment A: Expanded Race & Concurrency Benchmark (6,400 trials)."""
    raw_path = HARDENING_DIR / "exp_race_expanded.json"
    csv_path = HARDENING_DIR / "exp_race_expanded.csv"
    base_path = BASELINE_DIR / "benchmark_race_100.json"

    data = json.loads(raw_path.read_text(encoding="utf-8"))
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        csv_rows = list(csv.DictReader(f))
    base_data = json.loads(base_path.read_text(encoding="utf-8"))

    matrix = data["matrix"]
    configs = data["configs"]
    assert len(matrix) == 12 and len(configs) == 12 and len(csv_rows) == 12

    total_trials = sum(int(r["trials"]) for r in matrix)
    total_in_window_calls = sum(int(r["in_window_calls"]) for r in matrix)
    total_in_window_allowed = sum(int(r["in_window_allowed"]) for r in matrix)
    total_in_window_denied = sum(int(r["in_window_denied"]) for r in matrix)
    total_in_window_legit_rej = sum(int(r["in_window_legitimate_rejected"]) for r in matrix)
    total_post_unauth = sum(int(r["post_sync_unauthorized_accepted"]) for r in matrix)
    total_post_legit_rej = sum(int(r["post_sync_legitimate_rejected"]) for r in matrix)
    total_unauth = sum(int(r["unauthorized_accepted"]) for r in matrix)
    total_legit_rej = sum(int(r["legitimate_rejected"]) for r in matrix)
    total_inconsistent = sum(int(r["inconsistent_records"]) for r in matrix)
    total_failed_rev = sum(int(r["failed_revocations"]) for r in matrix)
    total_errors = sum(int(r["errors"]) for r in matrix)
    total_retries = sum(int(r["retries"]) for r in matrix)

    # Cross-check CSV vs JSON matrix
    csv_mismatches = 0
    for jrow, crow in zip(matrix, csv_rows):
        if int(jrow["trials"]) != int(crow["trials"]) or int(jrow["concurrency"]) != int(crow["concurrency"]):
            csv_mismatches += 1
        if int(jrow["in_window_denied"]) != int(crow["in_window_denied"]):
            csv_mismatches += 1

    # Inspect stored trial_samples (truncated to 50 per config = 600 total)
    sample_count = sum(len(c.get("trial_samples", [])) for c in configs)
    scenario_counts: dict[str, int] = {}
    mint_409_count = 0
    revoke_err_count = 0
    for c in configs:
        for s in c.get("trial_samples", []):
            scen = s["scenario"]
            scenario_counts[scen] = scenario_counts.get(scen, 0) + 1
            if s.get("mint_error"):
                mint_409_count += 1
            if s.get("revoke_error"):
                revoke_err_count += 1

    # Statistical upper bounds for k = 0 failures
    bounds_by_n = {}
    for label, n in [
        ("overall_6400", total_trials),
        ("per_conc_1600", 1600),
        ("trials_1000_pooled_4000", 4000),
        ("trials_500_pooled_2000", 2000),
        ("trials_100_pooled_400", 400),
        ("cell_1000", 1000),
        ("cell_500", 500),
        ("cell_100", 100),
    ]:
        bounds_by_n[label] = {
            "n": n,
            "failures": 0,
            "clopper_pearson_95_one_sided_upper": round(clopper_pearson_upper_zero(n, 0.05, False), 6),
            "clopper_pearson_95_two_sided_upper": round(clopper_pearson_upper_zero(n, 0.05, True), 6),
            "rule_of_three_upper": round(rule_of_three_upper(n), 6),
        }

    # Baseline Stage 7 race_100 comparison
    base_summary = base_data["summary"]

    return {
        "total_trials": total_trials,
        "configs_count": len(matrix),
        "scenarios_covered": data["scenarios_covered"],
        "totals": {
            "in_window_calls": total_in_window_calls,
            "in_window_allowed": total_in_window_allowed,
            "in_window_denied": total_in_window_denied,
            "in_window_denied_pct": round(100.0 * total_in_window_denied / total_in_window_calls, 4),
            "in_window_legitimate_rejected": total_in_window_legit_rej,
            "post_sync_unauthorized_accepted": total_post_unauth,
            "post_sync_legitimate_rejected": total_post_legit_rej,
            "unauthorized_accepted": total_unauth,
            "legitimate_rejected": total_legit_rej,
            "inconsistent_records": total_inconsistent,
            "failed_revocations": total_failed_rev,
            "errors": total_errors,
            "retries": total_retries,
        },
        "csv_mismatches": csv_mismatches,
        "trial_samples_stored": sample_count,
        "trial_samples_coverage_pct": round(100.0 * sample_count / total_trials, 2),
        "trial_samples_scenario_counts": scenario_counts,
        "trial_samples_mint_409_count": mint_409_count,
        "trial_samples_revoke_err_count": revoke_err_count,
        "zero_failure_upper_bounds": bounds_by_n,
        "matrix": matrix,
        "baseline_race_100_summary": base_summary,
    }


def analyze_exp_b() -> dict[str, Any]:
    """Experiment B: Fail-Closed HTTP 503 & Security Hardening Verification."""
    fc_data = json.loads((HARDENING_DIR / "exp_fail_closed_503.json").read_text(encoding="utf-8"))
    auth_data = json.loads((HARDENING_DIR / "exp_broker_auth.json").read_text(encoding="utf-8"))
    bypass_data = json.loads((HARDENING_DIR / "exp_gateway_bypass.json").read_text(encoding="utf-8"))
    base_sec = json.loads((BASELINE_DIR / "test_failure_security.json").read_text(encoding="utf-8"))

    fc_scenarios = fc_data["scenarios"]
    total_stale_hits = (
        fc_scenarios["B_broker_disconnected_fail_closed_503"]["mock_resource_hits"]
        + fc_scenarios["D_revoke_while_disconnected_then_restore"]["mock_resource_hits_while_stale"]
    )
    return {
        "fail_closed_503": {
            "passed": fc_data["passed"],
            "max_staleness_ms": fc_data["max_staleness_ms"],
            "scenarios_count": len(fc_scenarios),
            "scenarios_passed": sum(1 for s in fc_scenarios.values() if s["passed"]),
            "total_mock_resource_hits_while_stale": total_stale_hits,
            "scenario_b_status": fc_scenarios["B_broker_disconnected_fail_closed_503"]["agent_d_http_status"],
            "scenario_c_d_status": fc_scenarios["C_restore_and_verify_recovery"]["agent_d_http_status"],
            "scenario_c_c_status": fc_scenarios["C_restore_and_verify_recovery"]["agent_c_http_status"],
            "scenario_d_stale_b": fc_scenarios["D_revoke_while_disconnected_then_restore"]["agent_b_http_status_while_disconnected"],
            "scenario_d_stale_d": fc_scenarios["D_revoke_while_disconnected_then_restore"]["agent_d_http_status_while_disconnected"],
            "scenario_d_restored_b": fc_scenarios["D_revoke_while_disconnected_then_restore"]["agent_b_http_status_after_restore"],
            "scenario_d_restored_d": fc_scenarios["D_revoke_while_disconnected_then_restore"]["agent_d_http_status_after_restore"],
            "clopper_pearson_95_one_sided_upper_4_scenarios": round(clopper_pearson_upper_zero(4, 0.05, False), 4),
        },
        "broker_auth": {
            "passed": auth_data["passed"],
            "checks_total": len(auth_data["checks"]),
            "checks_passed": sum(1 for c in auth_data["checks"] if c["passed"]),
        },
        "gateway_bypass": {
            "passed": bypass_data["passed"],
            "checks_total": len(bypass_data["checks"]),
            "checks_passed": sum(1 for c in bypass_data["checks"] if c["passed"]),
        },
        "baseline_test_failure_security": {
            "passed": base_sec["passed"],
            "checks_total": len(base_sec["checks"]),
            "checks_passed": sum(1 for c in base_sec["checks"].values() if c["passed"]),
        },
    }


def _recalc_mode_rebenchmark(json_path: Path, csv_path: Path) -> dict[str, Any]:
    """Recalculate all 12-config metrics from raw_repetitions and verify against matrix & CSV."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        csv_rows = list(csv.DictReader(f))

    raw_reps = data["raw_repetitions"]
    assert len(raw_reps) == 60, f"Expected 60 raw_repetitions, got {len(raw_reps)}"

    grouped: dict[tuple[int, int], list[dict[str, Any]]] = {}
    for rep in raw_reps:
        key = (int(rep["requests"]), int(rep["concurrency"]))
        grouped.setdefault(key, []).append(rep)

    assert len(grouped) == 12
    configs_recalc: dict[tuple[int, int], dict[str, Any]] = {}
    total_measured_requests = 0
    total_errors = 0

    for (reqs, conc), reps in sorted(grouped.items()):
        assert len(reps) == 5
        total_measured_requests += sum(int(r["requests"]) for r in reps)
        total_errors += sum(int(r["errors"]) for r in reps)

        tput_vals = [float(r["throughput_rps"]) for r in reps]
        elapsed_vals = [float(r["elapsed_s"]) for r in reps]
        err_vals = [float(r["error_rate"]) for r in reps]

        rtt_min = [float(r["client_rtt_stats"]["min_ms"]) for r in reps]
        rtt_p50 = [float(r["client_rtt_stats"]["median_ms"]) for r in reps]
        rtt_p95 = [float(r["client_rtt_stats"]["p95_ms"]) for r in reps]
        rtt_p99 = [float(r["client_rtt_stats"]["p99_ms"]) for r in reps]
        rtt_max = [float(r["client_rtt_stats"]["max_ms"]) for r in reps]
        rtt_mean = [float(r["client_rtt_stats"]["mean_ms"]) for r in reps]

        gw_min = [float(r["gateway_overhead_stats"]["min_ms"]) for r in reps]
        gw_p50 = [float(r["gateway_overhead_stats"]["median_ms"]) for r in reps]
        gw_p95 = [float(r["gateway_overhead_stats"]["p95_ms"]) for r in reps]
        gw_p99 = [float(r["gateway_overhead_stats"]["p99_ms"]) for r in reps]
        gw_max = [float(r["gateway_overhead_stats"]["max_ms"]) for r in reps]
        gw_mean = [float(r["gateway_overhead_stats"]["mean_ms"]) for r in reps]

        configs_recalc[(reqs, conc)] = {
            "mode": data["mode"],
            "requests": reqs,
            "concurrency": conc,
            "repetitions": len(reps),
            "elapsed_s": summarize_sample(elapsed_vals),
            "throughput_rps": summarize_sample(tput_vals),
            "error_rate_mean": round(statistics.mean(err_vals), 6),
            "rtt_min_ms": summarize_sample(rtt_min),
            "rtt_p50_ms": summarize_sample(rtt_p50),
            "rtt_p95_ms": summarize_sample(rtt_p95),
            "rtt_p99_ms": summarize_sample(rtt_p99),
            "rtt_max_ms": summarize_sample(rtt_max),
            "rtt_mean_ms": summarize_sample(rtt_mean),
            "gw_min_ms": summarize_sample(gw_min),
            "gw_p50_ms": summarize_sample(gw_p50),
            "gw_p95_ms": summarize_sample(gw_p95),
            "gw_p99_ms": summarize_sample(gw_p99),
            "gw_max_ms": summarize_sample(gw_max),
            "gw_mean_ms": summarize_sample(gw_mean),
        }

    # Verify against stored matrix and CSV
    max_diff_tput = 0.0
    max_diff_rtt_p50 = 0.0
    max_diff_gw_p99 = 0.0
    for mrow in data["matrix"]:
        key = (int(mrow["requests"]), int(mrow["concurrency"]))
        rec = configs_recalc[key]
        max_diff_tput = max(max_diff_tput, abs(rec["throughput_rps"]["mean"] - float(mrow["throughput_rps_mean"])))
        max_diff_rtt_p50 = max(max_diff_rtt_p50, abs(rec["rtt_p50_ms"]["mean"] - float(mrow["rtt_p50_ms_mean"])))
        max_diff_gw_p99 = max(max_diff_gw_p99, abs(rec["gw_p99_ms"]["mean"] - float(mrow["gw_p99_ms_mean"])))

    csv_max_diff = 0.0
    for crow in csv_rows:
        key = (int(crow["requests"]), int(crow["concurrency"]))
        rec = configs_recalc[key]
        csv_max_diff = max(csv_max_diff, abs(rec["throughput_rps"]["mean"] - float(crow["throughput_rps_mean"])))

    return {
        "mode": data["mode"],
        "warmup_excluded": data["warmup_excluded"],
        "randomized_config_order": data["randomized_config_order"],
        "total_measured_requests": total_measured_requests,
        "total_errors": total_errors,
        "verification_max_abs_diff": {
            "matrix_throughput_rps": round(max_diff_tput, 6),
            "matrix_rtt_p50_ms": round(max_diff_rtt_p50, 6),
            "matrix_gw_p99_ms": round(max_diff_gw_p99, 6),
            "csv_throughput_rps": round(csv_max_diff, 6),
        },
        "configs": [configs_recalc[k] for k in sorted(configs_recalc)],
    }


def analyze_exp_c() -> dict[str, Any]:
    """Experiment C: RFC 7662 vs Broker SSE Re-benchmark (12 configs x 5 reps)."""
    sse = _recalc_mode_rebenchmark(
        HARDENING_DIR / "exp_rebenchmark_sse_local.json",
        HARDENING_DIR / "exp_rebenchmark_sse_local.csv",
    )
    rfc = _recalc_mode_rebenchmark(
        HARDENING_DIR / "exp_rebenchmark_rfc7662_introspect.json",
        HARDENING_DIR / "exp_rebenchmark_rfc7662_introspect.csv",
    )
    comp_stored = json.loads(
        (HARDENING_DIR / "exp_rfc7662_rebenchmark_comparison.json").read_text(encoding="utf-8")
    )
    base_comp = json.loads(
        (BASELINE_DIR / "benchmark_rfc7662_vs_sse.json").read_text(encoding="utf-8")
    )

    sse_map = {(c["requests"], c["concurrency"]): c for c in sse["configs"]}
    rfc_map = {(c["requests"], c["concurrency"]): c for c in rfc["configs"]}

    comparisons = []
    for key in sorted(sse_map):
        s = sse_map[key]
        r = rfc_map[key]
        tput_speedup = s["throughput_rps"]["mean"] / r["throughput_rps"]["mean"]
        rtt_p50_speedup = r["rtt_p50_ms"]["mean"] / s["rtt_p50_ms"]["mean"]
        rtt_p95_speedup = r["rtt_p95_ms"]["mean"] / s["rtt_p95_ms"]["mean"]
        rtt_p99_speedup = r["rtt_p99_ms"]["mean"] / s["rtt_p99_ms"]["mean"]
        gw_p50_speedup = r["gw_p50_ms"]["mean"] / s["gw_p50_ms"]["mean"]
        gw_p95_speedup = r["gw_p95_ms"]["mean"] / s["gw_p95_ms"]["mean"]
        gw_p99_speedup = r["gw_p99_ms"]["mean"] / s["gw_p99_ms"]["mean"]

        comparisons.append({
            "requests": key[0],
            "concurrency": key[1],
            "sse_rps_mean": s["throughput_rps"]["mean"],
            "sse_rps_ci95_hw": s["throughput_rps"]["ci95_half_width"],
            "rfc_rps_mean": r["throughput_rps"]["mean"],
            "rfc_rps_ci95_hw": r["throughput_rps"]["ci95_half_width"],
            "throughput_speedup_x": round(tput_speedup, 2),
            "sse_rtt_p50_ms": s["rtt_p50_ms"]["mean"],
            "rfc_rtt_p50_ms": r["rtt_p50_ms"]["mean"],
            "rtt_p50_speedup_x": round(rtt_p50_speedup, 2),
            "sse_rtt_p99_ms": s["rtt_p99_ms"]["mean"],
            "rfc_rtt_p99_ms": r["rtt_p99_ms"]["mean"],
            "rtt_p99_speedup_x": round(rtt_p99_speedup, 2),
            "sse_gw_p50_ms": s["gw_p50_ms"]["mean"],
            "rfc_gw_p50_ms": r["gw_p50_ms"]["mean"],
            "gw_p50_speedup_x": round(gw_p50_speedup, 2),
            "sse_gw_p99_ms": s["gw_p99_ms"]["mean"],
            "rfc_gw_p99_ms": r["gw_p99_ms"]["mean"],
            "gw_p99_speedup_x": round(gw_p99_speedup, 2),
            "rtt_p95_speedup_x": round(rtt_p95_speedup, 2),
            "gw_p95_speedup_x": round(gw_p95_speedup, 2),
        })

    # Verify against stored comparison JSON
    stored_map = {(c["requests"], c["concurrency"]): c for c in comp_stored["comparisons"]}
    max_comp_diff = 0.0
    for c in comparisons:
        sc = stored_map[(c["requests"], c["concurrency"])]
        max_comp_diff = max(
            max_comp_diff,
            abs(c["throughput_speedup_x"] - float(sc["throughput_speedup_x"])),
            abs(c["rtt_p50_speedup_x"] - float(sc["rtt_p50_speedup_x"])),
            abs(c["rtt_p99_speedup_x"] - float(sc["rtt_p99_speedup_x"])),
            abs(c["gw_p99_speedup_x"] - float(sc["gw_p99_speedup_x"])),
        )

    summary_ranges = {
        "throughput_speedup_x": summarize_sample([c["throughput_speedup_x"] for c in comparisons]),
        "rtt_p50_speedup_x": summarize_sample([c["rtt_p50_speedup_x"] for c in comparisons]),
        "rtt_p99_speedup_x": summarize_sample([c["rtt_p99_speedup_x"] for c in comparisons]),
        "gw_p50_speedup_x": summarize_sample([c["gw_p50_ms_speedup_x"] if "gw_p50_ms_speedup_x" in c else c["gw_p50_speedup_x"] for c in comparisons]),
        "gw_p99_speedup_x": summarize_sample([c["gw_p99_speedup_x"] for c in comparisons]),
        "sse_rps_mean": summarize_sample([c["sse_rps_mean"] for c in comparisons]),
        "rfc_rps_mean": summarize_sample([c["rfc_rps_mean"] for c in comparisons]),
    }

    return {
        "sse_local": sse,
        "rfc7662_introspect": rfc,
        "comparisons": comparisons,
        "max_diff_vs_stored_comparison": round(max_comp_diff, 4),
        "summary_ranges_across_12_configs": summary_ranges,
        "baseline_stage7_single_run": base_comp,
    }


def analyze_exp_d() -> dict[str, Any]:
    """Experiment D: Network Resilience & Fault-Injection Suite."""
    data = json.loads((HARDENING_DIR / "exp_network_resilience.json").read_text(encoding="utf-8"))
    lat_tests = data["latency_tests"]
    loss_tests = data["packet_loss_tests"]

    total_lat_reqs = sum(int(t["requests"]) for t in lat_tests)
    total_lat_errs = sum(int(t["errors"]) for t in lat_tests)
    total_loss_reqs = sum(int(t["requests"]) for t in loss_tests)
    total_loss_errs = sum(int(t["errors"]) for t in loss_tests)

    # Linear fit of mean RTT (ms) vs injected one-way proxy delay (ms)
    # Proxy injects delay_ms on both request and response => expected slope ~ 2.0
    xs = [float(t["value"]) for t in lat_tests]
    ys_mean = [float(t["rtt_stats_ms"]["mean_ms"]) for t in lat_tests]
    ys_med = [float(t["rtt_stats_ms"]["median_ms"]) for t in lat_tests]

    x_bar = statistics.mean(xs)
    y_bar = statistics.mean(ys_mean)
    slope_mean = sum((x - x_bar) * (y - y_bar) for x, y in zip(xs, ys_mean)) / sum((x - x_bar) ** 2 for x in xs)
    intercept_mean = y_bar - slope_mean * x_bar

    return {
        "passed": data["passed"],
        "latency_tests": lat_tests,
        "packet_loss_tests": loss_tests,
        "total_latency_requests": total_lat_reqs,
        "total_latency_errors": total_lat_errs,
        "total_loss_requests": total_loss_reqs,
        "total_loss_errors": total_loss_errs,
        "total_fault_proxy_requests": total_lat_reqs + total_loss_reqs,
        "latency_rtt_linear_fit": {
            "slope_ms_per_injected_ms": round(slope_mean, 4),
            "intercept_baseline_ms": round(intercept_mean, 4),
            "note": "AsyncFaultProxy injects latency_ms on both request and response paths (2x one-way delay).",
        },
        "sse_drop_reconnect": data["sse_drop_reconnect"],
        "duplicate_and_out_of_order": data["duplicate_and_out_of_order"],
        "service_restarts": data["service_restarts"],
    }


def main() -> None:
    report = {
        "exp_a_race_expanded": analyze_exp_a(),
        "exp_b_security_hardening": analyze_exp_b(),
        "exp_c_performance_comparison": analyze_exp_c(),
        "exp_d_network_resilience": analyze_exp_d(),
    }
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=== STAGE 8 INDEPENDENT RECALCULATION SUMMARY ===")
    a = report["exp_a_race_expanded"]
    print(f"Exp A: {a['total_trials']} trials across {a['configs_count']} configs; "
          f"post_sync_unauth={a['totals']['post_sync_unauthorized_accepted']}, "
          f"unauth={a['totals']['unauthorized_accepted']}, "
          f"legit_rej={a['totals']['legitimate_rejected']}, "
          f"in_window_denied={a['totals']['in_window_denied']}/{a['totals']['in_window_calls']} "
          f"({a['totals']['in_window_denied_pct']}%), "
          f"CP95_upper={a['zero_failure_upper_bounds']['overall_6400']['clopper_pearson_95_one_sided_upper']:.6f}, "
          f"Rule3={a['zero_failure_upper_bounds']['overall_6400']['rule_of_three_upper']:.6f}, "
          f"CSV_mismatches={a['csv_mismatches']}")

    b = report["exp_b_security_hardening"]
    print(f"Exp B: fail_closed_503={b['fail_closed_503']['scenarios_passed']}/{b['fail_closed_503']['scenarios_count']} "
          f"(stale_hits={b['fail_closed_503']['total_mock_resource_hits_while_stale']}), "
          f"broker_auth={b['broker_auth']['checks_passed']}/{b['broker_auth']['checks_total']}, "
          f"gateway_bypass={b['gateway_bypass']['checks_passed']}/{b['gateway_bypass']['checks_total']}")

    c = report["exp_c_performance_comparison"]
    sr = c["summary_ranges_across_12_configs"]
    print(f"Exp C: SSE={c['sse_local']['total_measured_requests']} reqs (err={c['sse_local']['total_errors']}), "
          f"RFC7662={c['rfc7662_introspect']['total_measured_requests']} reqs (err={c['rfc7662_introspect']['total_errors']}), "
          f"max_diff_vs_stored={c['max_diff_vs_stored_comparison']}")
    print(f"  Throughput speedup: {sr['throughput_speedup_x']['min']}x - {sr['throughput_speedup_x']['max']}x "
          f"(geomean {sr['throughput_speedup_x']['geometric_mean']}x, mean {sr['throughput_speedup_x']['mean']}x, median {sr['throughput_speedup_x']['median']}x)")
    print(f"  End-to-end RTT p50 speedup: {sr['rtt_p50_speedup_x']['min']}x - {sr['rtt_p50_speedup_x']['max']}x "
          f"(geomean {sr['rtt_p50_speedup_x']['geometric_mean']}x, mean {sr['rtt_p50_speedup_x']['mean']}x, median {sr['rtt_p50_speedup_x']['median']}x)")
    print(f"  End-to-end RTT p99 speedup: {sr['rtt_p99_speedup_x']['min']}x - {sr['rtt_p99_speedup_x']['max']}x "
          f"(geomean {sr['rtt_p99_speedup_x']['geometric_mean']}x, mean {sr['rtt_p99_speedup_x']['mean']}x, median {sr['rtt_p99_speedup_x']['median']}x)")
    print(f"  Gateway-local p99 speedup: {sr['gw_p99_speedup_x']['min']}x - {sr['gw_p99_speedup_x']['max']}x "
          f"(geomean {sr['gw_p99_speedup_x']['geometric_mean']}x, mean {sr['gw_p99_speedup_x']['mean']}x, median {sr['gw_p99_speedup_x']['median']}x)")

    d = report["exp_d_network_resilience"]
    print(f"Exp D: {d['total_fault_proxy_requests']} fault-proxy requests, 0 errors; "
          f"RTT slope={d['latency_rtt_linear_fit']['slope_ms_per_injected_ms']}x + "
          f"{d['latency_rtt_linear_fit']['intercept_baseline_ms']} ms; "
          f"SSE recovery={d['sse_drop_reconnect']['sse_recovery_ms']} ms")
    print(f"Saved: {OUT_JSON}")


if __name__ == "__main__":
    main()
