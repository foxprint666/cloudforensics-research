"""Stage 10.2 Independent Statistical Review & Raw-Data Recalculation Script.

Reads immutable raw JSON files from Stage 10.1 and Stage 8 (never modifies raw files),
recalculates all metrics from lowest-level raw arrays/trials, computes 95% Student-t CIs
and Clopper-Pearson upper bounds, and outputs a JSON summary + stdout report.
"""

from __future__ import annotations

import json
import math
import statistics
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
RAW_10_1 = REPO_ROOT / "research-project" / "10_1_remediation" / "07_raw_results"
RAW_S71 = REPO_ROOT / "architecture_03" / "experiments" / "results" / "stage7_1_hardening"
OUT_JSON = Path(__file__).resolve().parent / "verified_statistics.json"

T_CRIT_95 = {
    1: 12.706204736432095,
    2: 4.302652729911275,
    3: 3.182446305284263,
    4: 2.7764451051977987,
    5: 2.5705818366147395,
    9: 2.2621571627409915,
    10: 2.2281388519649385,
}


def percentile_linear(vals: list[float], p: float) -> float:
    """Linear-interpolation percentile matching numpy.percentile(..., method='linear')."""
    if not vals:
        return 0.0
    s = sorted(vals)
    if len(s) == 1:
        return float(s[0])
    idx = (p / 100.0) * (len(s) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return float(s[lo])
    frac = idx - lo
    return float(s[lo] + frac * (s[hi] - s[lo]))


def summarize_with_ci(vals: list[float]) -> dict[str, Any]:
    n = len(vals)
    if n == 0:
        return {"n": 0}
    mean = statistics.mean(vals)
    median = statistics.median(vals)
    std = statistics.stdev(vals) if n > 1 else 0.0
    se = std / math.sqrt(n) if n > 1 else 0.0
    df = n - 1
    t_crit = T_CRIT_95.get(df, 1.959963984540054)
    half = t_crit * se if n > 1 else 0.0
    return {
        "n": n,
        "mean": mean,
        "median": median,
        "std": std,
        "min": min(vals),
        "max": max(vals),
        "ci95_half": half,
        "ci95_low": mean - half,
        "ci95_high": mean + half,
        "p50": percentile_linear(vals, 50),
        "p95": percentile_linear(vals, 95),
        "p99": percentile_linear(vals, 99),
    }


def clopper_pearson_zero_upper(n: int, alpha: float = 0.05) -> dict[str, float]:
    """Exact upper confidence bound for k=0 failures in n i.i.d. Bernoulli trials."""
    one_sided = 1.0 - (alpha ** (1.0 / n))
    two_sided = 1.0 - ((alpha / 2.0) ** (1.0 / n))
    rule_of_3 = 3.0 / n
    return {
        "n": n,
        "one_sided_95": one_sided,
        "two_sided_95": two_sided,
        "rule_of_three": rule_of_3,
    }


def verify_b4() -> dict[str, Any]:
    raw = json.loads((RAW_10_1 / "b4_multi_token_raw.json").read_text(encoding="utf-8"))
    cells_out = []
    total_reqs = 0
    total_rev_trials = 0
    discrepancies = []

    for c in raw["cells"]:
        mode = c["mode"]
        k = c["k"]
        reps = c["rep_summaries"]
        rep_rps = [r["requests"] / r["elapsed_s"] for r in reps]
        rep_rps_stored = [r["throughput_rps"] for r in reps]
        total_reqs += sum(r["requests"] for r in reps)
        total_errors = sum(r["errors"] for r in reps)

        rps_stats = summarize_with_ci(rep_rps)
        # Check against stored throughput_rps
        if abs(rps_stats["mean"] - c["throughput_rps"]["mean"]) > 0.01:
            discrepancies.append(f"B4 ({mode}, K={k}) RPS mean: calc={rps_stats['mean']:.4f} vs stored={c['throughput_rps']['mean']}")
        if abs(rps_stats["std"] - c["throughput_rps"]["std"]) > 0.01:
            discrepancies.append(f"B4 ({mode}, K={k}) RPS std: calc={rps_stats['std']:.4f} vs stored={c['throughput_rps']['std']}")

        rtts = c["raw_rtts_ms"]
        gws = c["raw_gw_overhead_ms"]
        assert len(rtts) == 1500 and len(gws) == 1500

        rtt_stats = summarize_with_ci(rtts)
        gw_stats = summarize_with_ci(gws)

        # Compare p95/p99 linear vs stored
        for label, calc_d, stored_d in [
            ("rtt", rtt_stats, c["client_rtt_ms"]),
            ("gw", gw_stats, c["gateway_overhead_ms"]),
        ]:
            for metric, sk in [("mean", "mean_ms"), ("std", "std_ms"), ("p50", "p50_ms"), ("p95", "p95_ms"), ("p99", "p99_ms")]:
                diff = abs(calc_d[metric] - stored_d[sk])
                if diff > 0.05:
                    discrepancies.append(f"B4 ({mode}, K={k}) {label} {metric}: linear={calc_d[metric]:.4f} vs stored={stored_d[sk]:.4f} (diff={diff:.4f})")

        # Revocation trials
        rev_trials = c["revocation_trials"]
        total_rev_trials += len(rev_trials)
        vis_delays = [t["revocation_visibility_delay_ms"] for t in rev_trials]
        stale_accepts = [t["stale_accepts_after_revoke"] for t in rev_trials]
        ack_ms = [t["broker_ack_ms"] for t in rev_trials]
        bg_calls = sum(t["bg_sibling_calls"] for t in rev_trials)
        bg_errs = sum(t["bg_sibling_errors"] for t in rev_trials)

        vis_stats = summarize_with_ci(vis_delays)
        stale_stats = summarize_with_ci(stale_accepts)

        hits = c["cache_hits"]
        misses = c["cache_misses"]
        hit_ratio = hits / (hits + misses) if (hits + misses) > 0 else 0.0
        if abs(hit_ratio - c["cache_hit_ratio"]) > 1e-4:
            discrepancies.append(f"B4 ({mode}, K={k}) hit_ratio: calc={hit_ratio:.6f} vs stored={c['cache_hit_ratio']}")

        # Docker stats
        samples = c["gateway_docker_stats"].get("samples", [])
        cpu_vals = [s["cpu_pct"] for s in samples]
        mem_vals = [s["mem_mib"] for s in samples]

        cells_out.append({
            "mode": mode,
            "k": k,
            "total_requests": sum(r["requests"] for r in reps),
            "total_errors": total_errors,
            "rep_rps": rps_stats,
            "rtt_ms": rtt_stats,
            "gw_ms": gw_stats,
            "cache_hits": hits,
            "cache_misses": misses,
            "cache_hit_ratio": hit_ratio,
            "rev_trials_n": len(rev_trials),
            "vis_delay_ms": vis_stats,
            "broker_ack_ms": summarize_with_ci(ack_ms),
            "stale_accepts": stale_stats,
            "stale_accepts_total": sum(stale_accepts),
            "bg_sibling_calls": bg_calls,
            "bg_sibling_errors": bg_errs,
            "gw_cpu_pct": summarize_with_ci(cpu_vals),
            "gw_mem_mib": summarize_with_ci(mem_vals),
        })

    return {
        "total_requests": total_reqs,
        "total_rev_trials": total_rev_trials,
        "cells": cells_out,
        "discrepancies": discrepancies,
    }


def verify_b1() -> dict[str, Any]:
    raw = json.loads((RAW_10_1 / "b1_live_crypto_raw.json").read_text(encoding="utf-8"))
    modes_out = {}
    discrepancies = []
    total_reqs = 0
    total_revs = 0

    for mode, mdata in raw["modes"].items():
        reps = mdata["repetitions"]
        pooled_rtt_ms = []
        pooled_gw_ms = []
        pooled_ack_ms = []
        pooled_prop_ms = []
        rep_rps = []
        rep_rtt_p50 = []
        rep_gw_p50 = []
        rep_prop_p50 = []
        total_elapsed_s = 0.0
        mode_reqs = 0
        mode_errs = 0

        for r in reps:
            mode_reqs += r["n_requests"]
            mode_errs += r["errors"]
            total_elapsed_s += r["elapsed_s"]
            rep_rps.append(r["n_requests"] / r["elapsed_s"])
            rtts = [ns / 1e6 for ns in r["raw_client_rtt_ns"]]
            gws = [ns / 1e6 for ns in r["raw_gateway_overhead_ns"]]
            acks = [ns / 1e6 for ns in r["raw_revocation_broker_ack_ns"]]
            props = [ns / 1e6 for ns in r["raw_revocation_propagation_e2e_ns"]]
            pooled_rtt_ms.extend(rtts)
            pooled_gw_ms.extend(gws)
            pooled_ack_ms.extend(acks)
            pooled_prop_ms.extend(props)
            rep_rtt_p50.append(statistics.median(rtts))
            rep_gw_p50.append(statistics.median(gws))
            rep_prop_p50.append(statistics.median(props))

        total_reqs += mode_reqs
        total_revs += len(pooled_prop_ms)
        pooled_rps = mode_reqs / total_elapsed_s

        stored_pooled = mdata["pooled"]
        if abs(pooled_rps - stored_pooled["pooled_throughput_rps"]) > 0.01:
            discrepancies.append(f"B1 {mode} pooled_rps: calc={pooled_rps:.3f} vs stored={stored_pooled['pooled_throughput_rps']}")

        rtt_pooled_stats = summarize_with_ci(pooled_rtt_ms)
        gw_pooled_stats = summarize_with_ci(pooled_gw_ms)
        ack_pooled_stats = summarize_with_ci(pooled_ack_ms)
        prop_pooled_stats = summarize_with_ci(pooled_prop_ms)

        modes_out[mode] = {
            "total_requests": mode_reqs,
            "total_errors": mode_errs,
            "total_revocations": len(pooled_prop_ms),
            "pooled_rps": pooled_rps,
            "rep_rps": summarize_with_ci(rep_rps),
            "rep_rtt_p50_ms": summarize_with_ci(rep_rtt_p50),
            "rep_gw_p50_ms": summarize_with_ci(rep_gw_p50),
            "rep_prop_p50_ms": summarize_with_ci(rep_prop_p50),
            "pooled_rtt_ms": rtt_pooled_stats,
            "pooled_gw_ms": gw_pooled_stats,
            "pooled_ack_ms": ack_pooled_stats,
            "pooled_prop_ms": prop_pooled_stats,
        }

    return {
        "total_requests": total_reqs,
        "total_revocations": total_revs,
        "modes": modes_out,
        "discrepancies": discrepancies,
    }


def verify_b2() -> dict[str, Any]:
    raw = json.loads((RAW_10_1 / "b2_netem_raw.json").read_text(encoding="utf-8"))
    conds_out = []
    total_trials = 0
    total_unauth = 0
    total_false_503 = 0
    discrepancies = []

    for c in raw["conditions"]:
        trials = c["trials"]
        n = len(trials)
        total_trials += n
        tot_props = [t["total_prop_ms"] for t in trials]
        sse_convs = [t["sse_converge_ms"] for t in trials]
        acks = [t["revoke_ack_ms"] for t in trials]
        c_401 = sum(1 for t in trials if t["c_status"] == 401)
        d_200 = sum(1 for t in trials if t["d_status"] == 200)
        unauth = sum(1 for t in trials if t["unauthorized_accepted"])
        f503 = sum(1 for t in trials if t["false_503_agent_d"])
        stale_obs = sum(1 for t in trials if t["gw_stale"])
        total_unauth += unauth
        total_false_503 += f503

        prop_stats = summarize_with_ci(tot_props)
        sse_stats = summarize_with_ci(sse_convs)

        # Check against stored summary
        stored_p50 = c["total_prop_summary_ms"]["p50_ms"]
        stored_p99 = c["total_prop_summary_ms"]["p99_ms"]
        if abs(prop_stats["p50"] - stored_p50) > 0.05:
            discrepancies.append(f"B2 {c['condition']} p50: calc={prop_stats['p50']:.2f} vs stored={stored_p50:.2f}")
        if abs(prop_stats["p99"] - stored_p99) > 0.5:
            discrepancies.append(f"B2 {c['condition']} p99: calc={prop_stats['p99']:.2f} vs stored={stored_p99:.2f}")

        conds_out.append({
            "condition": c["condition"],
            "n": n,
            "total_prop_ms": prop_stats,
            "sse_converge_ms": sse_stats,
            "revoke_ack_ms": summarize_with_ci(acks),
            "c_401": c_401,
            "d_200": d_200,
            "unauthorized_accepted": unauth,
            "false_503_agent_d": f503,
            "stale_observations": stale_obs,
            "sse_retrans_broker_delta": c["sse_retrans_broker_delta"],
            "sse_retrans_gateway_delta": c["sse_retrans_gateway_delta"],
            "cp_0_of_100": clopper_pearson_zero_upper(n),
        })

    rec = raw["reconnect_recovery"]
    rec_vals = [t["recovery_ms"] for t in rec["trials"]]
    rec_stats = summarize_with_ci(rec_vals)
    rec_c401 = sum(1 for t in rec["trials"] if t["c_status"] == 401)
    rec_d200 = sum(1 for t in rec["trials"] if t["d_status"] == 200)

    return {
        "total_netem_trials": total_trials,
        "total_all_trials": total_trials + len(rec_vals),
        "total_unauthorized": total_unauth,
        "total_false_503": total_false_503,
        "cp_0_of_800": clopper_pearson_zero_upper(total_trials),
        "cp_0_of_810": clopper_pearson_zero_upper(total_trials + len(rec_vals)),
        "conditions": conds_out,
        "reconnect_recovery": {
            "n": len(rec_vals),
            "stats_ms": rec_stats,
            "c_401": rec_c401,
            "d_200": rec_d200,
        },
        "discrepancies": discrepancies,
    }


def verify_b3() -> dict[str, Any]:
    raw = json.loads((RAW_10_1 / "b3_distributed_raw.json").read_text(encoding="utf-8"))
    sc = raw["scenarios"]
    s8_trials = sc["8_revocation_under_continuous_traffic"]["trials"]
    convs = [t["convergence_window_ms"] for t in s8_trials]
    skews = [t["cross_gateway_skew_ms"] for t in s8_trials]
    unauth = sum(t["post_convergence_unauthorized_accepts"] for t in s8_trials)
    sib_dis = sum(t["sibling_disruptions"] for t in s8_trials)

    return {
        "s1_ok_200": sc["1_lb_dpop_distribution"]["ok_200"],
        "s1_total": sc["1_lb_dpop_distribution"]["total"],
        "s1_upstreams": sc["1_lb_dpop_distribution"]["upstream_counts"],
        "s2_gw1_status": sc["2_cross_replica_dpop_replay"]["gw1_initial"]["http_status"],
        "s2_gw2_status": sc["2_cross_replica_dpop_replay"]["gw2_replay"]["http_status"],
        "s2_lb_status": sc["2_cross_replica_dpop_replay"]["lb_replay"]["http_status"],
        "s2_audit_delta": sc["2_cross_replica_dpop_replay"]["mock_resource_audit_delta"],
        "s4_ok_200": sc["4_gateway_replica_restart_under_traffic"]["ok_200"],
        "s4_total": sc["4_gateway_replica_restart_under_traffic"]["total_requests"],
        "s4_restart_ms": sc["4_gateway_replica_restart_under_traffic"]["restart_and_ready_ms"],
        "s5_stale_503": sc["5_broker_restart_staleness_and_recovery"]["stale_503_count"],
        "s5_audit_delta": sc["5_broker_restart_staleness_and_recovery"]["stale_audit_delta"],
        "s5_recover_ms": sc["5_broker_restart_staleness_and_recovery"]["broker_and_gateways_recover_ms"],
        "s6_outage_503": sc["6_redis_outage_fail_closed"]["outage_503_count"],
        "s6_audit_delta": sc["6_redis_outage_fail_closed"]["mock_resource_audit_delta"],
        "s7_gw2_503": sc["7_network_partition_gw2"]["gw2_partitioned_503_count"],
        "s7_gw1_200": sc["7_network_partition_gw2"]["gw1_healthy_200_count"],
        "s8_n_trials": len(s8_trials),
        "s8_convergence_ms": summarize_with_ci(convs),
        "s8_skew_max_ms": max(skews),
        "s8_unauth_accepts": unauth,
        "s8_sibling_disruptions": sib_dis,
    }


def verify_stage8() -> dict[str, Any]:
    exp_a = json.loads((RAW_S71 / "exp_race_expanded.json").read_text(encoding="utf-8"))
    total_trials = sum(c["trials"] for c in exp_a["matrix"])
    in_win_calls = sum(c["in_window_calls"] for c in exp_a["matrix"])
    in_win_denied = sum(c["in_window_denied"] for c in exp_a["matrix"])
    post_sync_unauth = sum(c["post_sync_unauthorized_accepted"] for c in exp_a["matrix"])
    legit_rej = sum(c["legitimate_rejected"] for c in exp_a["matrix"])

    sse = json.loads((RAW_S71 / "exp_rebenchmark_sse_local.json").read_text(encoding="utf-8"))
    rfc = json.loads((RAW_S71 / "exp_rebenchmark_rfc7662_introspect.json").read_text(encoding="utf-8"))

    def group_reps(data: dict[str, Any]) -> dict[tuple[int, int], list[dict[str, Any]]]:
        g: dict[tuple[int, int], list[dict[str, Any]]] = {}
        for r in data["raw_repetitions"]:
            g.setdefault((int(r["requests"]), int(r["concurrency"])), []).append(r)
        return g

    g_sse = group_reps(sse)
    g_rfc = group_reps(rfc)
    tput_ratios = []
    p50_ratios = []
    p99_ratios = []
    gw_p99_ratios = []
    p99_ci_overlaps = 0

    for key in sorted(g_sse.keys()):
        rs = g_sse[key]
        rr = g_rfc[key]
        s_tput = summarize_with_ci([float(x["throughput_rps"]) for x in rs])
        r_tput = summarize_with_ci([float(x["throughput_rps"]) for x in rr])
        s_p50 = summarize_with_ci([float(x["client_rtt_stats"]["median_ms"]) for x in rs])
        r_p50 = summarize_with_ci([float(x["client_rtt_stats"]["median_ms"]) for x in rr])
        s_p99 = summarize_with_ci([float(x["client_rtt_stats"]["p99_ms"]) for x in rs])
        r_p99 = summarize_with_ci([float(x["client_rtt_stats"]["p99_ms"]) for x in rr])
        s_gw99 = summarize_with_ci([float(x["gateway_overhead_stats"]["p99_ms"]) for x in rs])
        r_gw99 = summarize_with_ci([float(x["gateway_overhead_stats"]["p99_ms"]) for x in rr])

        tput_ratios.append(s_tput["mean"] / r_tput["mean"])
        p50_ratios.append(r_p50["mean"] / s_p50["mean"])
        p99_ratios.append(r_p99["mean"] / s_p99["mean"])
        gw_p99_ratios.append(r_gw99["mean"] / s_gw99["mean"])

        if max(s_p99["ci95_low"], r_p99["ci95_low"]) <= min(s_p99["ci95_high"], r_p99["ci95_high"]):
            p99_ci_overlaps += 1

    def gmean(xs: list[float]) -> float:
        return math.exp(sum(math.log(x) for x in xs) / len(xs))

    return {
        "exp_a": {
            "total_trials": total_trials,
            "in_window_calls": in_win_calls,
            "in_window_denied": in_win_denied,
            "in_window_denied_pct": (in_win_denied / in_win_calls) * 100.0,
            "post_sync_unauthorized_accepted": post_sync_unauth,
            "legitimate_rejected": legit_rej,
            "cp_0_of_6400": clopper_pearson_zero_upper(total_trials),
        },
        "exp_c": {
            "sse_total_reqs": sum(int(r["requests"]) for r in sse["raw_repetitions"]),
            "rfc_total_reqs": sum(int(r["requests"]) for r in rfc["raw_repetitions"]),
            "tput_speedup_range": [min(tput_ratios), max(tput_ratios)],
            "tput_speedup_gmean": gmean(tput_ratios),
            "p50_rtt_speedup_range": [min(p50_ratios), max(p50_ratios)],
            "p50_rtt_speedup_gmean": gmean(p50_ratios),
            "p99_rtt_speedup_range": [min(p99_ratios), max(p99_ratios)],
            "p99_rtt_speedup_gmean": gmean(p99_ratios),
            "gw_p99_speedup_range": [min(gw_p99_ratios), max(gw_p99_ratios)],
            "gw_p99_speedup_gmean": gmean(gw_p99_ratios),
            "p99_rtt_ci_overlaps": p99_ci_overlaps,
        },
    }


def main() -> None:
    out = {
        "b4": verify_b4(),
        "b1": verify_b1(),
        "b2": verify_b2(),
        "b3": verify_b3(),
        "stage8": verify_stage8(),
    }
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("Wrote", OUT_JSON)
    print("B4 discrepancies:", out["b4"]["discrepancies"])
    print("B1 discrepancies:", out["b1"]["discrepancies"])
    print("B2 discrepancies:", out["b2"]["discrepancies"])
    print("Stage 8 Exp A:", out["stage8"]["exp_a"])
    print("Stage 8 Exp C:", out["stage8"]["exp_c"])


if __name__ == "__main__":
    main()
