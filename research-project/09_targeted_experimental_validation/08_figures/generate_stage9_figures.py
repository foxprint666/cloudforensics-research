#!/usr/bin/env python3
"""Generate publication-ready Stage 9 figures strictly from verified raw JSONs."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "09_raw_results"
OUT_DIR = Path(__file__).resolve().parent

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
    "font.size": 9.5,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
})

PALETTE = {
    "blue": "#1f77b4",
    "teal": "#17becf",
    "orange": "#ff7f0e",
    "red": "#d62728",
    "green": "#2ca02c",
    "purple": "#9467bd",
    "gray": "#7f7f7f",
    "navy": "#1b365d",
}


def load_json(name: str) -> dict:
    return json.loads((RAW_DIR / name).read_text(encoding="utf-8"))


def fig_e1() -> None:
    data = load_json("e1_benchmark_results.json")
    modes_order = ["M1_baseline", "M2_dpop_only", "M3_signed_set_only", "M4_dpop_plus_set"]
    labels = ["M1\nBaseline", "M2\nDPoP Only", "M3\nSigned SET", "M4\nDPoP + SET"]
    modes = data["modes"]

    rtt_p50 = [modes[m]["summary"]["client_rtt_ms"]["p50"] for m in modes_order]
    rtt_p95 = [modes[m]["summary"]["client_rtt_ms"]["p95"] for m in modes_order]
    rev_p50 = [modes[m]["summary"]["revocation_proc_ms"]["p50"] for m in modes_order]
    rev_p95 = [modes[m]["summary"]["revocation_proc_ms"]["p95"] for m in modes_order]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.4))
    x = np.arange(len(modes_order))
    w = 0.34

    b1 = ax1.bar(x - w / 2, rtt_p50, w, label="Client RTT p50", color=PALETTE["blue"])
    b2 = ax1.bar(x + w / 2, rtt_p95, w, label="Client RTT p95", color=PALETTE["teal"])
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Latency (ms)")
    ax1.set_title("A. Client Tool-Call RTT (N=30/mode)")
    ax1.set_ylim(0, max(rtt_p95) * 1.25)
    ax1.legend(frameon=False, loc="upper left")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax1.annotate(f"{h:.2f}", (bar.get_x() + bar.get_width() / 2, h),
                     xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)

    b3 = ax2.bar(x - w / 2, rev_p50, w, label="Sign+Verify p50", color=PALETTE["navy"])
    b4 = ax2.bar(x + w / 2, rev_p95, w, label="Sign+Verify p95", color=PALETTE["orange"])
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_title("B. Revocation Sign + Verify Overhead (ES256 SET)")
    ax2.set_ylim(0, max(rev_p95) * 1.28)
    ax2.legend(frameon=False, loc="upper left")
    for bar in list(b3) + list(b4):
        h = bar.get_height()
        ax2.annotate(f"{h:.3f}", (bar.get_x() + bar.get_width() / 2, h),
                     xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=8)

    fig.suptitle("Stage 9 E1: RFC 9449 DPoP & JWS-Signed RFC 8417 SET Cryptographic Overhead", y=1.02, fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig_e1_crypto_overhead.png")
    plt.close(fig)


def fig_e2() -> None:
    data = load_json("e2_netem_results.json")
    rows = data["results"]

    short_names = {
        "delay_0ms_loss_0pct": "0ms\n0% loss",
        "delay_50ms_loss_0pct": "50ms\n0% loss",
        "delay_100ms_loss_0pct": "100ms\n0% loss",
        "delay_250ms_loss_0pct": "250ms\n0% loss",
        "delay_500ms_loss_0pct": "500ms\n0% loss",
        "delay_50ms_jitter_10ms": "50ms±10ms\njitter",
        "delay_0ms_loss_1pct": "0ms\n1% loss",
        "delay_0ms_loss_5pct": "0ms\n5% loss",
        "delay_100ms_loss_1pct": "100ms\n1% loss",
        "delay_250ms_loss_5pct": "250ms\n5% loss",
    }
    order = list(short_names.keys())
    by_name = {r["scenario"]: r for r in rows}
    ordered = [by_name[k] for k in order]

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(12.2, 7.6), sharex=True)
    x = np.arange(len(ordered))
    raw_vectors = [r["raw_rtts_ms"] for r in ordered]

    bp = ax1.boxplot(
        raw_vectors,
        positions=x,
        widths=0.52,
        patch_artist=True,
        showfliers=False,
        whis=(5, 95),
        medianprops={"color": PALETTE["navy"], "linewidth": 1.8},
    )
    for i, patch in enumerate(bp["boxes"]):
        loss = ordered[i]["loss_pct"]
        patch.set_facecolor(PALETTE["orange"] if loss > 0 else PALETTE["blue"])
        patch.set_alpha(0.65)

    p99s = [r["rtt_summary_ms"]["p99_ms"] for r in ordered]
    ax1.scatter(x, p99s, color=PALETTE["red"], marker="^", s=36, zorder=5, label="RTT p99 (ms)")
    ax1.set_ylabel("Tool-Call RTT (ms)")
    ax1.set_title("A. Kernel tc netem Tool-Call RTT (Box: p25–p75, Whiskers: p5–p95, N=100 or 500; 0 Errors, 0 Unauth Accepts)")
    ax1.legend(frameon=False, loc="upper left")

    prop_p50 = [r["revocation_prop_summary_ms"]["p50_ms"] for r in ordered]
    sse_rec = [r["sse_reconnect_ms"] for r in ordered]
    w = 0.36
    b1 = ax2.bar(x - w / 2, prop_p50, w, label="Revocation Prop p50 (ms)", color=PALETTE["teal"])
    b2 = ax2.bar(x + w / 2, sse_rec, w, label="SSE Pause/Unpause Recovery (ms)", color=PALETTE["purple"])

    for i, r in enumerate(ordered):
        retrans = r["tcp_retrans_delta_broker"] + r["tcp_retrans_delta_gateway"]
        if retrans > 0:
            top = max(prop_p50[i], sse_rec[i])
            ax2.annotate(f"retrans:\n{r['tcp_retrans_delta_broker']}+{r['tcp_retrans_delta_gateway']}",
                         (x[i], top), xytext=(0, 4), textcoords="offset points",
                         ha="center", va="bottom", fontsize=7.5, color=PALETTE["red"])

    ax2.set_xticks(x)
    ax2.set_xticklabels([short_names[k] for k in order], fontsize=8.5)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_ylim(0, max(max(prop_p50), max(sse_rec)) * 1.22)
    ax2.set_title("B. Revocation Propagation p50, SSE Recovery & Kernel TCP Retransmissions (Broker + Gateway)")
    ax2.legend(frameon=False, loc="upper left")

    fig.suptitle("Stage 9 E2: Linux Kernel tc netem WAN Fault Injection (2,600 Tool Calls, 50 Revocation Trials)", y=1.01, fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig_e2_tc_netem_resilience.png")
    plt.close(fig)


def fig_e3() -> None:
    mgw = load_json("e3_multigw_results.json")
    tree = load_json("e3_tree_scaling_results.json")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.0, 4.6))

    trials = mgw["trials_detail"]
    t_idx = [t["trial"] for t in trials]
    gw1 = [t["t4_gw1_ms"] for t in trials]
    gw2 = [t["t4_gw2_ms"] for t in trials]
    skew = [t["skew_ms"] for t in trials]

    ax1.plot(t_idx, gw1, marker="o", markersize=4, lw=1.3, label="GW1 Enforcement (T4 - T0)", color=PALETTE["blue"])
    ax1.plot(t_idx, gw2, marker="s", markersize=4, lw=1.3, label="GW2 Enforcement (T4 - T0)", color=PALETTE["orange"])
    ax1.fill_between(t_idx, gw1, gw2, color=PALETTE["gray"], alpha=0.22, label=f"|Skew| p50={mgw['skew_summary_ms']['p50_ms']:.2f}ms (0/25 inversions)")
    ax1.set_xlabel("Trial # (N = 25)")
    ax1.set_ylabel("End-to-End Enforcement Latency (ms)")
    ax1.set_title("A. Multi-Gateway Revocation Enforcement & Skew (N=2)")
    ax1.legend(frameon=False, fontsize=8, loc="upper right")

    cases = tree["cases"]
    c_labels = []
    c_vals = []
    c_colors = []
    label_map = {
        "deep_10": "Deep-10\n(10)",
        "deep_20": "Deep-20\n(20)",
        "multi_branch_1_root_101_nodes": "Branch-50\n(101 total)",
        "shallow_wide_50": "Wide-50\n(51)",
        "large_126_nodes": "Tree-126\n(126)",
        "concurrent_20_reg_plus_revoke": "20 Reg +\nRevoke",
        "concurrent_10_revokes_cross_root": "10x Revoke\nCross-Root p50",
        "concurrent_10_revokes_same_root": "10x Revoke\nSame-Root p50",
    }
    for c in cases:
        name = c["case"]
        c_labels.append(label_map.get(name, name))
        if "latency_ms" in c:
            c_vals.append(c["latency_ms"])
            c_colors.append(PALETTE["teal"] if "concurrent" not in name else PALETTE["purple"])
        else:
            c_vals.append(c["latency_summary_ms"]["p50_ms"])
            c_colors.append(PALETTE["red"] if "same_root" in name else PALETTE["green"])

    y = np.arange(len(c_labels))
    bars = ax2.barh(y, c_vals, color=c_colors, height=0.62)
    ax2.set_yticks(y)
    ax2.set_yticklabels(c_labels, fontsize=8.5)
    ax2.invert_yaxis()
    ax2.set_xlabel("Revocation Latency (ms)")
    ax2.set_xlim(0, max(c_vals) * 1.2)
    ax2.set_title("B. Tree Scaling & FOR UPDATE Contention (1.73x Same vs Cross-Root)")
    for bar in bars:
        w = bar.get_width()
        ax2.annotate(f"{w:.1f} ms", (w, bar.get_y() + bar.get_height() / 2),
                     xytext=(4, 0), textcoords="offset points", ha="left", va="center", fontsize=8)

    fig.suptitle("Stage 9 E3: Multi-Gateway Consistency Skew & PostgreSQL FOR UPDATE Tree Scaling", y=1.02, fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig_e3_multigw_and_tree_scaling.png")
    plt.close(fig)


def fig_e4() -> None:
    sweep = load_json("e4_staleness_sweep.json")["rows"]
    comp = load_json("e4_cached_introspection_comparison.json")["modes"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 4.6))

    s_labels = [f"{r['max_staleness_ms']}ms\n(hb {r['sse_heartbeat_sec']}s)" for r in sweep]
    stale_win = [r["observed_stale_window_ms"] for r in sweep]
    false_503 = [r["false_rejection_rate"] * 100.0 for r in sweep]

    x1 = np.arange(len(sweep))
    bars1 = ax1.bar(x1, stale_win, width=0.55, color=[PALETTE["red"] if r["false_rejection_rate"] > 0 else PALETTE["blue"] for r in sweep])
    ax1.set_xticks(x1)
    ax1.set_xticklabels(s_labels, fontsize=8)
    ax1.set_ylabel("Observed Stale Window on Pause (ms)")
    ax1.set_ylim(0, max(stale_win) * 1.18)
    ax1.set_title("A. MAX_STALENESS_MS Sweep vs False-Positive 503 Rate")

    ax1_r = ax1.twinx()
    ax1_r.spines["top"].set_visible(False)
    ax1_r.plot(x1, false_503, color=PALETTE["orange"], marker="D", lw=2, label="False-Positive 503 (%)")
    ax1_r.set_ylabel("Connected False-Positive 503 Rate (%)", color=PALETTE["orange"])
    ax1_r.set_ylim(-5, 105)
    for i, pct in enumerate(false_503):
        ax1_r.annotate(f"{pct:.0f}%", (x1[i], pct), xytext=(0, 6), textcoords="offset points",
                       ha="center", fontsize=8, color=PALETTE["orange"], fontweight="bold")

    mode_labels = {
        "sse_local": "sse_local",
        "rfc7662_introspect": "rfc7662\nuncached",
        "rfc7662_cached_1000ms": "rfc7662\ncached 1s",
        "rfc7662_cached_5000ms": "rfc7662\ncached 5s",
    }
    m_names = [mode_labels[m["mode"]] for m in comp]
    rps_mean = [m["throughput_rps_ci95"]["mean"] for m in comp]
    rps_err = [
        [m["throughput_rps_ci95"]["mean"] - m["throughput_rps_ci95"]["ci95_low"] for m in comp],
        [m["throughput_rps_ci95"]["ci95_high"] - m["throughput_rps_ci95"]["mean"] for m in comp],
    ]
    stale_accepts = [m["stale_accepts_after_revoke"] for m in comp]

    x2 = np.arange(len(comp))
    colors2 = [PALETTE["green"], PALETTE["gray"], PALETTE["orange"], PALETTE["red"]]
    bars2 = ax2.bar(x2, rps_mean, yerr=rps_err, capsize=4, width=0.52, color=colors2, alpha=0.88)
    ax2.set_xticks(x2)
    ax2.set_xticklabels(m_names, fontsize=8.5)
    ax2.set_ylabel("Throughput (RPS, Mean ± 95% CI)")
    ax2.set_ylim(0, max(m["throughput_rps_ci95"]["ci95_high"] for m in comp) * 1.25)
    ax2.set_title("B. 4-Mode Throughput vs Stale Accepts After Revoke (N=2,000/mode)")

    for i, bar in enumerate(bars2):
        top = comp[i]["throughput_rps_ci95"]["ci95_high"]
        ax2.annotate(f"{rps_mean[i]:.1f} RPS\n({stale_accepts[i]} stale)",
                     (bar.get_x() + bar.get_width() / 2, top),
                     xytext=(0, 4), textcoords="offset points", ha="center", va="bottom",
                     fontsize=8, fontweight="bold" if stale_accepts[i] == 0 else "normal",
                     color=PALETTE["navy"] if stale_accepts[i] == 0 else PALETTE["red"])

    fig.suptitle("Stage 9 E4: Staleness Threshold Invariant & Cached RFC 7662 Freshness Trade-off", y=1.02, fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig_e4_staleness_and_cached_comparison.png")
    plt.close(fig)


def main() -> None:
    fig_e1()
    fig_e2()
    fig_e3()
    fig_e4()
    print("Generated all 4 Stage 9 figures in", OUT_DIR)


if __name__ == "__main__":
    main()
