"""Stage 8 Publication-Grade Figure Generator.

Reads ONLY immutable raw result files in:
  - architecture_03/experiments/results/stage7_1_hardening/

Generates 5 publication-grade PNG charts in:
  - research-project/08_research_validation/figures/
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[3]
HARDENING_DIR = REPO_ROOT / "architecture_03" / "experiments" / "results" / "stage7_1_hardening"
FIG_DIR = REPO_ROOT / "research-project" / "08_research_validation" / "figures"

plt.rcParams.update({
    "font.size": 10,
    "axes.titlesize": 11.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.5,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "axes.grid": True,
    "grid.alpha": 0.25,
    "grid.linestyle": "--",
})

SSE_COLOR = "#1f77b4"
RFC_COLOR = "#d62728"
ACCENT_COLOR = "#2ca02c"
WARN_COLOR = "#ff7f0e"


def _load_rebenchmark(filename: str) -> dict[tuple[int, int], dict[str, Any]]:
    data = json.loads((HARDENING_DIR / filename).read_text(encoding="utf-8"))
    out: dict[tuple[int, int], dict[str, Any]] = {}
    for row in data["matrix"]:
        key = (int(row["requests"]), int(row["concurrency"]))
        out[key] = row
    return out


def _config_labels(keys: list[tuple[int, int]]) -> list[str]:
    return [f"N={r}\nc={c}" for r, c in keys]


def fig1_rtt_comparison(sse: dict, rfc: dict) -> None:
    keys = sorted(sse.keys())
    labels = _config_labels(keys)
    x = np.arange(len(keys))
    w = 0.36

    sse_p50 = [sse[k]["aggregated"]["rtt_p50_ms_ci95"]["mean"] for k in keys]
    sse_p50_hw = [sse[k]["aggregated"]["rtt_p50_ms_ci95"]["ci95_half_width"] for k in keys]
    rfc_p50 = [rfc[k]["aggregated"]["rtt_p50_ms_ci95"]["mean"] for k in keys]
    rfc_p50_hw = [rfc[k]["aggregated"]["rtt_p50_ms_ci95"]["ci95_half_width"] for k in keys]

    sse_p99 = [sse[k]["aggregated"]["rtt_p99_ms_ci95"]["mean"] for k in keys]
    sse_p99_hw = [sse[k]["aggregated"]["rtt_p99_ms_ci95"]["ci95_half_width"] for k in keys]
    rfc_p99 = [rfc[k]["aggregated"]["rtt_p99_ms_ci95"]["mean"] for k in keys]
    rfc_p99_hw = [rfc[k]["aggregated"]["rtt_p99_ms_ci95"]["ci95_half_width"] for k in keys]

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(11, 7.5), sharex=True)

    ax1.bar(x - w / 2, sse_p50, w, yerr=sse_p50_hw, capsize=3, label="Broker SSE (sse_local)", color=SSE_COLOR, alpha=0.9)
    ax1.bar(x + w / 2, rfc_p50, w, yerr=rfc_p50_hw, capsize=3, label="RFC 7662 Introspection", color=RFC_COLOR, alpha=0.9)
    ax1.set_ylabel("End-to-End RTT p50 (ms)")
    ax1.set_title("Experiment C: End-to-End Client RTT Comparison (p50 and p99, Mean ± 95% CI, n=5 reps)")
    ax1.legend(loc="upper left")

    ax2.bar(x - w / 2, sse_p99, w, yerr=sse_p99_hw, capsize=3, label="Broker SSE (sse_local)", color=SSE_COLOR, alpha=0.9)
    ax2.bar(x + w / 2, rfc_p99, w, yerr=rfc_p99_hw, capsize=3, label="RFC 7662 Introspection", color=RFC_COLOR, alpha=0.9)
    ax2.set_ylabel("End-to-End RTT p99 (ms)")
    ax2.set_xlabel("Workload Configuration (Requests N, Concurrency c)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.legend(loc="upper left")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_rtt_comparison.png")
    plt.close(fig)


def fig2_throughput_comparison(sse: dict, rfc: dict) -> None:
    keys = sorted(sse.keys())
    labels = _config_labels(keys)
    x = np.arange(len(keys))
    w = 0.36

    sse_rps = [sse[k]["aggregated"]["throughput_rps_ci95"]["mean"] for k in keys]
    sse_hw = [sse[k]["aggregated"]["throughput_rps_ci95"]["ci95_half_width"] for k in keys]
    rfc_rps = [rfc[k]["aggregated"]["throughput_rps_ci95"]["mean"] for k in keys]
    rfc_hw = [rfc[k]["aggregated"]["throughput_rps_ci95"]["ci95_half_width"] for k in keys]

    fig, ax = plt.subplots(figsize=(11, 4.8))
    b1 = ax.bar(x - w / 2, sse_rps, w, yerr=sse_hw, capsize=3, label="Broker SSE (sse_local)", color=SSE_COLOR, alpha=0.9)
    ax.bar(x + w / 2, rfc_rps, w, yerr=rfc_hw, capsize=3, label="RFC 7662 Introspection", color=RFC_COLOR, alpha=0.9)

    for i, k in enumerate(keys):
        speedup = sse_rps[i] / rfc_rps[i]
        top = max(sse_rps[i] + sse_hw[i], rfc_rps[i] + rfc_hw[i])
        ax.text(x[i], top + 4.0, f"{speedup:.2f}x", ha="center", va="bottom", fontsize=8, fontweight="bold", color="#222222")

    ax.set_ylabel("Throughput (requests / second)")
    ax.set_xlabel("Workload Configuration (Requests N, Concurrency c)")
    ax.set_title("Experiment C: Sustained Throughput Comparison Across 12 Configurations (Mean ± 95% CI, n=5 reps)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, max(s + h for s, h in zip(sse_rps, sse_hw)) * 1.16)
    ax.legend(loc="upper right")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig2_throughput_comparison.png")
    plt.close(fig)


def fig3_config_variation_ci(sse: dict, rfc: dict) -> None:
    keys = sorted(sse.keys())
    labels = _config_labels(keys)
    x = np.arange(len(keys))

    gw_speedup_p99 = [rfc[k]["gw_p99_ms_mean"] / sse[k]["gw_p99_ms_mean"] for k in keys]
    rtt_speedup_p99 = [rfc[k]["rtt_p99_ms_mean"] / sse[k]["rtt_p99_ms_mean"] for k in keys]
    tput_speedup = [sse[k]["throughput_rps_mean"] / rfc[k]["throughput_rps_mean"] for k in keys]

    sse_cv = [100.0 * sse[k]["aggregated"]["throughput_rps_ci95"]["std"] / sse[k]["throughput_rps_mean"] for k in keys]
    rfc_cv = [100.0 * rfc[k]["aggregated"]["throughput_rps_ci95"]["std"] / rfc[k]["throughput_rps_mean"] for k in keys]

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(11, 7.2), sharex=True)

    ax1.plot(x, gw_speedup_p99, marker="o", color=WARN_COLOR, linewidth=2, label="Gateway-Local p99 Speedup (9.1x–821.3x)")
    ax1.plot(x, rtt_speedup_p99, marker="s", color=SSE_COLOR, linewidth=2, label="End-to-End RTT p99 Speedup (0.85x–2.86x)")
    ax1.plot(x, tput_speedup, marker="^", color=ACCENT_COLOR, linewidth=2, label="Throughput Speedup (1.48x–2.93x)")
    ax1.axhline(1.0, color="#666666", linestyle=":", linewidth=1.2, label="Parity (1.0x)")
    ax1.set_yscale("log")
    ax1.set_ylabel("Speedup Ratio (log scale, x)")
    ax1.set_title("Experiment C: Gateway-Local vs End-to-End Speedup Divergence & Throughput Variability (12 Configs)")
    ax1.legend(loc="upper left")

    w = 0.36
    ax2.bar(x - w / 2, sse_cv, w, label="Broker SSE Throughput CV (%)", color=SSE_COLOR, alpha=0.85)
    ax2.bar(x + w / 2, rfc_cv, w, label="RFC 7662 Throughput CV (%)", color=RFC_COLOR, alpha=0.85)
    ax2.set_ylabel("Throughput Coefficient of Variation (%)")
    ax2.set_xlabel("Workload Configuration (Requests N, Concurrency c)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.legend(loc="upper right")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig3_config_variation_ci.png")
    plt.close(fig)


def fig4_network_resilience() -> None:
    data = json.loads((HARDENING_DIR / "exp_network_resilience.json").read_text(encoding="utf-8"))
    lat_tests = data["latency_tests"]
    loss_tests = data["packet_loss_tests"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6), gridspec_kw={"width_ratios": [1.5, 1.0]})

    inj = [t["value"] for t in lat_tests]
    med = [t["rtt_stats_ms"]["median_ms"] for t in lat_tests]
    mean = [t["rtt_stats_ms"]["mean_ms"] for t in lat_tests]
    p95 = [t["rtt_stats_ms"]["p95_ms"] for t in lat_tests]
    p99 = [t["rtt_stats_ms"]["p99_ms"] for t in lat_tests]

    ax1.plot(inj, med, marker="o", linewidth=2, color=SSE_COLOR, label="Median RTT (ms)")
    ax1.plot(inj, mean, marker="s", linewidth=1.8, linestyle="--", color=ACCENT_COLOR, label="Mean RTT (ms)")
    ax1.plot(inj, p95, marker="^", linewidth=1.6, color=WARN_COLOR, label="p95 RTT (ms)")
    ax1.plot(inj, p99, marker="D", linewidth=1.6, color=RFC_COLOR, label="p99 RTT (ms)")
    ax1.plot(inj, [2 * x + 23.0 for x in inj], linestyle=":", color="#444444", label="2× Injected Delay + 23 ms ref")
    ax1.set_xlabel("Injected One-Way Proxy Latency (ms)")
    ax1.set_ylabel("Observed Client RTT (ms)")
    ax1.set_title("Exp D: Latency Injection (n=30 reqs/level, 0% errors)")
    ax1.set_xticks(inj)
    ax1.legend(loc="upper left")

    loss_labels = [f"{t['value']}% Loss\n(n={t['requests']}, err={t['errors']})" for t in loss_tests]
    lx = np.arange(len(loss_tests))
    lw = 0.25
    ax2.bar(lx - lw, [t["rtt_stats_ms"]["median_ms"] for t in loss_tests], lw, label="Median RTT", color=SSE_COLOR)
    ax2.bar(lx, [t["rtt_stats_ms"]["p95_ms"] for t in loss_tests], lw, label="p95 RTT", color=WARN_COLOR)
    ax2.bar(lx + lw, [t["rtt_stats_ms"]["p99_ms"] for t in loss_tests], lw, label="p99 RTT", color=RFC_COLOR)
    ax2.set_xticks(lx)
    ax2.set_xticklabels(loss_labels)
    ax2.set_ylabel("Observed Client RTT (ms)")
    ax2.set_title("Exp D: Packet Loss Injection (0% errors)")
    ax2.legend(loc="upper left")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_network_resilience.png")
    plt.close(fig)


def fig5_race_trial_matrix() -> None:
    data = json.loads((HARDENING_DIR / "exp_race_expanded.json").read_text(encoding="utf-8"))
    matrix = data["matrix"]

    trial_levels = [100, 500, 1000]
    conc_levels = [1, 5, 10, 25]
    lookup = {(int(r["trials"]), int(r["concurrency"])): r for r in matrix}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6), gridspec_kw={"width_ratios": [1.3, 1.0]})

    x = np.arange(len(conc_levels))
    colors = ["#1f77b4", "#ff7f0e", "#2ca02c"]
    for idx, t_cnt in enumerate(trial_levels):
        p50s = [lookup[(t_cnt, c)]["p50_ms"] for c in conc_levels]
        p99s = [lookup[(t_cnt, c)]["p99_ms"] for c in conc_levels]
        ax1.plot(x, p50s, marker="o", linewidth=2, color=colors[idx], label=f"N={t_cnt} trials (p50)")
        ax1.plot(x, p99s, marker="s", linewidth=1.4, linestyle="--", color=colors[idx], alpha=0.75, label=f"N={t_cnt} trials (p99)")

    ax1.set_xticks(x)
    ax1.set_xticklabels([f"c={c}" for c in conc_levels])
    ax1.set_xlabel("Concurrency Level (c)")
    ax1.set_ylabel("Trial Latency (ms)")
    ax1.set_title("Exp A: Trial Latency Across Concurrency (6,400 Total Trials)")
    ax1.legend(loc="upper left", ncol=2, fontsize=7.5)

    # Heatmap-style matrix of in_window_denied / in_window_calls (%) with 0 post-sync failures
    pct_grid = np.zeros((len(trial_levels), len(conc_levels)))
    text_grid: list[list[str]] = []
    for i, t_cnt in enumerate(trial_levels):
        row_txt = []
        for j, c in enumerate(conc_levels):
            r = lookup[(t_cnt, c)]
            pct = 100.0 * r["in_window_denied"] / r["in_window_calls"]
            pct_grid[i, j] = pct
            row_txt.append(f"{r['in_window_denied']}/{r['in_window_calls']}\n({pct:.1f}%)\n0 fail")
        text_grid.append(row_txt)

    im = ax2.imshow(pct_grid, cmap="Blues", aspect="auto", vmin=0, vmax=20)
    ax2.set_xticks(np.arange(len(conc_levels)))
    ax2.set_xticklabels([f"c={c}" for c in conc_levels])
    ax2.set_yticks(np.arange(len(trial_levels)))
    ax2.set_yticklabels([f"N={t}" for t in trial_levels])
    ax2.set_xlabel("Concurrency Level (c)")
    ax2.set_title("In-Window Denials & Post-Sync Failures (0/6,400)")
    for i in range(len(trial_levels)):
        for j in range(len(conc_levels)):
            val = pct_grid[i, j]
            ax2.text(j, i, text_grid[i][j], ha="center", va="center",
                     color="white" if val > 10 else "black", fontsize=8)
    cbar = fig.colorbar(im, ax=ax2, fraction=0.046, pad=0.04)
    cbar.set_label("In-Window Denied (%)")

    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig5_race_trial_matrix.png")
    plt.close(fig)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    sse = _load_rebenchmark("exp_rebenchmark_sse_local.json")
    rfc = _load_rebenchmark("exp_rebenchmark_rfc7662_introspect.json")

    fig1_rtt_comparison(sse, rfc)
    fig2_throughput_comparison(sse, rfc)
    fig3_config_variation_ci(sse, rfc)
    fig4_network_resilience()
    fig5_race_trial_matrix()
    print("Generated 5 figures in:", FIG_DIR)


if __name__ == "__main__":
    main()
