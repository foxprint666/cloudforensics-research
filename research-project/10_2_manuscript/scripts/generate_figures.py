#!/usr/bin/env python3
"""
Generate all 10 publication-quality figures (300 DPI PNG) for Stage 10.2 Phase 2.

Data-driven figures (Fig 05-09) read directly from:
  research-project/10_2_manuscript/scripts/verified_statistics.json

Architecture & protocol diagrams (Fig 01-04, 10) render clean vector-style
schematics using matplotlib patches with zero overlapping labels.
"""

from __future__ import annotations

import json
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

# ---------------------------------------------------------------------------
# Paths & Global Styling
# ---------------------------------------------------------------------------
SCRIPT_DIR = Path(__file__).resolve().parent
MANUSCRIPT_DIR = SCRIPT_DIR.parent
FIGURES_DIR = MANUSCRIPT_DIR / "figures"
STATS_PATH = SCRIPT_DIR / "verified_statistics.json"

FIGURES_DIR.mkdir(parents=True, exist_ok=True)

# Okabe-Ito colorblind-safe palette
C_BLUE = "#0072B2"
C_ORANGE = "#E69F00"
C_RED = "#D55E00"
C_GREEN = "#009E73"
C_PURPLE = "#CC79A7"
C_SKY = "#56B4E9"
C_YELLOW = "#F0E442"
C_DARK = "#222222"
C_GRAY = "#555555"
C_LIGHT_GRAY = "#E8ECEF"
C_BG_BLUE = "#EBF4FA"
C_BG_GREEN = "#E8F6F1"
C_BG_ORANGE = "#FDF3E1"
C_BG_RED = "#FBECE6"
C_BG_PURPLE = "#F9EDF4"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "axes.titlesize": 11,
    "axes.titleweight": "bold",
    "axes.labelsize": 10,
    "axes.labelweight": "bold",
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 8.5,
    "figure.titlesize": 12,
    "figure.titleweight": "bold",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.12,
})


def load_stats() -> dict:
    with open(STATS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def draw_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    facecolor: str = "#FFFFFF",
    edgecolor: str = C_DARK,
    lw: float = 1.4,
    title_color: str = C_DARK,
    sub_color: str = C_GRAY,
    title_size: float = 9.0,
    sub_size: float = 7.6,
    linestyle: str = "-",
    zorder: int = 3,
):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.12",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        linestyle=linestyle,
        zorder=zorder,
    )
    ax.add_patch(box)
    cx = x + w / 2.0
    if subtitle:
        ax.text(
            cx, y + h * 0.64, title,
            ha="center", va="center", fontsize=title_size,
            fontweight="bold", color=title_color, zorder=zorder + 1,
        )
        ax.text(
            cx, y + h * 0.30, subtitle,
            ha="center", va="center", fontsize=sub_size,
            color=sub_color, zorder=zorder + 1,
        )
    else:
        ax.text(
            cx, y + h / 2.0, title,
            ha="center", va="center", fontsize=title_size,
            fontweight="bold", color=title_color, zorder=zorder + 1,
        )
    return box


def draw_arrow(
    ax,
    p1: tuple[float, float],
    p2: tuple[float, float],
    label: str = "",
    color: str = C_DARK,
    lw: float = 1.5,
    linestyle: str = "-",
    rad: float = 0.0,
    label_offset: tuple[float, float] = (0.0, 0.0),
    label_size: float = 7.6,
    zorder: int = 4,
):
    arr = FancyArrowPatch(
        p1, p2,
        arrowstyle="-|>,head_length=5.5,head_width=3.2",
        color=color,
        linewidth=lw,
        linestyle=linestyle,
        connectionstyle=f"arc3,rad={rad}",
        zorder=zorder,
    )
    ax.add_patch(arr)
    if label:
        mx = (p1[0] + p2[0]) / 2.0 + label_offset[0]
        my = (p1[1] + p2[1]) / 2.0 + label_offset[1]
        ax.text(
            mx, my, label,
            ha="center", va="center", fontsize=label_size,
            color=color, fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none", alpha=0.88),
            zorder=zorder + 1,
        )


# ---------------------------------------------------------------------------
# Figure 01: System Architecture
# ---------------------------------------------------------------------------
def fig01_system_architecture():
    fig, ax = plt.subplots(figsize=(11, 6.4))
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.4)
    ax.axis("off")

    ax.text(
        5.5, 6.12,
        "System Architecture: Normal Request Path vs. Asynchronous Revocation Path",
        ha="center", va="center", fontsize=12, fontweight="bold", color=C_DARK,
    )

    # Plane backgrounds
    ctrl_bg = FancyBboxPatch(
        (0.25, 3.35), 10.5, 2.45,
        boxstyle="round,pad=0.04,rounding_size=0.15",
        facecolor="#F7F9FB", edgecolor="#B8C4D0", linewidth=1.1, linestyle="--", zorder=1,
    )
    ax.add_patch(ctrl_bg)
    ax.text(0.45, 5.62, "CONTROL & IDENTITY PLANE", fontsize=8.2, fontweight="bold", color=C_GRAY, zorder=2)

    data_bg = FancyBboxPatch(
        (0.25, 0.25), 10.5, 2.85,
        boxstyle="round,pad=0.04,rounding_size=0.15",
        facecolor="#F9FBF9", edgecolor="#B8CFC4", linewidth=1.1, linestyle="--", zorder=1,
    )
    ax.add_patch(data_bg)
    ax.text(0.45, 2.92, "DATA & ENFORCEMENT PLANE", fontsize=8.2, fontweight="bold", color=C_GRAY, zorder=2)

    # Control Plane Nodes
    draw_box(ax, 0.55, 4.15, 2.2, 1.1, "Keycloak 26.2", "OIDC & RFC 8693\nToken Exchange (RS256)", C_BG_BLUE, C_BLUE)
    draw_box(ax, 4.05, 4.15, 2.6, 1.1, "Revocation Broker", "Subtree Expansion & ES256\nSET Signer + SSE Stream", C_BG_RED, C_RED)
    draw_box(ax, 7.85, 4.15, 2.5, 1.1, "PostgreSQL 16", "Revocation Ledger &\nMonotonic Seq Outbox", C_BG_ORANGE, C_ORANGE)

    # Data Plane Nodes
    draw_box(ax, 0.55, 1.25, 2.2, 1.1, "Agent Client", "Delegated JWT + ES256\nDPoP Proof (ath, jti)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 3.65, 1.25, 3.3, 1.25, "MCP Gateway (SSE Local)", "JWT + DPoP + Subtree Check\nFail-Closed (503) on Stale/Redis", C_BG_BLUE, C_BLUE)
    draw_box(ax, 8.05, 1.25, 2.3, 1.1, "Mock MCP Resource", "Protected Tool Endpoint\n(Audit Log)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 4.15, 0.35, 2.3, 0.62, "Redis 7 (DPoPReplayCache)", "SET dpop:jti:<h> 1 EX ttl NX", C_BG_PURPLE, C_PURPLE, title_size=8.2, sub_size=7.0)

    # Arrows - Normal Request Path (Blue / Solid)
    draw_arrow(ax, (1.65, 4.15), (1.65, 2.35), "1. RS256 Token", color=C_BLUE, label_offset=(-0.72, 0.0))
    draw_arrow(ax, (2.75, 1.80), (3.65, 1.80), "2. Tool Call\n(+DPoP)", color=C_BLUE, label_offset=(0.0, 0.42))
    draw_arrow(ax, (6.95, 1.80), (8.05, 1.80), "3. Forward\n(if Active)", color=C_GREEN, label_offset=(0.0, 0.40))
    draw_arrow(ax, (5.30, 1.25), (5.30, 0.97), "", color=C_PURPLE, lw=1.3)
    draw_arrow(ax, (5.30, 0.97), (5.30, 1.25), "", color=C_PURPLE, lw=1.3)

    # Arrows - Revocation Path (Red / Dashed)
    draw_arrow(ax, (2.75, 4.70), (4.05, 4.70), "POST /revoke\n(Admin/Agent)", color=C_RED, linestyle="--", label_offset=(0.0, 0.42))
    draw_arrow(ax, (6.65, 4.70), (7.85, 4.70), "Commit seq\n+ Ledger", color=C_ORANGE, linestyle="--", label_offset=(0.0, 0.38))
    draw_arrow(ax, (5.35, 4.15), (5.35, 2.50), "SSE Push: Signed ES256 SET\n(id: seq, sub_tree, jti)", color=C_RED, linestyle="--", label_offset=(1.35, 0.05))

    # Legend at bottom right
    leg_items = [
        mpatches.Patch(color=C_BLUE, label="Normal Request Path (Synchronous)"),
        mpatches.Patch(color=C_RED, label="Revocation Control Path (Async SSE)"),
        mpatches.Patch(color=C_PURPLE, label="Distributed DPoP Replay Store"),
    ]
    ax.legend(handles=leg_items, loc="lower right", frameon=True, facecolor="white", edgecolor="#CCCCCC", fontsize=8.0)

    fig.savefig(FIGURES_DIR / "fig01_system_architecture.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 02: Delegation Tree & Selective Subtree Revocation
# ---------------------------------------------------------------------------
def fig02_delegation_tree():
    fig, ax = plt.subplots(figsize=(9.5, 5.4))
    ax.set_xlim(0, 9.5)
    ax.set_ylim(0, 5.4)
    ax.axis("off")

    ax.text(
        4.75, 5.10,
        "Delegation Tree & Selective Subtree Revocation",
        ha="center", va="center", fontsize=12, fontweight="bold", color=C_DARK,
    )

    # Nodes
    draw_box(ax, 3.55, 3.95, 2.4, 0.82, "Human Principal", "sub: alice  |  ACTIVE (200)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 3.55, 2.65, 2.4, 0.82, "Agent A (Root Agent)", "act: agent-a  |  ACTIVE (200)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 1.15, 1.35, 2.5, 0.82, "Agent B (Revoke Target)", "act: agent-b  |  REVOKED (401)", C_BG_RED, C_RED, title_color=C_RED)
    draw_box(ax, 5.85, 1.35, 2.5, 0.82, "Agent D (Sibling)", "act: agent-d  |  ACTIVE (200)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 1.15, 0.15, 2.5, 0.82, "Agent C (Descendant)", "act: agent-c  |  REVOKED (401)", C_BG_RED, C_RED, title_color=C_RED)

    # Revoked subtree highlight box
    subtree_box = FancyBboxPatch(
        (0.92, 0.05), 2.96, 2.20,
        boxstyle="round,pad=0.04,rounding_size=0.14",
        facecolor="none", edgecolor=C_RED, linewidth=1.6, linestyle="--", zorder=2,
    )
    ax.add_patch(subtree_box)
    ax.text(0.82, 1.15, "Revoked Subtree {B, C}", ha="center", va="center", rotation=90, fontsize=8.5, fontweight="bold", color=C_RED)

    # Edges
    draw_arrow(ax, (4.75, 3.95), (4.75, 3.47), "issues root token", color=C_DARK, label_offset=(0.85, 0.0))
    draw_arrow(ax, (4.20, 2.65), (2.40, 2.17), "RFC 8693\ntoken-exchange", color=C_DARK, label_offset=(-0.75, 0.12))
    draw_arrow(ax, (5.30, 2.65), (7.10, 2.17), "RFC 8693\ntoken-exchange", color=C_DARK, label_offset=(0.75, 0.05))
    draw_arrow(ax, (2.40, 1.35), (2.40, 0.97), "delegates", color=C_RED, label_offset=(0.55, 0.0))

    # Annotation box on right
    note_text = (
        "Selective Subtree Semantics:\n"
        "• POST /revoke (target = Agent B)\n"
        "• Invalidates Agent B & descendant Agent C\n"
        "  via delegation_chain claim matching\n"
        "• Preserves sibling Agent D & parent Agent A\n"
        "  (0 sibling disruptions in B2, B3, B4)"
    )
    ax.text(
        6.10, 0.55, note_text,
        ha="left", va="center", fontsize=8.2, color=C_DARK,
        bbox=dict(boxstyle="round,pad=0.4", facecolor="#F8F9FA", edgecolor="#CBD5E1", linewidth=1.0),
    )

    fig.savefig(FIGURES_DIR / "fig02_delegation_tree.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 03: Revocation Sequence Diagram
# ---------------------------------------------------------------------------
def fig03_revocation_sequence():
    fig, ax = plt.subplots(figsize=(10.5, 6.0))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 6.0)
    ax.axis("off")

    ax.text(
        5.25, 5.72,
        "Revocation Sequence: Synchronous Broker ACK vs. Asynchronous Gateway Convergence",
        ha="center", va="center", fontsize=11.5, fontweight="bold", color=C_DARK,
    )

    actors = [
        (1.1, "Admin / Caller", C_BG_ORANGE, C_ORANGE),
        (3.2, "Revocation Broker", C_BG_RED, C_RED),
        (5.3, "PostgreSQL 16", C_BG_ORANGE, C_ORANGE),
        (7.4, "MCP Gateway", C_BG_BLUE, C_BLUE),
        (9.4, "Agent C (Revoked)", C_BG_GREEN, C_GREEN),
    ]

    for x, name, bg, ec in actors:
        draw_box(ax, x - 0.85, 4.95, 1.7, 0.52, name, facecolor=bg, edgecolor=ec, title_size=8.6)
        ax.plot([x, x], [0.35, 4.95], color="#94A3B8", linestyle=":", linewidth=1.3, zorder=1)

    # Sequence messages (top to bottom)
    y_steps = [4.50, 3.95, 3.40, 2.85, 2.30, 1.75, 1.15, 0.65]

    # 1. POST /revoke
    draw_arrow(ax, (1.1, y_steps[0]), (3.2, y_steps[0]), "1. POST /revoke (Agent B)", color=C_RED, label_offset=(0.0, 0.18))
    # 2. Postgres commit
    draw_arrow(ax, (3.2, y_steps[1]), (5.3, y_steps[1]), "2. COMMIT revocation + seq", color=C_ORANGE, label_offset=(0.0, 0.18))
    draw_arrow(ax, (5.3, y_steps[2]), (3.2, y_steps[2]), "3. Committed (seq)", color=C_ORANGE, linestyle="--", label_offset=(0.0, 0.18))
    # 4. Sign & Enqueue SSE + HTTP 200 ACK
    ax.text(
        3.2, y_steps[3] + 0.05, "4a. Sign ES256 SET & enqueue SSE",
        ha="center", va="center", fontsize=7.8, fontweight="bold", color=C_RED,
        bbox=dict(boxstyle="round,pad=0.2", facecolor=C_BG_RED, edgecolor=C_RED, linewidth=0.9), zorder=5,
    )
    draw_arrow(ax, (3.2, y_steps[4]), (1.1, y_steps[4]), "4b. HTTP 200 ACK (seq)", color=C_DARK, label_offset=(0.0, 0.18))

    # Annotation box for HTTP 200 ACK
    ax.text(
        0.22, 1.78,
        "HTTP 200 ACK =\nPostgres commit\n+ SSE enqueue\n(does NOT block on\ngateway convergence)",
        ha="left", va="center", fontsize=7.6, color=C_DARK,
        bbox=dict(boxstyle="round,pad=0.3", facecolor="#FFFBEB", edgecolor=C_ORANGE, linewidth=1.0),
    )

    # 5. Async SSE Push
    draw_arrow(ax, (3.2, y_steps[5]), (7.4, y_steps[5]), "5. Async SSE push (id: seq, ES256 SET)", color=C_RED, linestyle="--", label_offset=(0.0, 0.18))
    # 6. Gateway updates local state
    ax.text(
        7.4, y_steps[6], "6. Verify SET, update head_seq & local tree",
        ha="center", va="center", fontsize=7.8, fontweight="bold", color=C_BLUE,
        bbox=dict(boxstyle="round,pad=0.2", facecolor=C_BG_BLUE, edgecolor=C_BLUE, linewidth=0.9), zorder=5,
    )
    # 7. Tool call denied
    draw_arrow(ax, (9.4, y_steps[7]), (7.4, y_steps[7]), "7. Tool Call -> 401 token_revoked", color=C_RED, label_offset=(0.0, 0.18))

    # Convergence window bracket on right
    ax.plot([9.95, 10.12, 10.12, 9.95], [y_steps[4], y_steps[4], y_steps[6], y_steps[6]], color=C_BLUE, lw=1.6)
    ax.text(
        10.20, (y_steps[4] + y_steps[6]) / 2.0,
        "Async\nConvergence\nWindow\n(~9–38 ms)",
        ha="left", va="center", fontsize=7.6, fontweight="bold", color=C_BLUE,
    )

    fig.savefig(FIGURES_DIR / "fig03_revocation_sequence.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 04: SSE Synchronization & Fail-Closed State Machine
# ---------------------------------------------------------------------------
def fig04_sse_failclosed_state_machine():
    fig, ax = plt.subplots(figsize=(10.2, 5.6))
    ax.set_xlim(0, 10.2)
    ax.set_ylim(0, 5.6)
    ax.axis("off")

    ax.text(
        5.1, 5.30,
        "Gateway Event Synchronization & Fail-Closed State Machine",
        ha="center", va="center", fontsize=12, fontweight="bold", color=C_DARK,
    )

    # States
    draw_box(
        ax, 0.55, 2.55, 2.8, 1.35,
        "SYNCED",
        "head_seq == broker_seq\nage <= MAX_STALENESS_MS (5000 ms)\nServes 200 OK / 401 Revoked",
        C_BG_GREEN, C_GREEN, lw=1.8,
    )
    draw_box(
        ax, 6.65, 3.35, 3.0, 1.35,
        "GAP_RESYNC",
        "Detected seq > head_seq + 1\nor SSE reconnect (Last-Event-ID)\nReplays missed SET frames",
        C_BG_ORANGE, C_ORANGE, lw=1.8,
    )
    draw_box(
        ax, 6.65, 0.65, 3.0, 1.35,
        "STALE_FAIL_CLOSED_503",
        "age > MAX_STALENESS_MS\nor resync/broker unreachable\nReturns 503 (0 upstream calls)",
        C_BG_RED, C_RED, lw=1.8, title_color=C_RED,
    )
    draw_box(
        ax, 0.55, 0.45, 2.8, 1.25,
        "REDIS_OUTAGE_503",
        "REQUIRE_DPOP=true & Redis error\nReturns 503 DPOP_REPLAY_STORE_\nUNAVAILABLE (0 upstream calls)",
        C_BG_PURPLE, C_PURPLE, lw=1.8, title_color=C_PURPLE,
    )

    # Transitions
    draw_arrow(ax, (3.35, 3.55), (6.65, 4.15), "seq gap or SSE drop", color=C_ORANGE, rad=-0.12, label_offset=(0.0, 0.25))
    draw_arrow(ax, (6.65, 3.70), (3.35, 3.15), "resync complete (head_seq caught up)", color=C_GREEN, rad=-0.12, label_offset=(0.0, -0.25))

    draw_arrow(ax, (8.15, 3.35), (8.15, 2.00), "resync timeout /\nbroker down > 5s", color=C_RED, label_offset=(0.95, 0.0))
    draw_arrow(ax, (3.35, 2.75), (6.65, 1.45), "heartbeat missed > 5000 ms", color=C_RED, rad=0.10, label_offset=(0.25, 0.25))
    draw_arrow(ax, (6.65, 1.05), (3.35, 2.55), "broker recovered +\nheartbeat/resync OK", color=C_GREEN, rad=0.18, label_offset=(-0.35, -0.42))

    draw_arrow(ax, (1.45, 2.55), (1.45, 1.70), "Redis timeout/\nconnection error", color=C_PURPLE, label_offset=(-0.72, 0.0))
    draw_arrow(ax, (2.45, 1.70), (2.45, 2.55), "redis.ping() OK", color=C_GREEN, label_offset=(0.68, 0.0))

    fig.savefig(FIGURES_DIR / "fig04_sse_failclosed_state_machine.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 05: E4 Throughput vs K
# ---------------------------------------------------------------------------
def fig05_e4_throughput_vs_k(stats: dict):
    cells = {(c["mode"], c["k"]): c for c in stats["b4"]["cells"]}
    ks = [1, 50, 500]
    x = np.arange(len(ks))

    modes = [
        ("sse_local", "SSE Local (push)", C_BLUE, "o", "-"),
        ("rfc7662_cached_5000ms", "RFC 7662 Cached (5000 ms TTL)", C_RED, "s", "--"),
        ("rfc7662_cached_1000ms", "RFC 7662 Cached (1000 ms TTL)", C_ORANGE, "^", "-."),
        ("rfc7662_introspect", "RFC 7662 Introspect (uncached)", C_GREEN, "D", ":"),
    ]

    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    offsets = [-0.09, -0.03, 0.03, 0.09]

    for (mode, label, color, marker, ls), dx in zip(modes, offsets):
        means = [cells[(mode, k)]["rep_rps"]["mean"] for k in ks]
        halves = [cells[(mode, k)]["rep_rps"]["ci95_half"] for k in ks]
        ax.errorbar(
            x + dx, means, yerr=halves,
            label=label, color=color, marker=marker, linestyle=ls,
            linewidth=2.0, markersize=7, capsize=4, elinewidth=1.4,
        )

    # Annotate key points cleanly
    sse_500 = cells[("sse_local", 500)]["rep_rps"]["mean"]
    c1000_500 = cells[("rfc7662_cached_1000ms", 500)]["rep_rps"]["mean"]
    c5000_500 = cells[("rfc7662_cached_5000ms", 500)]["rep_rps"]["mean"]

    ax.annotate(
        f"SSE Local: {sse_500:.1f} RPS\n(only -12.7% vs K=1)",
        xy=(2 - 0.09, sse_500), xytext=(1.15, 250),
        arrowprops=dict(arrowstyle="->", color=C_BLUE, lw=1.1),
        fontsize=8.3, fontweight="bold", color=C_BLUE,
    )
    ax.annotate(
        f"5000 ms TTL @ K=500:\nSD=40.6 RPS, df=2 CI [31.0, 233.0]",
        xy=(2 - 0.03, c5000_500), xytext=(1.18, 22),
        arrowprops=dict(arrowstyle="->", color=C_RED, lw=1.1),
        fontsize=8.0, color=C_RED,
    )
    ax.annotate(
        f"1000 ms TTL collapses\nto uncached ({c1000_500:.1f} RPS)",
        xy=(2 + 0.03, c1000_500), xytext=(1.10, 62),
        arrowprops=dict(arrowstyle="->", color=C_ORANGE, lw=1.1),
        fontsize=8.0, color=C_ORANGE,
    )

    ax.set_xticks(x)
    ax.set_xticklabels([f"K = {k}" for k in ks])
    ax.set_xlabel("Active Token Cardinality (K)")
    ax.set_ylabel("Throughput (RPS)")
    ax.set_ylim(0, 290)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_title("E4 Throughput vs. Token Cardinality (Mean & 95% Student-t CI, n = 3 reps, df = 2)")
    ax.legend(loc="lower left", frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.savefig(FIGURES_DIR / "fig05_e4_throughput_vs_k.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 06: E4 Cache Hit Ratio vs K
# ---------------------------------------------------------------------------
def fig06_e4_cache_hit_ratio_vs_k(stats: dict):
    cells = {(c["mode"], c["k"]): c for c in stats["b4"]["cells"]}
    ks = [1, 50, 500]
    x = np.arange(len(ks))
    w = 0.26

    hit_5000 = [cells[("rfc7662_cached_5000ms", k)]["cache_hit_ratio"] * 100.0 for k in ks]
    hit_1000 = [cells[("rfc7662_cached_1000ms", k)]["cache_hit_ratio"] * 100.0 for k in ks]
    hit_uncached = [cells[("rfc7662_introspect", k)]["cache_hit_ratio"] * 100.0 for k in ks]

    fig, ax = plt.subplots(figsize=(7.8, 4.6))
    b1 = ax.bar(x - w, hit_5000, width=w, label="RFC 7662 Cached (5000 ms TTL)", color=C_RED, edgecolor=C_DARK, linewidth=0.6)
    b2 = ax.bar(x, hit_1000, width=w, label="RFC 7662 Cached (1000 ms TTL)", color=C_ORANGE, edgecolor=C_DARK, linewidth=0.6)
    b3 = ax.bar(x + w, hit_uncached, width=w, label="RFC 7662 Introspect (uncached)", color=C_GREEN, edgecolor=C_DARK, linewidth=0.6)

    for bars in (b1, b2, b3):
        for bar in bars:
            val = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2.0, val + 1.8,
                f"{val:.1f}%" if val > 0 else "0.0%",
                ha="center", va="bottom", fontsize=8.2, fontweight="bold", color=C_DARK,
            )

    ax.annotate(
        "Hit-ratio collapse:\nRevisit interval τ = K / RPS\n(at K=500, τ ≈ 4.9 s > 1.0 s TTL)",
        xy=(2, hit_1000[2]), xytext=(1.15, 48),
        arrowprops=dict(arrowstyle="->", color=C_DARK, lw=1.1),
        fontsize=8.2, bbox=dict(boxstyle="round,pad=0.3", facecolor="#FFFBEB", edgecolor=C_ORANGE),
    )

    ax.set_xticks(x)
    ax.set_xticklabels([f"K = {k}" for k in ks])
    ax.set_xlabel("Active Token Cardinality (K)")
    ax.set_ylabel("Cache Hit Ratio (%)")
    ax.set_ylim(0, 114)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_title("E4 Introspection Cache Hit Ratio vs. Token Cardinality (N = 1,500 req/cell)")
    ax.legend(loc="upper right", frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.savefig(FIGURES_DIR / "fig06_e4_cache_hit_ratio_vs_k.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 07: E4 Stale Acceptance Comparison
# ---------------------------------------------------------------------------
def fig07_e4_stale_accepts(stats: dict):
    cells = {(c["mode"], c["k"]): c for c in stats["b4"]["cells"]}
    ks = [1, 50, 500]
    x = np.arange(len(ks))
    w = 0.19

    modes = [
        ("sse_local", "SSE Local (0/3 trials)", C_BLUE, -1.5 * w),
        ("rfc7662_introspect", "RFC 7662 Introspect (0/3 trials)", C_GREEN, -0.5 * w),
        ("rfc7662_cached_1000ms", "RFC 7662 Cached 1000 ms (3/3 trials)", C_ORANGE, 0.5 * w),
        ("rfc7662_cached_5000ms", "RFC 7662 Cached 5000 ms (3/3 trials)", C_RED, 1.5 * w),
    ]

    fig, ax = plt.subplots(figsize=(8.4, 4.7))
    for mode, label, color, dx in modes:
        vals = [cells[(mode, k)]["stale_accepts_total"] for k in ks]
        bars = ax.bar(x + dx, vals, width=w, label=label, color=color, edgecolor=C_DARK, linewidth=0.6)
        for bar, val in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0, val + 3.5,
                f"{int(val)}",
                ha="center", va="bottom", fontsize=8.3, fontweight="bold", color=C_DARK,
            )

    ax.set_xticks(x)
    ax.set_xticklabels([f"K = {k}" for k in ks])
    ax.set_xlabel("Active Token Cardinality (K)")
    ax.set_ylabel("Total Stale Accepts (3 Trials / Cell)")
    ax.set_ylim(0, 250)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.set_title("E4 Stale Token Acceptances After Revocation (n = 3 Trials/Cell, 36 Trials Total)")
    ax.legend(loc="upper center", ncol=2, frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.savefig(FIGURES_DIR / "fig07_e4_stale_accepts.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 08: Revocation Visibility Delay Comparison
# ---------------------------------------------------------------------------
def fig08_revocation_visibility(stats: dict):
    cells = {(c["mode"], c["k"]): c for c in stats["b4"]["cells"]}
    ks = [1, 50, 500]
    x = np.arange(len(ks))
    offsets = [-0.15, -0.05, 0.05, 0.15]

    modes = [
        ("sse_local", "SSE Local", C_BLUE, "o"),
        ("rfc7662_introspect", "RFC 7662 Introspect", C_GREEN, "D"),
        ("rfc7662_cached_1000ms", "RFC 7662 Cached (1000 ms)", C_ORANGE, "^"),
        ("rfc7662_cached_5000ms", "RFC 7662 Cached (5000 ms)", C_RED, "s"),
    ]

    fig, ax = plt.subplots(figsize=(8.4, 4.9))
    for (mode, label, color, marker), dx in zip(modes, offsets):
        means = [cells[(mode, k)]["vis_delay_ms"]["mean"] for k in ks]
        mins = [cells[(mode, k)]["vis_delay_ms"]["min"] for k in ks]
        maxs = [cells[(mode, k)]["vis_delay_ms"]["max"] for k in ks]
        yerr_low = [m - mn for m, mn in zip(means, mins)]
        yerr_high = [mx - m for m, mx in zip(means, maxs)]
        ax.errorbar(
            x + dx, means, yerr=[yerr_low, yerr_high],
            label=label, color=color, marker=marker, linestyle="-",
            linewidth=1.8, markersize=7, capsize=4, elinewidth=1.3,
        )
        for xi, m in zip(x + dx, means):
            va = "bottom" if mode != "sse_local" else "top"
            mult = 1.18 if va == "bottom" else 0.78
            ax.text(xi, m * mult, f"{m:.0f}" if m >= 100 else f"{m:.1f}", ha="center", va=va, fontsize=7.6, fontweight="bold", color=color)

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels([f"K = {k}" for k in ks])
    ax.set_xlabel("Active Token Cardinality (K)")
    ax.set_ylabel("Revocation Visibility Delay (ms, log scale)")
    ax.set_ylim(8, 12000)
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.3)
    ax.set_title("E4 Revocation Visibility Delay by Mode & Cardinality (Mean & Min–Max Range, n = 3 Trials/Cell)")
    ax.legend(loc="center right", bbox_to_anchor=(1.0, 0.48), frameon=True, facecolor="white", edgecolor="#DDDDDD")

    fig.savefig(FIGURES_DIR / "fig08_revocation_visibility.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 09: B1 Cryptographic Overhead Comparison
# ---------------------------------------------------------------------------
def fig09_b1_crypto_overhead(stats: dict):
    b1 = stats["b1"]["modes"]
    mode_order = ["baseline", "signed_set_only", "dpop_only", "dpop_and_signed_set"]
    labels = ["Baseline\n(No DPoP,\nNo SET)", "Signed SET\nOnly", "DPoP Only*", "DPoP +\nSigned SET*"]
    x = np.arange(len(mode_order))

    p50 = [b1[m]["pooled_gw_ms"]["p50"] for m in mode_order]
    p95 = [b1[m]["pooled_gw_ms"]["p95"] for m in mode_order]
    p99 = [b1[m]["pooled_gw_ms"]["p99"] for m in mode_order]

    rps_mean = [b1[m]["rep_rps"]["mean"] for m in mode_order]
    rps_ci = [b1[m]["rep_rps"]["ci95_half"] for m in mode_order]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.8))
    fig.subplots_adjust(wspace=0.26)

    # Panel A: Gateway-local overhead p50/p95/p99
    w = 0.25
    b_50 = ax1.bar(x - w, p50, width=w, label="p50 (Median)", color=C_BLUE, edgecolor=C_DARK, linewidth=0.6)
    b_95 = ax1.bar(x, p95, width=w, label="p95", color=C_ORANGE, edgecolor=C_DARK, linewidth=0.6)
    b_99 = ax1.bar(x + w, p99, width=w, label="p99", color=C_RED, edgecolor=C_DARK, linewidth=0.6)
    for bars in (b_50, b_95, b_99):
        for bar in bars:
            v = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2.0, v + 0.03, f"{v:.2f}", ha="center", va="bottom", fontsize=7.6, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylabel("Gateway-Local Overhead (ms)")
    ax1.set_ylim(0, 1.95)
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    ax1.set_title("A. Gateway Overhead (N = 1,000 req/mode)", fontsize=10.2)
    ax1.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#DDDDDD")

    # Panel B: Throughput with 95% Student-t CIs
    colors_b = [C_GREEN, C_SKY, C_ORANGE, C_RED]
    bars_rps = ax2.bar(x, rps_mean, yerr=rps_ci, width=0.52, color=colors_b, edgecolor=C_DARK, linewidth=0.7, capsize=5, error_kw={"elinewidth": 1.5})
    for bar, m, ci in zip(bars_rps, rps_mean, rps_ci):
        ax2.text(bar.get_x() + bar.get_width() / 2.0, m + ci + 5.0, f"{m:.1f}\n±{ci:.1f}", ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.set_ylabel("Throughput (RPS)")
    ax2.set_ylim(0, 295)
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    ax2.set_title("B. Rep Throughput (Mean ± 95% t-CI, n = 5, df = 4)", fontsize=10.2)

    fig.suptitle("B1 Live-Stack Cryptographic Overhead Comparison", y=1.02)
    fig.text(
        0.5, -0.02,
        "*Note: DPoP modes use in-network synthetic JWKS cnf.jkt issuer (live Keycloak 26.2 omitted cnf.jkt); all gateway/broker crypto ran live in Docker.",
        ha="center", va="top", fontsize=8.2, style="italic", color=C_GRAY,
    )

    fig.savefig(FIGURES_DIR / "fig09_b1_crypto_overhead.png")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 10: B3 Multi-Gateway Deployment Diagram
# ---------------------------------------------------------------------------
def fig10_b3_multi_gateway_deployment():
    fig, ax = plt.subplots(figsize=(10.8, 6.2))
    ax.set_xlim(0, 10.8)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    ax.text(
        5.4, 5.92,
        "B3 Multi-Gateway Deployment Topology (Single-Host Docker Bridge)",
        ha="center", va="center", fontsize=12, fontweight="bold", color=C_DARK,
    )

    # Outer Docker Host Bridge boundary
    host_box = FancyBboxPatch(
        (2.45, 0.25), 8.1, 5.35,
        boxstyle="round,pad=0.04,rounding_size=0.16",
        facecolor="#F8FAFC", edgecolor="#64748B", linewidth=1.4, linestyle="--", zorder=1,
    )
    ax.add_patch(host_box)
    ax.text(
        2.65, 5.42,
        "Single-Host Docker Bridge (arch03_b3_edge + arch03_isolated_net)",
        fontsize=8.6, fontweight="bold", color=C_GRAY, zorder=2,
    )

    # Client outside
    draw_box(ax, 0.25, 2.55, 1.8, 1.1, "Test Client /\nLoad Runner", "ES256 DPoP Proofs\n+ cnf.jkt JWTs", C_BG_GREEN, C_GREEN)

    # Nginx LB
    draw_box(ax, 2.75, 2.55, 1.9, 1.1, "nginx-lb (:8088)", "Round-Robin L7 LB\n(no 503 failover)", C_BG_ORANGE, C_ORANGE)

    # Two gateway replicas
    draw_box(ax, 5.45, 3.65, 2.35, 1.15, "mcp-gateway (:8002)", "broker_sse | DPoP=true\nSIGNED_SET=true | 5s stale", C_BG_BLUE, C_BLUE)
    draw_box(ax, 5.45, 1.45, 2.35, 1.15, "mcp-gateway-2 (:8004)", "broker_sse | DPoP=true\nSIGNED_SET=true | 5s stale", C_BG_BLUE, C_BLUE)

    # Shared infrastructure on right & bottom
    draw_box(ax, 5.45, 0.38, 2.35, 0.72, "redis:7.0-alpine (:6379)", "DPoPReplayCache (SET EX NX)", C_BG_PURPLE, C_PURPLE, title_size=8.4, sub_size=7.2)
    draw_box(ax, 8.35, 3.85, 2.0, 0.95, "revocation-broker", "ES256 SET + SSE\n+ Postgres 16", C_BG_RED, C_RED)
    draw_box(ax, 8.35, 2.40, 2.0, 0.95, "mock-mcp-server", "Upstream Resource\n(Audit Counter)", C_BG_GREEN, C_GREEN)
    draw_box(ax, 8.35, 0.85, 2.0, 1.05, "Keycloak 26.2 /\nJWKS (:18080)", "Synthetic cnf.jkt\nJWKS for B3 DPoP", C_BG_ORANGE, C_ORANGE)

    # Connections
    draw_arrow(ax, (2.05, 3.10), (2.75, 3.10), "HTTP", color=C_DARK, label_offset=(0.0, 0.22))
    draw_arrow(ax, (4.65, 3.30), (5.45, 4.15), "50%", color=C_BLUE, label_offset=(-0.15, 0.22))
    draw_arrow(ax, (4.65, 2.90), (5.45, 2.05), "50%", color=C_BLUE, label_offset=(-0.15, -0.22))

    # Redis connections
    draw_arrow(ax, (6.62, 1.45), (6.62, 1.10), "SET EX NX", color=C_PURPLE, lw=1.4, label_offset=(0.55, 0.0))
    draw_arrow(ax, (5.45, 4.05), (5.45, 0.90), "SET EX NX", color=C_PURPLE, lw=1.2, linestyle=":", rad=0.22, label_offset=(-0.72, -0.85))

    # Broker SSE to both gateways
    draw_arrow(ax, (8.35, 4.35), (7.80, 4.35), "SSE", color=C_RED, linestyle="--", label_offset=(0.0, 0.20))
    draw_arrow(ax, (8.35, 4.05), (7.80, 2.35), "SSE", color=C_RED, linestyle="--", label_offset=(-0.22, 0.25))

    # Gateways to Mock MCP Server
    draw_arrow(ax, (7.80, 3.90), (8.35, 3.05), "", color=C_GREEN, lw=1.4)
    draw_arrow(ax, (7.80, 2.00), (8.35, 2.70), "", color=C_GREEN, lw=1.4)

    fig.savefig(FIGURES_DIR / "fig10_b3_multi_gateway_deployment.png")
    plt.close(fig)


def main():
    stats = load_stats()
    fig01_system_architecture()
    fig02_delegation_tree()
    fig03_revocation_sequence()
    fig04_sse_failclosed_state_machine()
    fig05_e4_throughput_vs_k(stats)
    fig06_e4_cache_hit_ratio_vs_k(stats)
    fig07_e4_stale_accepts(stats)
    fig08_revocation_visibility(stats)
    fig09_b1_crypto_overhead(stats)
    fig10_b3_multi_gateway_deployment()
    print(f"Generated 10 figures in {FIGURES_DIR}")


if __name__ == "__main__":
    main()
