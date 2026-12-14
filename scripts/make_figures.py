#!/usr/bin/env python3
"""Generate the OV-A2A latency, payload-size, and cost-breakdown figures."""

import argparse
import json
import os
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif", "Liberation Serif"],
    "mathtext.fontset": "stix",
    "font.size": 9.5,
    "axes.titlesize": 10.5,
    "axes.labelsize": 9.5,
    "xtick.labelsize": 8.5,
    "ytick.labelsize": 8.5,
    "legend.fontsize": 8.0,
    "axes.linewidth": 0.8,
    "grid.linewidth": 0.5,
    "grid.alpha": 0.35,
    "savefig.dpi": 300,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

# Colorblind-safe Okabe-Ito inspired palette
C_BASE_ED   = "#555555"
C_BASE_P256 = "#8C8C8C"
C_V1_INT    = "#E69F00"
C_V2_INT    = "#0072B2"
C_V2_P256   = "#009E73"
C_V2_GM     = "#D55E00"
C_LOOP      = "#CC79A7"
C_DONNO     = "#B22222"


def save_figure(figure, output_dir, name):
    """Write vector and raster copies of a figure."""
    for extension in ("pdf", "png"):
        figure.savefig(output_dir / f"{name}.{extension}", bbox_inches="tight")
    plt.close(figure)


def plot_latency_scaling(v1, v2, output_dir):
    """Plot median latency and overhead relative to the local C3 benchmark."""
    hops = [x["hops"] for x in v2["multihop_bench"]]
    b_ed   = [x["base_c3_ed_ms"]["median"] for x in v2["multihop_bench"]]
    b_p256 = [x["base_c3_p256_ms"]["median"] for x in v2["multihop_bench"]]
    v1_int = [x["ov_int_ms"]["median"] for x in v1["multihop_bench"]]
    v2_int = [x["ov2_int_ms"]["median"] for x in v2["multihop_bench"]]
    v2_int_p95 = [x["ov2_int_ms"]["p95"] for x in v2["multihop_bench"]]
    v2_p256 = [x["ov2_p256_ms"]["median"] for x in v2["multihop_bench"]]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 3.85), dpi=300)

    ax1.plot(hops, v1_int, "--^", color=C_V1_INT, lw=1.6, ms=5.5, label="OV-A2A-Sig (v1, Ed25519+X25519)")
    ax1.plot(hops, v2_int, "-o",  color=C_V2_INT, lw=2.0, ms=6.0, label="OV-A2A (v2, Ed25519+X25519)")
    ax1.fill_between(hops, v2_int, v2_int_p95, color=C_V2_INT, alpha=0.14, label="OV-A2A (v2) Median-to-P95")
    ax1.plot(hops, v2_p256, "-s", color=C_V2_P256, lw=1.8, ms=5.5, label="OV-A2A (v2, ECDSA+P-256)")
    ax1.plot(hops, b_ed, ":d",    color=C_BASE_ED, lw=1.6, ms=5.5, label="Base-C3 (C/OpenSSL, Ed25519)")
    ax1.plot(hops, b_p256, ":v",  color=C_BASE_P256, lw=1.4, ms=5.0, label="Base-C3 (C/OpenSSL, P-256)")
    ax1.scatter([3], [5.1149], marker="*", s=130, color=C_DONNO, zorder=6, label="Donno et al. C3 (Python ref., Table III)")
    ax1.annotate("5.115 ms\n(Python ref., H=3)", xy=(3, 5.1149), xytext=(4.2, 5.45),
                 fontsize=8.0, color=C_DONNO,
                 arrowprops=dict(arrowstyle="->", color=C_DONNO, lw=0.9))

    ax1.set_xlabel("Delegation Depth H (hops)")
    ax1.set_ylabel("End-to-End Local Processing Latency (ms)")
    ax1.set_title("(a) Multi-Hop Latency Scaling")
    ax1.set_xticks(hops)
    ax1.set_ylim(0, 12.2)
    ax1.grid(True, linestyle="--")
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92, ncol=1)

    # Normalize to the Ed25519 C3 measurements at each depth.
    r_v1 = [m / b for m, b in zip(v1_int, b_ed)]
    r_v2 = [m / b for m, b in zip(v2_int, b_ed)]
    r_p2 = [m / b for m, b in zip(v2_p256, b_ed)]

    x_pos = np.arange(len(hops))
    w = 0.26
    ax2.bar(x_pos - w, r_v1, w, color=C_V1_INT, alpha=0.88, edgecolor="#333", lw=0.6, label="OV-A2A-Sig (v1) / Base-C3(Ed)")
    bars2 = ax2.bar(x_pos,     r_v2, w, color=C_V2_INT, alpha=0.92, edgecolor="#333", lw=0.6, label="OV-A2A (v2, INT) / Base-C3(Ed)")
    ax2.bar(x_pos + w, r_p2, w, color=C_V2_P256, alpha=0.88, edgecolor="#333", lw=0.6, label="OV-A2A (v2, P-256) / Base-C3(Ed)")

    for b in bars2:
        h_val = b.get_height()
        ax2.text(b.get_x() + b.get_width()/2, h_val + 0.08, f"{h_val:.2f}x", ha="center", va="bottom", fontsize=6.6, fontweight="bold", color=C_V2_INT)

    ax2.axhline(1.0, color="#444", ls=":", lw=0.9)
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels([f"H={h}" for h in hops])
    ax2.set_xlabel("Delegation Depth H (hops)")
    ax2.set_ylabel("Latency Ratio Relative to Same-Machine Base-C3(Ed)")
    ax2.set_title("(b) Overhead Ratio: Explicit-Sig (v1) vs. NAXOS-3-DH (v2)")
    ax2.set_ylim(0, 4.35)
    ax2.grid(True, axis="y", linestyle="--")
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92)

    plt.tight_layout(pad=1.2)
    save_figure(fig, output_dir, "fig2_latency_scaling")


def plot_suite_and_wire_comparison(v1, v2, wl, output_dir):
    """Compare suite latency and final-hop payload sizes."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 3.85), dpi=300)

    # Compare all suites and TCP loopback at three hops.
    labels = [
        "Base-C3\n(P-256)", "Base-C3\n(Ed25519)", "OV-A2A v2\n(P-256)",
        "OV-A2A v2\n(INT)", "OV-A2A v2\n(TCP Loop)", "OV-A2A-Sig\n(v1, INT)",
        "Donno C3\n(Python)", "OV-A2A-Sig\n(v1, SM2)", "OV-A2A v2\n(SM2)"
    ]
    h3_v1 = [x for x in v1["multihop_bench"] if x["hops"] == 3][0]
    h3_v2 = [x for x in v2["multihop_bench"] if x["hops"] == 3][0]
    h3_lb = [x for x in wl["tcp_loopback_3flight_int"] if x["hops"] == 3][0]

    vals = [
        h3_v2["base_c3_p256_ms"]["median"],
        h3_v2["base_c3_ed_ms"]["median"],
        h3_v2["ov2_p256_ms"]["median"],
        h3_v2["ov2_int_ms"]["median"],
        h3_lb["median_ms"],
        h3_v1["ov_int_ms"]["median"],
        5.1149,
        h3_v1["ov_gm_ms"]["median"],
        h3_v2["ov2_gm_ms"]["median"],
    ]
    cols = [C_BASE_P256, C_BASE_ED, C_V2_P256, C_V2_INT, C_LOOP, C_V1_INT, C_DONNO, "#E66101", C_V2_GM]
    y_pos = np.arange(len(labels))
    bars = ax1.barh(y_pos, vals, color=cols, alpha=0.90, edgecolor="#333", lw=0.6, height=0.65)
    for b, val in zip(bars, vals):
        ax1.text(val + 0.14, b.get_y() + b.get_height()/2, f"{val:.3f} ms", va="center", ha="left", fontsize=7.8)
    ax1.set_yticks(y_pos)
    ax1.set_yticklabels(labels, fontsize=8.0)
    ax1.invert_yaxis()
    ax1.set_xlabel("Median End-to-End Processing Latency at H=3 (ms)")
    ax1.set_title("(a) H=3 Latency Across Suites, v1/v2 Ablation & Loopback")
    ax1.set_xlim(0, 10.6)
    ax1.grid(True, axis="x", linestyle="--")

    # Compare compact binary and Base64url JSON-RPC payload sizes.
    j_hops = [x["hops"] for x in wl["measured_json_wire_bytes"]]
    bin_v1_int = [x["ov_int_ms"]["wire_compact_B"] for x in v1["multihop_bench"]]
    bin_v2_int = [x["ov2_int_ms"]["wire_compact_B"] for x in v2["multihop_bench"]]
    json_v2_int = [x["int"]["total_with_c0_B"] for x in wl["measured_json_wire_bytes"]]
    json_v2_gm  = [x["p256_gm"]["total_with_c0_B"] for x in wl["measured_json_wire_bytes"]]

    ax2.plot(j_hops, json_v2_gm,  "-s", color=C_V2_GM,  lw=1.7, ms=5.5, label="OV-A2A v2 JSON-RPC (P-256/SM2, w/ C0)")
    ax2.plot(j_hops, json_v2_int, "-o", color=C_V2_INT, lw=2.0, ms=6.0, label="OV-A2A v2 JSON-RPC (INT, w/ C0)")
    ax2.plot(j_hops, bin_v1_int,  "--^", color=C_V1_INT, lw=1.5, ms=5.0, label="OV-A2A-Sig v1 Compact Binary (INT)")
    ax2.plot(j_hops, bin_v2_int,  "-d", color=C_V2_P256, lw=1.7, ms=5.5, label="OV-A2A v2 Compact Binary (INT)")
    ax2.scatter([3], [3870], marker="*", s=140, color=C_DONNO, zorder=6, label="Donno et al. C3 Ref. Payload (H=3: 3,870 B)")
    ax2.annotate("H=3 ref.: 3,870 B", xy=(3, 3870), xytext=(3.55, 4050),
                 fontsize=7.6, color=C_DONNO, fontweight="bold",
                 arrowprops=dict(arrowstyle="->", color=C_DONNO, lw=0.8))
    ax2.annotate("H=3: 1,587 B\n(fixture w/ 513 B filler)", xy=(3, 1587), xytext=(1.25, 2450),
                 fontsize=7.8, color=C_V2_INT, fontweight="bold",
                 bbox=dict(boxstyle="round,pad=0.25", fc="white", ec=C_V2_INT, alpha=0.88, lw=0.7),
                 arrowprops=dict(arrowstyle="->", color=C_V2_INT, lw=0.9))

    ax2.set_xlabel("Delegation Depth H (hops)")
    ax2.set_ylabel("Final-Hop Serialized Wire Payload (Bytes)")
    ax2.set_title("(b) Exact Measured Wire Size: Binary vs. Base64url-JSON")
    ax2.set_xticks(j_hops)
    ax2.set_ylim(0, 5400)
    ax2.grid(True, linestyle="--")
    ax2.legend(loc="upper right", frameon=True, framealpha=0.95, fontsize=7.2)

    plt.tight_layout(pad=1.2)
    save_figure(fig, output_dir, "fig3_ablation_and_wire")


def plot_cost_and_loopback(v1, v2, wl, output_dir):
    """Plot estimated operation costs and measured loopback latency."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 3.65), dpi=300)

    # Estimate primitive costs and derive the residual from the measured median.
    prim_int = v1["primitives_us"]["suite_int"]
    hs_sub = [1, 2, 3, 5]
    chain_sign_ms = [h * prim_int["sign"] / 1000.0 for h in hs_sub]
    chain_ver_ms  = [(h * (h + 1) / 2.0) * prim_int["verify"] / 1000.0 for h in hs_sub]
    naxos_dh_ms   = [h * (2 * prim_int["eph_keygen"] + 6 * prim_int["ecdh"]) / 1000.0 for h in hs_sub]
    sym_misc_ms   = []
    for h, cs, cv, nd in zip(hs_sub, chain_sign_ms, chain_ver_ms, naxos_dh_ms):
        tot = [x["ov2_int_ms"]["median"] for x in v2["multihop_bench"] if x["hops"] == h][0]
        sym_misc_ms.append(max(0.0, tot - (cs + cv + nd)))

    xp = np.arange(len(hs_sub))
    w2 = 0.52
    ax1.bar(xp, chain_sign_ms, w2, label="Est. Chain Signing (Ed25519, O(H))", color="#56B4E9", edgecolor="#333", lw=0.5)
    ax1.bar(xp, chain_ver_ms,  w2, bottom=chain_sign_ms, label="Est. Chain Verify (Ed25519, O(H^2))", color=C_V2_INT, edgecolor="#333", lw=0.5)
    b2 = np.array(chain_sign_ms) + np.array(chain_ver_ms)
    ax1.bar(xp, naxos_dh_ms,   w2, bottom=b2, label="Est. NAXOS-3-DH (X25519, O(H))", color=C_V2_P256, edgecolor="#333", lw=0.5)
    b3 = b2 + np.array(naxos_dh_ms)
    ax1.bar(xp, sym_misc_ms,   w2, bottom=b3, label="Residual (HKDF/HMAC/Hash/API)", color=C_V1_INT, edgecolor="#333", lw=0.5)

    for i, h in enumerate(hs_sub):
        tot = [x["ov2_int_ms"]["median"] for x in v2["multihop_bench"] if x["hops"] == h][0]
        ax1.text(i, max(tot, b3[i] + sym_misc_ms[i]) + 0.06, f"{tot:.3f} ms", ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax1.set_xticks(xp)
    ax1.set_xticklabels([f"H={h}" for h in hs_sub])
    ax1.set_xlabel("Delegation Depth H (hops)")
    ax1.set_ylabel("Cumulative Processing Latency (ms)")
    ax1.set_title("(a) Analytical Primitive-Count Breakdown + Residual (INT)")
    ax1.set_ylim(0, 2.85)
    ax1.grid(True, axis="y", linestyle="--")
    ax1.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=7.3)

    # Compare local cryptography with the TCP handshake and acknowledgment.
    lb_hops = [x["hops"] for x in wl["tcp_loopback_3flight_int"]]
    loc_med = [[x["ov2_int_ms"]["median"] for x in v2["multihop_bench"] if x["hops"] == h][0] for h in lb_hops]
    loc_p95 = [[x["ov2_int_ms"]["p95"] for x in v2["multihop_bench"] if x["hops"] == h][0] for h in lb_hops]
    tcp_med = [x["median_ms"] for x in wl["tcp_loopback_3flight_int"]]
    tcp_p95 = [x["p95_ms"] for x in wl["tcp_loopback_3flight_int"]]

    xp2 = np.arange(len(lb_hops))
    w3 = 0.34
    ax2.bar(xp2 - w3/2, loc_med, w3, color=C_V2_INT, alpha=0.90, edgecolor="#333", lw=0.6, label="Local Single-Core Crypto (N=500)")
    ax2.bar(xp2 + w3/2, tcp_med, w3, color=C_LOOP, alpha=0.90, edgecolor="#333", lw=0.6, label="127.0.0.1 Binary TCP + ACK (N=200)")
    ax2.errorbar(xp2 - w3/2, loc_med, yerr=[np.zeros(len(lb_hops)), np.array(loc_p95)-np.array(loc_med)],
                 fmt="none", ecolor="#222", capsize=3, lw=0.9, label="Upper whisker: P95")
    ax2.errorbar(xp2 + w3/2, tcp_med, yerr=[np.zeros(len(lb_hops)), np.array(tcp_p95)-np.array(tcp_med)],
                 fmt="none", ecolor="#222", capsize=3, lw=0.9)

    for i in range(len(lb_hops)):
        ax2.text(xp2[i] + w3/2, tcp_p95[i] + 0.07, f"{tcp_med[i]:.2f}", ha="center", va="bottom", fontsize=7.8, color="#7A2E5C", fontweight="bold")

    ax2.set_xticks(xp2)
    ax2.set_xticklabels([f"H={h}" for h in lb_hops])
    ax2.set_xlabel("Delegation Depth H (hops)")
    ax2.set_ylabel("End-to-End Latency (ms)")
    ax2.set_title("(b) Local Crypto vs. 127.0.0.1 Binary TCP + ACK")
    ax2.set_ylim(0, 3.65)
    ax2.grid(True, axis="y", linestyle="--")
    ax2.legend(loc="upper left", frameon=True, framealpha=0.92, fontsize=7.5)

    plt.tight_layout(pad=1.2)
    save_figure(fig, output_dir, "fig4_breakdown_and_loopback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--results-dir", type=Path, default=Path("results"),
        help="directory containing the benchmark JSON files (default: results)",
    )
    args = parser.parse_args()
    with (args.results_dir / "ov_a2a_sig_bench.json").open(encoding="utf-8") as file:
        signature_benchmark = json.load(file)
    with (args.results_dir / "ov_a2a_bench.json").open(encoding="utf-8") as file:
        benchmark = json.load(file)
    with (args.results_dir / "ov_a2a_wire_loopback.json").open(encoding="utf-8") as file:
        loopback = json.load(file)

    output_dir = Path("figures")
    os.makedirs(output_dir, exist_ok=True)
    plot_latency_scaling(signature_benchmark, benchmark, output_dir)
    plot_suite_and_wire_comparison(signature_benchmark, benchmark, loopback, output_dir)
    plot_cost_and_loopback(signature_benchmark, benchmark, loopback, output_dir)
    print(f"Wrote three figures in PDF and PNG formats to {output_dir}/")


if __name__ == "__main__":
    main()
