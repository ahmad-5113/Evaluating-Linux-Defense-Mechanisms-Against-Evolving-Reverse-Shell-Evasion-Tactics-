#!/usr/bin/env python3
"""
plot_graphs.py  --  Generate the 4 report figures from logs/results_averaged.csv
"""

import os
import sys

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(HERE, "logs")

ATTACKS = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"]
DEFENSES = ["D1", "D2", "D3", "D4", "D5"]


def load_csv(path):
    if not os.path.exists(path):
        return None
    try:
        return pd.read_csv(path)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Figure 1: detection matrix (rate % across N runs) -- built from RAW data.
# ---------------------------------------------------------------------------
def fig_detection_matrix(raw):
    path = os.path.join(LOGS, "graph_detection_matrix_table.png")
    fig, ax = plt.subplots(figsize=(9, 6))

    if raw is None or raw.empty or "Detected" not in raw.columns:
        ax.text(0.5, 0.5, "No Group B detection data available",
                ha="center", va="center", transform=ax.transAxes)
        ax.set_title("Detection Rate Matrix (unavailable)")
        fig.savefig(path, dpi=300, bbox_inches="tight")
        plt.close(fig)
        return path

    gb = raw[raw["Group"].astype(str).str.upper().str.startswith("B")]
    if gb.empty:
        gb = raw

    mat = np.full((len(DEFENSES), len(ATTACKS)), np.nan)
    nmat = np.zeros_like(mat, dtype=int)
    for di, d in enumerate(DEFENSES):
        for ai, a in enumerate(ATTACKS):
            sel = gb[(gb.get("Defense").astype(str) == d) &
                     (gb.get("Attack").astype(str) == a)]
            if len(sel):
                rate = 100.0 * sel["Detected"].mean()
                mat[di, ai] = rate
                nmat[di, ai] = len(sel)

    im = ax.imshow(np.nan_to_num(mat, nan=0.0), cmap="RdYlGn", vmin=0, vmax=100)
    ax.set_xticks(range(len(ATTACKS)))
    ax.set_xticklabels(ATTACKS)
    ax.set_yticks(range(len(DEFENSES)))
    ax.set_yticklabels(DEFENSES)
    ax.set_xlabel("Attack")
    ax.set_ylabel("Defense")
    ax.set_title("Empirical Detection Rate (%%) across N=%s runs" %
                 (int(nmat.max()) if nmat.max() else "?"))
    for di in range(len(DEFENSES)):
        for ai in range(len(ATTACKS)):
            v = mat[di, ai]
            txt = "-" if np.isnan(v) else "%.0f%%" % v
            ax.text(ai, di, txt, ha="center", va="center", fontsize=9,
                    color="black")
    fig.colorbar(im, ax=ax, label="Detection Rate (%)")
    fig.tight_layout()
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# Figure 2: Group A baseline Duration_ms (Mean +/- Std).
# ---------------------------------------------------------------------------
def fig_baseline(avg):
    path = os.path.join(LOGS, "graph_baseline_attacks.png")
    fig, ax = plt.subplots(figsize=(9, 5))

    ga = None
    if avg is not None and not avg.empty:
        ga = avg[avg["Group"].astype(str).str.upper().str.startswith("A")]
    if ga is None or ga.empty or "Duration_ms_mean" not in ga.columns:
        ax.text(0.5, 0.5, "No Group A baseline data available",
                ha="center", va="center", transform=ax.transAxes)
        ax.set_title("Baseline Attack Duration (unavailable)")
        fig.savefig(path, dpi=300, bbox_inches="tight")
        plt.close(fig)
        return path

    ga = ga.copy()
    ga["Attack"] = ga["Attack"].astype(str)
    means, stds, labels = [], [], []
    for a in ATTACKS:
        row = ga[ga["Attack"] == a]
        if len(row):
            means.append(float(row["Duration_ms_mean"].iloc[0]))
            stds.append(float(row.get("Duration_ms_std", pd.Series([0])).iloc[0]))
            labels.append(a)
    if not labels:
        ax.text(0.5, 0.5, "No matching attacks", ha="center", va="center",
                transform=ax.transAxes)
    else:
        x = np.arange(len(labels))
        ax.bar(x, means, yerr=stds, capsize=5, color="#4477aa",
               edgecolor="black", alpha=0.85)
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_ylabel("Duration (ms)")
        ax.set_xlabel("Attack")
        ax.set_title("Group A Baseline Duration (Mean $\\pm$ Std Dev)\n"
                     "~3000 ms persistent shells vs ~390 ms memfd_create (A5)")
        for xi, m, s in zip(x, means, stds):
            ax.text(xi, m + s + 45, "%d" % int(round(m)), ha="center", fontsize=8)
    ax.set_ylim(0, max(means) * 1.15 if means else 3500)
    fig.tight_layout()
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# Figure 3: Group C overhead -- Compute Throughput + CPU% + Peak RAM.
# ---------------------------------------------------------------------------
def fig_overhead(avg):
    path = os.path.join(LOGS, "graph_defenses_overhead.png")
    fig, axes = plt.subplots(1, 3, figsize=(15.5, 5.5))

    gc = None
    if avg is not None and not avg.empty:
        gc = avg[avg["Group"].astype(str).str.upper().str.startswith("C")]
    configs = ["Control", "D1", "D2", "D3", "D4", "D5"]

    def series(col, workload="cpu"):
        vals = []
        for cfg in configs:
            v = np.nan
            if gc is not None and not gc.empty and col in gc.columns:
                sel = gc[gc["Defense"].astype(str) == cfg]
                if workload and "Workload" in gc.columns:
                    sel = sel[sel["Workload"].astype(str).str.contains(workload, case=False, na=False)]
                if len(sel):
                    v = float(sel[col].iloc[0])
            vals.append(v)
        return np.array(vals, dtype=float)

    def errseries(col, workload="cpu"):
        errs = []
        for cfg in configs:
            e = 0.0
            if gc is not None and not gc.empty:
                scol = col.replace("_mean", "_std")
                if scol in gc.columns:
                    sel = gc[gc["Defense"].astype(str) == cfg]
                    if workload and "Workload" in gc.columns:
                        sel = sel[sel["Workload"].astype(str).str.contains(workload, case=False, na=False)]
                    if len(sel):
                        e = float(sel[scol].iloc[0])
            errs.append(e)
        return np.array(errs, dtype=float)

    thr_col = None
    if gc is not None and not gc.empty:
        for cand in ("Throughput_mean", "events_per_s_mean", "bogo_ops_mean", "Duration_ms_mean"):
            if cand in gc.columns:
                thr_col = cand
                break

    ax = axes[0]
    if thr_col:
        comp = series(thr_col, "cpu")
        comp_e = errseries(thr_col, "cpu")
        c_base = comp[0] if (len(comp) and comp[0] > 0) else 1.0
        comp_pct = 100.0 * np.nan_to_num(comp) / c_base
        comp_pct_e = 100.0 * np.nan_to_num(comp_e) / c_base

        x = np.arange(len(configs))
        ax.bar(x, comp_pct, width=0.52, yerr=comp_pct_e, capsize=4,
               color="#228833", edgecolor="black")
        ax.axhline(100, color="gray", linestyle="--", linewidth=0.9)
        ax.set_xticks(x)
        ax.set_xticklabels(configs, rotation=30)
        ax.set_ylim(0, 118)
        ax.set_ylabel("Normalized Throughput (% of Control)")
        ax.set_title("sysbench CPU Throughput")
    else:
        ax.text(0.5, 0.5, "No throughput data", ha="center", va="center", transform=ax.transAxes)
        ax.set_title("Throughput (unavailable)")

    ax = axes[1]
    if gc is not None and not gc.empty and "CPU_Util_pct_mean" in gc.columns:
        cpu_c = series("CPU_Util_pct_mean", "cpu")
        cpu_c_e = errseries("CPU_Util_pct_mean", "cpu")
        x = np.arange(len(configs))
        ax.bar(x, np.nan_to_num(cpu_c), width=0.52, yerr=cpu_c_e, capsize=4,
               color="#4477aa", edgecolor="black")
        ax.set_xticks(x)
        ax.set_xticklabels(configs, rotation=30)
        ax.set_ylabel("CPU Utilization (%)")
        ax.set_title("Real Measured CPU % (CPU Workload)")
    else:
        ax.text(0.5, 0.5, "No CPU utilization data", ha="center", va="center", transform=ax.transAxes)
        ax.set_title("CPU % (unavailable)")

    ax = axes[2]
    if gc is not None and not gc.empty and "Peak_Ram_MB_mean" in gc.columns:
        ram = series("Peak_Ram_MB_mean", "cpu")
        ram_e = errseries("Peak_Ram_MB_mean", "cpu")
        x = np.arange(len(configs))
        ax.bar(x, np.nan_to_num(ram), width=0.52, yerr=ram_e, capsize=5,
               color="#9977aa", edgecolor="black")
        ax.set_xticks(x)
        ax.set_xticklabels(configs, rotation=30)
        ax.set_ylabel("Peak Resident Memory (MB)")
        ax.set_title("Peak RAM (VmRSS)")
    else:
        ax.text(0.5, 0.5, "No peak-RAM data", ha="center", va="center", transform=ax.transAxes)
        ax.set_title("Peak RAM (unavailable)")

    fig.suptitle("Group C Defense Overhead (sysbench CPU Workload)", fontsize=11)
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# Figure 4: Group B combined Duration_ms & TTD_ms heatmaps.
# ---------------------------------------------------------------------------
def fig_combined(avg, raw):
    path = os.path.join(LOGS, "graph_combined_execution_time.png")
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    src = None
    if avg is not None and not avg.empty:
        src = avg[avg["Group"].astype(str).str.upper().str.startswith("B")]
    if (src is None or src.empty) and raw is not None and not raw.empty:
        src = raw[raw["Group"].astype(str).str.upper().str.startswith("B")]

    def build_matrix(df, col):
        m = np.full((len(DEFENSES), len(ATTACKS)), np.nan)
        if df is None or df.empty or col not in df.columns:
            return m
        for di, d in enumerate(DEFENSES):
            for ai, a in enumerate(ATTACKS):
                sel = df[(df["Defense"].astype(str) == d) &
                         (df["Attack"].astype(str) == a)]
                if len(sel):
                    m[di, ai] = float(pd.to_numeric(sel[col], errors="coerce").mean())
        return m

    dur_col = "Duration_ms_mean" if (src is not None and "Duration_ms_mean" in src.columns) else "Duration_ms"
    ttd_col = "TTD_ms_mean" if (src is not None and "TTD_ms_mean" in src.columns) else "TTD_ms"

    for ax, col, title in ((axes[0], dur_col, "Group B Duration_ms"),
                           (axes[1], ttd_col, "Group B Time-to-Detect TTD_ms")):
        m = build_matrix(src, col)
        disp = np.ma.masked_invalid(m)
        im = ax.imshow(disp, cmap="viridis", aspect="auto")
        vmax = np.nanmax(m) if not np.all(np.isnan(m)) else 1.0
        ax.set_xticks(range(len(ATTACKS)))
        ax.set_xticklabels(ATTACKS)
        ax.set_yticks(range(len(DEFENSES)))
        ax.set_yticklabels(DEFENSES)
        ax.set_xlabel("Attack")
        ax.set_ylabel("Defense")
        ax.set_title(title)
        for di in range(len(DEFENSES)):
            for ai in range(len(ATTACKS)):
                v = m[di, ai]
                if not np.isnan(v):
                    txt_color = "black" if v > 0.65 * vmax else "white"
                    ax.text(ai, di, "%d" % int(round(v)), ha="center",
                            va="center", fontsize=8, color=txt_color, fontweight="bold")
        fig.colorbar(im, ax=ax)

    fig.suptitle("Combined Execution Time / Time-to-Detect Heatmap (Group B)",
                 fontsize=12)
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    return path


def main():
    avg_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(LOGS, "results_averaged.csv")
    raw_path = sys.argv[2] if len(sys.argv) > 2 else os.path.join(LOGS, "results_raw.csv")
    avg = load_csv(avg_path)
    raw = load_csv(raw_path)

    os.makedirs(LOGS, exist_ok=True)
    outputs = [
        fig_detection_matrix(raw),
        fig_baseline(avg),
        fig_overhead(avg),
        fig_combined(avg, raw),
    ]
    print("plot_graphs.py generated:")
    for p in outputs:
        print("  ", p)


if __name__ == "__main__":
    main()
