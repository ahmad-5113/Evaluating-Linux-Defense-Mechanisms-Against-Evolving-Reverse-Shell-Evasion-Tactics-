#!/usr/bin/env python3
"""
aggregate_results.py  --  Aggregate logs/results_raw.csv -> logs/results_averaged.csv

Reads every raw trial row and computes Mean and Standard Deviation (sample,
ddof=1) grouped by (Group, Workload, Defense, Attack). All numeric columns are
averaged; boolean/count columns are averaged as rates. Writes the result to
logs/results_averaged.csv. No hardcoded matrices: purely empirical aggregation.

Usage: python3 aggregate_results.py [raw_csv] [out_csv]
"""

import os
import sys

import pandas as pd


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    raw = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "logs", "results_raw.csv")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "logs", "results_averaged.csv")

    if not os.path.exists(raw):
        sys.stderr.write("aggregate_results.py: no raw CSV at %s\n" % raw)
        sys.exit(1)

    df = pd.read_csv(raw)
    if df.empty:
        sys.stderr.write("aggregate_results.py: raw CSV is empty\n")
        # Still emit an (empty) averaged file so downstream plotting is happy.
        pd.DataFrame(columns=["Group", "Workload", "Defense", "Attack"]).to_csv(out, index=False)
        return

    group_keys = ["Group", "Workload", "Defense", "Attack"]
    present_keys = [k for k in group_keys if k in df.columns]

    # Numeric columns eligible for mean/std.
    num_cols = df.select_dtypes(include=["number"]).columns.tolist()
    agg_cols = [c for c in num_cols if c not in ("Run",)]

    def _std(s):
        # Sample std with ddof=1; a single observation has std 0.
        return float(s.std(ddof=1)) if len(s) > 1 else 0.0

    rows = []
    for key, g in df.groupby(present_keys, dropna=False):
        if not isinstance(key, tuple):
            key = (key,)
        rec = dict(zip(present_keys, key))
        rec["N"] = int(len(g))
        for c in agg_cols:
            mean = float(g[c].mean())
            std = _std(g[c])
            rec["%s_mean" % c] = round(mean, 4)
            rec["%s_std" % c] = round(std, 4)
        rows.append(rec)

    out_df = pd.DataFrame(rows)
    # Stable ordering.
    order = [c for c in present_keys]
    cols = order + [c for c in out_df.columns if c not in order]
    out_df = out_df[cols].sort_values(by=order).reset_index(drop=True)
    out_df.to_csv(out, index=False)
    print("aggregate_results.py: wrote %d averaged rows -> %s" % (len(out_df), out))


if __name__ == "__main__":
    main()
