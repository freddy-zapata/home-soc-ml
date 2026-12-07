#!/usr/bin/env python3
r"""
coverage_report.py - Per-day coverage manifest from a features parquet.

Reads the model features (one row per entity x 5-min window) and reports, per
UTC day and entity: window count, windows with host / Suricata / other(FIM)
events, first/last window, approx covered hours, and attack/excluded windows.
Writes a manifest CSV. Use it to SEE gaps and to CHOOSE session partitions
(never random, protocol v0.2 §6). Coverage = windows WITH data, not elapsed time.

Usage:
    python coverage_report.py --in ../data/features_full.parquet
    python coverage_report.py --in ../data/features_full.parquet --out ../data/coverage_manifest.csv
"""
import argparse
import os
import sys

import pandas as pd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True, help="features parquet (from build_features.py)")
    ap.add_argument("--out", default=None, help="manifest CSV (default: coverage_manifest.csv next to --in)")
    a = ap.parse_args()

    f = pd.read_parquet(a.inp)
    if "win" not in f.columns:
        sys.exit("ERROR: this is not a features parquet (no 'win' column).")
    f["win"] = pd.to_datetime(f["win"], utc=True, errors="coerce")
    f = f.dropna(subset=["win"])
    if f.empty:
        sys.exit("ERROR: no windows with a valid 'win' timestamp.")
    f["date"] = f["win"].dt.date.astype(str)

    def has(col):
        return (f[col] > 0) if col in f.columns else pd.Series(False, index=f.index)

    rows = []
    for (ent, d), g in f.groupby(["entity", "date"]):
        rows.append({
            "entity": ent,
            "date": d,
            "windows": len(g),
            "approx_hours": round(len(g) * 5 / 60, 2),
            "win_host": int((g.get("n_win_events", 0) > 0).sum()),
            "win_suricata": int((g.get("n_suri_events", 0) > 0).sum()),
            "win_other_fim": int((g.get("diag_other_events", 0) > 0).sum()) if "diag_other_events" in g else 0,
            "attack_windows": int(g["label"].sum()) if "label" in g else 0,
            "excluded_windows": int(g["excluded"].astype(bool).sum()) if "excluded" in g else 0,
            "first_win_utc": g.win.min().isoformat(),
            "last_win_utc": g.win.max().isoformat(),
        })
    man = pd.DataFrame(rows).sort_values(["entity", "date"]).reset_index(drop=True)

    out = a.out or os.path.join(os.path.dirname(a.inp) or ".", "coverage_manifest.csv")
    man.to_csv(out, index=False)

    line = "=" * 64
    print(line)
    print("COVERAGE MANIFEST")
    print(line)
    print(man.to_string(index=False))

    tot = int(man.windows.sum())
    print(f"\nTotal windows: {tot}  (~{round(tot * 5 / 60, 1)} h of 5-min windows)")
    print(f"Days with data: {man.date.nunique()} | entities: {sorted(man.entity.unique())}")
    print(f"Attack windows: {int(man.attack_windows.sum())} | excluded: {int(man.excluded_windows.sum())}")

    days = sorted(pd.to_datetime(man.date).dt.date.unique())
    if len(days) >= 2:
        full = pd.date_range(days[0], days[-1], freq="D").date
        missing = [str(x) for x in full if x not in set(days)]
        print(f"Date range: {days[0]} -> {days[-1]} | MISSING days (gaps): {missing if missing else 'none'}")
    print(f"\nManifest written to: {out}")
    print("NEXT: choose the session partition from these days (train / held-out / RESERVED).")
    print("      Reserved days must NOT be used to fit or tune anything.")


if __name__ == "__main__":
    main()
