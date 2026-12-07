#!/usr/bin/env python3
r"""
train_explore.py - EXPLORATORY unsupervised training on BENIGN features.

Fits an Isolation Forest on the TRAIN partition and reports the anomaly-score
distribution on train and on a held-out benign partition. Similar train/holdout
distributions = no gross drift. This is EXPLORATION ONLY: no labels used, no
thresholds fixed, NO evaluation against attacks (there are none yet, Session A
pending). RESERVED sessions are excluded entirely and never touched.

Partition is by DATE (never random), per protocol v0.2 §6. Everything not in
--reserved or --holdout is TRAIN. The small autoencoder comes later with the
GPU environment; this first look uses Isolation Forest (CPU), which runs anywhere.

Usage (run where the features parquet lives):
    python train_explore.py --in ../data/features_full.parquet \
        --reserved 2026-11-11,2026-11-12 --holdout 2026-11-06
Dates are UTC (YYYY-MM-DD).
"""
import argparse
import importlib.util
import os
import sys

import numpy as np
import pandas as pd

# MODEL_FEATURES from the single source of truth (build_features.py)
_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "bf", os.path.join(_HERE, "..", "features", "build_features.py"))
_bf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_bf)
MODEL_FEATURES = _bf.MODEL_FEATURES


def load(path):
    f = pd.read_parquet(path)
    if "win" not in f.columns:
        sys.exit("ERROR: not a features parquet (no 'win').")
    f["win"] = pd.to_datetime(f["win"], utc=True, errors="coerce")
    f = f.dropna(subset=["win"])
    f["date"] = f["win"].dt.date.astype(str)
    return f


def pct(a):
    q = np.percentile(a, [50, 90, 95, 99, 100])
    return f"p50={q[0]:.3f}  p90={q[1]:.3f}  p95={q[2]:.3f}  p99={q[3]:.3f}  max={q[4]:.3f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--reserved", default="", help="comma list of UTC dates NEVER used")
    ap.add_argument("--holdout", default="", help="comma list of UTC dates for the sanity check")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    reserved = {x for x in a.reserved.split(",") if x}
    holdout = {x for x in a.holdout.split(",") if x}

    f = load(a.inp)
    # benign only (defensive: drop any labelled/excluded window if present)
    if "label" in f.columns:
        f = f[f.label == 0]
    if "excluded" in f.columns:
        f = f[~f.excluded.astype(bool)]
    if f.empty:
        sys.exit("ERROR: no benign windows to train on.")

    # Partition FIRST, then decide which features to drop. The zero-variance drop must be
    # computed on TRAIN ONLY: computing it over the whole benign set (train+holdout) lets
    # the holdout decide which columns the model sees, which is leakage of the sanity-check
    # partition into model construction (protocol v0.2: holdout is never used to fit/tune).
    train = f[~f.date.isin(reserved | holdout)]
    hold = f[f.date.isin(holdout)]
    res = f[f.date.isin(reserved)]
    if train.empty:
        sys.exit("ERROR: train partition is empty (check --reserved/--holdout).")

    present = [c for c in MODEL_FEATURES if c in train.columns]
    nonconst = [c for c in present if train[c].nunique() > 1]   # variance measured on TRAIN only
    dropped = [c for c in present if c not in nonconst]

    from sklearn.preprocessing import RobustScaler
    from sklearn.ensemble import IsolationForest

    def X(d):
        return np.log1p(d[nonconst].clip(lower=0).to_numpy(dtype=float))

    scaler = RobustScaler().fit(X(train))
    Xtr = scaler.transform(X(train))
    iforest = IsolationForest(n_estimators=200, random_state=a.seed)
    iforest.fit(Xtr)
    s_tr = -iforest.score_samples(Xtr)  # higher = more anomalous

    line = "=" * 64
    print(line)
    print("EXPLORATORY TRAINING  (benign only, Isolation Forest, CPU)")
    print(line)
    print(f"Model features used ({len(nonconst)}): {nonconst}")
    if dropped:
        print(f"Dropped zero-variance in TRAIN (constant across training days): {dropped}")
        print("  NOTE: a feature constant in TRAIN is not used by the model even if it varies")
        print("        later (e.g. logon_fail under brute force). This is a benign-coverage")
        print("        limitation, not something an attack in calibration 'recovers'.")
    print(f"Train:    {len(train):4d} windows | days={sorted(train.date.unique())}")
    print(f"Holdout:  {len(hold):4d} windows | days={sorted(hold.date.unique()) if len(hold) else '[]'}")
    print(f"RESERVED: {len(res):4d} windows | days={sorted(res.date.unique()) if len(res) else '[]'}  (NOT used)")
    print(f"\nAnomaly score  train:   {pct(s_tr)}")
    if len(hold):
        s_ho = -iforest.score_samples(scaler.transform(X(hold)))
        print(f"Anomaly score  holdout: {pct(s_ho)}")
        print("  -> similar train/holdout percentiles = no gross drift (sanity check, NOT evaluation)")
    print(f"\nTop train windows by score (for eyeballing what looks 'odd'):")
    tr = train.copy()
    tr["score"] = s_tr
    cols = [c for c in ["entity", "win", "score"] + nonconst if c in tr.columns]
    print(tr.sort_values("score", ascending=False).head(5)[cols].to_string(index=False))
    print("\nNOTE: exploratory only. No thresholds set, no attack evaluation (Session A pending).")
    print("      The small autoencoder comes with the GPU env (Miniconda+torch). Reserved days untouched.")


if __name__ == "__main__":
    main()
