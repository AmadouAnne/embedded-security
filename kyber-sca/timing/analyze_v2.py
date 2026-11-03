#!/usr/bin/env python3
"""Analysis of the dudect_v2 campaign (pre-registered in paper/PREREGISTRATION_v2.md).

For each <prefix>.csv/.meta.json pair in a directory: per-class statistics and Welch's t-test
on the cycle counts (dudect / TVLA convention: |t| > 4.5 = leakage detected).
Degenerate cases are reported explicitly, never hidden:
  - both classes have zero variance and the same value  -> t = 0 (no difference measurable);
  - both classes have zero variance and different values -> t = inf (deterministic difference).
Only campaigns whose meta.json says valid=true and smoke_test=false are analysed; the others
are listed as excluded.
Usage: python3 analyze_v2.py <dir> [--out table.csv]
"""
import argparse
import csv
import glob
import json
import math
import os
import statistics as st

THRESHOLD = 4.5


def welch(a, b):
    ma, mb = st.fmean(a), st.fmean(b)
    va, vb = st.variance(a), st.variance(b)
    if va == 0 and vb == 0:
        return (0.0 if ma == mb else math.inf), ma, mb, va, vb
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b)), ma, mb, va, vb


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    rows, excluded = [], []
    for meta_path in sorted(glob.glob(os.path.join(a.dir, "*.meta.json"))):
        meta = json.load(open(meta_path))
        prefix = meta_path[: -len(".meta.json")]
        if not meta.get("valid") or meta.get("smoke_test"):
            excluded.append((os.path.basename(prefix), "invalid" if not meta.get("valid") else "smoke"))
            continue
        cls = {0: [], 1: []}
        for r in csv.DictReader(open(prefix + ".csv")):
            cls[int(r["class"])].append(int(r["cycles"]))
        t, m0, m1, v0, v1 = welch(cls[0], cls[1])
        _, scheme, k, n, seed = meta["cfg"].split(",")
        rows.append({
            "scheme": scheme, "class": k.split("=")[1], "n0": len(cls[0]), "n1": len(cls[1]),
            "min0": min(cls[0]), "max0": max(cls[0]), "distinct0": len(set(cls[0])),
            "min1": min(cls[1]), "max1": max(cls[1]), "distinct1": len(set(cls[1])),
            "mean0": round(m0, 3), "mean1": round(m1, 3), "var0": round(v0, 3), "var1": round(v1, 3),
            "t": t if math.isinf(t) else round(t, 3),
            "leak": abs(t) > THRESHOLD, "hex_sha256": meta["hex_sha256"][:16],
        })
    w = csv.DictWriter(open(a.out, "w") if a.out else os.sys.stdout, fieldnames=list(rows[0].keys()) if rows else ["scheme"])
    w.writeheader()
    for r in rows:
        w.writerow(r)
    for name, why in excluded:
        print(f"# excluded: {name} ({why})")


if __name__ == "__main__":
    main()
