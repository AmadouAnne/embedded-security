#!/usr/bin/env python3
"""Final v2 result table across all measurement waves.

Rule: a campaign is included iff it is valid, not a smoke test, and its firmware SHA-256 is one of
the archived binaries of the pre-registration amendments (paper/prereg_v2_amendment*/firmware_sha256.txt),
i.e. built from the unmodified sources (amendment 1, deviation A) with the upstream m4fstack fix
(deviation B). Every other campaign is listed as excluded, with the reason. When the same binary
was measured in two waves, the later wave is kept and the earlier one is listed.

Usage: python3 consolidate_v2.py <wave_dir> [<wave_dir> ...] --prereg-dir ../paper --out results_final.csv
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
    ap.add_argument("waves", nargs="+")
    ap.add_argument("--prereg-dir", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    pristine = {}
    for f in glob.glob(os.path.join(a.prereg_dir, "prereg_v2_amendment*", "firmware_sha256.txt")):
        for line in open(f):
            h, path = line.split()
            pristine[h] = os.path.basename(path)

    kept, excluded = {}, []
    for wave in a.waves:
        for meta_path in sorted(glob.glob(os.path.join(wave, "*.meta.json"))):
            meta = json.load(open(meta_path))
            name = os.path.basename(meta_path)[: -len(".meta.json")]
            tag = f"{os.path.basename(os.path.normpath(wave))}/{name}"
            if meta.get("smoke_test"):
                excluded.append((tag, "smoke test"))
            elif not meta.get("valid"):
                excluded.append((tag, f"invalid ({meta.get('failed_checks')} failed checks)"))
            elif meta["hex_sha256"] not in pristine:
                excluded.append((tag, "firmware not in the archived pristine binaries"))
            else:
                key = pristine[meta["hex_sha256"]]
                if key in kept:
                    excluded.append((kept[key][0], f"superseded by {tag}"))
                kept[key] = (tag, meta_path)

    rows = []
    for key, (tag, meta_path) in sorted(kept.items()):
        meta = json.load(open(meta_path))
        cls = {0: [], 1: []}
        for r in csv.DictReader(open(meta_path[: -len(".meta.json")] + ".csv")):
            cls[int(r["class"])].append(int(r["cycles"]))
        t, m0, m1, v0, v1 = welch(cls[0], cls[1])
        _, scheme, k, n, seed = meta["cfg"].split(",")
        rows.append({
            "scheme": scheme, "class": k.split("=")[1], "wave": tag.split("/")[0],
            "n0": len(cls[0]), "n1": len(cls[1]),
            "min0": min(cls[0]), "max0": max(cls[0]), "distinct0": len(set(cls[0])),
            "min1": min(cls[1]), "max1": max(cls[1]), "distinct1": len(set(cls[1])),
            "mean0": round(m0, 3), "mean1": round(m1, 3), "var0": round(v0, 4), "var1": round(v1, 4),
            "t": t if math.isinf(t) else round(t, 3), "leak": abs(t) > THRESHOLD,
            "hex_sha256": meta["hex_sha256"],
        })
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    with open(os.path.splitext(a.out)[0] + "_excluded.txt", "w") as f:
        for tag, why in sorted(excluded):
            f.write(f"{tag}: {why}\n")
    print(f"{len(rows)} campaigns kept, {len(excluded)} excluded -> {a.out}")


if __name__ == "__main__":
    main()
