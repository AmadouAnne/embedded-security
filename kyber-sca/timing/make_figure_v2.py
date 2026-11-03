#!/usr/bin/env python3
"""Figure 1 of the paper, from the raw campaign CSV files and results_final.csv (no hand-entered numbers).
(a) KyberSlash control, C1: cycle counts of both classes, relative to the class-0 count.
(b) Mean class-1 minus class-0 difference, per implementation, in C3, C4 and C5."""
import collections
import csv
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

root, out = sys.argv[1], sys.argv[2]
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"
SERIES = {"3": ("#2a78d6", "o", "C3 fresh valid"), "4": ("#eb6834", "s", "C4 matched code"),
          "5": ("#1baf7a", "D", "C5 A/A (same bytes)")}
plt.rcParams.update({"font.size": 7, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
                     "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
                     "pdf.fonttype": 42})
fig, (a, b) = plt.subplots(1, 2, figsize=(4.8, 2.35), gridspec_kw={"width_ratios": [1, 1.25]})

# (a) control, C1
rows = [(int(r["class"]), int(r["cycles"])) for r in
        csv.DictReader(open(f"{root}/traces/timing/v2/night1_dell/crypto_kem_ml-kem-512_m4fspeedks_dudectv2c1.csv"))]
ref = collections.Counter(y for c, y in rows if c == 0).most_common(1)[0][0]
for c, col, lab in ((1, "#2a78d6", "class 1 (random bytes)"), (0, "#eb6834", "class 0 (fixed)")):
    cnt = collections.Counter(y - ref for k, y in rows if k == c)
    a.bar(list(cnt), list(cnt.values()), width=1.0, color=col, label=lab, linewidth=0)
a.set_yscale("log")
a.set_xlabel("cycles relative to class 0")
a.set_ylabel("trials")
a.set_title("(a) KyberSlash control, C1", fontsize=7, color=INK, loc="left")
a.legend(frameon=False, fontsize=6, loc="upper right")
a.grid(axis="y", color=GRID, linewidth=0.5)
a.set_axisbelow(True)

# (b) mean difference class 1 - class 0
res = {(r["scheme"], r["class"]): r for r in csv.DictReader(open(f"{root}/results/timing_v2/results_final.csv"))}
impls = []
for ps in ("512", "768", "1024"):
    for pat, name in (("mupq_pqclean_crypto_kem_ml-kem-{}_clean", "clean"), ("crypto_kem_ml-kem-{}_m4fspeed", "m4fspeed"),
                      ("crypto_kem_ml-kem-{}_m4fstack", "m4fstack")):
        impls.append((pat.format(ps), f"{ps} {name}"))
for i, (s, lab) in enumerate(impls):
    y = len(impls) - 1 - i
    for k, off in (("3", 0.22), ("4", 0.0), ("5", -0.22)):
        r = res.get((s, k))
        if r:
            col, mk, _ = SERIES[k]
            b.plot(float(r["mean1"]) - float(r["mean0"]), y + off, mk, ms=3.2, color=col,
                   markeredgecolor="white", markeredgewidth=0.4)
b.axvline(0, color=INK2, linewidth=0.6)
b.set_yticks(range(len(impls)))
b.set_yticklabels([lab for _, lab in reversed(impls)], fontsize=6)
b.set_xlabel("mean class 1 $-$ class 0 (cycles)")
b.set_title("(b) valid ciphertexts", fontsize=7, color=INK, loc="left")
b.grid(axis="x", color=GRID, linewidth=0.5)
b.set_axisbelow(True)
handles = [b.plot([], [], mk, ms=3.2, color=col, label=lab)[0] for col, mk, lab in SERIES.values()]
fig.tight_layout(pad=0.3, rect=(0, 0.09, 1, 1))
fig.legend(handles=handles, frameon=False, fontsize=6, loc="lower right", ncol=3, handletextpad=0.2,
           columnspacing=1.0, bbox_to_anchor=(1.0, 0.0))
fig.savefig(out)
fig.savefig(out.replace(".pdf", ".png"), dpi=200)
print("wrote", out)
