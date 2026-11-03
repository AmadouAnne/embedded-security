#!/usr/bin/env python3
"""LaTeX tables for the paper, generated from results/timing_v2/results_final.csv (no hand copying)."""
import csv
import math
import sys

src, out = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(src)))
IMPL = [("mupq_pqclean_crypto_kem_ml-kem-{}_clean", "clean"), ("crypto_kem_ml-kem-{}_m4fspeed", "m4fspeed"),
        ("crypto_kem_ml-kem-{}_m4fstack", "m4fstack")]
by = {(r["scheme"], r["class"]): r for r in rows}


def tcell(r):
    if r is None:
        return "--"
    t = float(r["t"])
    if math.isinf(t):
        s = r"$\infty$"
    elif t == 0 and r["distinct0"] == "1" and r["distinct1"] == "1":
        s = r"$=$"
    else:
        s = f"{t:,.1f}".replace(",", r"\,").replace("-", r"$-$")
    return r"\textbf{" + s + "}" if r["leak"] == "True" else s


def cyc(r, k):
    lo, hi = int(r[f"min{k}"]), int(r[f"max{k}"])
    f = lambda v: f"{v:,}".replace(",", r"\,")
    return f(lo) if lo == hi else f"{f(lo)}--{f(hi)}"


L = [r"\begin{table}[t]", r"\centering",
     r"\caption{Welch $t$ between class~0 and class~1 for every campaign ($N=100{,}000$ each, about 50{,}000 per class). "
     r"$=$: both classes have the same single cycle count (zero variance); $\infty$: both classes have zero variance and "
     r"different counts. Bold: $|t|>4.5$. --: not measured. $^\dagger$KyberSlash positive control.}",
     r"\label{tab:t}", r"\setlength{\tabcolsep}{3pt}\small",
     r"\begin{tabular}{llrrrrr}", r"\toprule",
     r"Set & Impl. & C1 & C2 & C3 & C4 & C5 \\", r"\midrule"]
for ps in ("512", "768", "1024"):
    for pat, name in IMPL:
        s = pat.format(ps)
        L.append(f"ML-KEM-{ps} & \\texttt{{{name}}} & " + " & ".join(tcell(by.get((s, c))) for c in "12345") + r" \\")
    L.append(r"\midrule")
s = "crypto_kem_ml-kem-512_m4fspeedks"
L.append(r"ML-KEM-512 & \texttt{m4fspeedks}$^\dagger$ & " + " & ".join(tcell(by.get((s, c))) for c in "12345") + r" \\")
L += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]

L += [r"\begin{table}[t]", r"\centering",
      r"\caption{Cycle counts (minimum--maximum) of class~0 (fixed valid ciphertext) and class~1 in C3, C4 and C5, "
      r"with the number of distinct values. Each row is a separate binary; C3, C4 and C5 binaries differ in code layout.}",
      r"\label{tab:cycles}", r"\setlength{\tabcolsep}{3pt}", r"\scriptsize",
      r"\begin{tabular}{lllrrrr}", r"\toprule",
      r"Set & Impl. & Class & Class 0 & dist. & Class 1 & dist. \\", r"\midrule"]
for ps in ("512", "768", "1024"):
    for pat, name in IMPL:
        s = pat.format(ps)
        for c in "345":
            r = by.get((s, c))
            if r:
                L.append(f"ML-KEM-{ps} & \\texttt{{{name}}} & C{c} & {cyc(r, 0)} & {r['distinct0']} & {cyc(r, 1)} & {r['distinct1']} \\\\")
    L.append(r"\midrule")
L[-1] = r"\bottomrule"
L += [r"\end{tabular}", r"\end{table}"]
open(out, "w").write("\n".join(L) + "\n")
print("wrote", out)
