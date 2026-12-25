#!/usr/bin/env python3
"""Numbers for the revision of IEEE-ESL-Oct-26-0839 (reviews of 2026-11-28), from the
existing campaign data only. Writes paper/esl/revision/revision_numbers.md and CSV tables.
Every value printed is computed here; nothing is typed by hand.
  cd analysis && ../.venv/bin/python revision_esl.py
"""
from __future__ import annotations

import glob
import json
import os
import math
from pathlib import Path

import numpy as np
import pandas as pd

import rta
from sare import PERIOD_MS, load_run

ROOT = Path(__file__).resolve().parents[1]
# Paths default to the project layout; the Zenodo record sets SARE_RAW, SARE_PROC and SARE_TEX.
RAW = Path(os.environ.get("SARE_RAW", ROOT / "data/raw"))
PROC = Path(os.environ.get("SARE_PROC", ROOT / "data/processed"))
OUT = Path(os.environ.get("SARE_TEX", ROOT / "paper/esl/revision"))
TASKS = ["sensor", "control", "nav", "health", "security", "logging"]
WRAP = 2 ** 32
md: list[str] = []


def h(t): md.append(f"\n## {t}\n")


def p(t=""): md.append(t)


# ---------------------------------------------------------------- R1.2 worked example
h("R1.2 : équation implémentée et exemple chiffré (Tableau II, E1_baseline)")
tm = pd.read_csv(PROC / "task_metrics.csv")
e1 = tm[tm.scenario == "E1_baseline"].set_index("task")
J = float(e1.loc["sensor", "S_max_us"])
C = {t: float(e1.loc[t, "MOET_us"]) for t in TASKS}
T = {t: PERIOD_MS[t] * 1e3 for t in TASKS}
p(f"J (S_max de Sensor dans E1_baseline) = {J:.2f} µs. Équation : w = C_i + Σ_hp ⌈(w+J)/T_j⌉ C_j, R_i = J + w.")
w, it = C["control"], [C["control"]]
while True:
    nxt = C["control"] + math.ceil((w + J) / T["sensor"]) * C["sensor"]
    it.append(nxt)
    if nxt == w:
        break
    w = nxt
p(f"Control : C = {C['control']:.2f}, C_sensor = {C['sensor']:.2f}, T_sensor = {T['sensor']:.0f} µs ; itérations w = "
  + " → ".join(f"{x:.2f}" for x in it) + f" ; R = J + w = {J + w:.2f} µs ; mesuré R_max = {e1.loc['control','R_max_us']:.2f} µs "
  f"(rapport {e1.loc['control','R_max_us']/(J+w):.3f}).")
b = rta.rta({t: (C[t], T[t], rta.PRIO[t]) for t in TASKS}, jitter=J)
rows = [{"task": t, "MOET_us": C[t], "R_max_us": e1.loc[t, "R_max_us"], "R_RTA_J_us": b[t],
         "ratio": e1.loc[t, "R_max_us"] / b[t]} for t in TASKS]
pd.DataFrame(rows).round(2).to_csv(OUT / "tab2_recomputed.csv", index=False)
p("Tableau II recalculé : `tab2_recomputed.csv`.")

# ---------------------------------------------------------------- R1.2/R1.3 Sensor circularity
h("R1.2/R1.3 : borne de Sensor avec un J figé (E1_ref) au lieu du J du même scénario")
# Same scenarios and computation as esl_numbers.py (identical to the table stored on 2026-10-01).
rc = rta.compare(tm, ["E1_ref", "E2_p13_l100", "E2_p13_l200", "E2_p13_l400", "X1_E2_p13_l450", "X1_E2_p13_l500",
                      "E2_p9_l100", "E2_p9_l200", "E2_p9_l400", "E2_p3_l800"])
jref = float(rc[(rc.scenario == "E1_ref") & (rc.task == "sensor")].J_kernel_us.iloc[0])
s = rc[rc.task == "sensor"].copy()
s["R_frozenJ"] = s.C_moet_us + jref
s["holds_frozenJ"] = s.R_meas_us <= s.R_frozenJ
p(f"J figé = {jref:.2f} µs. Sensor : borne tenue dans {int(s.holds_frozenJ.sum())}/{len(s)} scénarios "
  f"(J par scénario de {s.J_kernel_us.min():.2f} à {s.J_kernel_us.max():.2f} µs). Dépassement max : "
  f"{(s.R_meas_us - s.R_frozenJ).max():.2f} µs.")
s[["scenario", "C_moet_us", "J_kernel_us", "R_meas_us", "R_rta_j_us", "R_frozenJ", "holds_frozenJ"]].round(2).to_csv(OUT / "sensor_frozenJ.csv", index=False)
o = rc[(rc.task != "sensor") & ~rc.self_suspending.astype(bool)]
p(f"Autres tâches (hors Logging) : borne avec J tenue dans {int(o.bound_j_holds.sum())}/{len(o)} cas ; "
  f"sans J : {int(o.bound_holds.sum())}/{len(o)}.")

# ---------------------------------------------------------------- X2: unwrap + prospective table
h("R1.1/R1.3 : runs X2 (60/70 %), dépliage du compteur 32 bits et prédiction prospective")
pred = json.loads((PROC / "rta_predictions_preregistered.json").read_text())
xrows, lrows = [], []
for f in sorted(glob.glob(str(RAW / "overload_x2/rep*/overload_x2/X2_p13_l*_r00.trace.csv"))):
    prefix = Path(f[: -len(".trace.csv")])
    tr, _, meta = load_run(prefix)
    sc, rep = meta["scenario"], prefix.parts[-3]
    load = int(sc.split("_l")[1][:3])
    if tr.empty:
        continue
    for t in TASKS:
        a = tr[tr.task == t].sort_values("seq")
        if a.empty:
            xrows.append({"scenario": sc, "rep": rep, "task": t, "jobs_traced": 0})
            continue
        # Jobs of a task complete in order and the backlog drains in less than half a
        # wrap, so consecutive completions are less than WRAP/2 apart. Unwrap backwards
        # from the last job (whose response is below one wrap: it is released last).
        rel = a.seq.to_numpy().astype(np.int64) * int(PERIOD_MS[t] * 1e5)
        r = a.response.to_numpy().astype(np.int64)
        ru = r.copy()
        for i in range(len(r) - 2, -1, -1):
            while rel[i] + ru[i] < rel[i + 1] + ru[i + 1] - WRAP // 2:
                ru[i] += WRAP
        d = PERIOD_MS[t] * 1e5
        xrows.append({"scenario": sc, "rep": rep, "task": t, "jobs_traced": len(a),
                      "last_traced_release_s": rel.max() / 1e8, "R_max_raw_s": r.max() / 1e8,
                      "R_max_unwrapped_s": ru.max() / 1e8, "misses_raw": int((r > d).sum()),
                      "misses_unwrapped": int((ru > d).sum()), "wraps": int((ru != r).sum())})
xr = pd.DataFrame(xrows)
xr.round(4).to_csv(OUT / "x2_unwrapped.csv", index=False)
lg = xr[xr.task == "logging"]
for _, r in lg.iterrows():
    if r.jobs_traced:
        p(f"- {r.scenario} {r.rep}: Logging R_max brut {r.R_max_raw_s:.3f} s → déplié **{r.R_max_unwrapped_s:.3f} s** ; "
          f"manquées {r.misses_raw} → **{r.misses_unwrapped}** sur {r.jobs_traced} ({r.wraps} valeurs repliées).")
other = xr[(xr.task != "logging") & (xr.wraps.fillna(0) > 0)]
p(f"Autres tâches X2 avec valeurs repliées : {len(other)}.")
p("")
p("| Charge | Rép. | Control prédit R/D | Control mesuré R/D (fenêtre tracée) | Erreur | Fenêtre tracée (Sensor) | Tâches sans aucun enregistrement |")
p("|---|---|---|---|---|---|---|")
x2 = pd.read_csv(PROC / "x2_overload.csv")
for sc, key in [("X2_p13_l600", "p13_l600"), ("X2_p13_l700", "p13_l700")]:
    for rep in ["rep0", "rep1"]:
        m = x2[(x2.scenario == sc) & (x2.rep == rep)].set_index("task")
        cp = pred["predictions_R_over_D"][key]["control"]
        cm = float(m.loc["control", "R_max_over_D"])
        win = m.loc["sensor", "jobs"] * PERIOD_MS["sensor"] / 1e3
        missing = [t for t in TASKS if t not in m.index]
        p(f"| {sc[-3:]} ‰ | {rep} | {cp:.3f} | {cm:.3f} | {100*(cp-cm)/cm:+.2f} % | {win:.2f} s | {', '.join(missing) or '—'} |")
p("")
p("Prédictions : `data/processed/rta_predictions_preregistered.json`, entrées = MOET et J d'E1_ref. "
  "Date du fichier (horloge locale) antérieure aux runs ; aucune preuve d'un tiers. 80 % : runs E2_p13_l800 du 30/09 antérieurs → non prospectif.")

# ---------------------------------------------------------------- R1.5 run-level + equal windows
h("R1.5 : valeurs par run et fenêtres de même durée")
rm = pd.read_csv(PROC / "run_metrics.csv")
keep = rm[rm.scenario.str.match(r"^(E1_ref|E2_|X1_)") & rm.task.isin(TASKS)]
piv = keep.pivot_table(index=["scenario", "run"], columns="task", values="R_max_us").round(1).reindex(columns=TASKS)
piv.to_csv(OUT / "run_level_Rmax_us.csv")
p(f"Toutes les valeurs par run (R_max, µs ; Sensor, Control, Nav dans run_metrics) : `run_level_Rmax_us.csv` ({len(piv)} runs).")
tr, _, meta = load_run(RAW / "campaign_v1/E1_baseline_r00")
tr = tr[tr.task.isin(TASKS)].copy()
tr["win"] = (tr.t_s // 120).astype(int)
full = tr[tr.win < int(tr.t_s.max() // 120)]
wmax = full.groupby(["win", "task"], observed=True).response_us.max().unstack()[TASKS]
refs = []
for f in sorted((RAW / "campaign_v1").glob("E1_ref_r0*.meta.json")):
    rt, _, _ = load_run(f.with_name(f.name.removesuffix(".meta.json")))
    refs.append(rt[rt.task.isin(TASKS)].groupby("task", observed=True).response_us.max())
ref = pd.DataFrame(refs)[TASKS]
p(f"E1_baseline (2700 s) découpé en {len(wmax)} fenêtres de 120 s, comparé aux 5 runs E1_ref de 120 s :")
p("")
p("| Tâche | E1_baseline, R_max par fenêtre : min–max (médiane) | E1_ref, R_max par run : min–max |")
p("|---|---|---|")
for t in TASKS:
    p(f"| {t} | {wmax[t].min():.1f}–{wmax[t].max():.1f} ({wmax[t].median():.1f}) | {ref[t].min():.1f}–{ref[t].max():.1f} |")
wmax.round(2).to_csv(OUT / "e1_baseline_120s_windows.csv")

(OUT / "revision_numbers.md").write_text("# Chiffres pour la révision (générés par analysis/revision_esl.py)\n" + "\n".join(md) + "\n")
print("\n".join(md))

# ---------------------------------------------------------------- LaTeX macros for the revised letter
def fmt(v, nd):
    return f"{v:.{nd}f}"   # plain digits: siunitx adds its own grouping


mac = {
    "RevJ": fmt(J, 2), "RevCtlC": fmt(C["control"], 2), "RevSenC": fmt(C["sensor"], 2),
    "RevCtlW": fmt(w, 2), "RevCtlR": fmt(J + w, 2), "RevCtlMeas": fmt(e1.loc["control", "R_max_us"], 2),
    "RevCtlRatio": fmt(e1.loc["control", "R_max_us"] / (J + w), 3),
    "RevJref": fmt(jref, 2), "RevSenMarginUs": fmt(-(s.R_meas_us - s.R_frozenJ).max(), 2),
    "RevSenScen": str(len(s)), "RevOtherHold": f"{int(o.bound_j_holds.sum())}", "RevOtherN": str(len(o)),
    "RevOtherHoldNoJ": f"{int(o.bound_holds.sum())}",
}
for load in ("600", "700"):
    q = lg[lg.scenario == f"X2_p13_l{load}"]
    mac["RevLogRmax" + {"600": "Sixty", "700": "Seventy"}[load] + "S"] = fmt(q.R_max_unwrapped_s.max(), 1)
    mac["RevLogMiss" + {"600": "Sixty", "700": "Seventy"}[load]] = f"{int(q.misses_unwrapped.max())}"
    mac["RevLogJobs" + {"600": "Sixty", "700": "Seventy"}[load]] = f"{int(q.jobs_traced.max())}"
errs = []
for sc, key in [("X2_p13_l600", "p13_l600"), ("X2_p13_l700", "p13_l700")]:
    m = x2[x2.scenario == sc]
    cm = m[m.task == "control"].R_max_over_D
    cp = pred["predictions_R_over_D"][key]["control"]
    errs += list(100 * (cp - cm) / cm)
mac["RevPredErrMin"], mac["RevPredErrMax"] = fmt(min(errs), 2), fmt(max(errs), 2)
mac["RevWinN"] = str(len(wmax))
for t, k in (("sensor", "Sen"), ("control", "Ctl")):
    mac[f"RevLong{k}Max"] = fmt(wmax[t].max(), 1)
    mac[f"RevShort{k}Max"] = fmt(ref[t].max(), 1)
i_max = tr[tr.task == "sensor"].response_us.idxmax()
mac["RevLongSenMaxAtS"] = fmt(float(tr.loc[i_max, "t_s"]), 0)
mac["RevLongSenMedian"] = fmt(wmax["sensor"].median(), 1)
tex = "% generated by analysis/revision_esl.py -- do not edit\n" + "".join(
    f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in mac.items())
(OUT / "revision_numbers.tex").write_text(tex)
print(tex)
