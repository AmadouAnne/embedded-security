"""Campaign v2 analysis, following docs/prereg_v2_journal.md (time-stamped 2026-12-04 22:10 UTC).

Run from the project root:  .venv/bin/python analysis/campaign_v2.py
Writes data/processed/campaign_v2/{runs.csv, h1.csv, results.md}.
"""
import json
import os
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hil"))
sys.path.insert(0, str(ROOT / "analysis"))
import jlog_readout as J  # noqa: E402
import sare  # noqa: E402

# Paths default to the project layout; the Zenodo record sets SARE_RAW, SARE_PROC, SARE_TEX and SARE_PREREG.
RAW = Path(os.environ.get("SARE_RAW", ROOT / "data/raw")) / "campaign_v2"
OUT = Path(os.environ.get("SARE_PROC", ROOT / "data/processed")) / "campaign_v2"
OUT.mkdir(parents=True, exist_ok=True)
BUILD, BIN_SHA = "a89eee1190eed6e8", "ee5d707ba219fe29a95f9ceeca4510d69a43e5d0179c57a664a28651a209681c"
PRED = json.loads((Path(os.environ.get("SARE_PREREG", ROOT / "docs/prereg_v2")) / "predictions.json").read_text())["predictions_R_over_D"]
TASKS = ["sensor", "control", "nav", "health", "security", "logging"]
LOADS = ["000", "500", "600", "700", "800"]

rows, h1 = [], []
for r in range(10):
    for ld in LOADS:
        sc = f"V2_p13_l{ld}"
        pre = RAW / f"round{r}/campaign_v2/{sc}_r00"
        row = {"round": r, "load": int(ld), "scenario": sc}
        meta = json.loads(pre.with_suffix(".meta.json").read_text()) if pre.with_suffix(".meta.json").exists() else None
        row["meta"] = meta is not None
        row["build_ok"] = (meta is None or (BUILD in meta["fw_info"] and meta["fw_bin_sha256"] == BIN_SHA))
        try:
            jl = J.decode(Path(str(pre) + "_jlog.bin").read_bytes())
            row["journal_ok"] = jl["freeze_tick"] == jl["end_tick"] and jl["freeze_tick"] > 0
        except (ValueError, FileNotFoundError) as e:
            jl, row["journal_ok"], row["journal_err"] = None, False, str(e)
        row["valid"] = row["journal_ok"] and row["build_ok"]
        try:
            row["trace_valid"] = meta is not None and sare_valid(pre) if False else None
        except Exception:
            row["trace_valid"] = None
        if jl:
            row["cost_min"], row["cost_max"] = jl["cost_min"], jl["cost_max"]
            for t in TASKS:
                f, D = jl["frozen"][t], sare.PERIOD_MS[t] * 1e3
                row[f"{t}_completed"], row[f"{t}_released"] = f["completed"], f["released"]
                row[f"{t}_misses"] = f["misses"]
                row[f"{t}_RoverD"] = f["rmax_us"] / D if f["completed"] else float("nan")
                row[f"{t}_pending_age_ms"] = f["oldest_pending_age_ms"]
                row[f"{t}_late_pending"] = f["oldest_pending_age_ms"] > sare.PERIOD_MS[t]
                row[f"{t}_fails"] = f["misses"] > 0 or row[f"{t}_late_pending"]
        # H1: journal vs trace, only for 0 % and 500 per mille runs with a fully valid trace
        if jl and ld in ("000", "500") and meta is not None:
            import validate
            tr, st, m = sare.load_run(pre)
            tvalid = all(ok for _, ok, _ in validate.check_run(tr, st, m))
            row["trace_valid"] = tvalid
            if tvalid:
                for t in TASKS:
                    q = tr[tr.task == t]
                    f = jl["frozen"][t]
                    i = q.response.idxmax()
                    same = (len(q) == f["completed"] and int(q.miss.sum()) == f["misses"]
                            and abs(q.response_us.max() - f["rmax_us"]) < 0.011
                            and int(q.loc[i, "seq"]) == f["rmax_seq"])
                    h1.append({"round": r, "load": int(ld), "task": t, "trace_jobs": len(q), "jlog_jobs": f["completed"],
                               "trace_misses": int(q.miss.sum()), "jlog_misses": f["misses"],
                               "trace_rmax_us": round(q.response_us.max(), 2), "jlog_rmax_us": round(f["rmax_us"], 2),
                               "trace_rmax_seq": int(q.loc[i, "seq"]), "jlog_rmax_seq": f["rmax_seq"], "equal": same})
        rows.append(row)

runs = pd.DataFrame(rows)
h1 = pd.DataFrame(h1)
runs.to_csv(OUT / "runs.csv", index=False)
h1.to_csv(OUT / "h1.csv", index=False)

L = ["# Campaign v2: results by the pre-registered rules\n"]
v = runs[runs.valid]
L.append("## Validity\n")
for ld in LOADS:
    q = runs[runs.load == int(ld)]
    L.append(f"- {int(ld)/10:g} %: {int(q.valid.sum())}/10 valid" +
             (f" (invalid rounds: {list(q[~q.valid]['round'])})" if (~q.valid).any() else ""))
L.append("\n## H1: journal = trace (0 % and 50 %, runs with a fully valid trace)\n")
L.append(f"- task-runs compared: {len(h1)}, equal: {int(h1.equal.sum()) if len(h1) else 0}; "
         f"runs with a valid trace: {h1.groupby(['round','load']).ngroups if len(h1) else 0}")
L.append(f"- **H1 {'CONFIRMED' if len(h1) and h1.equal.all() else 'REFUTED'}**")
L.append("\n## H2: prospective RTA\n")
for ld, key in (("600", "p13_l600"), ("700", "p13_l700")):
    q, b = v[v.load == int(ld)], PRED[key]["control"]
    ok = (q.control_misses == 0) & (~q.control_late_pending) & (q.control_RoverD <= b)
    L.append(f"- {int(ld)/10:g} %, Control: no miss and R/D <= {b}: {int(ok.sum())}/{len(q)} runs; "
             f"R/D min/median/max = {q.control_RoverD.min():.4f}/{q.control_RoverD.median():.4f}/{q.control_RoverD.max():.4f} "
             f"-> **{'CONFIRMED' if ok.all() else 'REFUTED'}**")
for ld in ("600", "700", "800"):
    q = v[v.load == int(ld)]
    for t in ("nav", "health", "security", "logging"):
        n = int(q[f"{t}_fails"].sum())
        L.append(f"- {int(ld)/10:g} %, {t} misses or late pending: {n}/{len(q)} -> **{'CONFIRMED' if n == len(q) else 'REFUTED'}**")
q = v[v.load == 800]
n = int(q.control_fails.sum())
L.append(f"- 80 %, Control misses or late pending: {n}/{len(q)} -> **{'CONFIRMED' if n == len(q) else 'REFUTED'}**")
L.append("\n## H3: no miss at 50 %\n")
q = v[v.load == 500]
n = int(sum(q[f"{t}_misses"].sum() for t in TASKS))
L.append(f"- total misses over {len(q)} runs: {n} -> **{'CONFIRMED' if n == 0 else 'REFUTED'}**")
L.append("\n## Exploratory\n")
L.append(f"- journal cost per job: {int(v.cost_min.min())}-{int(v.cost_max.max())} cycles")
for ld in LOADS:
    q = v[v.load == int(ld)]
    L.append(f"- {int(ld)/10:g} %: " + "; ".join(
        f"{t} R/D max {q[f'{t}_RoverD'].max():.3g}, misses {int(q[f'{t}_misses'].min())}-{int(q[f'{t}_misses'].max())}, "
        f"oldest pending {int(q[f'{t}_pending_age_ms'].max())} ms" for t in TASKS))
(OUT / "results.md").write_text("\n".join(L) + "\n")
print("\n".join(L))

# ---------------------------------------------------------------- LaTeX table and macros for the revised letter
TEX = Path(os.environ.get("SARE_TEX", ROOT / "paper/esl/revision"))


def rng(s, fmt=None):
    fmt = fmt or ("{:.0f}" if s.max() > 10 else "{:.3f}")
    lo, hi = fmt.format(s.min()), fmt.format(s.max())
    return lo if lo == hi else f"{lo}--{hi}"


def jobs(q, t):
    c, m, rel = q[f"{t}_completed"], q[f"{t}_misses"], int(q[f"{t}_released"].max())
    miss = rng(m, '{:.0f}') if c.max() > 0 else "--"
    return f"{rng(c, '{:.0f}')}/{rel} ({miss})"


pk = {500: "p13_l500", 600: "p13_l600", 700: "p13_l700", 800: "p13_l800"}
lines = [r"\begin{tabular}{rllll}", r"\toprule",
         r"Load & \multicolumn{2}{c}{Control $R_{max}/D$} & Navigation & Health, Security, \\",
         r"(\%) & predicted & measured & done/rel.\ (missed) & Logging done \\", r"\midrule"]
for ld in (0, 500, 600, 700, 800):
    q = v[v.load == ld]
    p = PRED[pk[ld]]["control"] if ld in pk else None
    pred = "--" if ld == 0 else (f"{p:.3f}" if p is not None else "$>1$")
    low = all((q[f"{t}_completed"] == q[f"{t}_released"]).all() and (q[f"{t}_misses"] == 0).all()
              for t in ("health", "security", "logging"))
    none = all((q[f"{t}_completed"] == 0).all() for t in ("health", "security", "logging"))
    lines.append(f"{ld // 10} & {pred} & {rng(q.control_RoverD)} & {jobs(q, 'nav')} & "
                 f"{'all, no miss' if low else ('none' if none else 'partial')} \\\\")
lines += [r"\bottomrule", r"\end{tabular}"]
(TEX / "tab_v2.tex").write_text("% generated by analysis/campaign_v2.py -- do not edit\n" + "\n".join(lines) + "\n")

nv = {ld: int((runs.load == ld).sum()) for ld in (0, 500, 600, 700, 800)}
mac = {
    "VtwoRunsValid": str(int(runs.valid.sum())), "VtwoRunsTotal": str(len(runs)),
    "VtwoHOneTasks": str(len(h1)), "VtwoHOneRuns": str(h1.groupby(["round", "load"]).ngroups),
    "VtwoCtlSixtyMeas": rng(v[v.load == 600].control_RoverD), "VtwoCtlSeventyMeas": rng(v[v.load == 700].control_RoverD),
    "VtwoCtlEightyRoverD": f"{v[v.load == 800].control_RoverD.max():.0f}",
    "VtwoCtlEightyLagS": f"{v[v.load == 800].control_pending_age_ms.max() / 1000:.1f}",
    "VtwoNavSeventyLagS": f"{v[v.load == 700].nav_pending_age_ms.max() / 1000:.1f}",
    "VtwoCostMin": f"{int(v.cost_min.min())}",
    "VtwoCostTypMax": f"{int(v[v.load.isin([0, 500])].cost_max.max())}",
}
(TEX / "campaign_v2_numbers.tex").write_text("% generated by analysis/campaign_v2.py -- do not edit\n" +
                                             "".join(f"\\newcommand{{\\{k}}}{{{x}}}\n" for k, x in mac.items()))
print(open(TEX / "tab_v2.tex").read()); print(mac)
