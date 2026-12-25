"""Cross-check of our response-time analysis with Cheddar (feasibility test, -f).

For each scenario of the letter, the task set is exported to a Cheddar ADL
(xmlv3) model in core cycles (10 ns): C = MOET rounded up to the cycle,
T = D = period, FreeRTOS priority, jitter = the measured kernel release latency J
for every task. Cheddar's preemptive fixed-priority test computes
w = (q+1)C_i + sum ceil((w + J_j)/T_j) C_j and R_i = w + J_i - qT_i
(Tindell's busy-window form), our rta.py the same with q = 0.

Run from the project root. Needs external/cheddar/src/response_time.
"""
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "analysis"))
import rta  # noqa: E402
from sare import PERIOD_MS  # noqa: E402

CHEDDAR = Path(os.environ.get("CHEDDAR_BIN", ROOT / "external/cheddar/src/response_time"))
PROC = Path(os.environ.get("SARE_PROC", ROOT / "data/processed"))
OUT = PROC / "cheddar"
OUT.mkdir(parents=True, exist_ok=True)
CYC_PER_US = 100
SCENARIOS = ["E1_ref", "E2_p13_l100", "E2_p13_l200", "E2_p13_l400", "X1_E2_p13_l450", "X1_E2_p13_l500",
             "E2_p9_l100", "E2_p9_l200", "E2_p9_l400", "E2_p3_l800"]

HEAD = """<?xml version="1.0" encoding="utf-8"?>
<cheddar>
 <core_units><core_unit id="id_1"><object_type>CORE_OBJECT_TYPE</object_type><name>core</name>
  <scheduling><scheduling_parameters><scheduler_type>POSIX_1003_HIGHEST_PRIORITY_FIRST_PROTOCOL</scheduler_type>
  <quantum>0</quantum><preemptive_type>PREEMPTIVE</preemptive_type><capacity>0</capacity><period>0</period>
  <priority>0</priority><start_time>0</start_time></scheduling_parameters></scheduling><speed>1</speed></core_unit></core_units>
 <processors><mono_core_processor id="id_2"><object_type>PROCESSOR_OBJECT_TYPE</object_type><name>cpu</name>
  <processor_type>MONOCORE_TYPE</processor_type><migration_type>NO_MIGRATION_TYPE</migration_type><core ref="id_1"></core>
 </mono_core_processor></processors>
 <address_spaces><address_space id="id_3"><object_type>ADDRESS_SPACE_OBJECT_TYPE</object_type><name>as</name><cpu_name>cpu</cpu_name>
  <text_memory_size>0</text_memory_size><stack_memory_size>0</stack_memory_size><data_memory_size>0</data_memory_size><heap_memory_size>0</heap_memory_size>
  <scheduling><scheduling_parameters><scheduler_type>NO_SCHEDULING_PROTOCOL</scheduler_type><quantum>0</quantum><preemptive_type>PREEMPTIVE</preemptive_type>
  <capacity>0</capacity><period>0</period><priority>0</priority><start_time>0</start_time></scheduling_parameters></scheduling></address_space></address_spaces>
 <tasks>
"""
TASK = """  <periodic_task id="id_{i}"><object_type>TASK_OBJECT_TYPE</object_type><name>{name}</name><task_type>PERIODIC_TYPE</task_type>
   <cpu_name>cpu</cpu_name><address_space_name>as</address_space_name><capacity>{c}</capacity><deadline>{t}</deadline>
   <start_time>0</start_time><priority>{p}</priority><blocking_time>0</blocking_time><policy>SCHED_FIFO</policy>
   <text_memory_size>0</text_memory_size><stack_memory_size>0</stack_memory_size><criticality>0</criticality>
   <context_switch_overhead>0</context_switch_overhead><period>{t}</period><jitter>{j}</jitter><every>0</every></periodic_task>
"""


def taskset(s, sc):
    ts = {t: (math.ceil(float(s.loc[t, "MOET_us"]) * CYC_PER_US), PERIOD_MS[t] * 1000 * CYC_PER_US, p)
          for t, p in rta.PRIO.items() if t in s.index}
    att = rta.attack_config(sc)
    if att and "attack" in s.index:
        ts["attack"] = (math.ceil(float(s.loc["attack", "MOET_us"]) * CYC_PER_US),
                        rta.ATTACK_PERIOD_MS * 1000 * CYC_PER_US, att[0])
    return ts


def run_cheddar(ts, j, path, binary=None):
    path.write_text(HEAD + "".join(TASK.format(i=10 + k, name=n, c=c, t=t, p=p, j=j)
                                   for k, (n, (c, t, p)) in enumerate(ts.items())) + " </tasks>\n</cheddar>\n")
    b = Path(binary or CHEDDAR)
    out = subprocess.run([str(b), "-f", "-i", str(path)], capture_output=True, text=True, cwd=CHEDDAR.parent).stdout
    res = {}
    for n in ts:
        m = re.search(rf"\b{n}\b\s*=>\s*(unbounded|[0-9.]+)", out)
        res[n] = (math.inf if m.group(1) == "unbounded" else float(m.group(1))) if m else math.nan
    return res, out


tm = pd.read_csv(PROC / "task_metrics.csv")
rows = []
for sc in SCENARIOS:
    s = tm[tm["scenario"] == sc].set_index("task")
    ts = taskset(s, sc)
    j = math.ceil(float(s.loc["sensor", "S_max_us"]) * CYC_PER_US)
    for label, jj in (("noJ", 0), ("J", j)):
        ch, raw = run_cheddar(ts, jj, OUT / f"{sc}_{label}.xmlv3")
        (OUT / f"{sc}_{label}.out.txt").write_text(raw)
        py = rta.rta(ts, jitter=jj)
        for t in rta.PRIO:
            if t in ts:
                rows.append({"scenario": sc, "J": label, "task": t, "C_cyc": ts[t][0], "J_cyc": jj,
                             "R_cheddar_cyc": ch[t], "R_python_cyc": py[t],
                             "R_meas_cyc": float(s.loc[t, "R_max_us"]) * CYC_PER_US})
df = pd.DataFrame(rows)
df.to_csv(OUT / "cheddar_vs_python.csv", index=False)
print("letter scenarios:", df.groupby("J").apply(lambda q: f"{(q.R_cheddar_cyc == q.R_python_cyc).sum()}/{len(q)} identical").to_dict())
print(df[df.R_cheddar_cyc != df.R_python_cyc].to_string())

# ---- prospective overload predictions (October 2026), recomputed with Cheddar
import json
UPSTREAM = Path(os.environ.get("CHEDDAR_UPSTREAM", ROOT / "external/response_time_upstream_29e73f5"))
pj = json.loads((PROC / "rta_predictions_preregistered.json").read_text())
ref = tm[tm["scenario"] == "E1_ref"].set_index("task")
jc = math.ceil(pj["J_us"] * CYC_PER_US)
prow = []
for key, pred in pj["predictions_R_over_D"].items():
    prio, load = int(key.split("_")[0][1:]), int(key.split("_l")[1])
    ts = taskset(ref, "E1_ref")
    ts["attack"] = (math.ceil((load / 1000 * rta.ATTACK_PERIOD_MS * 1000 + pj["attack_overhead_us"]) * CYC_PER_US),
                    rta.ATTACK_PERIOD_MS * 1000 * CYC_PER_US, prio)
    new, raw = run_cheddar(ts, jc, OUT / f"pred_{key}.xmlv3")
    (OUT / f"pred_{key}.out.txt").write_text(raw)
    up, raw_up = run_cheddar(ts, jc, OUT / f"pred_{key}.xmlv3", UPSTREAM)
    (OUT / f"pred_{key}.upstream.out.txt").write_text(raw_up)
    for t in rta.PRIO:
        D = ts[t][1]
        rd = new[t] / D
        prow.append({"config": key, "task": t, "pred_R_over_D": pred[t],
                     "cheddar_R_over_D": None if math.isinf(rd) else round(rd, 3),
                     "upstream_refuses": "utilization exceeded" in raw_up,
                     "same": (pred[t] is None and math.isinf(rd)) or (pred[t] is not None and round(rd, 3) == pred[t])})
pr = pd.DataFrame(prow)
pr.to_csv(OUT / "cheddar_predictions.csv", index=False)
print("predictions reproduced by modified Cheddar:", f"{int(pr.same.sum())}/{len(pr)}",
      "| configs refused by upstream Cheddar:", sorted(pr[pr.upstream_refuses].config.unique()))
print(pr[~pr.same].to_string())

# ---- LaTeX macros for the letter
TEX = Path(os.environ.get("SARE_TEX", ROOT / "paper/esl/revision"))
nr = pd.read_csv(OUT / "nonregression.csv") if (OUT / "nonregression.csv").exists() else None
mac = {"ChedScen": str(df.scenario.nunique()), "ChedPairs": str(len(df)),
       "ChedSame": str(int((df.R_cheddar_cyc == df.R_python_cyc).sum())),
       "ChedPredSame": str(int(pr.same.sum())), "ChedPred": str(len(pr)),
       "ChedRefusedConfigs": str(pr[pr.upstream_refuses].config.nunique()),
       "ChedPredConfigs": str(pr.config.nunique())}
if nr is not None:
    mac.update({"ChedNRModels": str(len(nr)), "ChedNRSame": str(int(nr.identical.sum())),
                "ChedNRRefused": str(int((~nr.identical & nr.upstream_refused).sum())),
                "ChedNROther": str(int((~nr.identical & ~nr.upstream_refused).sum()))})
(TEX / "cheddar_numbers.tex").write_text("% generated by analysis/cheddar_rta.py -- do not edit\n" +
                                         "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in mac.items()))
print(mac)
