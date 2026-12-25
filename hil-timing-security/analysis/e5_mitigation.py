"""Exploratory (not pre-registered) look at E5 demotion: where the maxima occur and
what demotion changes after the first alarm. Run from the project root."""
import os
import sys
from pathlib import Path
import numpy as np
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sare

RAW = Path(os.environ.get("SARE_RAW", "data/raw")) / "campaign_v1"
rows = []
for sc in ("E2_p13_l400", "E5_E2_p13_l400_detect", "E5_E2_p13_l400_demote"):
    for r in range(5):
        tr, st, meta = sare.load_run(RAW / f"{sc}_r{r:02d}")
        al = tr[tr.alarm]
        t_alarm = al.t_s.min() if len(al) else np.nan
        mit = tr[(tr["flags"] & sare.TF_MITIGATING) > 0]
        att = tr[tr.task == "attack"]
        for t in ("control", "nav"):
            q = tr[tr.task == t]
            i = q.response_us.idxmax()
            post = q[q.t_s > 5.0]
            rows.append({"scenario": sc, "run": r, "task": t, "Rmax_us": q.response_us.max(),
                         "Rmax_at_s": q.loc[i, "t_s"], "first_alarm_s": t_alarm,
                         "Rmax_after5s_us": post.response_us.max(), "p99_after5s_us": post.response_us.quantile(.99),
                         "mean_after5s_us": post.response_us.mean(),
                         "frac_jobs_mitigating": len(mit[mit.task == t]) / len(q),
                         "attack_jobs": len(att), "mitigations": int(st.mitigations.iloc[-1]), "mit_active_frac": float(st.mitigation_active.mean())})
df = pd.DataFrame(rows)
out = Path(os.environ.get("SARE_PROC", "data/processed")) / "e5_mitigation_exploratory.csv"; df.to_csv(out, index=False)
pd.set_option("display.width", 200)
print(df.groupby(["task", "scenario"])[["Rmax_us", "Rmax_at_s", "first_alarm_s", "Rmax_after5s_us", "p99_after5s_us",
      "mean_after5s_us", "frac_jobs_mitigating", "attack_jobs", "mitigations", "mit_active_frac"]].agg(["median"]).round(2))
print(df[df.task == "control"][["scenario", "run", "Rmax_at_s", "first_alarm_s"]].to_string(index=False))
