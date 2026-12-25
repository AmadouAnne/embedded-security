"""Internal consistency of every valid campaign-v2 journal (all runs, all tasks)."""
import os
import sys
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hil")); sys.path.insert(0, str(ROOT / "analysis"))
import jlog_readout as J, sare
RAW = Path(os.environ.get("SARE_RAW", ROOT / "data/raw")) / "campaign_v2"
runs = pd.read_csv(Path(os.environ.get("SARE_PROC", ROOT / "data/processed")) / "campaign_v2/runs.csv")
bad, n = [], 0
for _, r in runs[runs.valid].iterrows():
    jl = J.decode((RAW / f"round{r['round']}/campaign_v2/{r.scenario}_r00_jlog.bin").read_bytes())
    for t in ["sensor", "control", "nav", "health", "security", "logging"]:
        f, lv, D = jl["frozen"][t], jl["live"][t], sare.PERIOD_MS[t] * 1000
        c = f["completed"]
        checks = {
            "completed<=released": c <= f["released"],
            "misses<=completed": f["misses"] <= c,
            "rmax>D iff misses": (f["rmax_us"] > D) == (f["misses"] > 0) if c else True,
            "rmax_seq<completed": f["rmax_seq"] < c if c else True,
            "first_miss<completed": (f["first_miss_seq"] is None) == (f["misses"] == 0)
                                    and (f["first_miss_seq"] is None or f["first_miss_seq"] < c),
            "live>=frozen": lv["completed"] >= c and lv["misses"] >= f["misses"] and lv["rmax_us"] >= f["rmax_us"],
            "no pending when no miss": f["pending"] <= 1 if f["misses"] == 0 and c else True,
        }
        n += len(checks)
        bad += [(r.scenario, r["round"], t, k) for k, ok in checks.items() if not ok]
print(f"{n} checks over {int(runs.valid.sum())} runs, {len(bad)} failed")
for b in bad: print(b)
